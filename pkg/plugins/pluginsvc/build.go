// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package pluginsvc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	orasregistry "oras.land/oras-go/v2/registry"

	"github.com/stacklok/toolhive-core/container/signer"
	"github.com/stacklok/toolhive-core/httperr"
	ociplugins "github.com/stacklok/toolhive-core/oci/plugins"
	"github.com/stacklok/toolhive/pkg/container/images"
	"github.com/stacklok/toolhive/pkg/oci"
	"github.com/stacklok/toolhive/pkg/plugins"
)

// Environment variable overrides for the Fulcio/Rekor instances used by
// keyless signing. Unset means the sigstore public-good instances (core's
// defaults). Intended for E2E and staging use only — not a supported
// production configuration knob. Mirror skillsvc's pair: the plugin push
// path signs through the same core signer and needs the same escape hatch.
const (
	envFulcioURL = "TOOLHIVE_SIGSTORE_FULCIO_URL"
	envRekorURL  = "TOOLHIVE_SIGSTORE_REKOR_URL"
)

// Validate checks whether a plugin definition is valid. It runs the
// toolhive-side pre-build checks (filesystem safety + manifest strictness +
// name + bundled-skills) WITHOUT requiring a packager or OCI store to be
// configured. The packager re-walks and re-validates at build time, so Build
// does NOT call ValidatePluginDir (that would double-walk).
func (*service) Validate(_ context.Context, path string) (*plugins.ValidationResult, error) {
	if err := validateLocalPath(path); err != nil {
		return nil, err
	}
	return plugins.ValidatePluginDir(path)
}

// Build packages a plugin directory into a local OCI artifact. Mirrors
// skillsvc.Build: validateLocalPath → oci.ValidateBuildTagInput →
// packager.Package → oci.ResolveBuildTag → collision check →
// oci.TagAsLocalBuild.
func (s *service) Build(ctx context.Context, opts plugins.BuildOptions) (*plugins.BuildResult, error) {
	if s.packager == nil || s.ociStore == nil {
		return nil, httperr.WithCode(
			errors.New("OCI packaging is not configured"),
			http.StatusInternalServerError,
		)
	}
	if err := validateLocalPath(opts.Path); err != nil {
		return nil, err
	}
	// Fail fast before packaging so invalid tag syntax or digest references
	// never leave orphaned blobs in the local OCI store.
	if err := oci.ValidateBuildTagInput(opts.Tag); err != nil {
		return nil, err
	}

	result, err := s.packager.Package(ctx, opts.Path, ociplugins.DefaultPackageOptions())
	if err != nil {
		// User-input failures (missing manifest, bad manifest, symlinks,
		// size/count limits, unreadable directory) are surfaced as 400 with
		// the packager's message intact. Anything else is a real 500.
		switch {
		case errors.Is(err, ociplugins.ErrInvalidPluginDir),
			errors.Is(err, ociplugins.ErrPluginManifestMissing),
			errors.Is(err, ociplugins.ErrInvalidPluginManifest),
			errors.Is(err, ociplugins.ErrInvalidPluginFile),
			errors.Is(err, ociplugins.ErrTooManyFiles),
			errors.Is(err, ociplugins.ErrPluginTooLarge):
			return nil, httperr.WithCode(err, http.StatusBadRequest)
		}
		return nil, fmt.Errorf("packaging plugin: %w", err)
	}

	artifactName := func() string {
		if result.Config != nil {
			return result.Config.Name
		}
		return ""
	}()

	tag, err := oci.ResolveBuildTag(opts.Tag, artifactName)
	if err != nil {
		return nil, err
	}

	if tag != "" {
		// Note: checkBuildTagCollision and TagAsLocalBuild are not serialized
		// under a store-wide lock, so two concurrent builds targeting the exact
		// same tag can race (last writer wins).
		if !opts.Force {
			if collisionErr := s.checkBuildTagCollision(ctx, tag, artifactName); collisionErr != nil {
				return nil, collisionErr
			}
		}
		// Tag the artifact and stamp the local-build marker on the root-index
		// descriptor entry so ListBuilds can distinguish this tag from ones
		// created by OCI pulls (install, content preview). The marker lives at
		// the descriptor level in index.json, not in the manifest blob, so it
		// doesn't change the artifact digest and is not carried across push.
		if tagErr := oci.TagAsLocalBuild(ctx, s.ociStore, result.IndexDigest, tag); tagErr != nil {
			return nil, fmt.Errorf("tagging artifact: %w", tagErr)
		}
	}

	ref := func() string {
		if tag != "" {
			return tag
		}
		return result.IndexDigest.String()
	}()

	return &plugins.BuildResult{Reference: ref}, nil
}

// Push pushes a locally built plugin artifact to a remote OCI registry.
func (s *service) Push(ctx context.Context, opts plugins.PushOptions) error {
	if s.registry == nil || s.ociStore == nil {
		return httperr.WithCode(
			errors.New("OCI registry is not configured"),
			http.StatusInternalServerError,
		)
	}
	if opts.Reference == "" {
		return httperr.WithCode(
			errors.New("reference is required"),
			http.StatusBadRequest,
		)
	}
	// Re-validated here even though the HTTP handler already did: the
	// service is also called in-process, and the contract must not depend on
	// which caller reached it.
	if err := plugins.ValidatePushSigning(opts); err != nil {
		return err
	}
	parsedRef, err := oci.ValidatePushReference(opts.Reference)
	if err != nil {
		return err
	}
	pushRef := parsedRef.String()
	if !opts.NoSign {
		if err := validateSignedDestination(pushRef); err != nil {
			return err
		}
	}

	d, err := s.resolveLocalTagForPush(ctx, opts.Reference, pushRef)
	if err != nil {
		slog.Debug("failed to resolve OCI reference", "reference", opts.Reference, "error", err)
		return httperr.WithCode(
			fmt.Errorf("reference %q not found in local store", opts.Reference),
			http.StatusNotFound,
		)
	}

	// An unsigned push has no ordering constraint to respect: there is no
	// signature the requested reference could be published ahead of.
	if opts.NoSign {
		if err := s.registry.Push(ctx, s.ociStore, d, pushRef); err != nil {
			return fmt.Errorf("pushing to registry: %w", err)
		}
		return nil
	}
	opts.Reference = pushRef
	return s.pushSigned(ctx, opts, d)
}

// pushSigned publishes a signed artifact so that the requested reference
// never resolves to unsigned content (RFC THV-0080). Content is staged under
// its immutable digest, the signature is attached to that digest, and only
// then is the requested tag pushed.
//
// The ordering is the point. Pushing the tag first and signing afterwards
// publishes exactly what signed-by-default promises not to: on any
// Fulcio/Rekor/attachment failure the tag is already live and resolves to
// unsigned content, which user-scoped installs consume without verification
// and project-scoped installs can take with --allow-unsigned. Returning an
// error does not retract it. Staged-then-promoted instead leaves the blobs
// uploaded but nothing tagged, so a consumer resolving the tag finds nothing.
//
// The staged manifest is left untagged and is garbage-collectable by the
// registry. Deleting it is not attempted: RegistryClient exposes no delete,
// and registries commonly disallow manifest deletion anyway.
func (s *service) pushSigned(ctx context.Context, opts plugins.PushOptions, d digest.Digest) error {
	staged, err := stagingReference(opts.Reference, d)
	if err != nil {
		return httperr.WithCode(err, http.StatusBadRequest)
	}

	if err := s.registry.Push(ctx, s.ociStore, d, staged); err != nil {
		return fmt.Errorf("pushing to registry: %w", err)
	}

	// Signed against the staged digest reference rather than the requested
	// tag, which does not exist on the remote yet: attaching the signature
	// reads the artifact back to decide whether this identity already signed
	// it, so a not-yet-created tag would fail the attach.
	if _, err := s.artifactSigner().SignOCI(ctx, staged, d.String(), signer.Options{
		Key:           opts.Key,
		IdentityToken: opts.IdentityToken,
		FulcioURL:     os.Getenv(envFulcioURL),
		RekorURL:      os.Getenv(envRekorURL),
	}); err != nil {
		return httperr.WithCode(fmt.Errorf("signing pushed artifact: %w", err), http.StatusBadRequest)
	}

	// Promote: from here the requested reference resolves to signed content.
	// The requested reference is always a tag, so this is always a second,
	// distinct push — validateSignedDestination rejected the digest-pinned
	// shape, for which promotion would be a no-op because the staging push
	// had already published exactly what was asked for.
	if err := s.registry.Push(ctx, s.ociStore, d, opts.Reference); err != nil {
		return fmt.Errorf("promoting the signed artifact to %q failed; it is published and signed at %s "+
			"and pushing again is safe: %w", opts.Reference, staged, err)
	}
	return nil
}

// stagingReference returns the digest-pinned form of ref — the reference a
// signed artifact is published under before its tag is promoted. A ref that
// already pins the digest is returned unchanged, which for a signed push is
// unreachable: validateSignedDestination rejects that shape upstream,
// precisely because staging and promoting would collapse into one push.
func stagingReference(ref string, d digest.Digest) (string, error) {
	parsed, err := orasregistry.ParseReference(ref)
	if err != nil {
		return "", fmt.Errorf("reference %q is not a valid registry reference: %w", ref, err)
	}
	if parsed.Reference == d.String() {
		return ref, nil
	}
	parsed.Reference = d.String()
	return parsed.String(), nil
}

// artifactSigner returns the configured signer, defaulting to the Sigstore
// signer with the composite registry keychain. Mirror skillsvc.artifactSigner.
func (s *service) artifactSigner() signer.Signer {
	if s.sigSigner != nil {
		return s.sigSigner
	}
	return signer.NewDefault(images.NewCompositeKeychain())
}

// ListBuilds returns all locally-built OCI plugin artifacts in the local store.
// Tags are filtered by the local-build descriptor annotation (set by Build),
// so artifacts pulled into the store by install or the content API for caching
// do not appear here.
func (s *service) ListBuilds(ctx context.Context) ([]plugins.LocalBuild, error) {
	if s.ociStore == nil {
		return nil, httperr.WithCode(
			errors.New("OCI packaging is not configured"),
			http.StatusInternalServerError,
		)
	}

	tags, err := s.ociStore.ListTags(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing OCI tags: %w", err)
	}

	builds := make([]plugins.LocalBuild, 0, len(tags))
	for _, tag := range tags {
		local, markerErr := oci.IsLocalBuild(ctx, s.ociStore, tag)
		if markerErr != nil {
			slog.Debug("failed to read local-build marker", "tag", tag, "error", markerErr)
			continue
		}
		if !local {
			continue
		}

		d, resolveErr := s.ociStore.Resolve(ctx, tag)
		if resolveErr != nil {
			slog.Debug("failed to resolve tag in local OCI store", "tag", tag, "error", resolveErr)
			continue
		}

		isPlugin, typeErr := s.isPluginArtifact(ctx, d)
		if typeErr != nil {
			slog.Debug("failed to check artifact type in local OCI store", "tag", tag, "error", typeErr)
			continue
		}
		if !isPlugin {
			continue
		}

		build := plugins.LocalBuild{
			Tag:    tag,
			Digest: d.String(),
		}

		// Best-effort: enrich with plugin metadata from the OCI config labels.
		if _, cfg, extractErr := s.extractPluginOCIContent(ctx, d); extractErr == nil && cfg != nil {
			build.Name = cfg.Name
			build.Description = cfg.Description
			build.Version = cfg.Version
		} else if extractErr != nil {
			slog.Debug("failed to extract plugin config from local build", "tag", tag, "error", extractErr)
		}

		builds = append(builds, build)
	}

	return builds, nil
}

// DeleteBuild removes a locally-built OCI plugin artifact from the local store.
// It deletes the tag and, when no other tag shares the same digest, also
// garbage-collects all associated blobs. The local-build descriptor annotation
// disappears from index.json together with the tag.
func (s *service) DeleteBuild(ctx context.Context, tag string) error {
	if s.ociStore == nil {
		return httperr.WithCode(
			errors.New("OCI packaging is not configured"),
			http.StatusInternalServerError,
		)
	}
	return s.ociStore.DeleteBuild(ctx, tag)
}

// checkBuildTagCollision verifies that tagging the local OCI store with tag
// will not overwrite a build belonging to a different plugin or an unrelated
// artifact. Retagging the same plugin — including over an unmarked pull-cache
// tag at a registry-qualified reference (the build -> push -> install ->
// rebuild workflow) — is allowed without --force.
func (s *service) checkBuildTagCollision(ctx context.Context, tag, buildingPluginName string) error {
	existingDigest, err := s.ociStore.Resolve(ctx, tag)
	if err != nil {
		return nil
	}

	local, markerErr := oci.IsLocalBuild(ctx, s.ociStore, tag)
	if (markerErr != nil || !local) && !oci.IsRegistryReference(tag) {
		return httperr.WithCode(
			fmt.Errorf(
				"tag %q already exists in the local store and is not a local plugin build; pass --force to overwrite",
				tag,
			),
			http.StatusConflict,
		)
	}

	existingName := s.extractPluginNameFromDigest(ctx, existingDigest)
	if existingName == "" {
		return httperr.WithCode(
			fmt.Errorf(
				"tag %q already exists in the local store for an unknown artifact; pass --force to overwrite",
				tag,
			),
			http.StatusConflict,
		)
	}

	if existingName != buildingPluginName {
		return httperr.WithCode(
			fmt.Errorf(
				"tag %q already points to a build of plugin %q (building %q); pass --force to overwrite",
				tag, existingName, buildingPluginName,
			),
			http.StatusConflict,
		)
	}
	return nil
}

// extractPluginNameFromDigest returns the plugin name recorded on the OCI
// index or manifest annotations (falling back to the image config labels), or
// empty string if the artifact is not a readable plugin artifact.
func (s *service) extractPluginNameFromDigest(ctx context.Context, d digest.Digest) string {
	if isPlugin, typeErr := s.isPluginArtifact(ctx, d); typeErr != nil || !isPlugin {
		return ""
	}
	isIndex, err := s.ociStore.IsIndex(ctx, d)
	if err == nil {
		if isIndex {
			if idx, idxErr := s.ociStore.GetIndex(ctx, d); idxErr == nil {
				if name := idx.Annotations[ociplugins.AnnotationPluginName]; name != "" {
					return name
				}
			}
		} else if manifestBytes, mErr := s.ociStore.GetManifest(ctx, d); mErr == nil {
			var manifest ocispec.Manifest
			if json.Unmarshal(manifestBytes, &manifest) == nil {
				if name := manifest.Annotations[ociplugins.AnnotationPluginName]; name != "" {
					return name
				}
			}
		}
	}
	if _, cfg, extractErr := s.extractPluginOCIContent(ctx, d); extractErr == nil && cfg != nil {
		return cfg.Name
	}
	return ""
}

// resolveLocalTagForPush resolves rawRef in the local store, falling back to
// normalizedRef (e.g. appending ":latest" for a tag-less registry ref).
func (s *service) resolveLocalTagForPush(ctx context.Context, rawRef, normalizedRef string) (digest.Digest, error) {
	d, err := s.ociStore.Resolve(ctx, rawRef)
	if err == nil || normalizedRef == rawRef {
		return d, err
	}
	return s.ociStore.Resolve(ctx, normalizedRef)
}

// validateSignedDestination rejects a digest-pinned destination for a signed
// push, before any registry operation.
//
// Signing cannot precede publication: attaching a signature reads the
// artifact back from the remote, so a signed push must put content up before
// it can sign it. pushSigned's staged-then-promoted ordering exists to keep
// the *requested* reference out of that window — content is published under
// its immutable digest, and only a successful signature promotes the tag.
//
// A request that already pins the digest leaves nothing to withhold. The
// staging push publishes the exact reference the caller asked for, so a
// Fulcio, Rekor or attachment failure leaves an unsigned artifact live at
// precisely the reference the publisher meant consumers to resolve, which
// user-scoped installs consume without verification. Returning an error does
// not retract it, and unlike a tag left unpushed there is nothing that later
// makes it correct.
//
// So the shape is refused rather than reordered: no push order upholds the
// guarantee when staging and promotion are the same operation. --no-sign is
// unaffected — it publishes the requested reference directly and promises
// nothing that an unsigned result would break.
func validateSignedDestination(ref string) error {
	parsed, err := orasregistry.ParseReference(ref)
	if err != nil {
		return httperr.WithCode(
			fmt.Errorf("reference %q is not a valid registry reference: %w", ref, err),
			http.StatusBadRequest,
		)
	}
	// ParseReference puts a tag or a digest in the same field; only a digest
	// parses as one. An empty reference (no tag, no digest) is left to the
	// local-store lookup, which reports it as not found.
	if _, err := digest.Parse(parsed.Reference); err != nil {
		return nil
	}
	return httperr.WithCode(
		fmt.Errorf("cannot sign a push to the digest-pinned reference %q: signing requires the "+
			"artifact to be published first, so a signing failure would leave it live and unsigned "+
			"at that exact reference. Push to a tag, which is published only once signing has "+
			"succeeded, or pass no_sign (--no-sign) to publish unsigned deliberately", ref),
		http.StatusBadRequest,
	)
}

// validateLocalPath checks that a path is non-empty, absolute, and does not
// contain ".." path traversal segments. This prevents API clients from
// accessing arbitrary directories on the host filesystem via traversal.
// Mirror skillsvc.validateLocalPath.
func validateLocalPath(path string) error {
	if path == "" {
		return httperr.WithCode(errors.New("path is required"), http.StatusBadRequest)
	}
	if strings.ContainsRune(path, 0) {
		return httperr.WithCode(errors.New("path contains null bytes"), http.StatusBadRequest)
	}
	if !filepath.IsAbs(path) {
		return httperr.WithCode(
			fmt.Errorf("path must be absolute, got %q", path),
			http.StatusBadRequest,
		)
	}
	// Check the raw path for ".." segments before cleaning resolves them.
	// This catches traversal attempts like /safe/dir/../../../etc.
	for _, segment := range strings.Split(filepath.ToSlash(path), "/") {
		if segment == ".." {
			return httperr.WithCode(errors.New("path must not contain '..' traversal segments"), http.StatusBadRequest)
		}
	}
	return nil
}
