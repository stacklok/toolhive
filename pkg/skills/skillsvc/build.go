// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skillsvc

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

	"github.com/stacklok/toolhive-core/container/signer"
	"github.com/stacklok/toolhive-core/httperr"
	ociskills "github.com/stacklok/toolhive-core/oci/skills"
	"github.com/stacklok/toolhive/pkg/container/images"
	"github.com/stacklok/toolhive/pkg/oci"
	"github.com/stacklok/toolhive/pkg/skills"
)

// Environment variable overrides for the Fulcio/Rekor instances used by
// keyless signing. Unset means the sigstore public-good instances (core's
// defaults). Intended for E2E and staging use only — not a supported
// production configuration knob.
const (
	envFulcioURL = "TOOLHIVE_SIGSTORE_FULCIO_URL"
	envRekorURL  = "TOOLHIVE_SIGSTORE_REKOR_URL"
)

// Validate checks whether a skill definition is valid.
func (*service) Validate(_ context.Context, path string) (*skills.ValidationResult, error) {
	if err := validateLocalPath(path); err != nil {
		return nil, err
	}
	return skills.ValidateSkillDir(path)
}

// Build packages a skill directory into a local OCI artifact.
func (s *service) Build(ctx context.Context, opts skills.BuildOptions) (*skills.BuildResult, error) {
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

	result, err := s.packager.Package(ctx, opts.Path, ociskills.DefaultPackageOptions())
	if err != nil {
		// User-input failures (missing SKILL.md, bad frontmatter, symlinks,
		// size/count limits, unreadable directory) are surfaced as 400 with
		// the packager's message intact. Anything else is a real 500.
		switch {
		case errors.Is(err, ociskills.ErrSkillMDMissing),
			errors.Is(err, ociskills.ErrInvalidFrontmatter),
			errors.Is(err, ociskills.ErrInvalidSkillDir),
			errors.Is(err, ociskills.ErrInvalidSkillFile),
			errors.Is(err, ociskills.ErrTooManyFiles),
			errors.Is(err, ociskills.ErrSkillTooLarge):
			return nil, httperr.WithCode(err, http.StatusBadRequest)
		}
		return nil, fmt.Errorf("packaging skill: %w", err)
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
		// created by OCI pulls (install, content preview). The marker lives
		// at the descriptor level in index.json, not in the manifest blob,
		// so it doesn't change the artifact digest and is not carried across
		// push (push resolves by digest, which returns a plain descriptor).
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

	return &skills.BuildResult{Reference: ref}, nil
}

// Push pushes a locally built skill artifact to a remote OCI registry.
func (s *service) Push(ctx context.Context, opts skills.PushOptions) error {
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
	parsedRef, err := oci.ValidatePushReference(opts.Reference)
	if err != nil {
		return err
	}
	if err := validateSigningInputs(opts); err != nil {
		return err
	}

	pushRef := parsedRef.String()
	d, err := s.resolveLocalTagForPush(ctx, opts.Reference, pushRef)
	if err != nil {
		slog.Debug("failed to resolve OCI reference", "reference", opts.Reference, "error", err)
		return httperr.WithCode(
			fmt.Errorf("reference %q not found in local store", opts.Reference),
			http.StatusNotFound,
		)
	}

	if err := s.registry.Push(ctx, s.ociStore, d, pushRef); err != nil {
		return fmt.Errorf("pushing to registry: %w", err)
	}

	if opts.NoSign {
		return nil
	}
	// Sign the pushed artifact and attach the signature manifest next to
	// it, so project-scoped installs can verify it (RFC THV-0080).
	if _, err := s.artifactSigner().SignOCI(ctx, pushRef, d.String(), signer.Options{
		Key:           opts.Key,
		IdentityToken: opts.IdentityToken,
		FulcioURL:     os.Getenv(envFulcioURL),
		RekorURL:      os.Getenv(envRekorURL),
	}); err != nil {
		return httperr.WithCode(fmt.Errorf("signing pushed artifact: %w", err), http.StatusBadRequest)
	}
	return nil
}

// ListBuilds returns all locally-built OCI skill artifacts in the local store.
// Tags are filtered by the local-build descriptor annotation (set by Build),
// so artifacts pulled into the store by install or the content API for
// caching do not appear here.
func (s *service) ListBuilds(ctx context.Context) ([]skills.LocalBuild, error) {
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

	builds := make([]skills.LocalBuild, 0, len(tags))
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

		isSkill, typeErr := s.isSkillArtifact(ctx, d)
		if typeErr != nil {
			slog.Debug("failed to check artifact type in local OCI store", "tag", tag, "error", typeErr)
			continue
		}
		if !isSkill {
			continue
		}

		build := skills.LocalBuild{
			Tag:    tag,
			Digest: d.String(),
		}

		// Best-effort: enrich with skill metadata from the OCI config labels.
		if _, cfg, extractErr := s.extractOCIContent(ctx, d); extractErr == nil && cfg != nil {
			build.Name = cfg.Name
			build.Description = cfg.Description
			build.Version = cfg.Version
		} else if extractErr != nil {
			slog.Debug("failed to extract skill config from local build", "tag", tag, "error", extractErr)
		}

		builds = append(builds, build)
	}

	return builds, nil
}

// DeleteBuild removes a locally-built OCI skill artifact from the local store.
// It deletes the tag and, when no other tag shares the same digest, also
// garbage-collects all associated blobs. The local-build descriptor
// annotation disappears from index.json together with the tag.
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
// will not overwrite a build belonging to a different skill or an unrelated
// artifact. Retagging the same skill — including over an unmarked pull-cache
// tag at a registry-qualified reference (the build -> push -> install ->
// rebuild workflow) — is allowed without --force.
func (s *service) checkBuildTagCollision(ctx context.Context, tag, buildingSkillName string) error {
	existingDigest, err := s.ociStore.Resolve(ctx, tag)
	if err != nil {
		// Tag does not exist yet in the local store.
		return nil
	}

	local, markerErr := oci.IsLocalBuild(ctx, s.ociStore, tag)
	if (markerErr != nil || !local) && !oci.IsRegistryReference(tag) {
		return httperr.WithCode(
			fmt.Errorf(
				"tag %q already exists in the local store and is not a local skill build; pass --force to overwrite",
				tag,
			),
			http.StatusConflict,
		)
	}

	existingName := s.extractSkillNameFromDigest(ctx, existingDigest)
	if existingName == "" {
		return httperr.WithCode(
			fmt.Errorf(
				"tag %q already exists in the local store for an unknown artifact; pass --force to overwrite",
				tag,
			),
			http.StatusConflict,
		)
	}

	if existingName != buildingSkillName {
		return httperr.WithCode(
			fmt.Errorf(
				"tag %q already points to a build of skill %q (building %q); pass --force to overwrite",
				tag, existingName, buildingSkillName,
			),
			http.StatusConflict,
		)
	}
	return nil
}

// extractSkillNameFromDigest returns the skill name recorded on the OCI index
// or manifest annotations (falling back to the image config labels), or empty
// string if the artifact is not a readable skill artifact.
func (s *service) extractSkillNameFromDigest(ctx context.Context, d digest.Digest) string {
	if isSkill, typeErr := s.isSkillArtifact(ctx, d); typeErr != nil || !isSkill {
		return ""
	}
	isIndex, err := s.ociStore.IsIndex(ctx, d)
	if err == nil {
		if isIndex {
			if idx, idxErr := s.ociStore.GetIndex(ctx, d); idxErr == nil {
				if name := idx.Annotations[ociskills.AnnotationSkillName]; name != "" {
					return name
				}
			}
		} else if manifestBytes, mErr := s.ociStore.GetManifest(ctx, d); mErr == nil {
			var manifest ocispec.Manifest
			if json.Unmarshal(manifestBytes, &manifest) == nil {
				if name := manifest.Annotations[ociskills.AnnotationSkillName]; name != "" {
					return name
				}
			}
		}
	}
	if _, cfg, extractErr := s.extractOCIContent(ctx, d); extractErr == nil && cfg != nil {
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

// artifactSigner returns the configured signer, defaulting to the Sigstore
// signer with the composite registry keychain.
func (s *service) artifactSigner() signer.Signer {
	if s.sigSigner != nil {
		return s.sigSigner
	}
	return signer.NewDefault(images.NewCompositeKeychain())
}

// validateSigningInputs enforces that a push declares exactly one signing
// method: a cosign key, an OIDC identity token for keyless signing, or an
// explicit opt-out. Ambiguous or absent input is rejected here, before the
// artifact is pushed, rather than surfacing as a signing failure afterward.
func validateSigningInputs(opts skills.PushOptions) error {
	methods := 0
	if opts.Key != "" {
		methods++
	}
	if opts.IdentityToken != "" {
		methods++
	}
	switch {
	case opts.NoSign && methods > 0:
		return httperr.WithCode(
			errors.New("no_sign (--no-sign) cannot be combined with key (--key) or identity_token (--identity-token)"),
			http.StatusBadRequest,
		)
	case !opts.NoSign && methods == 0:
		return httperr.WithCode(
			errors.New("signing credential required: set key (--key), identity_token (--identity-token) "+
				"for CI/OIDC keyless signing, or no_sign (--no-sign) to push unsigned"),
			http.StatusBadRequest,
		)
	case !opts.NoSign && methods > 1:
		return httperr.WithCode(
			errors.New("specify only one of key (--key) or identity_token (--identity-token)"),
			http.StatusBadRequest,
		)
	}
	return nil
}

// validateLocalPath checks that a path is non-empty, absolute, and does not
// contain ".." path traversal segments. This prevents API clients from
// accessing arbitrary directories on the host filesystem via traversal.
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
