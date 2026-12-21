// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package pluginsvc

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/opencontainers/go-digest"

	"github.com/stacklok/toolhive-core/httperr"
	ociplugins "github.com/stacklok/toolhive-core/oci/plugins"
	"github.com/stacklok/toolhive/pkg/oci"
	"github.com/stacklok/toolhive/pkg/plugins"
	"github.com/stacklok/toolhive/pkg/skills"
)

// installFromOCI pulls a plugin artifact from a remote registry, extracts
// metadata and layer data, then materializes and registers the plugin while
// holding the applicable user-plugin or project transaction lock. Structural
// mirror of skillsvc.installFromOCI (failure semantics diverge — see Install), substituting
// the plugin supply-chain check (config.Name == OCI repo last segment) and
// hydrating Components/Dependencies from the plugin OCI config.
//
//nolint:gocyclo // pull, validate, hydrate, and locked install are one transactional path
func (s *service) installFromOCI(
	ctx context.Context,
	opts plugins.InstallOptions,
	scope plugins.Scope,
	ref oci.Reference,
	alreadyLocked bool,
	constraints *installConstraints,
) (*plugins.InstallResult, error) {
	if s.registry == nil || s.ociStore == nil {
		return nil, httperr.WithCode(
			fmt.Errorf("OCI registry is not configured"),
			http.StatusInternalServerError,
		)
	}
	if len(s.materializers) == 0 {
		return nil, httperr.WithCode(
			fmt.Errorf("no materializers configured for plugin installs"),
			http.StatusInternalServerError,
		)
	}

	if err := skills.ValidateOCIRegistryHost(ref.NameRef()); err != nil {
		return nil, err
	}

	ociRef := ref.String()

	pullCtx, cancel := context.WithTimeout(ctx, ociPullTimeout)
	defer cancel()

	pulledDigest, err := s.registry.Pull(pullCtx, s.ociStore, ociRef)
	if err != nil {
		return nil, httperr.WithCode(
			fmt.Errorf("pulling OCI artifact %q: %w", ociRef, err),
			classifyPullError(err),
		)
	}

	layerData, pluginConfig, err := s.extractPluginOCIContent(ctx, pulledDigest)
	if err != nil {
		return nil, err
	}

	if err := plugins.ValidatePluginName(pluginConfig.Name); err != nil {
		return nil, httperr.WithCode(
			fmt.Errorf("plugin artifact contains invalid name: %w", err),
			http.StatusUnprocessableEntity,
		)
	}

	// Name/repo consistency check: the plugin name declared in the artifact
	// config must match the last path component of the OCI reference. This
	// prevents accidental clobbering when a ref resolves to an artifact that
	// self-declares a different plugin name. Note: this is a consistency check,
	// not publisher authenticity — pluginConfig.Name is the artifact's own
	// self-declared field, so it does not bind the artifact to a trusted
	// publisher. Signature/attestation verification is a separate concern.
	repo := ref.RepoBasename()
	if repo != pluginConfig.Name {
		return nil, httperr.WithCode(
			fmt.Errorf(
				"plugin name %q in artifact does not match OCI reference repository %q",
				pluginConfig.Name, repo,
			),
			http.StatusUnprocessableEntity,
		)
	}

	// Hydrate install options from the pulled artifact.
	opts.Name = pluginConfig.Name
	opts.LayerData = layerData
	opts.Reference = ociRef
	opts.Digest = pulledDigest.String()
	opts.Components = pluginConfig.Components
	opts.Description = pluginConfig.Description
	opts.Dependencies = requiresToDependencies(pluginConfig.Requires)
	if !ref.IsDigest() && ref.Tag != "" {
		opts.Tag = ref.Tag
	}
	if opts.Version == "" && pluginConfig.Version != "" {
		opts.Version = pluginConfig.Version
	}

	if err := validateExpectedCanonicalName(opts); err != nil {
		return nil, err
	}

	if !alreadyLocked {
		var unlock func()
		ctx, unlock = s.lockPlugin(ctx, opts.Name, scope, opts.ProjectRoot)
		defer unlock()
	}

	// Verify the artifact signature before anything is extracted or
	// recorded; the decision (verified identity or explicit unsigned
	// exception) travels on opts into the DB record and lock entry. This
	// runs under the applicable user-plugin or project transaction lock so
	// concurrent first installs cannot both read an absent lock entry and race
	// their TOFU anchors.
	if shouldVerifyInstall(opts, scope) {
		decision, verifyErr := func() (*provenanceDecision, error) {
			if constraints != nil && constraints.preverifiedOCI != nil {
				return consumePreverifiedTrust(constraints.preverifiedOCI, opts.Digest)
			}
			return s.verifyOCIInstall(ctx, opts, pluginConfig.Name, ociRef, opts.Digest)
		}()
		if verifyErr != nil {
			return nil, verifyErr
		}
		applyDecisionToOpts(&opts, decision)
	}

	result, err := s.installWithExtraction(ctx, opts, scope)
	if err != nil {
		return nil, err
	}
	return s.installAndRegister(ctx, opts, result, scope, constraints)
}

// installFromLocalRef installs a locally built plugin referenced by a
// registry-less OCI reference such as "my-plugin:v0.1.0",
// "org/my-plugin:v0.1.0", or "org/my-plugin" (normalized to
// "org/my-plugin:latest" with legacy fallback). Only tags carrying
// LocalBuildAnnotation match; remote pulls are never attempted. Explicit local
// aliases are allowed and installed under pluginConfig.Name.
func (s *service) installFromLocalRef(
	ctx context.Context,
	opts plugins.InstallOptions,
	scope plugins.Scope,
	ref oci.Reference,
	alreadyLocked bool,
	constraints *installConstraints,
) (*plugins.InstallResult, error) {
	if s.ociStore == nil {
		return nil, localBuildNotFoundError(ref.Raw)
	}
	if len(s.materializers) == 0 {
		return nil, httperr.WithCode(
			fmt.Errorf("no materializers configured for plugin installs"),
			http.StatusInternalServerError,
		)
	}

	matchedTag, d, found := s.resolveLocalBuildRef(ctx, ref)
	if !found {
		return nil, localBuildNotFoundError(ref.Raw)
	}

	layerData, pluginConfig, err := s.extractPluginOCIContent(ctx, d)
	if err != nil {
		return nil, err
	}

	if err := plugins.ValidatePluginName(pluginConfig.Name); err != nil {
		return nil, httperr.WithCode(
			fmt.Errorf("local artifact contains invalid plugin name: %w", err),
			http.StatusUnprocessableEntity,
		)
	}

	opts.Name = pluginConfig.Name
	hydrateOptsFromLocalBuild(&opts, layerData, d, pluginConfig, matchedTag)
	if !ref.IsDigest() && ref.Tag != "" {
		opts.Tag = ref.Tag
	}

	if err := validateExpectedCanonicalName(opts); err != nil {
		return nil, err
	}

	if !alreadyLocked {
		var unlock func()
		ctx, unlock = s.lockPlugin(ctx, opts.Name, scope, opts.ProjectRoot)
		defer unlock()
	}

	if shouldVerifyInstall(opts, scope) {
		decision, verifyErr := verifyLocalInstall(opts, opts.Name)
		if verifyErr != nil {
			return nil, verifyErr
		}
		applyDecisionToOpts(&opts, decision)
	}

	result, err := s.installWithExtraction(ctx, opts, scope)
	if err != nil {
		return nil, err
	}
	return s.installAndRegister(ctx, opts, result, scope, constraints)
}

// resolveLocalBuildRef resolves a registry-less local reference against the
// local OCI store, checking the normalized form first (e.g.
// "org/plugin:latest") and falling back to the raw tag for legacy tag-less
// entries. Only entries carrying LocalBuildAnnotation match.
func (s *service) resolveLocalBuildRef(ctx context.Context, ref oci.Reference) (string, digest.Digest, bool) {
	candidates := []string{ref.String()}
	if !ref.HasExplicitTag && !ref.IsDigest() && ref.Raw != ref.String() {
		candidates = append(candidates, ref.Raw)
	}
	for _, candidate := range candidates {
		d, err := s.ociStore.Resolve(ctx, candidate)
		if err != nil {
			continue
		}
		local, markerErr := oci.IsLocalBuild(ctx, s.ociStore, candidate)
		if markerErr != nil || !local {
			continue
		}
		return candidate, d, true
	}
	return "", "", false
}

// requiresToDependencies maps a plugin's declared `requires` OCI references
// (strings) into Dependency records. Name/Digest are left empty; they are
// resolved at dependency-install time (a later Phase-3 wave).
func requiresToDependencies(requires []string) []plugins.Dependency {
	if len(requires) == 0 {
		return nil
	}
	deps := make([]plugins.Dependency, 0, len(requires))
	for _, r := range requires {
		if r == "" {
			continue
		}
		deps = append(deps, plugins.Dependency{Reference: r})
	}
	return deps
}

// resolveFromLocalStore attempts to resolve a plain plugin name against the
// local OCI store. It first tries direct scoped/legacy tag lookups; when those
// miss or do not satisfy opts.Version, it falls back to scanning
// local-build-marked tags. Mirror of skillsvc.resolveFromLocalStore.
func (s *service) resolveFromLocalStore(ctx context.Context, opts *plugins.InstallOptions) (bool, error) {
	resolved, err := s.tryDirectLocalTag(ctx, opts)
	if err != nil || resolved {
		return resolved, err
	}
	return s.tryLocalBuildScan(ctx, opts)
}

// tryDirectLocalTag checks direct scoped and legacy local-build tags for a
// plain plugin name ("<name>:latest", "<name>:<version>", exact full-tag
// version strings, and legacy bare "<name>"). Only tags carrying
// LocalBuildAnnotation are considered.
func (s *service) tryDirectLocalTag(
	ctx context.Context,
	opts *plugins.InstallOptions,
) (bool, error) {
	candidates := directLocalTagCandidates(opts.Name, opts.Version)
	for _, candidate := range candidates {
		d, err := s.ociStore.Resolve(ctx, candidate)
		if err != nil {
			continue
		}
		local, markerErr := oci.IsLocalBuild(ctx, s.ociStore, candidate)
		if markerErr != nil || !local {
			continue
		}

		layerData, pluginConfig, err := s.extractPluginOCIContent(ctx, d)
		if err != nil {
			return false, err
		}

		if err := plugins.ValidatePluginName(pluginConfig.Name); err != nil {
			return false, httperr.WithCode(
				fmt.Errorf("local artifact contains invalid plugin name: %w", err),
				http.StatusUnprocessableEntity,
			)
		}

		if pluginConfig.Name != opts.Name {
			return false, httperr.WithCode(
				fmt.Errorf(
					"plugin name %q in local artifact does not match install name %q",
					pluginConfig.Name, opts.Name,
				),
				http.StatusUnprocessableEntity,
			)
		}

		if !matchesLocalBuildVersion(candidate, pluginConfig, opts.Version) {
			continue
		}

		hydrateOptsFromLocalBuild(opts, layerData, d, pluginConfig, candidate)
		return true, nil
	}
	return false, nil
}

// directLocalTagCandidates returns the ordered list of local OCI store tags to
// probe directly for a plain-name install before falling back to a full scan.
func directLocalTagCandidates(name, version string) []string {
	if version == "" {
		return []string{name + ":" + oci.DefaultTag, name}
	}
	if strings.ContainsAny(version, "/:@") {
		return []string{version, name + ":" + oci.DefaultTag, name}
	}
	return []string{name + ":" + version, name}
}

// tryLocalBuildScan walks local-build-marked tags for a plugin artifact whose
// declared name (and version, when specified) matches opts.
func (s *service) tryLocalBuildScan(
	ctx context.Context,
	opts *plugins.InstallOptions,
) (bool, error) {
	matches, err := s.findLocalBuildsByName(ctx, opts.Name, opts.Version)
	if err != nil {
		return false, err
	}
	if len(matches) == 0 {
		slog.Debug("plugin name not found in local OCI store",
			"name", opts.Name, "version", opts.Version)
		return false, nil
	}

	chosen := pickLocalBuildMatch(matches, opts.Name)
	if chosen == nil {
		return false, ambiguousLocalBuildError(opts.Name, matches)
	}
	hydrateOptsFromLocalBuild(opts, chosen.LayerData, chosen.Digest, chosen.Config, chosen.Tag)
	return true, nil
}

// localBuildMatch is a candidate match found by scanning local-build-marked
// tags for a plugin with a given name.
type localBuildMatch struct {
	Tag       string
	Digest    digest.Digest
	LayerData []byte
	Config    *ociplugins.PluginConfig
}

// findLocalBuildsByName scans local-build-marked tags for plugin artifacts
// whose declared name matches `name`. Mirror of skillsvc.findLocalBuildsByName.
func (s *service) findLocalBuildsByName(
	ctx context.Context, name, version string,
) ([]localBuildMatch, error) {
	tags, err := s.ociStore.ListTags(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing local OCI tags: %w", err)
	}

	var matches []localBuildMatch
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
			slog.Debug("failed to resolve local-build tag", "tag", tag, "error", resolveErr)
			continue
		}

		isPlugin, typeErr := s.isPluginArtifact(ctx, d)
		if typeErr != nil {
			slog.Debug("failed to check artifact type", "tag", tag, "error", typeErr)
			continue
		}
		if !isPlugin {
			continue
		}

		layerData, cfg, extractErr := s.extractPluginOCIContent(ctx, d)
		if extractErr != nil {
			slog.Debug("failed to extract local-build content", "tag", tag, "error", extractErr)
			continue
		}
		if cfg == nil || cfg.Name != name {
			continue
		}
		if !matchesLocalBuildVersion(tag, cfg, version) {
			continue
		}

		matches = append(matches, localBuildMatch{
			Tag:       tag,
			Digest:    d,
			LayerData: layerData,
			Config:    cfg,
		})
	}
	return matches, nil
}

// matchesLocalBuildVersion mirrors skillsvc.matchesLocalBuildVersion.
func matchesLocalBuildVersion(tag string, cfg *ociplugins.PluginConfig, version string) bool {
	if version == "" {
		return true
	}
	if cfg != nil && cfg.Version == version {
		return true
	}
	if tag == version {
		return true
	}
	if parsed, err := oci.ParseRef(tag); err == nil && !parsed.IsDigest() && parsed.Tag == version {
		return true
	}
	return false
}

// pickLocalBuildMatch selects a single match among scan results, preferring
// "<name>:latest" first, then legacy bare "<name>". Mirror of
// skillsvc.pickLocalBuildMatch.
func pickLocalBuildMatch(matches []localBuildMatch, name string) *localBuildMatch {
	if len(matches) == 1 {
		return &matches[0]
	}
	defaultTag := name + ":" + oci.DefaultTag
	for i := range matches {
		if matches[i].Tag == defaultTag {
			return &matches[i]
		}
	}
	for i := range matches {
		if matches[i].Tag == name {
			return &matches[i]
		}
	}
	return nil
}

// ambiguousLocalBuildError builds a 409 error listing each ambiguous match.
func ambiguousLocalBuildError(name string, matches []localBuildMatch) error {
	lines := make([]string, 0, len(matches))
	for _, m := range matches {
		var version string
		if m.Config != nil {
			version = m.Config.Version
		}
		lines = append(lines, fmt.Sprintf("  - tag %q, version %q", m.Tag, version))
	}
	return httperr.WithCode(
		fmt.Errorf(
			"multiple local builds match plugin %q; specify version to disambiguate. Candidates:\n%s",
			name, strings.Join(lines, "\n"),
		),
		http.StatusConflict,
	)
}

// hydrateOptsFromLocalBuild populates opts from a resolved local-build artifact.
func hydrateOptsFromLocalBuild(
	opts *plugins.InstallOptions,
	layerData []byte,
	d digest.Digest,
	cfg *ociplugins.PluginConfig,
	tag string,
) {
	opts.LayerData = layerData
	opts.Digest = d.String()
	if opts.Reference == "" {
		opts.Reference = tag
	}
	if cfg != nil {
		opts.Components = cfg.Components
		opts.Description = cfg.Description
		opts.Dependencies = requiresToDependencies(cfg.Requires)
		if opts.Version == "" && cfg.Version != "" {
			opts.Version = cfg.Version
		}
	}
}
