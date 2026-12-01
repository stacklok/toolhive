// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skillsvc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/opencontainers/go-digest"

	"github.com/stacklok/toolhive-core/httperr"
	ociskills "github.com/stacklok/toolhive-core/oci/skills"
	"github.com/stacklok/toolhive/pkg/oci"
	"github.com/stacklok/toolhive/pkg/skills"
)

// ociPullTimeout is the maximum time allowed for pulling an OCI artifact.
const ociPullTimeout = 5 * time.Minute

// maxCompressedLayerSize is the maximum compressed layer size we'll load into
// memory. Skills are typically small (< 1MB compressed); this limit prevents a
// malicious artifact from causing OOM before the decompression limits kick in.
const maxCompressedLayerSize int64 = 50 * 1024 * 1024 // 50 MB

// installFromOCI pulls a skill artifact from a remote registry, extracts
// metadata and layer data, then completes extraction and bookkeeping while
// the caller-held lock remains held.
//
// When alreadyLocked is false (user-scope), the per-skill lock is acquired
// after the canonical name is known and held through installAndRegister.
// When alreadyLocked is true (project transaction), no per-skill lock is
// taken — the project tx is the serialization boundary.
//
//nolint:gocyclo // resolve/hydrate/lock/persist form one transactional path
func (s *service) installFromOCI(
	ctx context.Context,
	opts *skills.InstallOptions,
	scope skills.Scope,
	originalName string,
	deps *depState,
	alreadyLocked bool,
	ref oci.Reference,
	constraints *installConstraints,
) (*skills.InstallResult, error) {
	if s.registry == nil || s.ociStore == nil {
		return nil, httperr.WithCode(
			errors.New("OCI registry is not configured"),
			http.StatusInternalServerError,
		)
	}
	if s.pathResolver == nil {
		return nil, httperr.WithCode(
			errors.New("path resolver is required for OCI installs"),
			http.StatusInternalServerError,
		)
	}

	if err := skills.ValidateOCIRegistryHost(ref.NameRef()); err != nil {
		return nil, err
	}

	ociRef := ref.String()

	pullCtx, cancel := context.WithTimeout(ctx, ociPullTimeout)
	defer cancel()

	// Install pulls intentionally do NOT carry the local-build marker:
	// Registry.Pull tags by digest, which returns a plain descriptor from
	// the OCI store, so no annotations land on the root-index entry. The
	// pulled blobs stay in the OCI store as a cache, but the tag is invisible
	// to ListBuilds so installed remote skills don't appear as local builds.
	pulledDigest, err := s.registry.Pull(pullCtx, s.ociStore, ociRef)
	if err != nil {
		return nil, httperr.WithCode(
			fmt.Errorf("pulling OCI artifact %q: %w", ociRef, err),
			classifyPullError(err),
		)
	}

	layerData, skillConfig, err := s.extractOCIContent(ctx, pulledDigest)
	if err != nil {
		return nil, err
	}

	if err := skills.ValidateSkillName(skillConfig.Name); err != nil {
		return nil, httperr.WithCode(
			fmt.Errorf("skill artifact contains invalid name: %w", err),
			http.StatusUnprocessableEntity,
		)
	}

	// Supply chain defense: the declared skill name must match the last path
	// component of the OCI reference. The Agent Skills spec requires that the
	// name field matches the parent directory name; by extension, it should
	// match the repository name in the OCI reference. A mismatch could
	// indicate a supply chain attack (e.g., a trusted reference pointing to
	// an artifact that overwrites a different skill).
	repo := ref.RepoBasename()
	if repo != skillConfig.Name {
		return nil, httperr.WithCode(
			fmt.Errorf(
				"skill name %q in artifact does not match OCI reference repository %q",
				skillConfig.Name, repo,
			),
			http.StatusUnprocessableEntity,
		)
	}

	// Hydrate install options from the pulled artifact.
	opts.Name = skillConfig.Name
	opts.LayerData = layerData
	opts.Reference = ociRef
	opts.Digest = pulledDigest.String()

	if opts.Version == "" && skillConfig.Version != "" {
		opts.Version = skillConfig.Version
	}
	// Note: version is optional; if both are empty, install without a version.

	if err := validateExpectedCanonicalName(*opts); err != nil {
		return nil, err
	}

	if deps != nil {
		if deps.alreadyDone(opts.Name) {
			return s.mergeRequiredByOnly(ctx, *opts, opts.Name, scope)
		}
		if err := deps.enter(opts.Name); err != nil {
			return nil, err
		}
		defer deps.leave(opts.Name)
	}

	if !alreadyLocked {
		unlock := s.locks.lock(opts.Name, scope, opts.ProjectRoot)
		defer unlock()
	}

	// Project-scope installs verify the artifact's signature and record a
	// trust anchor before touching disk or DB. The outcome (provenance or
	// exception) travels on opts into the DB record and lock entry. This
	// runs under the held lock so concurrent first installs cannot both
	// read an absent lock entry and race their TOFU anchors.
	if shouldVerifyInstall(*opts, scope) {
		decision, verifyErr := func() (*provenanceDecision, error) {
			if constraints != nil && constraints.preverifiedOCI != nil {
				return consumePreverifiedTrust(constraints.preverifiedOCI, opts.Digest)
			}
			return s.verifyOCIInstall(ctx, *opts, skillConfig.Name, ociRef, opts.Digest)
		}()
		if verifyErr != nil {
			return nil, verifyErr
		}
		applyDecisionToOpts(opts, decision)
	}
	// Read after the signature check, which a project-scope install runs first.
	opts.RequiresMode = skills.RequiresModeFromLayer(layerData)

	result, err := s.installWithExtraction(ctx, *opts, scope)
	if err != nil {
		return nil, err
	}
	return s.installAndRegister(
		ctx, *opts, originalName, result, opts.Group, result.Skill.Metadata.Name, scope, deps, constraints,
	)
}

// installFromLocalRef installs a locally built skill referenced by a
// registry-less OCI reference such as "my-skill:v0.1.0", "org/my-skill:v0.1.0",
// or "org/my-skill" (normalized to "org/my-skill:latest" with legacy fallback).
// Only tags marked with LocalBuildAnnotation are matched; remote pulls are
// never attempted. Explicit local aliases (where the local repo basename
// differs from skillConfig.Name) are allowed and installed under
// skillConfig.Name.
//
//nolint:gocyclo // resolve/hydrate/lock/persist form one transactional path
func (s *service) installFromLocalRef(
	ctx context.Context,
	opts *skills.InstallOptions,
	scope skills.Scope,
	originalName string,
	deps *depState,
	alreadyLocked bool,
	ref oci.Reference,
	constraints *installConstraints,
) (*skills.InstallResult, error) {
	if s.ociStore == nil {
		return nil, localBuildNotFoundError(ref.Raw)
	}
	if s.pathResolver == nil {
		return nil, httperr.WithCode(
			errors.New("path resolver is required for OCI installs"),
			http.StatusInternalServerError,
		)
	}

	matchedTag, d, found := s.resolveLocalBuildRef(ctx, ref)
	if !found {
		return nil, localBuildNotFoundError(ref.Raw)
	}

	layerData, skillConfig, err := s.extractOCIContent(ctx, d)
	if err != nil {
		return nil, err
	}

	if err := skills.ValidateSkillName(skillConfig.Name); err != nil {
		return nil, httperr.WithCode(
			fmt.Errorf("local artifact contains invalid skill name: %w", err),
			http.StatusUnprocessableEntity,
		)
	}

	opts.Name = skillConfig.Name
	hydrateOptsFromLocalBuild(opts, layerData, d, skillConfig, matchedTag)

	if err := validateExpectedCanonicalName(*opts); err != nil {
		return nil, err
	}

	if deps != nil {
		if deps.alreadyDone(opts.Name) {
			return s.mergeRequiredByOnly(ctx, *opts, opts.Name, scope)
		}
		if err := deps.enter(opts.Name); err != nil {
			return nil, err
		}
		defer deps.leave(opts.Name)
	}

	if !alreadyLocked {
		unlock := s.locks.lock(opts.Name, scope, opts.ProjectRoot)
		defer unlock()
	}

	if shouldVerifyInstall(*opts, scope) {
		decision, verifyErr := verifyLocalInstall(*opts, opts.Name)
		if verifyErr != nil {
			return nil, verifyErr
		}
		applyDecisionToOpts(opts, decision)
	}

	result, err := s.installWithExtraction(ctx, *opts, scope)
	if err != nil {
		return nil, err
	}
	return s.installAndRegister(
		ctx, *opts, originalName, result, opts.Group, result.Skill.Metadata.Name, scope, deps, constraints,
	)
}

// resolveLocalBuildRef resolves a registry-less local reference against the
// local OCI store, checking the normalized form first (e.g. "org/skill:latest")
// and falling back to the raw tag for legacy tag-less entries. Only entries
// carrying LocalBuildAnnotation match.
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

// resolveFromLocalStore attempts to resolve a plain skill name against the
// local OCI store. It first tries direct scoped/legacy tag lookups (e.g.
// "<name>:latest", "<name>:<version>", or legacy bare "<name>"). When those
// miss or do not satisfy opts.Version, it falls back to scanning
// local-build-marked tags for one whose declared skill name matches opts.Name.
// Returns (true, nil) when resolved, (false, nil) when no match is found, or
// (false, err) on validation, extraction, or ambiguity failures.
func (s *service) resolveFromLocalStore(ctx context.Context, opts *skills.InstallOptions) (bool, error) {
	resolved, err := s.tryDirectLocalTag(ctx, opts)
	if err != nil || resolved {
		return resolved, err
	}
	return s.tryLocalBuildScan(ctx, opts)
}

// tryDirectLocalTag checks direct scoped and legacy local-build tags for a
// plain skill name (e.g. "<name>:latest", "<name>:<version>", exact full-tag
// version strings such as "<name>:<tag>" from Desktop, and legacy bare
// "<name>"). Only tags carrying LocalBuildAnnotation are considered.
func (s *service) tryDirectLocalTag(
	ctx context.Context,
	opts *skills.InstallOptions,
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

		layerData, skillConfig, err := s.extractOCIContent(ctx, d)
		if err != nil {
			return false, err
		}

		if err := skills.ValidateSkillName(skillConfig.Name); err != nil {
			return false, httperr.WithCode(
				fmt.Errorf("local artifact contains invalid skill name: %w", err),
				http.StatusUnprocessableEntity,
			)
		}

		// Supply-chain defense: the skill name declared inside the artifact must
		// match the install name used to look it up.
		if skillConfig.Name != opts.Name {
			return false, httperr.WithCode(
				fmt.Errorf(
					"skill name %q in local artifact does not match install name %q",
					skillConfig.Name, opts.Name,
				),
				http.StatusUnprocessableEntity,
			)
		}

		if !matchesLocalBuildVersion(candidate, skillConfig, opts.Version) {
			continue
		}

		hydrateOptsFromLocalBuild(opts, layerData, d, skillConfig, candidate)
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

// tryLocalBuildScan walks local-build-marked tags for a skill artifact whose
// declared name (and version, when specified) matches opts. With one match
// it hydrates opts; with multiple, it applies the "<name>:latest" -> legacy
// "<name>" tie-breaker before surfacing a 409 ambiguity error.
func (s *service) tryLocalBuildScan(
	ctx context.Context,
	opts *skills.InstallOptions,
) (bool, error) {
	matches, err := s.findLocalBuildsByName(ctx, opts.Name, opts.Version)
	if err != nil {
		return false, err
	}
	if len(matches) == 0 {
		slog.Debug("skill name not found in local OCI store",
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
// tags for a skill with a given name (and optional version).
type localBuildMatch struct {
	Tag       string
	Digest    digest.Digest
	LayerData []byte
	Config    *ociskills.SkillConfig
}

// findLocalBuildsByName scans local-build-marked tags for skill artifacts
// whose declared name matches `name`. When version is non-empty, it matches
// against the artifact's declared version, the full stored tag, the tag suffix
// after ':', or a legacy bare tag. Tags without the local-build marker and
// non-skill artifacts are skipped, mirroring ListBuilds.
func (s *service) findLocalBuildsByName(
	ctx context.Context,
	name, version string,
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

		isSkill, typeErr := s.isSkillArtifact(ctx, d)
		if typeErr != nil {
			slog.Debug("failed to check artifact type", "tag", tag, "error", typeErr)
			continue
		}
		if !isSkill {
			continue
		}

		layerData, cfg, extractErr := s.extractOCIContent(ctx, d)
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

// matchesLocalBuildVersion reports whether a local build satisfies the
// caller's version filter. An empty version matches everything. Otherwise it
// matches cfg.Version (from SKILL.md), the full stored tag (e.g. Desktop
// passing LocalBuild.Tag "my-skill:v0.1.0"), the tag suffix after ':' (e.g.
// "v0.1.0" matching "my-skill:v0.1.0"), or a legacy bare tag ("v0.1.0").
func matchesLocalBuildVersion(tag string, cfg *ociskills.SkillConfig, version string) bool {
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

// pickLocalBuildMatch selects a single match among scan results. With one
// match it returns it directly; with multiple, it prefers "<name>:latest"
// first, then legacy bare "<name>". When neither is present, returns nil so
// the caller surfaces a 409 ambiguity error.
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

// ambiguousLocalBuildError builds a 409 error listing each ambiguous match's
// tag and version so the caller knows which builds collide.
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
			"multiple local builds match skill %q; specify version to disambiguate. Candidates:\n%s",
			name, strings.Join(lines, "\n"),
		),
		http.StatusConflict,
	)
}

// hydrateOptsFromLocalBuild populates opts.LayerData, Digest, Reference, and
// Version from a resolved local-build artifact. Reference defaults to the tag
// in the local store so subsequent operations (e.g. push) can re-resolve it.
// A caller-supplied Version takes precedence over the artifact's declared
// version; a caller-supplied Reference is preserved.
func hydrateOptsFromLocalBuild(
	opts *skills.InstallOptions,
	layerData []byte,
	d digest.Digest,
	cfg *ociskills.SkillConfig,
	tag string,
) {
	opts.LayerData = layerData
	opts.Digest = d.String()
	if opts.Reference == "" {
		opts.Reference = tag
	}
	if opts.Version == "" && cfg != nil && cfg.Version != "" {
		opts.Version = cfg.Version
	}
}
