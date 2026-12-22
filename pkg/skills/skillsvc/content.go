// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skillsvc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/opencontainers/go-digest"

	"github.com/stacklok/toolhive-core/httperr"
	ociskills "github.com/stacklok/toolhive-core/oci/skills"
	"github.com/stacklok/toolhive/pkg/oci"
	"github.com/stacklok/toolhive/pkg/skills"
	"github.com/stacklok/toolhive/pkg/skills/gitresolver"
)

// GetContent retrieves the SKILL.md body and file listing from a skill artifact
// without installing it. The reference may be:
//   - A local build tag or reference (e.g. "my-skill", "my-skill:v0.1.0", "org/my-skill:v0.1.0")
//   - A registry-qualified OCI reference (e.g. "ghcr.io/org/skill:v1")
//   - A git:// reference (e.g. "git://github.com/org/repo#path/to/skill")
//   - An https:// URL (converted to git:// internally)
//
// Resolution order: git (git:// and https://) → OCI (local store, then remote
// pull for registry-qualified references only) → registry catalog lookup.
func (s *service) GetContent(ctx context.Context, opts skills.ContentOptions) (*skills.SkillContent, error) {
	ref := opts.Reference
	if ref == "" {
		return nil, httperr.WithCode(
			errors.New("reference is required"),
			http.StatusBadRequest,
		)
	}

	// Git references (git:// or https://) are dispatched first since their
	// scheme prefix is unambiguous and cannot collide with OCI references.
	if gitresolver.IsGitReference(ref) {
		return s.getContentFromGit(ctx, ref)
	}
	if isHTTPURL(ref) {
		gitURL, err := buildGitReferenceFromRegistryURL(ref)
		if err != nil {
			return nil, httperr.WithCode(
				fmt.Errorf("invalid URL %q: %w", ref, err),
				http.StatusBadRequest,
			)
		}
		return s.getContentFromGit(ctx, gitURL)
	}

	// Try OCI resolution (local store + remote pull for registry-qualified refs).
	content, ociErr := s.getContentFromOCI(ctx, ref)
	if ociErr == nil {
		return content, nil
	}
	return s.fallbackContentAfterOCIError(ctx, ref, ociErr)
}

// fallbackContentAfterOCIError resolves git or registry-catalog fallbacks when
// direct OCI content retrieval fails.
func (s *service) fallbackContentAfterOCIError(
	ctx context.Context, ref string, ociErr error,
) (*skills.SkillContent, error) {
	// Unambiguous structured refs (explicit tag, digest, or multi-segment
	// path) do not trigger a name-based registry search; for registry-qualified
	// refs we still check for a git fallback on the same OCI catalog entry.
	if strings.ContainsAny(ref, "/:@") {
		if parsedRef, parseErr := oci.ParseRef(ref); parseErr == nil && !isAmbiguousCatalogCandidate(parsedRef) {
			if parsedRef.HasRegistry() {
				return s.tryRegistryGitFallback(ctx, ref, parsedRef, ociErr)
			}
			return nil, ociErr
		}
	}

	resolved, regErr := s.resolveFromRegistry(ref)
	if regErr != nil {
		return nil, regErr
	}
	if resolved != nil {
		switch {
		case resolved.OCIRef != nil:
			return s.getContentFromOCI(ctx, resolved.OCIRef.String())
		case resolved.GitURL != "":
			return s.getContentFromGit(ctx, resolved.GitURL)
		}
	}

	// Nothing matched — return the original OCI error.
	return nil, ociErr
}

func (s *service) tryRegistryGitFallback(
	ctx context.Context, ref string, parsedRef oci.Reference, ociErr error,
) (*skills.SkillContent, error) {
	gitURL := s.resolveGitFallbackForOCIRef(parsedRef.NameRef())
	if gitURL == "" {
		return nil, ociErr
	}
	slog.Info(
		"OCI content fetch failed; falling back to git package declared in registry entry",
		"oci_ref", ref,
		"git_url", gitURL,
		"oci_error", ociErr,
	)
	c, gitErr := s.getContentFromGit(ctx, gitURL)
	if gitErr == nil {
		return c, nil
	}
	return nil, fmt.Errorf(
		"OCI pull failed (%w); registry git fallback also failed: %v",
		ociErr, gitErr,
	)
}

// getContentFromGit clones a git repository and extracts the SKILL.md content.
func (s *service) getContentFromGit(ctx context.Context, ref string) (*skills.SkillContent, error) {
	if s.gitResolver == nil {
		return nil, httperr.WithCode(
			errors.New("git resolver is not configured"),
			http.StatusInternalServerError,
		)
	}

	gitRef, err := gitresolver.ParseGitReference(ref)
	if err != nil {
		return nil, httperr.WithCode(
			fmt.Errorf("invalid git reference: %w", err),
			http.StatusBadRequest,
		)
	}

	resolved, err := s.gitResolver.Resolve(ctx, gitRef)
	if err != nil {
		return nil, httperr.WithCode(
			fmt.Errorf("resolving git skill: %w", err),
			http.StatusBadGateway,
		)
	}

	content := &skills.SkillContent{
		Name:        resolved.SkillConfig.Name,
		Description: resolved.SkillConfig.Description,
		Version:     resolved.SkillConfig.Version,
		License:     resolved.SkillConfig.License,
		Body:        string(resolved.SkillConfig.Body),
		Files:       make([]skills.SkillFileEntry, 0, len(resolved.Files)),
	}

	for _, f := range resolved.Files {
		content.Files = append(content.Files, skills.SkillFileEntry{
			Path: f.Path,
			Size: len(f.Content),
		})
	}

	return content, nil
}

// getContentFromOCI resolves a reference from the local OCI store or (for
// registry-qualified references) pulls it from a remote registry, then
// extracts the SKILL.md content.
func (s *service) getContentFromOCI(ctx context.Context, ref string) (*skills.SkillContent, error) {
	if s.ociStore == nil {
		return nil, httperr.WithCode(
			errors.New("OCI store is not configured"),
			http.StatusInternalServerError,
		)
	}

	d, err := s.resolveContentDigest(ctx, ref)
	if err != nil {
		return nil, err
	}

	layerData, skillConfig, err := s.extractOCIContent(ctx, d)
	if err != nil {
		return nil, err
	}

	entries, err := ociskills.DecompressTar(layerData)
	if err != nil {
		return nil, fmt.Errorf("decompressing skill layer: %w", err)
	}

	content := &skills.SkillContent{
		Name:        skillConfig.Name,
		Description: skillConfig.Description,
		Version:     skillConfig.Version,
		License:     skillConfig.License,
		Files:       make([]skills.SkillFileEntry, 0, len(entries)),
	}

	for _, entry := range entries {
		content.Files = append(content.Files, skills.SkillFileEntry{
			Path: entry.Path,
			Size: len(entry.Content),
		})
		if strings.EqualFold(filepath.Base(entry.Path), "SKILL.md") {
			content.Body = string(entry.Content)
		}
	}

	return content, nil
}

// resolveContentDigest resolves ref from the local OCI store (handling
// normalized ":latest" tags and legacy bare tags) and falls back to a remote
// pull only for registry-qualified references.
func (s *service) resolveContentDigest(ctx context.Context, ref string) (digest.Digest, error) {
	// Plain name / legacy bare tag (no '/', ':', or '@'). Prefer the scoped
	// "<name>:latest" build over a legacy bare "<name>" entry, matching Install.
	if !strings.ContainsAny(ref, "/:@") {
		for _, candidate := range []string{ref + ":" + oci.DefaultTag, ref} {
			if d, err := s.ociStore.Resolve(ctx, candidate); err == nil {
				return d, nil
			}
		}
		return "", httperr.WithCode(
			fmt.Errorf("reference %q not found in local store and is not a valid OCI reference", ref),
			http.StatusBadRequest,
		)
	}

	parsed, parseErr := oci.ParseRef(ref)
	if parseErr != nil {
		// Fall back to a raw local store lookup only if the store literally
		// holds ref (e.g. legacy non-standard tag); otherwise return 400.
		if d, err := s.ociStore.Resolve(ctx, ref); err == nil {
			return d, nil
		}
		return "", httperr.WithCode(
			fmt.Errorf("invalid reference %q: %w", ref, parseErr),
			http.StatusBadRequest,
		)
	}

	// Check the local store first (normalized form, then raw legacy form).
	if d, ok := s.resolveAnyLocalTag(ctx, parsed); ok {
		return d, nil
	}

	// Registry-less local references never fall back to remote pulls.
	if parsed.IsLocal() {
		return "", localBuildNotFoundError(ref)
	}

	if s.registry == nil {
		return "", httperr.WithCode(
			fmt.Errorf("reference %q not found in local store and OCI registry is not configured", ref),
			http.StatusBadRequest,
		)
	}

	if err := skills.ValidateOCIRegistryHost(parsed.NameRef()); err != nil {
		return "", err
	}

	qualifiedRef := parsed.String()
	pullCtx, cancel := context.WithTimeout(ctx, ociPullTimeout)
	defer cancel()

	// Content-preview pulls intentionally do NOT carry the local-build
	// marker: Registry.Pull tags by digest, which returns a plain
	// descriptor from the OCI store, so no annotations land on the
	// root-index entry.
	d, pullErr := s.registry.Pull(pullCtx, s.ociStore, qualifiedRef)
	if pullErr != nil {
		return "", httperr.WithCode(
			fmt.Errorf("pulling OCI artifact %q: %w", qualifiedRef, pullErr),
			classifyPullError(pullErr),
		)
	}
	return d, nil
}

// resolveAnyLocalTag checks the local OCI store for parsed.String() and, when
// different, parsed.Raw (covering both newly normalized ":latest" tags and
// legacy tag-less entries or previously pulled cache entries). Unlike Install
// and Upgrade, GetContent intentionally does not require LocalBuildAnnotation
// so previously pulled remote artifacts can be previewed from the local cache
// without re-pulling.
func (s *service) resolveAnyLocalTag(ctx context.Context, parsed oci.Reference) (digest.Digest, bool) {
	if d, err := s.ociStore.Resolve(ctx, parsed.String()); err == nil {
		return d, true
	}
	if parsed.Raw != parsed.String() {
		if d, err := s.ociStore.Resolve(ctx, parsed.Raw); err == nil {
			return d, true
		}
	}
	return "", false
}

// isHTTPURL returns true if the reference starts with http:// or https://.
func isHTTPURL(ref string) bool {
	return strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "http://")
}
