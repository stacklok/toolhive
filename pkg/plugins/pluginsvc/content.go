// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package pluginsvc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/opencontainers/go-digest"

	"github.com/stacklok/toolhive-core/httperr"
	ociartifact "github.com/stacklok/toolhive-core/oci/artifact"
	"github.com/stacklok/toolhive/pkg/oci"
	"github.com/stacklok/toolhive/pkg/plugins"
	"github.com/stacklok/toolhive/pkg/skills"
)

// ociPullTimeout is the maximum time allowed for pulling an OCI plugin artifact
// during content preview. Mirrors skillsvc.ociPullTimeout.
const ociPullTimeout = 5 * time.Minute

// maxCompressedLayerSize is the maximum compressed layer size loaded into
// memory during content extraction. Mirrors skillsvc.maxCompressedLayerSize.
const maxCompressedLayerSize int64 = 50 * 1024 * 1024 // 50 MB

// GetContent retrieves the .claude-plugin/plugin.json body and file listing
// from a plugin artifact without installing it. The reference may be:
//   - A local build tag or reference (e.g. "my-plugin", "my-plugin:v0.1.0", "org/my-plugin:v0.1.0")
//   - A registry-qualified OCI reference (e.g. "ghcr.io/org/plugin:v1")
func (s *service) GetContent(ctx context.Context, opts plugins.ContentOptions) (*plugins.PluginContent, error) {
	ref := opts.Reference
	if ref == "" {
		return nil, httperr.WithCode(
			errors.New("reference is required"),
			http.StatusBadRequest,
		)
	}

	return s.getContentFromOCI(ctx, ref)
}

// getContentFromOCI resolves a reference from the local OCI store or (for
// registry-qualified references) pulls it from a remote registry, then
// extracts the plugin.json content. Mirrors skillsvc.getContentFromOCI.
func (s *service) getContentFromOCI(ctx context.Context, ref string) (*plugins.PluginContent, error) {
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

	layerData, pluginConfig, err := s.extractPluginOCIContent(ctx, d)
	if err != nil {
		return nil, err
	}

	entries, err := ociartifact.DecompressTar(layerData)
	if err != nil {
		return nil, fmt.Errorf("decompressing plugin layer: %w", err)
	}

	content := &plugins.PluginContent{
		Name:        pluginConfig.Name,
		Description: pluginConfig.Description,
		Version:     pluginConfig.Version,
		License:     pluginConfig.License,
		Files:       make([]plugins.PluginFileEntry, 0, len(entries)),
	}

	for _, entry := range entries {
		content.Files = append(content.Files, plugins.PluginFileEntry{
			Path: entry.Path,
			Size: len(entry.Content),
		})
		if strings.EqualFold(filepath.ToSlash(entry.Path), plugins.ManifestPath) {
			content.Manifest = string(entry.Content)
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
		if d, err := s.ociStore.Resolve(ctx, ref); err == nil {
			return d, nil
		}
		return "", httperr.WithCode(
			fmt.Errorf("invalid reference %q: %w", ref, parseErr),
			http.StatusBadRequest,
		)
	}

	if d, ok := s.resolveAnyLocalTag(ctx, parsed); ok {
		return d, nil
	}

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
// different, parsed.Raw. Unlike Install and Upgrade, GetContent intentionally
// does not require LocalBuildAnnotation so previously pulled remote artifacts
// can be previewed from the local cache without re-pulling.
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
