// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skillsvc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/stacklok/toolhive-core/httperr"
	ociskills "github.com/stacklok/toolhive-core/oci/skills"
	"github.com/stacklok/toolhive/pkg/oci"
)

// isAmbiguousCatalogCandidate reports whether ref could be a qualified
// registry catalogue name ("namespace/name", e.g. "io.github.stacklok/skill"
// or "myorg/skill") rather than an unambiguous OCI reference. References with
// an explicit tag, digest, or more than one '/' never fall back to a registry
// catalogue lookup.
func isAmbiguousCatalogCandidate(ref oci.Reference) bool {
	return !ref.HasExplicitTag && !ref.IsDigest() && strings.Count(ref.Raw, "/") == 1
}

// localBuildNotFoundError returns a 404 error for a missing registry-less local
// skill build reference with an explicit hint for callers who intended a remote
// registry such as Docker Hub.
func localBuildNotFoundError(ref string) error {
	return httperr.WithCode(
		fmt.Errorf(
			"local skill build %q not found (for remote registries such as Docker Hub,"+
				" specify the registry host explicitly, e.g. docker.io/%s)",
			ref, ref,
		),
		http.StatusNotFound,
	)
}

// isSkillArtifact reports whether the OCI descriptor at digest d carries
// ArtifactType == ArtifactTypeSkill. It inspects the top-level index or
// manifest without descending into layers, so it is cheap to call.
func (s *service) isSkillArtifact(ctx context.Context, d digest.Digest) (bool, error) {
	isIndex, err := s.ociStore.IsIndex(ctx, d)
	if err != nil {
		return false, fmt.Errorf("checking OCI content type: %w", err)
	}

	if isIndex {
		index, indexErr := s.ociStore.GetIndex(ctx, d)
		if indexErr != nil {
			return false, fmt.Errorf("reading OCI index: %w", indexErr)
		}
		return index.ArtifactType == ociskills.ArtifactTypeSkill, nil
	}

	manifestBytes, err := s.ociStore.GetManifest(ctx, d)
	if err != nil {
		return false, fmt.Errorf("reading OCI manifest: %w", err)
	}
	var manifest ocispec.Manifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return false, fmt.Errorf("parsing OCI manifest: %w", err)
	}
	return manifest.ArtifactType == ociskills.ArtifactTypeSkill, nil
}

// extractOCIContent navigates the OCI content graph from a pulled digest,
// extracting the skill config and raw layer data.
func (s *service) extractOCIContent(ctx context.Context, d digest.Digest) ([]byte, *ociskills.SkillConfig, error) {
	isIndex, err := s.ociStore.IsIndex(ctx, d)
	if err != nil {
		return nil, nil, fmt.Errorf("checking OCI content type: %w", err)
	}

	manifestDigest := d
	if isIndex {
		// Skill content is platform-agnostic — all platforms share the same
		// layer, so we can use the first manifest in the index.
		index, indexErr := s.ociStore.GetIndex(ctx, d)
		if indexErr != nil {
			return nil, nil, fmt.Errorf("reading OCI index: %w", indexErr)
		}
		if len(index.Manifests) == 0 {
			return nil, nil, httperr.WithCode(
				errors.New("OCI index contains no manifests"),
				http.StatusUnprocessableEntity,
			)
		}
		manifestDigest = index.Manifests[0].Digest
	}

	manifestBytes, err := s.ociStore.GetManifest(ctx, manifestDigest)
	if err != nil {
		return nil, nil, fmt.Errorf("reading OCI manifest: %w", err)
	}

	var manifest ocispec.Manifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, nil, fmt.Errorf("parsing OCI manifest: %w", err)
	}

	if len(manifest.Layers) == 0 {
		return nil, nil, httperr.WithCode(
			errors.New("OCI manifest contains no layers"),
			http.StatusUnprocessableEntity,
		)
	}

	// Skills use a single-layer format (one tar.gz). Validate the first
	// (and only expected) layer.
	if manifest.Layers[0].MediaType != ocispec.MediaTypeImageLayerGzip {
		return nil, nil, httperr.WithCode(
			fmt.Errorf("unexpected layer media type %q, expected %q",
				manifest.Layers[0].MediaType, ocispec.MediaTypeImageLayerGzip),
			http.StatusUnprocessableEntity,
		)
	}

	// Extract skill config from the OCI image config.
	configBytes, err := s.ociStore.GetBlob(ctx, manifest.Config.Digest)
	if err != nil {
		return nil, nil, fmt.Errorf("reading OCI config blob: %w", err)
	}

	var imgConfig ocispec.Image
	if err := json.Unmarshal(configBytes, &imgConfig); err != nil {
		return nil, nil, fmt.Errorf("parsing OCI image config: %w", err)
	}

	skillConfig, err := ociskills.SkillConfigFromImageConfig(&imgConfig)
	if err != nil {
		return nil, nil, fmt.Errorf("extracting skill config from OCI artifact: %w", err)
	}

	// Guard against oversized layers before loading into memory.
	if manifest.Layers[0].Size > maxCompressedLayerSize {
		return nil, nil, httperr.WithCode(
			fmt.Errorf("compressed layer size %d bytes exceeds maximum %d bytes",
				manifest.Layers[0].Size, maxCompressedLayerSize),
			http.StatusUnprocessableEntity,
		)
	}

	// Extract the raw tar.gz layer data.
	layerData, err := s.ociStore.GetBlob(ctx, manifest.Layers[0].Digest)
	if err != nil {
		return nil, nil, fmt.Errorf("reading OCI layer blob: %w", err)
	}

	return layerData, skillConfig, nil
}
