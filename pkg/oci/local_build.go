// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"context"
	"errors"
	"fmt"

	"github.com/opencontainers/go-digest"
	oras "oras.land/oras-go/v2"
)

// LocalBuildAnnotation marks a tag in a local OCI store as produced by a local
// build (`thv skill build` or `thv ai-plugin build`) rather than an OCI pull
// (install, content preview). The value is always "true" when set; absence
// means "not a local build".
//
// The annotation is stamped at the descriptor level inside the store's root
// index.json, not on the manifest content. Two properties follow from that:
//
//  1. Push resolves the artifact by digest, which returns a plain descriptor
//     (oras-go's oci.Store strips annotations when the reference is a digest),
//     so the marker never crosses the wire.
//  2. Pull calls Store.Tag with the pulled digest, which also resolves by
//     digest before tagging, so pulled tags inherit no annotations and stay
//     invisible to ListBuilds.
//
// The key is reverse-DNS namespaced so it composes with other locally-built
// artifact types (containers, MCP server images) in the future.
const LocalBuildAnnotation = "dev.stacklok.toolhive.local-build"

// TargetStore is the minimal interface satisfied by both *ociskills.Store and
// *ociplugins.Store for descriptor-level local-build tagging.
type TargetStore interface {
	Target() oras.Target
}

// TagAsLocalBuild tags digest d with the given tag and stamps the local-build
// marker on the root-index descriptor entry. Callers must only invoke it from
// code paths that genuinely produced the artifact locally (Build).
func TagAsLocalBuild(ctx context.Context, store TargetStore, d digest.Digest, tag string) error {
	if store == nil {
		return errors.New("OCI store is nil")
	}
	target := store.Target()
	desc, err := target.Resolve(ctx, d.String())
	if err != nil {
		return fmt.Errorf("resolving digest for tag: %w", err)
	}
	// Resolve-by-digest returns a plain descriptor in oras-go, so overwriting
	// Annotations can't clobber anything meaningful on the descriptor itself.
	// (Content-level annotations live on the manifest/index blob and are
	// unaffected.)
	desc.Annotations = map[string]string{LocalBuildAnnotation: "true"}
	if err := target.Tag(ctx, desc, tag); err != nil {
		return fmt.Errorf("tagging artifact as local build: %w", err)
	}
	return nil
}

// IsLocalBuild reports whether the given tag in the local OCI store carries
// the local-build marker. Tags created by OCI pulls do not carry it, so this
// is the filter used by ListBuilds and local-store installs to exclude cached
// remote artifacts.
func IsLocalBuild(ctx context.Context, store TargetStore, tag string) (bool, error) {
	if store == nil {
		return false, errors.New("OCI store is nil")
	}
	desc, err := store.Target().Resolve(ctx, tag)
	if err != nil {
		return false, err
	}
	return desc.Annotations[LocalBuildAnnotation] == "true", nil
}
