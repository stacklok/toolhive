// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"bytes"
	"context"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	oras "oras.land/oras-go/v2"
	orasoci "oras.land/oras-go/v2/content/oci"
)

type testTargetStore struct {
	target oras.Target
}

func (s testTargetStore) Target() oras.Target {
	return s.target
}

func TestTagAsLocalBuildAndIsLocalBuild(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rawStore, err := orasoci.New(t.TempDir())
	require.NoError(t, err)
	store := testTargetStore{target: rawStore}

	payload := []byte(`{"schemaVersion":2}`)
	d := digest.FromBytes(payload)
	desc := ocispec.Descriptor{
		MediaType: ocispec.MediaTypeImageManifest,
		Digest:    d,
		Size:      int64(len(payload)),
	}
	require.NoError(t, rawStore.Push(ctx, desc, bytes.NewReader(payload)))

	// Tag via TagAsLocalBuild -> IsLocalBuild is true.
	require.NoError(t, TagAsLocalBuild(ctx, store, d, "my-skill:v0.1.0"))
	ok, err := IsLocalBuild(ctx, store, "my-skill:v0.1.0")
	require.NoError(t, err)
	assert.True(t, ok)

	// Tag directly without annotation (like a remote pull) -> IsLocalBuild is false.
	require.NoError(t, rawStore.Tag(ctx, desc, "ghcr.io/org/my-skill:v0.1.0"))
	ok, err = IsLocalBuild(ctx, store, "ghcr.io/org/my-skill:v0.1.0")
	require.NoError(t, err)
	assert.False(t, ok)

	// Missing tag -> returns error.
	ok, err = IsLocalBuild(ctx, store, "missing:v1")
	require.Error(t, err)
	assert.False(t, ok)

	// Nil store -> returns error.
	require.Error(t, TagAsLocalBuild(ctx, nil, d, "x:v1"))
	_, err = IsLocalBuild(ctx, nil, "x:v1")
	require.Error(t, err)
}
