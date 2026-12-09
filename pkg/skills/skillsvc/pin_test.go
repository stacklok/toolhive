// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skillsvc

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/skills/lockfile"
)

func TestBuildPinnedReference(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		entry lockfile.Entry
		want  string
	}{
		{
			name: "OCI reference pins to digest",
			entry: lockfile.Entry{
				ResolvedReference: "ghcr.io/org/code-review:1.0.0",
				Digest:            "sha256:" + hexDigestForTest(),
			},
			want: "ghcr.io/org/code-review@sha256:" + hexDigestForTest(),
		},
		{
			name: "git reference pins to commit hash, dropping any tag/branch ref",
			entry: lockfile.Entry{
				ResolvedReference: "git://github.com/org/skills@main#testing-conventions",
				Digest:            testCommitHash,
			},
			want: "git://github.com/org/skills@" + testCommitHash + "#testing-conventions",
		},
		{
			name: "git reference without a subdir",
			entry: lockfile.Entry{
				ResolvedReference: "git://github.com/org/skills",
				Digest:            testCommitHash,
			},
			want: "git://github.com/org/skills@" + testCommitHash,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := buildPinnedReference(tt.entry)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestBuildPinnedReferenceRejectsUnparsable(t *testing.T) {
	t.Parallel()
	_, err := buildPinnedReference(lockfile.Entry{ResolvedReference: "not a valid reference!!", Digest: "sha256:abc"})
	require.Error(t, err)
}

func TestIsLocalStorePinAndLockableResolvedReference(t *testing.T) {
	t.Parallel()

	d := "sha256:" + hexDigestForTest()

	assert.True(t, isLocalStorePin(lockfile.Entry{Source: "my-skill", Digest: d}))
	assert.True(t, isLocalStorePin(lockfile.Entry{Source: "my-skill:v0.1.0", Digest: d}))
	assert.True(t, isLocalStorePin(lockfile.Entry{Source: "myorg/my-skill:v0.1.0", Digest: d}))
	assert.False(t, isLocalStorePin(lockfile.Entry{Source: "ghcr.io/org/my-skill:v1", Digest: d}))
	assert.False(t, isLocalStorePin(lockfile.Entry{Source: "git://github.com/org/repo", Digest: d}))
	assert.False(t, isLocalStorePin(lockfile.Entry{Source: "my-skill", ResolvedReference: "ghcr.io/org/my-skill:v1", Digest: d}))

	assert.Empty(t, lockableResolvedReference("my-skill"))
	assert.Empty(t, lockableResolvedReference("my-skill:v0.1.0"))
	assert.Empty(t, lockableResolvedReference("myorg/my-skill:v0.1.0"))
	assert.Equal(t, "ghcr.io/org/my-skill:v1.0.0", lockableResolvedReference("ghcr.io/org/my-skill:v1.0.0"))
	assert.Equal(t, "git://github.com/org/repo@main", lockableResolvedReference("git://github.com/org/repo@main"))
}

func TestIsImmutableSource(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		entry lockfile.Entry
		want  bool
	}{
		{
			name:  "OCI digest source is immutable",
			entry: lockfile.Entry{Source: "ghcr.io/org/skill@sha256:" + hexDigestForTest()},
			want:  true,
		},
		{
			name:  "OCI tag source is mutable",
			entry: lockfile.Entry{Source: "ghcr.io/org/skill:1.0.0"},
			want:  false,
		},
		{
			name:  "git full commit hash source is immutable",
			entry: lockfile.Entry{Source: "git://github.com/org/skill@" + testCommitHash},
			want:  true,
		},
		{
			name:  "git branch source is mutable",
			entry: lockfile.Entry{Source: "git://github.com/org/skill@main"},
			want:  false,
		},
		{
			// The sibling git resolver accepts uppercase hex; classifying
			// an uppercase pin as mutable would needlessly re-clone it on
			// every upgrade despite the pin being immutable.
			name:  "git uppercase full commit hash source is immutable",
			entry: lockfile.Entry{Source: "git://github.com/org/skill@ABCDEF0123456789ABCDEF0123456789ABCDEF01"},
			want:  true,
		},
		{
			name:  "git source with no ref is mutable",
			entry: lockfile.Entry{Source: "git://github.com/org/skill"},
			want:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, isImmutableSource(tt.entry))
		})
	}
}

// hexDigestForTest returns a fixed, valid 64-char hex string for OCI digest fixtures.
func hexDigestForTest() string {
	const s = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	return s[:64]
}

func TestRepositoryMoved(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		oldRef string
		newRef string
		want   bool
	}{
		{
			name:   "identical references have not moved",
			oldRef: "ghcr.io/org/skill:v1",
			newRef: "ghcr.io/org/skill:v1",
		},
		{
			name:   "a version bump is not a move",
			oldRef: "ghcr.io/org/skill:0.1.0",
			newRef: "ghcr.io/org/skill:0.2.0",
		},
		{
			name:   "moving to a digest in the same repository is not a move",
			oldRef: "ghcr.io/org/skill:0.1.0",
			newRef: "ghcr.io/org/skill@" + ociTestDigest(1),
		},
		{
			name:   "an implicit latest tag matches an explicit one",
			oldRef: "ghcr.io/org/skill",
			newRef: "ghcr.io/org/skill:latest",
		},
		{
			name:   "a different repository path is a move",
			oldRef: "ghcr.io/org/skill:v1",
			newRef: "ghcr.io/org/other-skill:v1",
			want:   true,
		},
		{
			name:   "a different org on the same registry is a move",
			oldRef: "ghcr.io/org/skill:v1",
			newRef: "ghcr.io/attacker/skill:v1",
			want:   true,
		},
		{
			name:   "a different registry is a move",
			oldRef: "ghcr.io/org/skill:v1",
			newRef: "elsewhere.io/org/skill:v1",
			want:   true,
		},
		{
			name:   "git references fall back to exact comparison",
			oldRef: "git://github.com/org/repo#skills/a",
			newRef: "git://github.com/org/repo#skills/b",
			want:   true,
		},
		{
			name:   "an OCI reference replaced by a git one is a move",
			oldRef: "ghcr.io/org/skill:v1",
			newRef: "git://github.com/org/repo",
			want:   true,
		},
		{
			name:   "unparsable input fails closed",
			oldRef: "ghcr.io/org/skill:v1",
			newRef: "not a valid reference at all",
			want:   true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, repositoryMoved(tc.oldRef, tc.newRef))
		})
	}
}
