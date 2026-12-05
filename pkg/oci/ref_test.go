// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/httperr"
)

const testDigest = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"

func TestParseRef(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name               string
		raw                string
		wantErr            bool
		wantKind           RefKind
		wantRegistry       string
		wantRepo           string
		wantRepoBasename   string
		wantTag            string
		wantDigest         string
		wantHasExplicitTag bool
		wantString         string
		wantHasNameRef     bool
	}{
		// Bare tags
		{
			name:               "bare semver tag",
			raw:                "v1.0.0",
			wantKind:           RefKindBareTag,
			wantTag:            "v1.0.0",
			wantHasExplicitTag: true,
			wantString:         "v1.0.0",
		},
		{
			name:               "bare latest tag",
			raw:                "latest",
			wantKind:           RefKindBareTag,
			wantTag:            "latest",
			wantHasExplicitTag: true,
			wantString:         "latest",
		},
		{
			name:               "bare tag with hyphens and underscores",
			raw:                "my_skill-rc.1",
			wantKind:           RefKindBareTag,
			wantTag:            "my_skill-rc.1",
			wantHasExplicitTag: true,
			wantString:         "my_skill-rc.1",
		},
		{
			name:               "bare tag uppercase allowed",
			raw:                "MyTag",
			wantKind:           RefKindBareTag,
			wantTag:            "MyTag",
			wantHasExplicitTag: true,
			wantString:         "MyTag",
		},
		{
			name:               "bare tag max 128 chars",
			raw:                strings.Repeat("a", 128),
			wantKind:           RefKindBareTag,
			wantTag:            strings.Repeat("a", 128),
			wantHasExplicitTag: true,
			wantString:         strings.Repeat("a", 128),
		},

		// Local (registry-less) references
		{
			name:               "name:tag local reference",
			raw:                "my-skill:v0.1.0",
			wantKind:           RefKindLocal,
			wantRepo:           "my-skill",
			wantRepoBasename:   "my-skill",
			wantTag:            "v0.1.0",
			wantHasExplicitTag: true,
			wantString:         "my-skill:v0.1.0",
		},
		{
			name:               "org/name:tag local reference",
			raw:                "myorg/my-skill:v1.0.0",
			wantKind:           RefKindLocal,
			wantRepo:           "myorg/my-skill",
			wantRepoBasename:   "my-skill",
			wantTag:            "v1.0.0",
			wantHasExplicitTag: true,
			wantString:         "myorg/my-skill:v1.0.0",
		},
		{
			name:               "nested org/sub/name:tag local reference",
			raw:                "myorg/skills/my-skill:v2",
			wantKind:           RefKindLocal,
			wantRepo:           "myorg/skills/my-skill",
			wantRepoBasename:   "my-skill",
			wantTag:            "v2",
			wantHasExplicitTag: true,
			wantString:         "myorg/skills/my-skill:v2",
		},
		{
			name:               "tag-less org/name defaults to latest",
			raw:                "myorg/my-skill",
			wantKind:           RefKindLocal,
			wantRepo:           "myorg/my-skill",
			wantRepoBasename:   "my-skill",
			wantTag:            "latest",
			wantHasExplicitTag: false,
			wantString:         "myorg/my-skill:latest",
		},
		{
			name:               "local digest reference",
			raw:                "my-skill@" + testDigest,
			wantKind:           RefKindLocal,
			wantRepo:           "my-skill",
			wantRepoBasename:   "my-skill",
			wantDigest:         testDigest,
			wantHasExplicitTag: false,
			wantString:         "my-skill@" + testDigest,
		},

		// Registry-qualified references
		{
			name:               "ghcr reference with tag",
			raw:                "ghcr.io/stacklok/skills/my-skill:v1.0.0",
			wantKind:           RefKindRegistry,
			wantRegistry:       "ghcr.io",
			wantRepo:           "stacklok/skills/my-skill",
			wantRepoBasename:   "my-skill",
			wantTag:            "v1.0.0",
			wantHasExplicitTag: true,
			wantString:         "ghcr.io/stacklok/skills/my-skill:v1.0.0",
			wantHasNameRef:     true,
		},
		{
			name:               "ghcr reference without tag defaults to latest",
			raw:                "ghcr.io/stacklok/my-skill",
			wantKind:           RefKindRegistry,
			wantRegistry:       "ghcr.io",
			wantRepo:           "stacklok/my-skill",
			wantRepoBasename:   "my-skill",
			wantTag:            "latest",
			wantHasExplicitTag: false,
			wantString:         "ghcr.io/stacklok/my-skill:latest",
			wantHasNameRef:     true,
		},
		{
			name:               "localhost with port and tag",
			raw:                "localhost:5000/my-skill:v1",
			wantKind:           RefKindRegistry,
			wantRegistry:       "localhost:5000",
			wantRepo:           "my-skill",
			wantRepoBasename:   "my-skill",
			wantTag:            "v1",
			wantHasExplicitTag: true,
			wantString:         "localhost:5000/my-skill:v1",
			wantHasNameRef:     true,
		},
		{
			name:               "localhost with port and NO tag appends latest",
			raw:                "localhost:5000/my-skill",
			wantKind:           RefKindRegistry,
			wantRegistry:       "localhost:5000",
			wantRepo:           "my-skill",
			wantRepoBasename:   "my-skill",
			wantTag:            "latest",
			wantHasExplicitTag: false,
			wantString:         "localhost:5000/my-skill:latest",
			wantHasNameRef:     true,
		},
		{
			name:               "localhost without port",
			raw:                "localhost/my-skill:v1",
			wantKind:           RefKindRegistry,
			wantRegistry:       "localhost",
			wantRepo:           "my-skill",
			wantRepoBasename:   "my-skill",
			wantTag:            "v1",
			wantHasExplicitTag: true,
			wantString:         "localhost/my-skill:v1",
			wantHasNameRef:     true,
		},
		{
			name:               "docker.io library reference",
			raw:                "docker.io/library/nginx:1.25",
			wantKind:           RefKindRegistry,
			wantRegistry:       "docker.io",
			wantRepo:           "library/nginx",
			wantRepoBasename:   "nginx",
			wantTag:            "1.25",
			wantHasExplicitTag: true,
			wantString:         "docker.io/library/nginx:1.25",
			wantHasNameRef:     true,
		},
		{
			name:               "registry digest reference",
			raw:                "ghcr.io/org/my-skill@" + testDigest,
			wantKind:           RefKindRegistry,
			wantRegistry:       "ghcr.io",
			wantRepo:           "org/my-skill",
			wantRepoBasename:   "my-skill",
			wantDigest:         testDigest,
			wantHasExplicitTag: false,
			wantString:         "ghcr.io/org/my-skill@" + testDigest,
			wantHasNameRef:     true,
		},
		{
			name:               "registry tag plus digest reference",
			raw:                "ghcr.io/org/my-skill:v1.0.0@" + testDigest,
			wantKind:           RefKindRegistry,
			wantRegistry:       "ghcr.io",
			wantRepo:           "org/my-skill",
			wantRepoBasename:   "my-skill",
			wantDigest:         testDigest,
			wantHasExplicitTag: false,
			wantString:         "ghcr.io/org/my-skill:v1.0.0@" + testDigest,
			wantHasNameRef:     true,
		},

		// Invalid inputs
		{name: "empty", raw: "", wantErr: true},
		{name: "leading space", raw: " v1.0.0", wantErr: true},
		{name: "trailing space", raw: "v1.0.0 ", wantErr: true},
		{name: "bare tag starts with dot", raw: ".v1", wantErr: true},
		{name: "bare tag starts with dash", raw: "-v1", wantErr: true},
		{name: "bare tag exceeds 128 chars", raw: strings.Repeat("a", 129), wantErr: true},
		{name: "bare tag with space", raw: "v1 0", wantErr: true},
		{name: "local ref uppercase repo", raw: "MySkill:v1.0.0", wantErr: true},
		{name: "local ref empty tag", raw: "my-skill:", wantErr: true},
		{name: "local ref empty repo", raw: ":v1.0.0", wantErr: true},
		{name: "local ref double colon", raw: "my-skill:v1:v2", wantErr: true},
		{name: "local ref bad tag prefix", raw: "my-skill:.v1", wantErr: true},
		{name: "trailing slash", raw: "ghcr.io/org/", wantErr: true},
		{name: "registry only trailing slash", raw: "localhost:5000/", wantErr: true},
		{name: "URL scheme http", raw: "http://169.254.169.254/org/skill:v1", wantErr: true},
		{name: "URL scheme https", raw: "https://ghcr.io/org/skill:v1", wantErr: true},
		{name: "double slash in path", raw: "ghcr.io//org/skill:v1", wantErr: true},
		{name: "empty digest", raw: "ghcr.io/org/skill@", wantErr: true},
		{name: "short digest", raw: "ghcr.io/org/skill@sha256:abc", wantErr: true},
		{name: "registry ref uppercase repo", raw: "ghcr.io/Org/skill:v1", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseRef(tt.raw)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.raw, got.Raw)
			assert.Equal(t, tt.wantKind, got.Kind)
			assert.Equal(t, tt.wantRegistry, got.Registry)
			assert.Equal(t, tt.wantRepo, got.Repository)
			assert.Equal(t, tt.wantRepoBasename, got.RepoBasename())
			assert.Equal(t, tt.wantTag, got.Tag)
			assert.Equal(t, tt.wantDigest, got.Digest)
			assert.Equal(t, tt.wantHasExplicitTag, got.HasExplicitTag)
			assert.Equal(t, tt.wantString, got.String())
			assert.Equal(t, tt.wantKind == RefKindRegistry, got.HasRegistry())
			assert.Equal(t, tt.wantKind == RefKindLocal, got.IsLocal())
			assert.Equal(t, tt.wantKind == RefKindBareTag, got.IsBareTag())
			assert.Equal(t, tt.wantDigest != "", got.IsDigest())
			if tt.wantHasNameRef {
				assert.NotNil(t, got.NameRef())
			} else {
				assert.Nil(t, got.NameRef())
			}
		})
	}
}

func TestValidateBuildTagInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		raw     string
		wantErr bool
	}{
		{name: "empty allowed", raw: "", wantErr: false},
		{name: "bare tag allowed", raw: "v0.1.0", wantErr: false},
		{name: "name:tag allowed", raw: "my-skill:v0.1.0", wantErr: false},
		{name: "org/name:tag allowed", raw: "myorg/my-skill:v0.1.0", wantErr: false},
		{name: "org/name allowed", raw: "myorg/my-skill", wantErr: false},
		{name: "registry ref allowed", raw: "ghcr.io/org/my-skill:v1.0.0", wantErr: false},
		{name: "tag-less registry ref allowed", raw: "ghcr.io/org/my-skill", wantErr: false},
		{name: "registry digest rejected", raw: "ghcr.io/org/my-skill@" + testDigest, wantErr: true},
		{name: "local digest rejected", raw: "my-skill@" + testDigest, wantErr: true},
		{name: "invalid syntax rejected", raw: "MySkill:v1", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateBuildTagInput(tt.raw)
			if tt.wantErr {
				require.Error(t, err)
				assert.Equal(t, http.StatusBadRequest, httperr.Code(err))
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestResolveBuildTag(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		raw          string
		artifactName string
		want         string
		wantErr      bool
	}{
		{
			name:         "omitted tag defaults to name:latest",
			raw:          "",
			artifactName: "my-skill",
			want:         "my-skill:latest",
		},
		{
			name:         "omitted tag and empty artifact name returns empty",
			raw:          "",
			artifactName: "",
			want:         "",
		},
		{
			name:         "omitted tag with invalid artifact name fails 400",
			raw:          "",
			artifactName: "INVALID NAME",
			wantErr:      true,
		},
		{
			name:         "bare tag scoped to artifact name",
			raw:          "v0.1.0",
			artifactName: "tech-writer",
			want:         "tech-writer:v0.1.0",
		},
		{
			name:         "bare tag without artifact name fails 400",
			raw:          "v0.1.0",
			artifactName: "",
			wantErr:      true,
		},
		{
			name:         "name:tag preserved verbatim",
			raw:          "tech-writer:v0.1.0",
			artifactName: "tech-writer",
			want:         "tech-writer:v0.1.0",
		},
		{
			name:         "alias name:tag allowed",
			raw:          "custom-alias:v1",
			artifactName: "tech-writer",
			want:         "custom-alias:v1",
		},
		{
			name:         "org/name:tag preserved verbatim",
			raw:          "myorg/tech-writer:v0.1.0",
			artifactName: "tech-writer",
			want:         "myorg/tech-writer:v0.1.0",
		},
		{
			name:         "tag-less org/name appends latest",
			raw:          "myorg/tech-writer",
			artifactName: "tech-writer",
			want:         "myorg/tech-writer:latest",
		},
		{
			name:         "registry ref with tag preserved",
			raw:          "ghcr.io/org/tech-writer:v1.0.0",
			artifactName: "tech-writer",
			want:         "ghcr.io/org/tech-writer:v1.0.0",
		},
		{
			name:         "tag-less registry ref appends latest",
			raw:          "ghcr.io/org/tech-writer",
			artifactName: "tech-writer",
			want:         "ghcr.io/org/tech-writer:latest",
		},
		{
			name:         "localhost with port and no tag appends latest",
			raw:          "localhost:5000/tech-writer",
			artifactName: "tech-writer",
			want:         "localhost:5000/tech-writer:latest",
		},
		{
			name:         "digest rejected on build",
			raw:          "ghcr.io/org/tech-writer@" + testDigest,
			artifactName: "tech-writer",
			wantErr:      true,
		},
		{
			name:         "invalid artifact name with registry prefix rejected",
			raw:          "v1.0.0",
			artifactName: "ghcr.io/org/evil",
			wantErr:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ResolveBuildTag(tt.raw, tt.artifactName)
			if tt.wantErr {
				require.Error(t, err)
				assert.Equal(t, http.StatusBadRequest, httperr.Code(err))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestValidatePushReference(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		raw     string
		wantErr bool
	}{
		{name: "ghcr ref allowed", raw: "ghcr.io/org/my-skill:v1.0.0", wantErr: false},
		{name: "localhost port ref allowed", raw: "localhost:5000/my-skill:v1", wantErr: false},
		{name: "registry digest allowed", raw: "ghcr.io/org/my-skill@" + testDigest, wantErr: false},
		{name: "bare tag rejected", raw: "v1.0.0", wantErr: true},
		{name: "name:tag rejected", raw: "my-skill:v1.0.0", wantErr: true},
		{name: "org/name:tag rejected", raw: "myorg/my-skill:v1.0.0", wantErr: true},
		{name: "org/name rejected", raw: "myorg/my-skill", wantErr: true},
		{name: "empty rejected", raw: "", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ref, err := ValidatePushReference(tt.raw)
			if tt.wantErr {
				require.Error(t, err)
				assert.Equal(t, http.StatusBadRequest, httperr.Code(err))
				return
			}
			require.NoError(t, err)
			assert.True(t, ref.HasRegistry())
		})
	}
}

func TestIsRegistryReference(t *testing.T) {
	t.Parallel()

	assert.True(t, IsRegistryReference("ghcr.io/org/my-skill:v1.0.0"))
	assert.True(t, IsRegistryReference("localhost:5000/my-skill:v1"))
	assert.True(t, IsRegistryReference("ghcr.io/org/my-skill@"+testDigest))
	assert.False(t, IsRegistryReference("my-skill"))
	assert.False(t, IsRegistryReference("my-skill:v1.0.0"))
	assert.False(t, IsRegistryReference("org/my-skill:v1.0.0"))
	assert.False(t, IsRegistryReference(""))
	assert.False(t, IsRegistryReference("not a valid ref"))
}
