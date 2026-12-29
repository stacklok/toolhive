// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skillsvc

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive-core/httperr"
	"github.com/stacklok/toolhive/pkg/client"
	"github.com/stacklok/toolhive/pkg/groups"
	groupmocks "github.com/stacklok/toolhive/pkg/groups/mocks"
	"github.com/stacklok/toolhive/pkg/oci"
	"github.com/stacklok/toolhive/pkg/skills"
	skillsmocks "github.com/stacklok/toolhive/pkg/skills/mocks"
	"github.com/stacklok/toolhive/pkg/storage"
	storemocks "github.com/stacklok/toolhive/pkg/storage/mocks"
)

func TestInstallPlainNameNotFound(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		opts     skills.InstallOptions
		wantCode int
		wantErr  string
	}{
		{
			name:     "plain name without store or lookup returns not found",
			opts:     skills.InstallOptions{Name: "my-skill"},
			wantCode: http.StatusNotFound,
			wantErr:  "not found in local store or registry",
		},
		{
			name:     "rejects project scope without root",
			opts:     skills.InstallOptions{Name: "my-skill", Scope: skills.ScopeProject},
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "rejects invalid name",
			opts:     skills.InstallOptions{Name: "A"},
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "rejects empty name",
			opts:     skills.InstallOptions{Name: ""},
			wantCode: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			store := storemocks.NewMockSkillStore(ctrl)

			_, err := New(store).Install(t.Context(), tt.opts)
			require.Error(t, err)
			assert.Equal(t, tt.wantCode, httperr.Code(err))
			if tt.wantErr != "" {
				assert.Contains(t, err.Error(), tt.wantErr)
			}
		})
	}
}

// extractWritingTree returns an Extract mock body that actually writes a
// skill tree to disk, so rollback assertions can verify real filesystem
// compensation instead of installer.Remove call counts.
func extractWritingTree(t *testing.T) func([]byte, string, bool) (*skills.ExtractResult, error) {
	t.Helper()
	return func(_ []byte, dir string, _ bool) (*skills.ExtractResult, error) {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("# extracted"), 0o644); err != nil {
			return nil, err
		}
		return &skills.ExtractResult{SkillDir: dir, Files: 1}, nil
	}
}

func TestInstallWithExtraction(t *testing.T) {
	t.Parallel()

	layerData := makeLayerData(t)

	t.Run("fresh install creates record and extracts files", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)

		targetDir := filepath.Join(tempDir(t), "my-skill")
		pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(targetDir, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)
		store.EXPECT().Create(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, sk skills.InstalledSkill) error {
				assert.Equal(t, skills.InstallStatusInstalled, sk.Status)
				assert.Equal(t, "sha256:abc", sk.Digest)
				assert.Equal(t, []string{"claude-code"}, sk.Clients)
				return nil
			})

		svc := New(store, WithPathResolver(pr))
		result, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:abc",
		})
		require.NoError(t, err)
		assert.Equal(t, skills.InstallStatusInstalled, result.Skill.Status)

		// Verify files were extracted
		_, statErr := os.Stat(filepath.Join(targetDir, "SKILL.md"))
		assert.NoError(t, statErr)
	})

	t.Run("same digest is no-op", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)

		targetDir := filepath.Join(tempDir(t), "my-skill")
		existing := skills.InstalledSkill{
			Metadata: skills.SkillMetadata{Name: "my-skill"},
			Digest:   "sha256:abc",
			Status:   skills.InstallStatusInstalled,
		}

		pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(targetDir, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
		// No Create or Update should be called

		svc := New(store, WithPathResolver(pr))
		result, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:abc",
		})
		require.NoError(t, err)
		assert.Equal(t, "my-skill", result.Skill.Metadata.Name)
	})

	t.Run("different digest triggers upgrade", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)

		targetDir := filepath.Join(tempDir(t), "my-skill")
		existing := skills.InstalledSkill{
			Metadata: skills.SkillMetadata{Name: "my-skill"},
			Digest:   "sha256:old",
			Status:   skills.InstallStatusInstalled,
			Clients:  []string{"claude-code"},
		}

		pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(targetDir, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
		store.EXPECT().Update(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, sk skills.InstalledSkill) error {
				assert.Equal(t, "sha256:new", sk.Digest)
				assert.Equal(t, skills.InstallStatusInstalled, sk.Status)
				return nil
			})

		svc := New(store, WithPathResolver(pr))
		result, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:new",
		})
		require.NoError(t, err)
		assert.Equal(t, "sha256:new", result.Skill.Digest)
	})

	t.Run("digest change from another OCI repository conflicts without force", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)

		existing := skills.InstalledSkill{
			Metadata:  skills.SkillMetadata{Name: "my-skill"},
			Reference: "ghcr.io/test/my-skill:v1",
			Digest:    "sha256:old",
			Status:    skills.InstallStatusInstalled,
			Clients:   []string{"claude-code"},
		}
		pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(filepath.Join(tempDir(t), "my-skill"), nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
		// No Update: the installed skill must be left untouched.

		svc := New(store, WithPathResolver(pr))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			Reference: "ghcr.io/other/my-skill:v2",
			LayerData: layerData,
			Digest:    "sha256:new",
		})
		require.Error(t, err)
		assert.Equal(t, http.StatusConflict, httperr.Code(err))
		assert.Contains(t, err.Error(), `already installed from "ghcr.io/test/my-skill:v1"`)
	})

	t.Run("same digest from another OCI repository with a new client conflicts without force", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)

		existing := skills.InstalledSkill{
			Metadata:  skills.SkillMetadata{Name: "my-skill"},
			Reference: "ghcr.io/test/my-skill:v1",
			Digest:    "sha256:abc",
			Status:    skills.InstallStatusInstalled,
			Clients:   []string{"claude-code"},
		}
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(filepath.Join(t.TempDir(), "a"), nil)
		pr.EXPECT().GetSkillPath("opencode", "my-skill", skills.ScopeUser, "").Return(filepath.Join(t.TempDir(), "b"), nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
		// No Extract or Update: the record must keep its original source.

		svc := New(store, WithPathResolver(pr), WithInstaller(skillsmocks.NewMockInstaller(ctrl)))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			Reference: "ghcr.io/other/my-skill:v1",
			LayerData: layerData,
			Digest:    "sha256:abc",
			Clients:   []string{"claude-code", "opencode"},
		})
		require.Error(t, err)
		assert.Equal(t, http.StatusConflict, httperr.Code(err))
		assert.Contains(t, err.Error(), `already installed from "ghcr.io/test/my-skill:v1"`)
	})

	t.Run("same digest from another OCI repository with metadata refresh conflicts without force", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)

		existing := skills.InstalledSkill{
			Metadata:  skills.SkillMetadata{Name: "my-skill"},
			Reference: "ghcr.io/test/my-skill:v1",
			Digest:    "sha256:abc",
			Status:    skills.InstallStatusInstalled,
			Clients:   []string{"claude-code"},
		}
		pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(filepath.Join(t.TempDir(), "a"), nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
		// No Update: the record must keep its original source.

		svc := New(store, WithPathResolver(pr))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:            "my-skill",
			Reference:       "ghcr.io/other/my-skill:v1",
			LayerData:       layerData,
			Digest:          "sha256:abc",
			RefreshMetadata: true,
		})
		require.Error(t, err)
		assert.Equal(t, http.StatusConflict, httperr.Code(err))
	})

	t.Run("same digest from another OCI repository is rewritten with force", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)
		inst := skillsmocks.NewMockInstaller(ctrl)

		dirA := filepath.Join(t.TempDir(), "a")
		existing := skills.InstalledSkill{
			Metadata:  skills.SkillMetadata{Name: "my-skill"},
			Reference: "ghcr.io/test/my-skill:v1",
			Digest:    "sha256:abc",
			Status:    skills.InstallStatusInstalled,
			Clients:   []string{"claude-code"},
		}
		pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(dirA, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
		// Every client is already present, yet the content is written again
		// and the record moves to the new source.
		inst.EXPECT().Extract(layerData, dirA, true).Return(&skills.ExtractResult{SkillDir: dirA, Files: 1}, nil)
		store.EXPECT().Update(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, sk skills.InstalledSkill) error {
				assert.Equal(t, "ghcr.io/other/my-skill:v1", sk.Reference)
				return nil
			})

		svc := New(store, WithPathResolver(pr), WithInstaller(inst))
		result, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			Reference: "ghcr.io/other/my-skill:v1",
			LayerData: layerData,
			Digest:    "sha256:abc",
			Force:     true,
		})
		require.NoError(t, err)
		assert.Equal(t, "ghcr.io/other/my-skill:v1", result.Skill.Reference)
	})

	t.Run("same digest from the same OCI repository adds a client", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)
		inst := skillsmocks.NewMockInstaller(ctrl)

		dirB := filepath.Join(t.TempDir(), "b")
		existing := skills.InstalledSkill{
			Metadata:  skills.SkillMetadata{Name: "my-skill"},
			Reference: "ghcr.io/test/my-skill:v1",
			Digest:    "sha256:abc",
			Status:    skills.InstallStatusInstalled,
			Clients:   []string{"claude-code"},
		}
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(filepath.Join(t.TempDir(), "a"), nil)
		pr.EXPECT().GetSkillPath("opencode", "my-skill", skills.ScopeUser, "").Return(dirB, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
		inst.EXPECT().Extract(layerData, dirB, false).Return(&skills.ExtractResult{SkillDir: dirB, Files: 1}, nil)
		store.EXPECT().Update(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, sk skills.InstalledSkill) error {
				assert.Equal(t, "ghcr.io/test/my-skill:latest", sk.Reference)
				assert.ElementsMatch(t, []string{"claude-code", "opencode"}, sk.Clients)
				return nil
			})

		svc := New(store, WithPathResolver(pr), WithInstaller(inst))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			Reference: "ghcr.io/test/my-skill:latest",
			LayerData: layerData,
			Digest:    "sha256:abc",
			Clients:   []string{"claude-code", "opencode"},
		})
		require.NoError(t, err)
	})

	t.Run("unmanaged directory refused without force", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)

		// Create an existing unmanaged directory
		targetDir := filepath.Join(tempDir(t), "my-skill")
		require.NoError(t, os.MkdirAll(targetDir, 0750))

		pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(targetDir, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)

		svc := New(store, WithPathResolver(pr))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:abc",
		})
		require.Error(t, err)
		assert.Equal(t, http.StatusConflict, httperr.Code(err))
		assert.Contains(t, err.Error(), "not managed by ToolHive")
	})

	t.Run("unmanaged directory overwritten with force", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)

		// Create an existing unmanaged directory
		targetDir := filepath.Join(tempDir(t), "my-skill")
		require.NoError(t, os.MkdirAll(targetDir, 0750))

		pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(targetDir, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)
		store.EXPECT().Create(gomock.Any(), gomock.Any()).Return(nil)

		svc := New(store, WithPathResolver(pr))
		result, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:abc",
			Force:     true,
		})
		require.NoError(t, err)
		assert.Equal(t, skills.InstallStatusInstalled, result.Skill.Status)
	})

	t.Run("explicit client used over default", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)

		targetDir := filepath.Join(tempDir(t), "my-skill")
		pr.EXPECT().GetSkillPath("custom-client", "my-skill", skills.ScopeUser, "").Return(targetDir, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)
		store.EXPECT().Create(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, sk skills.InstalledSkill) error {
				assert.Equal(t, []string{"custom-client"}, sk.Clients)
				return nil
			})

		svc := New(store, WithPathResolver(pr))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Clients:   []string{"custom-client"},
			Digest:    "sha256:abc",
		})
		require.NoError(t, err)
	})

	t.Run("multiple clients fresh install", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)
		inst := skillsmocks.NewMockInstaller(ctrl)

		dirA := filepath.Join(t.TempDir(), "a", "my-skill")
		dirB := filepath.Join(t.TempDir(), "b", "my-skill")
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(dirA, nil)
		pr.EXPECT().GetSkillPath("opencode", "my-skill", skills.ScopeUser, "").Return(dirB, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)
		inst.EXPECT().Extract(layerData, dirA, false).Return(&skills.ExtractResult{SkillDir: dirA, Files: 1}, nil)
		inst.EXPECT().Extract(layerData, dirB, false).Return(&skills.ExtractResult{SkillDir: dirB, Files: 1}, nil)
		store.EXPECT().Create(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, sk skills.InstalledSkill) error {
				assert.ElementsMatch(t, []string{"claude-code", "opencode"}, sk.Clients)
				return nil
			})

		svc := New(store, WithPathResolver(pr), WithInstaller(inst))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:abc",
			Clients:   []string{"claude-code", "opencode"},
		})
		require.NoError(t, err)
	})

	t.Run("same digest adds second client without re-extracting first", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)
		inst := skillsmocks.NewMockInstaller(ctrl)

		dirA := filepath.Join(t.TempDir(), "a")
		dirB := filepath.Join(t.TempDir(), "b")
		existing := skills.InstalledSkill{
			Metadata: skills.SkillMetadata{Name: "my-skill"},
			Digest:   "sha256:abc",
			Clients:  []string{"claude-code"},
		}
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(dirA, nil)
		pr.EXPECT().GetSkillPath("opencode", "my-skill", skills.ScopeUser, "").Return(dirB, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
		inst.EXPECT().Extract(layerData, dirB, false).Return(&skills.ExtractResult{SkillDir: dirB, Files: 1}, nil)
		store.EXPECT().Update(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, sk skills.InstalledSkill) error {
				assert.ElementsMatch(t, []string{"claude-code", "opencode"}, sk.Clients)
				return nil
			})

		svc := New(store, WithPathResolver(pr), WithInstaller(inst))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:abc",
			Clients:   []string{"claude-code", "opencode"},
		})
		require.NoError(t, err)
	})

	t.Run("invalid client returns bad request", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)

		pr.EXPECT().GetSkillPath("not-a-real-client", "my-skill", skills.ScopeUser, "").Return("", fmt.Errorf("%w: not-a-real-client", client.ErrUnsupportedClientType))

		svc := New(store, WithPathResolver(pr))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:abc",
			Clients:   []string{"not-a-real-client"},
		})
		require.Error(t, err)
		assert.Equal(t, http.StatusBadRequest, httperr.Code(err))
	})

	t.Run("empty string in clients list returns bad request", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)

		svc := New(store, WithPathResolver(pr))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:abc",
			Clients:   []string{"claude-code", ""},
		})
		require.Error(t, err)
		assert.Equal(t, http.StatusBadRequest, httperr.Code(err))
	})

	t.Run("clients all sentinel expands to every skill-supporting client", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)
		inst := skillsmocks.NewMockInstaller(ctrl)

		dirA := filepath.Join(t.TempDir(), "a", "my-skill")
		dirB := filepath.Join(t.TempDir(), "b", "my-skill")
		pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code", "opencode"})
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(dirA, nil)
		pr.EXPECT().GetSkillPath("opencode", "my-skill", skills.ScopeUser, "").Return(dirB, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)
		inst.EXPECT().Extract(layerData, dirA, false).Return(&skills.ExtractResult{SkillDir: dirA, Files: 1}, nil)
		inst.EXPECT().Extract(layerData, dirB, false).Return(&skills.ExtractResult{SkillDir: dirB, Files: 1}, nil)
		store.EXPECT().Create(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, sk skills.InstalledSkill) error {
				assert.ElementsMatch(t, []string{"claude-code", "opencode"}, sk.Clients)
				return nil
			})

		svc := New(store, WithPathResolver(pr), WithInstaller(inst))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:abc",
			Clients:   []string{"all"},
		})
		require.NoError(t, err)
	})

	t.Run("all sentinel mixed with named client returns bad request", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)

		svc := New(store, WithPathResolver(pr))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:abc",
			Clients:   []string{"all", "opencode"},
		})
		require.Error(t, err)
		assert.Equal(t, http.StatusBadRequest, httperr.Code(err))
	})

	t.Run("fresh install rolls back extraction on store.Create failure", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)
		inst := skillsmocks.NewMockInstaller(ctrl)

		targetDir := filepath.Join(t.TempDir(), "my-skill")
		pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(targetDir, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)
		inst.EXPECT().Extract(layerData, targetDir, false).DoAndReturn(extractWritingTree(t))
		store.EXPECT().Create(gomock.Any(), gomock.Any()).Return(fmt.Errorf("db write error"))

		svc := New(store, WithPathResolver(pr), WithInstaller(inst))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:abc",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "db write error")
		assert.NoDirExists(t, targetDir, "rollback must remove the freshly written skill tree")
	})

	t.Run("upgrade rolls back extraction on store.Update failure", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)
		inst := skillsmocks.NewMockInstaller(ctrl)

		targetDir := filepath.Join(t.TempDir(), "my-skill")
		existing := skills.InstalledSkill{
			Metadata: skills.SkillMetadata{Name: "my-skill"},
			Digest:   "sha256:old",
			Status:   skills.InstallStatusInstalled,
			Clients:  []string{"claude-code"},
		}

		pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(targetDir, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
		// The tree exists on disk before the upgrade, holding the old content.
		require.NoError(t, os.MkdirAll(targetDir, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(targetDir, "SKILL.md"), []byte("old content"), 0o644))
		inst.EXPECT().Extract(layerData, targetDir, true).DoAndReturn(extractWritingTree(t))
		store.EXPECT().Update(gomock.Any(), gomock.Any()).Return(fmt.Errorf("db update error"))

		svc := New(store, WithPathResolver(pr), WithInstaller(inst))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:new",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "db update error")
		got, readErr := os.ReadFile(filepath.Join(targetDir, "SKILL.md"))
		require.NoError(t, readErr)
		assert.Equal(t, "old content", string(got), "rollback must restore the pre-upgrade tree")
	})

	t.Run("multi-client fresh install rolls back first client on second extract failure", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)
		inst := skillsmocks.NewMockInstaller(ctrl)

		dirA := filepath.Join(t.TempDir(), "a", "my-skill")
		dirB := filepath.Join(t.TempDir(), "b", "my-skill")
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(dirA, nil)
		pr.EXPECT().GetSkillPath("opencode", "my-skill", skills.ScopeUser, "").Return(dirB, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").
			Return(skills.InstalledSkill{}, storage.ErrNotFound)
		inst.EXPECT().Extract(layerData, dirA, false).DoAndReturn(extractWritingTree(t))
		inst.EXPECT().Extract(layerData, dirB, false).
			Return(nil, fmt.Errorf("disk full"))

		svc := New(store, WithPathResolver(pr), WithInstaller(inst))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:abc",
			Clients:   []string{"claude-code", "opencode"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "disk full")
		assert.NoDirExists(t, dirA, "rollback must remove the first client's fresh tree")
	})

	t.Run("upgrade digest rolls back written clients on second extract failure", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)
		inst := skillsmocks.NewMockInstaller(ctrl)

		dirA := filepath.Join(t.TempDir(), "a", "my-skill")
		dirB := filepath.Join(t.TempDir(), "b", "my-skill")
		existing := skills.InstalledSkill{
			Metadata: skills.SkillMetadata{Name: "my-skill"},
			Digest:   "sha256:old",
			Clients:  []string{"claude-code"},
		}
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(dirA, nil)
		pr.EXPECT().GetSkillPath("opencode", "my-skill", skills.ScopeUser, "").Return(dirB, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
		inst.EXPECT().Extract(layerData, dirA, true).DoAndReturn(extractWritingTree(t))
		inst.EXPECT().Extract(layerData, dirB, true).
			Return(nil, fmt.Errorf("write error"))

		svc := New(store, WithPathResolver(pr), WithInstaller(inst))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:new",
			Clients:   []string{"claude-code", "opencode"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "write error")
		assert.NoDirExists(t, dirA, "rollback must remove the freshly written tree")
	})

	t.Run("upgrade digest rolls back all clients on store.Update failure", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)
		inst := skillsmocks.NewMockInstaller(ctrl)

		dirA := filepath.Join(t.TempDir(), "a", "my-skill")
		dirB := filepath.Join(t.TempDir(), "b", "my-skill")
		existing := skills.InstalledSkill{
			Metadata: skills.SkillMetadata{Name: "my-skill"},
			Digest:   "sha256:old",
			Clients:  []string{"claude-code"},
		}
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(dirA, nil)
		pr.EXPECT().GetSkillPath("opencode", "my-skill", skills.ScopeUser, "").Return(dirB, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
		inst.EXPECT().Extract(layerData, dirA, true).DoAndReturn(extractWritingTree(t))
		inst.EXPECT().Extract(layerData, dirB, true).DoAndReturn(extractWritingTree(t))
		store.EXPECT().Update(gomock.Any(), gomock.Any()).Return(fmt.Errorf("db failure"))

		svc := New(store, WithPathResolver(pr), WithInstaller(inst))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:new",
			Clients:   []string{"claude-code", "opencode"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "db failure")
		assert.NoDirExists(t, dirA, "rollback must remove every freshly written tree")
		assert.NoDirExists(t, dirB, "rollback must remove every freshly written tree")
	})

	t.Run("same digest new client rolls back on extract failure", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)
		inst := skillsmocks.NewMockInstaller(ctrl)

		dirA := filepath.Join(t.TempDir(), "a", "my-skill")
		dirB := filepath.Join(t.TempDir(), "b", "my-skill")
		existing := skills.InstalledSkill{
			Metadata: skills.SkillMetadata{Name: "my-skill"},
			Digest:   "sha256:abc",
			Clients:  []string{"claude-code"},
		}
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(dirA, nil)
		pr.EXPECT().GetSkillPath("opencode", "my-skill", skills.ScopeUser, "").Return(dirB, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
		inst.EXPECT().Extract(layerData, dirB, false).Return(nil, fmt.Errorf("extract boom"))

		svc := New(store, WithPathResolver(pr), WithInstaller(inst))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:abc",
			Clients:   []string{"claude-code", "opencode"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "extract boom")
	})

	t.Run("same digest new client rolls back on store.Update failure", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)
		inst := skillsmocks.NewMockInstaller(ctrl)

		dirA := filepath.Join(t.TempDir(), "a", "my-skill")
		dirB := filepath.Join(t.TempDir(), "b", "my-skill")
		existing := skills.InstalledSkill{
			Metadata: skills.SkillMetadata{Name: "my-skill"},
			Digest:   "sha256:abc",
			Clients:  []string{"claude-code"},
		}
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(dirA, nil)
		pr.EXPECT().GetSkillPath("opencode", "my-skill", skills.ScopeUser, "").Return(dirB, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
		inst.EXPECT().Extract(layerData, dirB, false).DoAndReturn(extractWritingTree(t))
		store.EXPECT().Update(gomock.Any(), gomock.Any()).Return(fmt.Errorf("db update boom"))

		svc := New(store, WithPathResolver(pr), WithInstaller(inst))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:abc",
			Clients:   []string{"claude-code", "opencode"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "db update boom")
		assert.NoDirExists(t, dirB, "rollback must remove the freshly added client tree")
	})

	t.Run("same digest new client unmanaged dir conflict", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)
		inst := skillsmocks.NewMockInstaller(ctrl)

		dirA := filepath.Join(t.TempDir(), "a", "my-skill")
		dirB := filepath.Join(t.TempDir(), "b", "my-skill")
		require.NoError(t, os.MkdirAll(dirB, 0o750))

		existing := skills.InstalledSkill{
			Metadata: skills.SkillMetadata{Name: "my-skill"},
			Digest:   "sha256:abc",
			Clients:  []string{"claude-code"},
		}
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(dirA, nil)
		pr.EXPECT().GetSkillPath("opencode", "my-skill", skills.ScopeUser, "").Return(dirB, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)

		svc := New(store, WithPathResolver(pr), WithInstaller(inst))
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:abc",
			Clients:   []string{"claude-code", "opencode"},
		})
		require.Error(t, err)
		assert.Equal(t, http.StatusConflict, httperr.Code(err))
		assert.Contains(t, err.Error(), "not managed by ToolHive")
	})

	t.Run("legacy row with explicit client is not a no-op", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)
		inst := skillsmocks.NewMockInstaller(ctrl)

		dirB := filepath.Join(t.TempDir(), "b", "my-skill")
		existing := skills.InstalledSkill{
			Metadata: skills.SkillMetadata{Name: "my-skill"},
			Digest:   "sha256:abc",
			Clients:  []string{},
		}
		pr.EXPECT().GetSkillPath("opencode", "my-skill", skills.ScopeUser, "").Return(dirB, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
		inst.EXPECT().Extract(layerData, dirB, false).
			Return(&skills.ExtractResult{SkillDir: dirB, Files: 1}, nil)
		store.EXPECT().Update(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, sk skills.InstalledSkill) error {
				assert.Contains(t, sk.Clients, "opencode")
				return nil
			})

		svc := New(store, WithPathResolver(pr), WithInstaller(inst))
		result, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:abc",
			Clients:   []string{"opencode"},
		})
		require.NoError(t, err)
		assert.Equal(t, "my-skill", result.Skill.Metadata.Name)
	})

	t.Run("upgrade extracts to all existing clients not just requested", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		store := storemocks.NewMockSkillStore(ctrl)
		pr := skillsmocks.NewMockPathResolver(ctrl)
		inst := skillsmocks.NewMockInstaller(ctrl)

		dirA := filepath.Join(t.TempDir(), "a", "my-skill")
		dirB := filepath.Join(t.TempDir(), "b", "my-skill")
		existing := skills.InstalledSkill{
			Metadata: skills.SkillMetadata{Name: "my-skill"},
			Digest:   "sha256:old",
			Clients:  []string{"claude-code"},
		}
		pr.EXPECT().GetSkillPath("opencode", "my-skill", skills.ScopeUser, "").Return(dirB, nil)
		pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(dirA, nil)
		store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
		inst.EXPECT().Extract(layerData, dirB, true).
			Return(&skills.ExtractResult{SkillDir: dirB, Files: 1}, nil)
		inst.EXPECT().Extract(layerData, dirA, true).
			Return(&skills.ExtractResult{SkillDir: dirA, Files: 1}, nil)
		store.EXPECT().Update(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, sk skills.InstalledSkill) error {
				assert.ElementsMatch(t, []string{"opencode", "claude-code"}, sk.Clients)
				assert.Equal(t, "sha256:new", sk.Digest)
				return nil
			})

		svc := New(store, WithPathResolver(pr), WithInstaller(inst))
		result, err := svc.Install(t.Context(), skills.InstallOptions{
			Name:      "my-skill",
			LayerData: layerData,
			Digest:    "sha256:new",
			Clients:   []string{"opencode"},
		})
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{"opencode", "claude-code"}, result.Skill.Clients)
	})
}
func TestSameInstallSource(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		existingRef string
		newRef      string
		want        bool
	}{
		{"git branch change in the same repository", "git://github.com/test/my-skill@main", "git://github.com/test/my-skill@v2.0.0", true},
		{"git same repository and path", "git://github.com/test/repo#skills/my-skill", "git://github.com/test/repo@abc#skills/my-skill/", true},
		{"git .git suffix is the same repository", "git://github.com/test/my-skill.git", "git://github.com/test/my-skill", true},
		{"git different repository", "git://github.com/test/my-skill", "git://github.com/other/my-skill", false},
		{"git different path in the same repository", "git://github.com/test/repo#a/my-skill", "git://github.com/test/repo#b/my-skill", false},
		{"git and OCI", "git://github.com/test/my-skill", "ghcr.io/test/my-skill:v1", false},
		{"OCI tag change in the same repository", "ghcr.io/test/my-skill:v1", "ghcr.io/test/my-skill:v2", true},
		{"OCI digest pin of the same repository", "ghcr.io/test/my-skill:v1", "ghcr.io/test/my-skill@sha256:" + strings.Repeat("a", 64), true},
		{"OCI different repository", "ghcr.io/test/my-skill:v1", "ghcr.io/other/my-skill:v1", false},
		{"OCI different registry", "ghcr.io/test/my-skill:v1", "quay.io/test/my-skill:v1", false},
		{"local builds with different tags", "my-skill:v1", "my-skill:dev", true},
		{"local build and registry OCI", "my-skill:v1", "ghcr.io/test/my-skill:v1", false},
		{"registry-qualified local build and local build", "ghcr.io/me/my-skill:v1", "my-skill:latest", true},
		{"local build and registry-qualified local build", "my-skill:latest", "ghcr.io/me/my-skill:v1", true},
		{"registry-qualified local build and remote OCI", "ghcr.io/me/my-skill:v1", "ghcr.io/test/my-skill:v1", false},
		{"local build over registry OCI", "ghcr.io/test/my-skill:v1", "my-skill:dev", true},
		{"registry-qualified local build over another repository", "ghcr.io/test/my-skill:v1", "ghcr.io/me/my-skill:v1", true},
		{"remote OCI over a registry-qualified install of the same repository", "ghcr.io/me/my-skill:v1", "ghcr.io/me/my-skill:v2", true},
		{"git trailing slash", "git://github.com/org/repo/", "git://github.com/org/repo", true},
		{"git host and owner case", "git://GitHub.com/Org/Repo@v1", "git://github.com/org/repo@v2", true},
		{"git case differs on unknown host", "git://git.example.com/Org/repo", "git://git.example.com/org/repo", false},
		{"git different port on the same host", "git://git.example.com:8443/org/repo", "git://git.example.com/org/repo", false},
		{"git default https port", "git://github.com:443/org/repo", "git://github.com/org/repo", true},
		{"unknown existing reference", "", "ghcr.io/test/my-skill:v1", true},
		{"unknown new reference", "ghcr.io/test/my-skill:v1", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// A new tag the store marks as a local build counts as local
			// even when it is registry-qualified.
			isLocalNew := func(ref string) bool {
				return !oci.IsRegistryReference(ref) || ref == "ghcr.io/me/my-skill:v1"
			}
			assert.Equal(t, tt.want, sameInstallSourceWith(tt.existingRef, tt.newRef, isLocalNew))
		})
	}
}

func TestInstallAddsSkillToGroup(t *testing.T) {
	t.Parallel()

	layerData := makeLayerData(t)

	// These tests provide LayerData so Install goes through installWithExtraction,
	// which exercises group registration without needing OCI resolution.
	tests := []struct {
		name           string
		opts           skills.InstallOptions
		setupStoreMock func(*storemocks.MockSkillStore)
		setupPR        func(*skillsmocks.MockPathResolver)
		setupGroupMock func(*groupmocks.MockManager)
		wantErr        string
	}{
		{
			name: "install with group registers skill",
			opts: skills.InstallOptions{Name: "my-skill", Group: "mygroup", LayerData: layerData, Digest: "sha256:abc"},
			setupStoreMock: func(s *storemocks.MockSkillStore) {
				s.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)
				s.EXPECT().Create(gomock.Any(), gomock.Any()).Return(nil)
			},
			setupPR: func(pr *skillsmocks.MockPathResolver) {
				pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})
				pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(filepath.Join(tempDir(t), "my-skill"), nil)
			},
			setupGroupMock: func(gm *groupmocks.MockManager) {
				gm.EXPECT().Get(gomock.Any(), "mygroup").
					Return(&groups.Group{Name: "mygroup", Skills: []string{}}, nil)
				gm.EXPECT().Update(gomock.Any(), gomock.Any()).Return(nil)
			},
		},
		{
			name: "install without group defaults to default group",
			opts: skills.InstallOptions{Name: "my-skill", LayerData: layerData, Digest: "sha256:abc"},
			setupStoreMock: func(s *storemocks.MockSkillStore) {
				s.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)
				s.EXPECT().Create(gomock.Any(), gomock.Any()).Return(nil)
			},
			setupPR: func(pr *skillsmocks.MockPathResolver) {
				pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})
				pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(filepath.Join(tempDir(t), "my-skill"), nil)
			},
			setupGroupMock: func(gm *groupmocks.MockManager) {
				gm.EXPECT().Get(gomock.Any(), groups.DefaultGroup).
					Return(&groups.Group{Name: groups.DefaultGroup, Skills: []string{}}, nil)
				gm.EXPECT().Update(gomock.Any(), gomock.Any()).Return(nil)
			},
		},
		{
			name: "group registration error rolls back DB record",
			opts: skills.InstallOptions{Name: "my-skill", Group: "badgroup", LayerData: layerData, Digest: "sha256:abc"},
			setupStoreMock: func(s *storemocks.MockSkillStore) {
				s.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)
				s.EXPECT().Create(gomock.Any(), gomock.Any()).Return(nil)
				// Rollback: installAndRegister removes the DB record on group failure.
				s.EXPECT().Delete(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(nil)
			},
			setupPR: func(pr *skillsmocks.MockPathResolver) {
				pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})
				pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(filepath.Join(tempDir(t), "my-skill"), nil)
			},
			setupGroupMock: func(gm *groupmocks.MockManager) {
				gm.EXPECT().Get(gomock.Any(), "badgroup").
					Return(nil, fmt.Errorf("group not found"))
			},
			wantErr: "registering skill in group",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			store := storemocks.NewMockSkillStore(ctrl)
			gm := groupmocks.NewMockManager(ctrl)
			pr := skillsmocks.NewMockPathResolver(ctrl)

			tt.setupStoreMock(store)
			tt.setupGroupMock(gm)
			tt.setupPR(pr)

			svc := New(store, WithGroupManager(gm), WithPathResolver(pr))

			_, err := svc.Install(t.Context(), tt.opts)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestInstallUserScopeReportsSkippedSiblingDependencies(t *testing.T) {
	t.Parallel()

	skillWithDeps := []byte("---\nname: sibling-parent\ndescription: Skill with sibling dependency.\nversion: 1.0.0\ntoolhive.requires: ghcr.io/stacklok/dockyard/skills/zoom-out:0.1.1\n---\n# body\n")
	skillWithoutDeps := []byte("---\nname: plain-skill\ndescription: Skill without dependencies.\nversion: 1.0.0\n---\n# body\n")

	tests := []struct {
		name        string
		skillName   string
		skillMD     []byte
		wantSkipped []string
	}{
		{
			name:        "reports declared sibling dependency on user-scoped install",
			skillName:   "sibling-parent",
			skillMD:     skillWithDeps,
			wantSkipped: []string{"ghcr.io/stacklok/dockyard/skills/zoom-out:0.1.1"},
		},
		{
			name:        "omits skipped dependencies when none are declared",
			skillName:   "plain-skill",
			skillMD:     skillWithoutDeps,
			wantSkipped: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			store := storemocks.NewMockSkillStore(ctrl)
			pr := skillsmocks.NewMockPathResolver(ctrl)

			targetDir := filepath.Join(tempDir(t), tt.skillName)
			pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})
			pr.EXPECT().GetSkillPath("claude-code", tt.skillName, skills.ScopeUser, "").Return(targetDir, nil).AnyTimes()
			store.EXPECT().Get(gomock.Any(), tt.skillName, skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)
			store.EXPECT().Create(gomock.Any(), gomock.Any()).Return(nil)

			inst := skillsmocks.NewMockInstaller(ctrl)
			inst.EXPECT().Extract(gomock.Any(), targetDir, false).DoAndReturn(func(_ []byte, dir string, _ bool) (*skills.ExtractResult, error) {
				if err := os.MkdirAll(dir, 0o750); err != nil {
					return nil, err
				}
				if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), tt.skillMD, 0o600); err != nil {
					return nil, err
				}
				return &skills.ExtractResult{SkillDir: dir, Files: 1}, nil
			})

			svc := New(store, WithPathResolver(pr), WithInstaller(inst))
			result, err := svc.Install(t.Context(), skills.InstallOptions{
				Name:      tt.skillName,
				LayerData: makeLayerDataFromSkillMD(t, tt.skillMD),
				Digest:    "sha256:abc",
				Scope:     skills.ScopeUser,
			})
			require.NoError(t, err)
			assert.Equal(t, tt.wantSkipped, result.SkippedDependencies)
		})
	}
}
