// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skillsvc

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive-core/httperr"
	regtypes "github.com/stacklok/toolhive-core/registry/types"
	groupmocks "github.com/stacklok/toolhive/pkg/groups/mocks"
	regmocks "github.com/stacklok/toolhive/pkg/registry/mocks"
	"github.com/stacklok/toolhive/pkg/skills"
	"github.com/stacklok/toolhive/pkg/skills/gitresolver"
	gitmocks "github.com/stacklok/toolhive/pkg/skills/gitresolver/mocks"
	skillsmocks "github.com/stacklok/toolhive/pkg/skills/mocks"
	"github.com/stacklok/toolhive/pkg/storage"
	storemocks "github.com/stacklok/toolhive/pkg/storage/mocks"
)

func TestInstallFromGit(t *testing.T) {
	t.Parallel()

	commitHash := testCommitHash

	tests := []struct {
		name        string
		opts        skills.InstallOptions
		setup       func(t *testing.T, ctrl *gomock.Controller) (*gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver)
		wantCode    int
		wantErr     string
		wantName    string
		wantDigest  string
		wantVersion string
	}{
		{
			name: "git reference installs via git resolver",
			opts: skills.InstallOptions{Name: "git://github.com/test/my-skill@v1.0.0"},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				gr := gitmocks.NewMockResolver(ctrl)
				gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(&gitresolver.ResolveResult{
					SkillConfig: &skills.ParseResult{Name: "my-skill", Version: "1.0.0"},
					Files: []gitresolver.FileEntry{
						{Path: "SKILL.md", Content: []byte("---\nname: my-skill\n---\n# Skill"), Mode: 0644},
					},
					CommitHash: commitHash,
				}, nil)

				installBase := filepath.Join(tempDir(t), "installed")
				require.NoError(t, os.MkdirAll(installBase, 0o755))

				store := storemocks.NewMockSkillStore(ctrl)
				store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)
				store.EXPECT().Create(gomock.Any(), gomock.Any()).Return(nil)

				pr := skillsmocks.NewMockPathResolver(ctrl)
				pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(filepath.Join(installBase, "my-skill"), nil)
				pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})

				return gr, store, pr
			},
			wantName:    "my-skill",
			wantDigest:  commitHash,
			wantVersion: "1.0.0",
		},
		{
			name: "git reference with nil resolver returns 500",
			opts: skills.InstallOptions{Name: "git://github.com/test/my-skill"},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				store := storemocks.NewMockSkillStore(ctrl)
				return nil, store, nil
			},
			wantCode: http.StatusInternalServerError,
			wantErr:  "git resolver is not configured",
		},
		{
			name: "malformed git reference returns 400",
			opts: skills.InstallOptions{Name: "git://"},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				gr := gitmocks.NewMockResolver(ctrl)
				store := storemocks.NewMockSkillStore(ctrl)
				pr := skillsmocks.NewMockPathResolver(ctrl)
				return gr, store, pr
			},
			wantCode: http.StatusBadRequest,
			wantErr:  "invalid git reference",
		},
		{
			name: "git resolve failure returns 502",
			opts: skills.InstallOptions{Name: "git://github.com/test/my-skill"},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				gr := gitmocks.NewMockResolver(ctrl)
				gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(nil, fmt.Errorf("clone failed"))

				store := storemocks.NewMockSkillStore(ctrl)
				pr := skillsmocks.NewMockPathResolver(ctrl)
				return gr, store, pr
			},
			wantCode: http.StatusBadGateway,
			wantErr:  "resolving git skill",
		},
		{
			name: "same commit hash is no-op",
			opts: skills.InstallOptions{Name: "git://github.com/test/my-skill"},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				gr := gitmocks.NewMockResolver(ctrl)
				gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(&gitresolver.ResolveResult{
					SkillConfig: &skills.ParseResult{Name: "my-skill", Version: "1.0.0"},
					Files:       []gitresolver.FileEntry{{Path: "SKILL.md", Content: []byte("test"), Mode: 0644}},
					CommitHash:  commitHash,
				}, nil)

				store := storemocks.NewMockSkillStore(ctrl)
				store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{
					Metadata: skills.SkillMetadata{Name: "my-skill", Version: "1.0.0"},
					Digest:   commitHash,
					Status:   skills.InstallStatusInstalled,
				}, nil)

				pr := skillsmocks.NewMockPathResolver(ctrl)
				pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(filepath.Join(tempDir(t), "installed", "my-skill"), nil)
				pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})

				return gr, store, pr
			},
			wantName:   "my-skill",
			wantDigest: commitHash,
		},
		{
			name: "unmanaged directory without force returns conflict",
			opts: skills.InstallOptions{Name: "git://github.com/test/my-skill"},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				gr := gitmocks.NewMockResolver(ctrl)
				gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(&gitresolver.ResolveResult{
					SkillConfig: &skills.ParseResult{Name: "my-skill", Version: "1.0.0"},
					Files:       []gitresolver.FileEntry{{Path: "SKILL.md", Content: []byte("test"), Mode: 0644}},
					CommitHash:  commitHash,
				}, nil)

				// Create the target dir to simulate an unmanaged directory.
				installBase := filepath.Join(tempDir(t), "installed")
				installDir := filepath.Join(installBase, "my-skill")
				require.NoError(t, os.MkdirAll(installDir, 0o755))

				store := storemocks.NewMockSkillStore(ctrl)
				store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)

				pr := skillsmocks.NewMockPathResolver(ctrl)
				pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(installDir, nil)
				pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})

				return gr, store, pr
			},
			wantCode: http.StatusConflict,
			wantErr:  "not managed by ToolHive",
		},
		{
			name: "different commit hash from the same repository upgrades",
			opts: skills.InstallOptions{Name: "git://github.com/test/my-skill@v2.0.0"},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				newCommit := "1111111111111111111111111111111111111111"

				gr := gitmocks.NewMockResolver(ctrl)
				gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(&gitresolver.ResolveResult{
					SkillConfig: &skills.ParseResult{Name: "my-skill", Version: "2.0.0"},
					Files:       []gitresolver.FileEntry{{Path: "SKILL.md", Content: []byte("---\nname: my-skill\n---\n# v2"), Mode: 0644}},
					CommitHash:  newCommit,
				}, nil)

				// Create the parent directory so the file lock can be created.
				installBase := filepath.Join(tempDir(t), "installed")
				require.NoError(t, os.MkdirAll(installBase, 0o755))
				installDir := filepath.Join(installBase, "my-skill")

				store := storemocks.NewMockSkillStore(ctrl)
				store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{
					Metadata:  skills.SkillMetadata{Name: "my-skill", Version: "1.0.0"},
					Reference: "git://github.com/test/my-skill@v1.0.0",
					Digest:    commitHash,
					Clients:   []string{"claude-code"},
				}, nil)
				store.EXPECT().Update(gomock.Any(), gomock.Any()).Return(nil)

				pr := skillsmocks.NewMockPathResolver(ctrl)
				pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(installDir, nil)
				pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})

				return gr, store, pr
			},
			wantName:    "my-skill",
			wantDigest:  "1111111111111111111111111111111111111111",
			wantVersion: "2.0.0",
		},
		{
			name: "SKILL.md name differing from the repository name installs when no skill has that name",
			opts: skills.InstallOptions{Name: "git://github.com/test/my-skill-cli"},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				gr := gitmocks.NewMockResolver(ctrl)
				gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(gitResolveResult("my-skill", commitHash), nil)
				store := storemocks.NewMockSkillStore(ctrl)
				store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)
				store.EXPECT().Create(gomock.Any(), gomock.Any()).Return(nil)
				return gr, store, singleClientPathResolver(t, ctrl)
			},
			wantName:   "my-skill",
			wantDigest: commitHash,
		},
		{
			name: "SKILL.md name differing from the repository name cannot replace a record without a source",
			opts: skills.InstallOptions{Name: "git://github.com/test/my-skill-cli"},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				gr := gitmocks.NewMockResolver(ctrl)
				gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(gitResolveResult("my-skill", newCommitHash), nil)
				existing := installedGitSkill(commitHash)
				existing.Reference = ""
				store := storemocks.NewMockSkillStore(ctrl)
				store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
				// No Update: the installed skill must be left untouched.
				return gr, store, singleClientPathResolver(t, ctrl)
			},
			wantCode: http.StatusUnprocessableEntity,
			wantErr:  `skill name "my-skill" in SKILL.md does not match git reference name "my-skill-cli"`,
		},
		{
			name: "SKILL.md name differing from the repository name replaces a record without a source with force",
			opts: skills.InstallOptions{Name: "git://github.com/test/my-skill-cli", Force: true},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				gr := gitmocks.NewMockResolver(ctrl)
				gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(gitResolveResult("my-skill", newCommitHash), nil)
				existing := installedGitSkill(commitHash)
				existing.Reference = ""
				store := storemocks.NewMockSkillStore(ctrl)
				store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
				store.EXPECT().Update(gomock.Any(), gomock.Any()).Return(nil)
				return gr, store, singleClientPathResolver(t, ctrl)
			},
			wantName:   "my-skill",
			wantDigest: newCommitHash,
		},
		{
			name: "SKILL.md name matching the repository name in another case replaces a record without a source",
			opts: skills.InstallOptions{Name: "git://github.com/test/My-Skill"},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				gr := gitmocks.NewMockResolver(ctrl)
				gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(gitResolveResult("my-skill", newCommitHash), nil)
				existing := installedGitSkill(commitHash)
				existing.Reference = ""
				store := storemocks.NewMockSkillStore(ctrl)
				store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
				store.EXPECT().Update(gomock.Any(), gomock.Any()).Return(nil)
				return gr, store, singleClientPathResolver(t, ctrl)
			},
			wantName:   "my-skill",
			wantDigest: newCommitHash,
		},
		{
			name: "SKILL.md name matching the path segment installs",
			opts: skills.InstallOptions{Name: "git://github.com/test/skills-repo#skills/my-skill"},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				gr := gitmocks.NewMockResolver(ctrl)
				gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(gitResolveResult("my-skill", commitHash), nil)
				store := storemocks.NewMockSkillStore(ctrl)
				store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)
				store.EXPECT().Create(gomock.Any(), gomock.Any()).Return(nil)
				return gr, store, singleClientPathResolver(t, ctrl)
			},
			wantName:   "my-skill",
			wantDigest: commitHash,
		},
		{
			name: "different commit hash from another repository conflicts without force",
			opts: skills.InstallOptions{Name: "git://github.com/other/my-skill"},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				gr := gitmocks.NewMockResolver(ctrl)
				gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(gitResolveResult("my-skill", newCommitHash), nil)
				store := storemocks.NewMockSkillStore(ctrl)
				store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(installedGitSkill(commitHash), nil)
				// No Update: the installed skill must be left untouched.
				return gr, store, singleClientPathResolver(t, ctrl)
			},
			wantCode: http.StatusConflict,
			wantErr:  `skill "my-skill" is already installed from "git://github.com/test/my-skill"`,
		},
		{
			name: "different commit hash for a skill installed from OCI conflicts without force",
			opts: skills.InstallOptions{Name: "git://github.com/test/my-skill"},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				gr := gitmocks.NewMockResolver(ctrl)
				gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(gitResolveResult("my-skill", newCommitHash), nil)
				existing := installedGitSkill(commitHash)
				existing.Reference = "ghcr.io/test/my-skill:v1.0.0"
				store := storemocks.NewMockSkillStore(ctrl)
				store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(existing, nil)
				return gr, store, singleClientPathResolver(t, ctrl)
			},
			wantCode: http.StatusConflict,
			wantErr:  `already installed from "ghcr.io/test/my-skill:v1.0.0"`,
		},
		{
			name: "different commit hash from another repository replaces with force",
			opts: skills.InstallOptions{Name: "git://github.com/other/my-skill", Force: true},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				gr := gitmocks.NewMockResolver(ctrl)
				gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(gitResolveResult("my-skill", newCommitHash), nil)
				store := storemocks.NewMockSkillStore(ctrl)
				store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(installedGitSkill(commitHash), nil)
				store.EXPECT().Update(gomock.Any(), gomock.Any()).DoAndReturn(
					func(_ context.Context, sk skills.InstalledSkill) error {
						assert.Equal(t, "git://github.com/other/my-skill", sk.Reference)
						return nil
					})
				return gr, store, singleClientPathResolver(t, ctrl)
			},
			wantName:   "my-skill",
			wantDigest: newCommitHash,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			gr, store, pr := tt.setup(t, ctrl)

			var opts []Option
			if gr != nil {
				opts = append(opts, WithGitResolver(gr))
			}
			if pr != nil {
				opts = append(opts, WithPathResolver(pr))
			}

			svc := New(store, opts...)

			// Override the default git resolver when nil is expected.
			if gr == nil {
				svc.(*service).gitResolver = nil
			}

			result, err := svc.Install(t.Context(), tt.opts)

			if tt.wantCode != 0 {
				require.Error(t, err)
				assert.Equal(t, tt.wantCode, httperr.Code(err))
				if tt.wantErr != "" {
					assert.Contains(t, err.Error(), tt.wantErr)
				}
				return
			}
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)
			if tt.wantName != "" {
				assert.Equal(t, tt.wantName, result.Skill.Metadata.Name)
			}
			if tt.wantDigest != "" {
				assert.Equal(t, tt.wantDigest, result.Skill.Digest)
			}
			if tt.wantVersion != "" {
				assert.Equal(t, tt.wantVersion, result.Skill.Metadata.Version)
			}
		})
	}
}

// newCommitHash is a second commit, for cases where the resolved commit
// differs from the installed one.
const newCommitHash = "1111111111111111111111111111111111111111"

// gitResolveResult is a resolver result for a SKILL.md named name at commit.
func gitResolveResult(name, commit string) *gitresolver.ResolveResult {
	return &gitresolver.ResolveResult{
		SkillConfig: &skills.ParseResult{Name: name},
		Files:       []gitresolver.FileEntry{{Path: "SKILL.md", Content: []byte("---\nname: " + name + "\n---\n"), Mode: 0644}},
		CommitHash:  commit,
	}
}

// installedGitSkill is a my-skill record installed for claude-code from
// git://github.com/test/my-skill at commit.
func installedGitSkill(commit string) skills.InstalledSkill {
	return skills.InstalledSkill{
		Metadata:  skills.SkillMetadata{Name: "my-skill"},
		Reference: "git://github.com/test/my-skill",
		Digest:    commit,
		Status:    skills.InstallStatusInstalled,
		Clients:   []string{"claude-code"},
	}
}

// singleClientPathResolver resolves my-skill for claude-code to a directory
// under a fresh temp dir whose parent exists.
func singleClientPathResolver(t *testing.T, ctrl *gomock.Controller) *skillsmocks.MockPathResolver {
	t.Helper()
	installBase := filepath.Join(tempDir(t), "installed")
	require.NoError(t, os.MkdirAll(installBase, 0o755))
	pr := skillsmocks.NewMockPathResolver(ctrl)
	pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(filepath.Join(installBase, "my-skill"), nil).AnyTimes()
	pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"}).AnyTimes()
	return pr
}

func TestApplyGitInstallExistingRefreshMetadataPreservesManaged(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	store := storemocks.NewMockSkillStore(ctrl)
	store.EXPECT().Update(gomock.Any(), gomock.Any()).Return(nil)

	existing := skills.InstalledSkill{
		Metadata:    skills.SkillMetadata{Name: "my-skill", Version: "1.0.0"},
		Scope:       skills.ScopeProject,
		ProjectRoot: "/project",
		Reference:   "git://github.com/test/my-skill@old",
		Digest:      testCommitHash,
		Status:      skills.InstallStatusInstalled,
		Clients:     []string{"claude-code"},
		Managed:     true,
	}
	opts := skills.InstallOptions{
		Name:            existing.Metadata.Name,
		Version:         existing.Metadata.Version,
		ProjectRoot:     existing.ProjectRoot,
		Reference:       "git://github.com/test/my-skill@new",
		Digest:          existing.Digest,
		RefreshMetadata: true,
	}

	result, err := (&service{store: store}).applyGitInstallExisting(
		t.Context(), opts, existing.Scope, existing,
		[]string{"claude-code"}, nil, nil,
	)
	require.NoError(t, err)
	assert.True(t, result.Skill.Managed)
	assert.Equal(t, opts.Reference, result.Skill.Reference)
}

func TestApplyGitInstallExistingSameCommitChecksSource(t *testing.T) {
	t.Parallel()

	existing := installedGitSkill(testCommitHash)
	files := gitResolveResult("my-skill", testCommitHash).Files

	tests := []struct {
		name      string
		opts      skills.InstallOptions
		clients   []string
		wantCode  int
		wantWrite bool
		// wantWritten is the client whose directory must receive the files;
		// opencode when empty.
		wantWritten string
	}{
		{
			name:     "another repository adding a client conflicts",
			opts:     skills.InstallOptions{Reference: "git://github.com/other/my-skill@" + testCommitHash, Clients: []string{"claude-code", "opencode"}},
			clients:  []string{"claude-code", "opencode"},
			wantCode: http.StatusConflict,
		},
		{
			name:     "another repository refreshing metadata conflicts",
			opts:     skills.InstallOptions{Reference: "git://github.com/other/my-skill@" + testCommitHash, RefreshMetadata: true},
			clients:  []string{"claude-code"},
			wantCode: http.StatusConflict,
		},
		{
			name:     "another repository with every client present conflicts",
			opts:     skills.InstallOptions{Reference: "git://github.com/other/my-skill@" + testCommitHash},
			clients:  []string{"claude-code"},
			wantCode: http.StatusConflict,
		},
		{
			name:      "the same repository adds a client",
			opts:      skills.InstallOptions{Reference: "git://github.com/test/my-skill@" + testCommitHash, Clients: []string{"claude-code", "opencode"}},
			clients:   []string{"claude-code", "opencode"},
			wantWrite: true,
		},
		{
			name:      "another repository adds a client with force",
			opts:      skills.InstallOptions{Reference: "git://github.com/other/my-skill@" + testCommitHash, Clients: []string{"claude-code", "opencode"}, Force: true},
			clients:   []string{"claude-code", "opencode"},
			wantWrite: true,
		},
		{
			name:        "another path with every client present is rewritten with force",
			opts:        skills.InstallOptions{Reference: "git://github.com/test/my-skill@" + testCommitHash + "#preview/my-skill", Force: true},
			clients:     []string{"claude-code"},
			wantWrite:   true,
			wantWritten: "claude-code",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			store := storemocks.NewMockSkillStore(ctrl)
			if tt.wantWrite {
				store.EXPECT().Update(gomock.Any(), gomock.Any()).DoAndReturn(
					func(_ context.Context, sk skills.InstalledSkill) error {
						assert.Equal(t, tt.opts.Reference, sk.Reference)
						return nil
					})
			}
			// With no Update expected, any store write fails the test: the
			// record must keep its original source.

			base := tempDir(t)
			clientDirs := map[string]string{
				"claude-code": filepath.Join(base, "claude", "my-skill"),
				"opencode":    filepath.Join(base, "opencode", "my-skill"),
			}
			opts := tt.opts
			opts.Name = "my-skill"
			opts.Digest = testCommitHash

			_, err := (&service{store: store}).applyGitInstallExisting(
				t.Context(), opts, skills.ScopeUser, existing, tt.clients, clientDirs, files,
			)
			if tt.wantCode != 0 {
				require.Error(t, err)
				assert.Equal(t, tt.wantCode, httperr.Code(err))
				assert.Contains(t, err.Error(), `already installed from "git://github.com/test/my-skill"`)
				_, statErr := os.Stat(clientDirs["opencode"])
				assert.True(t, os.IsNotExist(statErr), "no files may be written for a new client")
				return
			}
			require.NoError(t, err)
			written := tt.wantWritten
			if written == "" {
				written = "opencode"
			}
			_, statErr := os.Stat(filepath.Join(clientDirs[written], "SKILL.md"))
			assert.NoError(t, statErr)
		})
	}
}

func TestInstallFromGitGroupRegistrationRollback(t *testing.T) {
	t.Parallel()

	commitHash := testCommitHash

	ctrl := gomock.NewController(t)

	gr := gitmocks.NewMockResolver(ctrl)
	gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(&gitresolver.ResolveResult{
		SkillConfig: &skills.ParseResult{Name: "my-skill", Version: "1.0.0"},
		Files: []gitresolver.FileEntry{
			{Path: "SKILL.md", Content: []byte("---\nname: my-skill\n---\n# Skill"), Mode: 0644},
		},
		CommitHash: commitHash,
	}, nil)

	installBase := filepath.Join(tempDir(t), "installed")
	require.NoError(t, os.MkdirAll(installBase, 0o755))

	store := storemocks.NewMockSkillStore(ctrl)
	store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)
	store.EXPECT().Create(gomock.Any(), gomock.Any()).Return(nil)
	// Rollback: DB record is removed when group registration fails.
	store.EXPECT().Delete(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(nil)

	pr := skillsmocks.NewMockPathResolver(ctrl)
	pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(filepath.Join(installBase, "my-skill"), nil)
	pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})

	gm := groupmocks.NewMockManager(ctrl)
	gm.EXPECT().Get(gomock.Any(), "badgroup").Return(nil, fmt.Errorf("group not found"))

	svc := New(store, WithGitResolver(gr), WithPathResolver(pr), WithGroupManager(gm))

	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name:  "git://github.com/test/my-skill@v1.0.0",
		Group: "badgroup",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "registering skill in group")
	assert.Contains(t, err.Error(), "group not found")
}

func TestInstallFromRegistryGitFallback(t *testing.T) {
	t.Parallel()

	commitHash := testCommitHash

	tests := []struct {
		name     string
		opts     skills.InstallOptions
		setup    func(t *testing.T, ctrl *gomock.Controller) (*regmocks.MockProvider, *gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver)
		wantCode int
		wantErr  string
		wantName string
	}{
		{
			name: "registry git package triggers git install",
			opts: skills.InstallOptions{Name: "my-skill"},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*regmocks.MockProvider, *gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				lookup := regmocks.NewMockProvider(ctrl)
				lookup.EXPECT().SearchSkills("my-skill").Return([]regtypes.Skill{
					{
						Namespace: "io.github.test",
						Name:      "my-skill",
						Packages: []regtypes.SkillPackage{
							{RegistryType: "git", URL: "https://github.com/test/my-skill"},
						},
					},
				}, nil)

				gr := gitmocks.NewMockResolver(ctrl)
				gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(&gitresolver.ResolveResult{
					SkillConfig: &skills.ParseResult{Name: "my-skill", Version: "1.0.0"},
					Files:       []gitresolver.FileEntry{{Path: "SKILL.md", Content: []byte("---\nname: my-skill\n---\n"), Mode: 0644}},
					CommitHash:  commitHash,
				}, nil)

				installBase := filepath.Join(tempDir(t), "installed")
				require.NoError(t, os.MkdirAll(installBase, 0o755))

				store := storemocks.NewMockSkillStore(ctrl)
				store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)
				store.EXPECT().Create(gomock.Any(), gomock.Any()).Return(nil)

				pr := skillsmocks.NewMockPathResolver(ctrl)
				pr.EXPECT().GetSkillPath("claude-code", "my-skill", skills.ScopeUser, "").Return(filepath.Join(installBase, "my-skill"), nil)
				pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"})

				return lookup, gr, store, pr
			},
			wantName: "my-skill",
		},
		{
			name: "registry git package whose repository name differs from the skill name installs",
			opts: skills.InstallOptions{Name: "my-skill"},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*regmocks.MockProvider, *gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				lookup := regmocks.NewMockProvider(ctrl)
				lookup.EXPECT().SearchSkills("my-skill").Return([]regtypes.Skill{registryGitSkill("my-skill", "https://github.com/test/skills-repo")}, nil)
				gr := gitmocks.NewMockResolver(ctrl)
				gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(gitResolveResult("my-skill", commitHash), nil)
				store := storemocks.NewMockSkillStore(ctrl)
				store.EXPECT().Get(gomock.Any(), "my-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{}, storage.ErrNotFound)
				store.EXPECT().Create(gomock.Any(), gomock.Any()).Return(nil)
				return lookup, gr, store, singleClientPathResolver(t, ctrl)
			},
			wantName: "my-skill",
		},
		{
			name: "registry git package whose SKILL.md name differs from the registry entry cannot replace a record without a source",
			opts: skills.InstallOptions{Name: "my-skill"},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*regmocks.MockProvider, *gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				lookup := regmocks.NewMockProvider(ctrl)
				lookup.EXPECT().SearchSkills("my-skill").Return([]regtypes.Skill{registryGitSkill("my-skill", "https://github.com/test/my-skill")}, nil)
				gr := gitmocks.NewMockResolver(ctrl)
				gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).Return(gitResolveResult("other-skill", commitHash), nil)
				store := storemocks.NewMockSkillStore(ctrl)
				store.EXPECT().Get(gomock.Any(), "other-skill", skills.ScopeUser, "").Return(skills.InstalledSkill{
					Metadata: skills.SkillMetadata{Name: "other-skill"},
					Digest:   newCommitHash,
					Clients:  []string{"claude-code"},
				}, nil)
				pr := skillsmocks.NewMockPathResolver(ctrl)
				pr.EXPECT().GetSkillPath("claude-code", "other-skill", skills.ScopeUser, "").Return(filepath.Join(tempDir(t), "other-skill"), nil).AnyTimes()
				pr.EXPECT().ListSkillSupportingClients().Return([]string{"claude-code"}).AnyTimes()
				return lookup, gr, store, pr
			},
			wantCode: http.StatusUnprocessableEntity,
			wantErr:  `skill name "other-skill" in SKILL.md does not match registry entry name "my-skill"`,
		},
		{
			name: "registry git package with invalid URL returns unprocessable",
			opts: skills.InstallOptions{Name: "my-skill"},
			setup: func(t *testing.T, ctrl *gomock.Controller) (*regmocks.MockProvider, *gitmocks.MockResolver, *storemocks.MockSkillStore, *skillsmocks.MockPathResolver) {
				t.Helper()
				lookup := regmocks.NewMockProvider(ctrl)
				lookup.EXPECT().SearchSkills("my-skill").Return([]regtypes.Skill{
					{
						Namespace: "io.github.test",
						Name:      "my-skill",
						Packages: []regtypes.SkillPackage{
							{RegistryType: "git", URL: "ftp://invalid/no-owner"},
						},
					},
				}, nil)

				store := storemocks.NewMockSkillStore(ctrl)
				return lookup, nil, store, nil
			},
			wantCode: http.StatusUnprocessableEntity,
			wantErr:  "invalid git URL",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			lookup, gr, store, pr := tt.setup(t, ctrl)

			var opts []Option
			if lookup != nil {
				opts = append(opts, WithSkillLookup(lookup))
			}
			if gr != nil {
				opts = append(opts, WithGitResolver(gr))
			}
			if pr != nil {
				opts = append(opts, WithPathResolver(pr))
			}

			svc := New(store, opts...)
			result, err := svc.Install(t.Context(), tt.opts)

			if tt.wantCode != 0 {
				require.Error(t, err)
				assert.Equal(t, tt.wantCode, httperr.Code(err))
				if tt.wantErr != "" {
					assert.Contains(t, err.Error(), tt.wantErr)
				}
				return
			}
			require.NoError(t, err)
			if tt.wantName != "" {
				assert.Equal(t, tt.wantName, result.Skill.Metadata.Name)
			}
		})
	}
}

// registryGitSkill is a registry entry for name with a single git package.
func registryGitSkill(name, url string) regtypes.Skill {
	return regtypes.Skill{
		Namespace: "io.github.test",
		Name:      name,
		Packages:  []regtypes.SkillPackage{{RegistryType: "git", URL: url}},
	}
}

// TestInstallQualifiedNameOCIFallback covers the scenario where Install
// receives a "namespace/name" string, which is parsed as an OCI reference but
// fails to pull because the namespace looks like a registry host. The service
// must fall back to a registry catalogue lookup and complete the install from
// the resolved package (OCI or git). Names that carry an explicit tag or digest
// (unambiguously OCI) must NOT trigger a fallback.
