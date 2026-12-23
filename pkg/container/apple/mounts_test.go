// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package apple

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/ignore"
)

func TestGetPermissionConfigFromProfile(t *testing.T) {
	t.Parallel()

	t.Run("rejects unsupported transport", func(t *testing.T) {
		t.Parallel()
		_, err := getPermissionConfigFromProfile(nil, "grpc", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported transport")
	})

	t.Run("rejects host network mode", func(t *testing.T) {
		t.Parallel()
		profile := &permissions.Profile{
			Network: &permissions.NetworkPermissions{Mode: "Host"},
		}
		_, err := getPermissionConfigFromProfile(profile, "stdio", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not supported by the Apple container runtime")
	})

	t.Run("rejects privileged mode", func(t *testing.T) {
		t.Parallel()
		profile := &permissions.Profile{Privileged: true}
		_, err := getPermissionConfigFromProfile(profile, "stdio", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "privileged mode is not supported")
	})

	t.Run("rejects bind mount paths containing colon", func(t *testing.T) {
		t.Parallel()
		baseDir := t.TempDir()
		resolvedDir, err := filepath.EvalSymlinks(baseDir)
		require.NoError(t, err)

		colonFile := filepath.Join(resolvedDir, "secret:key")
		require.NoError(t, os.WriteFile(colonFile, []byte("x"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(resolvedDir, ".thvignore"), []byte("secret:key\n"), 0o600))

		profile := &permissions.Profile{
			Read: []permissions.MountDeclaration{
				permissions.MountDeclaration(resolvedDir + ":/workspace"),
			},
		}
		_, err = getPermissionConfigFromProfile(profile, "stdio", &ignore.Config{LoadGlobal: false})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "contains ':'")
	})

	t.Run("upgrades read-only mount to read-write and skips URI mounts", func(t *testing.T) {
		t.Parallel()
		baseDir := t.TempDir()
		resolvedDir, err := filepath.EvalSymlinks(baseDir)
		require.NoError(t, err)

		profile := &permissions.Profile{
			Read: []permissions.MountDeclaration{
				permissions.MountDeclaration(resolvedDir + ":/workspace"),
				permissions.MountDeclaration("s3://bucket/key:/remote"),
			},
			Write: []permissions.MountDeclaration{
				permissions.MountDeclaration(resolvedDir + ":/workspace"),
			},
		}

		cfg, err := getPermissionConfigFromProfile(profile, "streamable-http", nil)
		require.NoError(t, err)
		assert.Equal(t, []string{"ALL"}, cfg.CapDrop)
		require.Len(t, cfg.Mounts, 1)
		assert.Equal(t, resolvedDir, cfg.Mounts[0].Source)
		assert.Equal(t, "/workspace", cfg.Mounts[0].Target)
		assert.False(t, cfg.Mounts[0].ReadOnly)
	})

	t.Run("rejects conflicting mount sources targeting the same destination", func(t *testing.T) {
		t.Parallel()
		dataDir := t.TempDir()
		scratchDir := t.TempDir()

		cases := []struct {
			name    string
			profile *permissions.Profile
		}{
			{
				name: "read and write conflict",
				profile: &permissions.Profile{
					Read:  []permissions.MountDeclaration{permissions.MountDeclaration(dataDir + ":/workspace")},
					Write: []permissions.MountDeclaration{permissions.MountDeclaration(scratchDir + ":/workspace")},
				},
			},
			{
				name: "read and write conflict with trailing slash",
				profile: &permissions.Profile{
					Read:  []permissions.MountDeclaration{permissions.MountDeclaration(dataDir + ":/workspace/")},
					Write: []permissions.MountDeclaration{permissions.MountDeclaration(scratchDir + ":/workspace")},
				},
			},
			{
				name: "duplicate read conflict",
				profile: &permissions.Profile{
					Read: []permissions.MountDeclaration{
						permissions.MountDeclaration(dataDir + ":/workspace"),
						permissions.MountDeclaration(scratchDir + ":/workspace"),
					},
				},
			},
			{
				name: "duplicate write conflict",
				profile: &permissions.Profile{
					Write: []permissions.MountDeclaration{
						permissions.MountDeclaration(dataDir + ":/workspace"),
						permissions.MountDeclaration(scratchDir + ":/workspace"),
					},
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				_, err := getPermissionConfigFromProfile(tc.profile, "stdio", nil)
				require.Error(t, err)
				assert.Contains(t, err.Error(), "conflicting mounts for target")
			})
		}
	})

	t.Run("applies local .thvignore overlay mounts", func(t *testing.T) {
		t.Parallel()
		baseDir := t.TempDir()
		resolvedDir, err := filepath.EvalSymlinks(baseDir)
		require.NoError(t, err)

		secretDir := filepath.Join(resolvedDir, "secrets")
		require.NoError(t, os.Mkdir(secretDir, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(resolvedDir, ".thvignore"), []byte("secrets/\n"), 0o600))

		profile := &permissions.Profile{
			Read: []permissions.MountDeclaration{
				permissions.MountDeclaration(resolvedDir + ":/workspace"),
			},
		}

		cfg, err := getPermissionConfigFromProfile(profile, "stdio", &ignore.Config{LoadGlobal: false})
		require.NoError(t, err)
		require.GreaterOrEqual(t, len(cfg.Mounts), 2)
		assert.Equal(t, "/workspace", cfg.Mounts[0].Target)
		assert.Equal(t, "/workspace/secrets", cfg.Mounts[1].Target)
	})

	t.Run("adds .thvignore overlays once for a path in both read and write", func(t *testing.T) {
		t.Parallel()
		baseDir := t.TempDir()
		resolvedDir, err := filepath.EvalSymlinks(baseDir)
		require.NoError(t, err)

		require.NoError(t, os.Mkdir(filepath.Join(resolvedDir, "secrets"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(resolvedDir, ".thvignore"), []byte("secrets/\n"), 0o600))

		mount := permissions.MountDeclaration(resolvedDir + ":/workspace")
		profile := &permissions.Profile{
			Read:  []permissions.MountDeclaration{mount},
			Write: []permissions.MountDeclaration{mount},
		}

		cfg, err := getPermissionConfigFromProfile(profile, "stdio", &ignore.Config{LoadGlobal: false})
		require.NoError(t, err)
		targets := make([]string, 0, len(cfg.Mounts))
		for _, mnt := range cfg.Mounts {
			targets = append(targets, mnt.Target)
		}
		assert.Equal(t, []string{"/workspace", "/workspace/secrets"}, targets)
		assert.False(t, cfg.Mounts[0].ReadOnly)
	})

	t.Run("rejects file bind mount alongside its immediate parent directory", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		projDir := filepath.Join(root, "proj")
		subDir := filepath.Join(projDir, "sub")
		require.NoError(t, os.MkdirAll(subDir, 0o750))

		topFile := filepath.Join(projDir, "config.json")
		deepFile := filepath.Join(subDir, "deep.txt")
		require.NoError(t, os.WriteFile(topFile, []byte("{}"), 0o600))
		require.NoError(t, os.WriteFile(deepFile, []byte("ok"), 0o600))

		projAlias := filepath.Join(root, "proj-link")
		require.NoError(t, os.Symlink(projDir, projAlias))

		rejected := []struct {
			name    string
			profile *permissions.Profile
		}{
			{
				name: "dir then direct child file to separate target",
				profile: &permissions.Profile{
					Read: []permissions.MountDeclaration{
						permissions.MountDeclaration(projDir + ":/app"),
						permissions.MountDeclaration(topFile + ":/etc/cfg.json"),
					},
				},
			},
			{
				name: "direct child file then dir",
				profile: &permissions.Profile{
					Read: []permissions.MountDeclaration{
						permissions.MountDeclaration(topFile + ":/etc/cfg.json"),
						permissions.MountDeclaration(projDir + ":/app"),
					},
				},
			},
			{
				name: "dir and direct child file nested under same target",
				profile: &permissions.Profile{
					Read: []permissions.MountDeclaration{
						permissions.MountDeclaration(projDir + ":/app"),
					},
					Write: []permissions.MountDeclaration{
						permissions.MountDeclaration(topFile + ":/app/config.json"),
					},
				},
			},
			{
				name: "symlinked parent dir and direct child file",
				profile: &permissions.Profile{
					Read: []permissions.MountDeclaration{
						permissions.MountDeclaration(projAlias + ":/app"),
						permissions.MountDeclaration(topFile + ":/etc/cfg.json"),
					},
				},
			},
		}

		for _, tc := range rejected {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				_, err := getPermissionConfigFromProfile(tc.profile, "stdio", nil)
				require.Error(t, err)
				assert.Contains(t, err.Error(), "immediate parent directory")
			})
		}

		t.Run("case-insensitive directory alias and direct child file", func(t *testing.T) {
			t.Parallel()
			upperProj := filepath.Join(filepath.Dir(projDir), "PROJ")
			projInfo, err := os.Stat(projDir)
			require.NoError(t, err)
			upperInfo, err := os.Stat(upperProj)
			if err != nil || !os.SameFile(projInfo, upperInfo) {
				t.Skip("host filesystem is case-sensitive")
			}
			profile := &permissions.Profile{
				Read: []permissions.MountDeclaration{
					permissions.MountDeclaration(upperProj + ":/app"),
					permissions.MountDeclaration(topFile + ":/etc/cfg.json"),
				},
			}
			_, err = getPermissionConfigFromProfile(profile, "stdio", nil)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "immediate parent directory")
		})

		// Deeper files and nested subdirectories are unaffected by the apple/container bug.
		allowed := []struct {
			name    string
			profile *permissions.Profile
		}{
			{
				name: "dir and grandchild file",
				profile: &permissions.Profile{
					Read: []permissions.MountDeclaration{
						permissions.MountDeclaration(projDir + ":/app"),
						permissions.MountDeclaration(deepFile + ":/etc/cfg.json"),
					},
				},
			},
			{
				name: "dir and nested subdirectory",
				profile: &permissions.Profile{
					Read: []permissions.MountDeclaration{
						permissions.MountDeclaration(projDir + ":/app"),
					},
					Write: []permissions.MountDeclaration{
						permissions.MountDeclaration(subDir + ":/app/sub"),
					},
				},
			},
		}

		for _, tc := range allowed {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				_, err := getPermissionConfigFromProfile(tc.profile, "stdio", nil)
				require.NoError(t, err)
			})
		}
	})
}

func TestAppendMountArgs(t *testing.T) {
	t.Parallel()

	permCfg := &runtime.PermissionConfig{
		ReadOnlyRootfs: true,
		Mounts: []runtime.Mount{
			{Source: "/host/data", Target: "/data", ReadOnly: true, Type: runtime.MountTypeBind},
			{Source: "/host/tmp", Target: "/tmp/", ReadOnly: false, Type: runtime.MountTypeBind},
			{Target: "/cache", Type: runtime.MountTypeTmpfs},
		},
	}

	args, err := appendMountArgs(nil, permCfg, false)
	require.NoError(t, err)
	assert.Equal(t, []string{
		"--volume", "/host/data:/data:ro",
		"--volume", "/host/tmp:/tmp/",
		"--tmpfs", "/cache",
		"--read-only",
		"--tmpfs", "/var/tmp",
		"--tmpfs", "/run",
	}, args)

	argsWithOpts, err := appendMountArgs([]string{"run", "-d"}, permCfg, true)
	require.NoError(t, err)
	assert.Equal(t, []string{
		"run", "-d",
		"--volume", "/host/data:/data:ro",
		"--volume", "/host/tmp:/tmp/",
		"--tmpfs", "/cache",
		"--read-only",
		"--tmpfs", "/var/tmp:" + readOnlyScratchTmpfsOptions,
		"--tmpfs", "/run:" + readOnlyScratchTmpfsOptions,
	}, argsWithOpts)

	_, err = appendMountArgs(nil, &runtime.PermissionConfig{
		Mounts: []runtime.Mount{
			{Source: "/host/a:b", Target: "/data", Type: runtime.MountTypeBind},
		},
	}, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "contains ':'")

	for _, target := range []string{"/cache:size=1g", "/cache,exec"} {
		_, err = appendMountArgs(nil, &runtime.PermissionConfig{
			Mounts: []runtime.Mount{{Target: target, Type: runtime.MountTypeTmpfs}},
		}, true)
		require.Error(t, err, "target %q", target)
		assert.Contains(t, err.Error(), "tmpfs mount target")
	}

	assert.False(t, (cliVersion{}).supportsTmpfsOptions())
	assert.False(t, (cliVersion{major: 1, minor: 0, patch: 0}).supportsTmpfsOptions())
	assert.False(t, (cliVersion{major: 1, minor: 2, patch: 2}).supportsTmpfsOptions())
	assert.True(t, (cliVersion{major: 1, minor: 3, patch: 0}).supportsTmpfsOptions())
	assert.True(t, (cliVersion{major: 1, minor: 7, patch: 1}).supportsTmpfsOptions())
	assert.True(t, (cliVersion{major: 2, minor: 0, patch: 0}).supportsTmpfsOptions())
}

func TestAppendSecurityArgs(t *testing.T) {
	t.Parallel()

	args, err := appendSecurityArgs(nil, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"--cap-drop", "ALL"}, args)

	_, err = appendSecurityArgs(nil, &runtime.PermissionConfig{
		Privileged: true,
		CapDrop:    []string{"ALL"},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "privileged mode is not supported")

	args, err = appendSecurityArgs(nil, &runtime.PermissionConfig{
		CapDrop: []string{"ALL"},
		CapAdd:  []string{"NET_BIND_SERVICE"},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE"}, args)
}
