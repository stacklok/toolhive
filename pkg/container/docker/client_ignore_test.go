// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/adrg/xdg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/ignore"
)

func TestGetPermissionConfigFromProfile_IgnoreOverlays(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// setup prepares the mounted directory.
		setup   func(t *testing.T, dir string)
		wantErr string
	}{
		{
			name: "overlay added for an ignored path",
			setup: func(t *testing.T, dir string) {
				t.Helper()
				require.NoError(t, os.WriteFile(filepath.Join(dir, ".env"), []byte("TOKEN=x"), 0o600))
				require.NoError(t, os.WriteFile(filepath.Join(dir, ".thvignore"), []byte(".env\n"), 0o600))
			},
		},
		{
			name: "no ignore file",
			setup: func(t *testing.T, dir string) {
				t.Helper()
				require.NoError(t, os.WriteFile(filepath.Join(dir, ".env"), []byte("TOKEN=x"), 0o600))
			},
		},
		{
			name: "unreadable ignore file",
			setup: func(t *testing.T, dir string) {
				t.Helper()
				// A directory in place of the file opens but cannot be read.
				require.NoError(t, os.Mkdir(filepath.Join(dir, ".thvignore"), 0o750))
			},
			wantErr: "failed to load ignore patterns",
		},
		{
			name: "malformed pattern",
			setup: func(t *testing.T, dir string) {
				t.Helper()
				require.NoError(t, os.WriteFile(filepath.Join(dir, ".thvignore"), []byte("[\n"), 0o600))
			},
			wantErr: `.thvignore line 1: invalid ignore pattern "["`,
		},
	}

	for _, readOnly := range []bool{true, false} {
		mode := map[bool]string{true: "read-only", false: "read-write"}[readOnly]
		for _, tc := range tests {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				tc.setup(t, dir)

				mount := permissions.MountDeclaration(dir + ":/app")
				profile := &permissions.Profile{}
				if readOnly {
					profile.Read = []permissions.MountDeclaration{mount}
				} else {
					profile.Write = []permissions.MountDeclaration{mount}
				}

				c := &Client{}
				cfg, err := c.getPermissionConfigFromProfile(profile, "stdio", &ignore.Config{})
				if tc.wantErr != "" {
					require.ErrorContains(t, err, tc.wantErr)
					assert.Nil(t, cfg, "no container config when an overlay cannot be set up")
					return
				}
				require.NoError(t, err)
				require.NotEmpty(t, cfg.Mounts)
				assert.Equal(t, "/app", cfg.Mounts[0].Target)

				overlays := cfg.Mounts[1:]
				t.Cleanup(func() {
					// Overlay artifacts live in a per-processor directory under
					// the real state directory; remove it.
					for _, m := range overlays {
						_ = os.RemoveAll(filepath.Dir(m.Source))
					}
				})
				if _, statErr := os.Stat(filepath.Join(dir, ".thvignore")); statErr == nil {
					require.Len(t, overlays, 1)
					assert.Equal(t, "/app/.env", overlays[0].Target)
				} else {
					assert.Empty(t, overlays)
				}
			})
		}
	}
}

// TestGetPermissionConfigFromProfile_FileMount checks that a mount whose
// source is a single file, which cannot hold an ignore file, still deploys.
func TestGetPermissionConfigFromProfile_FileMount(t *testing.T) {
	t.Parallel()

	for _, readOnly := range []bool{true, false} {
		t.Run(map[bool]string{true: "read-only", false: "read-write"}[readOnly], func(t *testing.T) {
			t.Parallel()
			file := filepath.Join(t.TempDir(), "config.json")
			require.NoError(t, os.WriteFile(file, []byte("{}"), 0o600))

			mount := []permissions.MountDeclaration{permissions.MountDeclaration(file + ":/config.json")}
			profile := &permissions.Profile{}
			if readOnly {
				profile.Read = mount
			} else {
				profile.Write = mount
			}

			c := &Client{}
			cfg, err := c.getPermissionConfigFromProfile(profile, "stdio", &ignore.Config{})
			require.NoError(t, err)
			require.Len(t, cfg.Mounts, 1)
			assert.Equal(t, "/config.json", cfg.Mounts[0].Target)
		})
	}
}

// TestGetPermissionConfigFromProfile_RollsBackEarlierMounts checks that when a
// later mount fails, the overlay artifacts already created for an earlier mount
// are removed, so a failed run leaves nothing behind.
//
//nolint:paralleltest // t.Setenv and xdg.Reload mutate process-wide state
func TestGetPermissionConfigFromProfile_RollsBackEarlierMounts(t *testing.T) {
	t.Cleanup(xdg.Reload)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	xdg.Reload()
	overlayRoot := filepath.Join(xdg.StateHome, "toolhive", "overlays")

	// artifacts lists what the processors left below the overlay root.
	artifacts := func(t *testing.T) []os.DirEntry {
		t.Helper()
		entries, err := os.ReadDir(overlayRoot)
		if os.IsNotExist(err) {
			return nil
		}
		require.NoError(t, err)
		return entries
	}

	// First mount: an ignored file, so it creates an overlay artifact.
	first := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(first, ".env"), []byte("TOKEN=x"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(first, ".thvignore"), []byte(".env\n"), 0o600))
	// Second mount: a malformed pattern, so it fails.
	second := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(second, ".thvignore"), []byte("[\n"), 0o600))

	firstMount := permissions.MountDeclaration(first + ":/first")
	secondMount := permissions.MountDeclaration(second + ":/second")

	c := &Client{}

	// Control: the first mount alone does leave an artifact behind.
	cfg, err := c.getPermissionConfigFromProfile(
		&permissions.Profile{Read: []permissions.MountDeclaration{firstMount}}, "stdio", &ignore.Config{})
	require.NoError(t, err)
	require.Len(t, cfg.Mounts, 2)
	require.Len(t, artifacts(t), 1, "a successful run keeps its overlay artifacts")
	require.NoError(t, os.RemoveAll(overlayRoot))

	for name, profile := range map[string]*permissions.Profile{
		"both read-only": {Read: []permissions.MountDeclaration{firstMount, secondMount}},
		"failure in a read-write mount": {
			Read:  []permissions.MountDeclaration{firstMount},
			Write: []permissions.MountDeclaration{secondMount},
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, gotErr := c.getPermissionConfigFromProfile(profile, "stdio", &ignore.Config{})
			require.ErrorContains(t, gotErr, `invalid ignore pattern "["`)
			assert.Nil(t, got)
			assert.Empty(t, artifacts(t), "the first mount's overlay artifacts must be removed")
		})
	}
}
