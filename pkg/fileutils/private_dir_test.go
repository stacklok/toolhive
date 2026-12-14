// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package fileutils

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMkdirPrivateTemp(t *testing.T) {
	t.Parallel()

	// sharedDir creates a directory below base that other users can write to.
	sharedDir := func(t *testing.T, base string) string {
		t.Helper()
		dir := filepath.Join(base, "shared")
		require.NoError(t, os.Mkdir(dir, 0o700))
		require.NoError(t, os.Chmod(dir, 0o777))
		return dir
	}

	testCases := []struct {
		name     string
		unixOnly bool
		// setup prepares base and returns the root to pass and the resolved
		// root the new directory is expected in, empty when the call must fail.
		setup func(t *testing.T, base string) (root, want string)
	}{
		{
			name: "missing root and parent are created",
			setup: func(_ *testing.T, base string) (string, string) {
				root := filepath.Join(base, "toolhive", "overlays")
				return root, root
			},
		},
		{
			name: "root reached through a symlink comes back resolved",
			setup: func(t *testing.T, base string) (string, string) {
				t.Helper()
				realDir := filepath.Join(base, "real")
				require.NoError(t, os.Mkdir(realDir, 0o700))
				link := filepath.Join(base, "link")
				require.NoError(t, os.Symlink(realDir, link))
				return filepath.Join(link, "overlays"), filepath.Join(realDir, "overlays")
			},
		},
		{
			name: "root is a regular file",
			setup: func(t *testing.T, base string) (string, string) {
				t.Helper()
				root := filepath.Join(base, "overlays")
				require.NoError(t, os.WriteFile(root, nil, 0o600))
				return root, ""
			},
		},
		{
			name: "parent is a regular file",
			setup: func(t *testing.T, base string) (string, string) {
				t.Helper()
				parent := filepath.Join(base, "toolhive")
				require.NoError(t, os.WriteFile(parent, nil, 0o600))
				return filepath.Join(parent, "overlays"), ""
			},
		},
		{
			name:     "root writable by others",
			unixOnly: true,
			setup: func(t *testing.T, base string) (string, string) {
				t.Helper()
				return sharedDir(t, base), ""
			},
		},
		{
			name:     "parent writable by others",
			unixOnly: true,
			setup: func(t *testing.T, base string) (string, string) {
				t.Helper()
				return filepath.Join(sharedDir(t, base), "overlays"), ""
			},
		},
		{
			name:     "root links into a directory writable by others",
			unixOnly: true,
			setup: func(t *testing.T, base string) (string, string) {
				t.Helper()
				target := filepath.Join(sharedDir(t, base), "overlays")
				require.NoError(t, os.Mkdir(target, 0o700))
				root := filepath.Join(base, "overlays")
				require.NoError(t, os.Symlink(target, root))
				return root, ""
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if tc.unixOnly && runtime.GOOS == "windows" {
				t.Skip("permission bits are not enforced on Windows")
			}

			base, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			root, want := tc.setup(t, base)

			dir, err := MkdirPrivateTemp(root, "work-")
			if want == "" {
				require.Error(t, err)
				require.Empty(t, dir)
				return
			}
			require.NoError(t, err)
			require.Equal(t, want, filepath.Dir(dir))

			resolved, err := filepath.EvalSymlinks(dir)
			require.NoError(t, err)
			require.Equal(t, dir, resolved, "the returned path must not contain symlinks")

			if runtime.GOOS != "windows" {
				for _, d := range []string{want, dir} {
					info, err := os.Stat(d)
					require.NoError(t, err)
					require.Zero(t, info.Mode().Perm()&0o077, "%s must be private, mode %v", d, info.Mode().Perm())
				}
			}

			second, err := MkdirPrivateTemp(root, "work-")
			require.NoError(t, err)
			require.NotEqual(t, dir, second, "every call must create a new directory")
		})
	}
}
