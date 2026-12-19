// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skills

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ociskills "github.com/stacklok/toolhive-core/oci/skills"
)

func makeLayerData(t *testing.T, files []ociskills.FileEntry) []byte {
	t.Helper()
	data, err := ociskills.CompressTar(files, ociskills.DefaultTarOptions(), ociskills.DefaultGzipOptions())
	require.NoError(t, err)
	return data
}

func TestExtract(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		files     []ociskills.FileEntry
		force     bool
		preCreate bool // create targetDir before extraction
		wantErr   string
		wantFiles int
	}{
		{
			name: "valid extraction to empty directory",
			files: []ociskills.FileEntry{
				{Path: "SKILL.md", Content: []byte("# Skill"), Mode: 0644},
				{Path: "README.md", Content: []byte("# README"), Mode: 0644},
			},
			wantFiles: 2,
		},
		{
			name: "nested subdirectories",
			files: []ociskills.FileEntry{
				{Path: "SKILL.md", Content: []byte("# Skill"), Mode: 0644},
				{Path: "a/b/c/file.txt", Content: []byte("deep"), Mode: 0644},
			},
			wantFiles: 2,
		},
		{
			name: "refuses overwrite when not forced",
			files: []ociskills.FileEntry{
				{Path: "SKILL.md", Content: []byte("# Skill"), Mode: 0644},
			},
			preCreate: true,
			wantErr:   "already exists",
		},
		{
			name: "overwrites when forced",
			files: []ociskills.FileEntry{
				{Path: "SKILL.md", Content: []byte("# New"), Mode: 0644},
			},
			preCreate: true,
			force:     true,
			wantFiles: 1,
		},
		{
			name: "file permissions sanitized",
			files: []ociskills.FileEntry{
				{Path: "script.sh", Content: []byte("#!/bin/sh"), Mode: 0755},
				{Path: "setuid.bin", Content: []byte("data"), Mode: 04755},
			},
			wantFiles: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			realTmpDir, _ := filepath.EvalSymlinks(t.TempDir())
			targetDir := filepath.Join(realTmpDir, "skill-output")

			if tt.preCreate {
				require.NoError(t, os.MkdirAll(targetDir, 0750))
				require.NoError(t, os.WriteFile(
					filepath.Join(targetDir, "old-file.txt"),
					[]byte("old"),
					0600,
				))
			}

			layerData := makeLayerData(t, tt.files)
			result, err := Extract(layerData, targetDir, tt.force)

			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantFiles, result.Files)
			assert.Equal(t, targetDir, result.SkillDir)

			// Verify files exist
			for _, f := range tt.files {
				destPath := filepath.Join(targetDir, f.Path)
				content, readErr := os.ReadFile(destPath)
				require.NoError(t, readErr, "file %s should exist", f.Path)
				assert.Equal(t, f.Content, content)
			}
		})
	}
}

func TestExtract_PermissionsSanitized(t *testing.T) {
	t.Parallel()

	files := []ociskills.FileEntry{
		{Path: "normal.txt", Content: []byte("normal"), Mode: 0644},
		{Path: "setuid.bin", Content: []byte("data"), Mode: 04755},
		{Path: "setgid.bin", Content: []byte("data"), Mode: 02755},
		{Path: "sticky.bin", Content: []byte("data"), Mode: 01755},
	}

	realTmpDir, _ := filepath.EvalSymlinks(t.TempDir())
	targetDir := filepath.Join(realTmpDir, "perms-test")
	layerData := makeLayerData(t, files)
	result, err := Extract(layerData, targetDir, false)
	require.NoError(t, err)
	assert.Equal(t, 4, result.Files)

	for _, f := range files {
		info, statErr := os.Stat(filepath.Join(targetDir, f.Path))
		require.NoError(t, statErr)
		mode := info.Mode().Perm()
		// No setuid/setgid/sticky bits should remain, and mode should be capped at 0644
		assert.Equal(t, os.FileMode(0644), mode,
			"file %s should have sanitized permissions, got %o", f.Path, mode)
	}
}

func TestExtract_MalformedGzip(t *testing.T) {
	t.Parallel()

	targetDir := filepath.Join(t.TempDir(), "bad-gzip")
	_, err := Extract([]byte("not valid gzip data"), targetDir, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "decompressing layer")
}

func TestExtract_FileCountLimit(t *testing.T) {
	t.Parallel()

	// Create more files than MaxExtractFileCount
	files := make([]ociskills.FileEntry, MaxExtractFileCount+1)
	for i := range files {
		files[i] = ociskills.FileEntry{
			Path:    fmt.Sprintf("f%04d.txt", i),
			Content: []byte("x"),
			Mode:    0644,
		}
	}

	targetDir := filepath.Join(t.TempDir(), "too-many")
	layerData := makeLayerData(t, files)
	_, err := Extract(layerData, targetDir, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeding limit")
}

func TestRemove(t *testing.T) {
	t.Parallel()

	t.Run("non-existent directory is idempotent", func(t *testing.T) {
		t.Parallel()
		err := Remove(filepath.Join(t.TempDir(), "does-not-exist"))
		require.NoError(t, err)
	})

	t.Run("removes existing directory", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "to-remove")
		require.NoError(t, os.MkdirAll(dir, 0750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "file.txt"), []byte("data"), 0600))

		err := Remove(dir)
		require.NoError(t, err)

		_, statErr := os.Stat(dir)
		assert.True(t, os.IsNotExist(statErr))
	})

	t.Run("rejects empty path", func(t *testing.T) {
		t.Parallel()
		err := Remove("")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must not be empty")
	})

	t.Run("refuses to remove root", func(t *testing.T) {
		t.Parallel()
		err := Remove("/")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "dangerous path")
	})

	t.Run("refuses to remove symlink", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		realDir := filepath.Join(tmpDir, "real-dir")
		require.NoError(t, os.MkdirAll(realDir, 0750))

		symlinkPath := filepath.Join(tmpDir, "symlink-skill")
		require.NoError(t, os.Symlink(realDir, symlinkPath))

		err := Remove(symlinkPath)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "refusing to remove symlink")

		// Verify the real directory was not removed
		_, statErr := os.Stat(realDir)
		assert.NoError(t, statErr, "real directory should still exist")
	})
}

func TestNewInstaller(t *testing.T) {
	t.Parallel()
	inst := NewInstaller()
	require.NotNil(t, inst)
}

func TestRemoveEmptyParents(t *testing.T) {
	t.Parallel()

	t.Run("removes a chain of empty directories up to stop boundary", func(t *testing.T) {
		t.Parallel()
		// Create: stopAt/a/b/c (all empty)
		stopAt, _ := filepath.EvalSymlinks(t.TempDir())
		chain := filepath.Join(stopAt, "a", "b", "c")
		require.NoError(t, os.MkdirAll(chain, 0750))

		RemoveEmptyParents(chain, stopAt)

		// a, a/b, a/b/c should all be gone
		_, err := os.Stat(filepath.Join(stopAt, "a"))
		assert.True(t, os.IsNotExist(err), "directory 'a' should have been removed")
	})

	t.Run("stops when a directory is not empty", func(t *testing.T) {
		t.Parallel()
		// Create: stopAt/a/b/c (c is empty; b has an extra file)
		stopAt, _ := filepath.EvalSymlinks(t.TempDir())
		chain := filepath.Join(stopAt, "a", "b", "c")
		require.NoError(t, os.MkdirAll(chain, 0750))
		require.NoError(t, os.WriteFile(filepath.Join(stopAt, "a", "b", "other.txt"), []byte("x"), 0600))

		RemoveEmptyParents(chain, stopAt)

		// c should be gone but b (and a) should remain because b is not empty
		_, errC := os.Stat(chain)
		assert.True(t, os.IsNotExist(errC), "directory 'c' should have been removed")

		_, errB := os.Stat(filepath.Join(stopAt, "a", "b"))
		assert.NoError(t, errB, "directory 'b' should still exist (not empty)")
	})

	t.Run("never removes the stop directory itself", func(t *testing.T) {
		t.Parallel()
		stopAt, _ := filepath.EvalSymlinks(t.TempDir())
		// The stop dir is also the immediate parent of what we pass in.
		child := filepath.Join(stopAt, "skill")
		require.NoError(t, os.MkdirAll(child, 0750))

		RemoveEmptyParents(child, stopAt)

		// child is removed but stopAt must remain
		_, errChild := os.Stat(child)
		assert.True(t, os.IsNotExist(errChild), "child directory should have been removed")

		_, errStop := os.Stat(stopAt)
		assert.NoError(t, errStop, "stop directory must not be removed")
	})

	t.Run("is a no-op when directory does not exist", func(t *testing.T) {
		t.Parallel()
		stopAt, _ := filepath.EvalSymlinks(t.TempDir())
		missing := filepath.Join(stopAt, "does-not-exist")

		// Should not panic or error.
		RemoveEmptyParents(missing, stopAt)

		_, err := os.Stat(stopAt)
		assert.NoError(t, err, "stop directory must not be touched")
	})

	t.Run("stop and dir equal — does nothing", func(t *testing.T) {
		t.Parallel()
		dir, _ := filepath.EvalSymlinks(t.TempDir())
		RemoveEmptyParents(dir, dir)
		_, err := os.Stat(dir)
		assert.NoError(t, err, "directory must not be removed when it equals stopAt")
	})
}

func TestRequiresModeFromLayer(t *testing.T) {
	t.Parallel()

	skillMD := func(extra string) ociskills.FileEntry {
		return ociskills.FileEntry{
			Path:    "SKILL.md",
			Content: []byte("---\nname: my-skill\ndescription: test\n" + extra + "---\n# body\n"),
			Mode:    0o644,
		}
	}
	tests := []struct {
		name  string
		layer []byte
		want  RequiresMode
	}{
		{name: "embedded", layer: makeLayerData(t, []ociskills.FileEntry{skillMD("toolhive.requires-mode: embedded\n")}),
			want: RequiresModeEmbedded},
		{name: "absent key", layer: makeLayerData(t, []ociskills.FileEntry{skillMD("")}), want: RequiresModeSibling},
		// Deciding whether to embed never rejects an artifact; Extract and the
		// paths that parse SKILL.md report a broken one.
		{name: "unknown mode", layer: makeLayerData(t, []ociskills.FileEntry{skillMD("toolhive.requires-mode: nested\n")}),
			want: RequiresModeSibling},
		{name: "SKILL.md that does not parse", layer: makeLayerData(t, []ociskills.FileEntry{skillMD("toolhive.requires: [\n")}),
			want: RequiresModeSibling},
		{name: "no SKILL.md", layer: makeLayerData(t, []ociskills.FileEntry{{Path: "README.md", Content: []byte("x"), Mode: 0o644}}),
			want: RequiresModeSibling},
		{name: "not a layer", layer: []byte("not gzip"), want: RequiresModeSibling},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, RequiresModeFromLayer(tt.layer))
		})
	}
}

// TestExtract_ForceDoesNotRemoveThroughSymlinkedParent covers a project that
// commits a symlink in place of a directory on the install path, here
// .claude/skills pointing outside the project. A forced reinstall must fail
// before removing anything, rather than deleting the existing directory at
// the symlink's target.
func TestExtract_ForceDoesNotRemoveThroughSymlinkedParent(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		extract func([]byte, string, bool) (*ExtractResult, error)
	}{
		{name: "skill", extract: Extract},
		{name: "plugin", extract: ExtractPlugin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)

			outside := filepath.Join(base, "outside")
			victim := filepath.Join(outside, "my-skill", "keep.txt")
			require.NoError(t, os.MkdirAll(filepath.Dir(victim), 0o750))
			require.NoError(t, os.WriteFile(victim, []byte("keep"), 0o600))

			project := filepath.Join(base, "project")
			require.NoError(t, os.MkdirAll(filepath.Join(project, ".claude"), 0o750))
			require.NoError(t, os.Symlink(outside, filepath.Join(project, ".claude", "skills")))

			layer := makeLayerData(t, []ociskills.FileEntry{
				{Path: "SKILL.md", Content: []byte("# Skill"), Mode: 0o644},
			})
			_, err = tc.extract(layer, filepath.Join(project, ".claude", "skills", "my-skill"), true)
			require.ErrorContains(t, err, "symlink")

			content, err := os.ReadFile(victim)
			require.NoError(t, err, "a file outside the project must not be removed")
			assert.Equal(t, "keep", string(content))
		})
	}
}
