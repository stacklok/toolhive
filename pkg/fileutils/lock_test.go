// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package fileutils

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithFileLock_RunsFunction(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state.json")

	// The second call reuses the lock file the first one created.
	for i := 0; i < 2; i++ {
		called := false
		require.NoError(t, WithFileLock(path, func() error {
			called = true
			return nil
		}))
		assert.True(t, called)
	}
}

// TestWithFileLock_RefusesSymlinkedLockFile covers a lock path that is a
// symlink, for example one committed to a project directory ToolHive writes
// into. Opening it with O_CREATE would create or open the symlink's target.
func TestWithFileLock_RefusesSymlinkedLockFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	outside := filepath.Join(dir, "outside", "created-by-lock")
	require.NoError(t, os.MkdirAll(filepath.Dir(outside), 0o750))
	path := filepath.Join(dir, "state.json")
	if err := os.Symlink(outside, path+".lock"); err != nil {
		t.Skipf("symlinks not supported: %v", err)
	}

	called := false
	err := WithFileLock(path, func() error {
		called = true
		return nil
	})
	require.ErrorContains(t, err, "not a regular file")
	assert.False(t, called, "fn must not run without the lock")

	_, statErr := os.Lstat(outside)
	assert.True(t, errors.Is(statErr, os.ErrNotExist), "the symlink target must not be created")
}

func TestWithFileLock_RefusesDirectoryLockPath(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state.json")
	require.NoError(t, os.Mkdir(path+".lock", 0o750))

	err := WithFileLock(path, func() error { return nil })
	require.ErrorContains(t, err, "not a regular file")
}
