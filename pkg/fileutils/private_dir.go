// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package fileutils

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
)

// MkdirPrivateTemp creates a new directory in root, naming it from pattern as
// os.MkdirTemp does, and returns its path with every symlink resolved. It
// creates root (mode 0700) and root's parent (mode 0750) when they are
// missing, and fails unless root, its parent and the new directory are
// directories that only the current user can modify.
//
// Use it for files that a container bind-mounts from the host. The container
// runtime resolves a bind mount source again each time the container starts,
// including restarts it does on its own, so whatever can change an entry on
// that path changes what the container gets. The shared temp directory is
// therefore not a suitable root: pass one below the user's state directory.
//
// On Windows, where Go reports no owner and synthesizes the permission bits,
// only the directory checks apply.
func MkdirPrivateTemp(root, pattern string) (string, error) {
	resolvedRoot, err := ensurePrivateRoot(root)
	if err != nil {
		return "", err
	}

	// MkdirTemp creates the directory with mode 0700 and fails rather than
	// reuse an existing entry, so the name cannot be claimed in advance.
	dir, err := os.MkdirTemp(resolvedRoot, pattern)
	if err != nil {
		return "", fmt.Errorf("failed to create directory: %w", err)
	}
	if err := checkPrivateDir(dir); err != nil {
		if rmErr := os.Remove(dir); rmErr != nil {
			slog.Debug("Failed to remove directory", "path", dir, "error", rmErr)
		}
		return "", err
	}
	return dir, nil
}

// ensurePrivateRoot creates root and its parent if needed and returns root
// with every symlink resolved. It fails unless both root and its parent are
// directories that only the current user can modify.
func ensurePrivateRoot(root string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(root), 0750); err != nil {
		return "", fmt.Errorf("failed to create directory: %w", err)
	}
	if err := os.Mkdir(root, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", fmt.Errorf("failed to create directory: %w", err)
	}

	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("failed to resolve directory: %w", err)
	}
	for _, dir := range []string{filepath.Dir(resolved), resolved} {
		if err := checkPrivateDir(dir); err != nil {
			return "", err
		}
	}
	return resolved, nil
}

// checkPrivateDir fails unless dir is a directory, not a symlink, that only
// the current user can modify.
func checkPrivateDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("failed to inspect directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return checkOwnedByCurrentUser(dir, info)
}
