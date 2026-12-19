// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package gitresolver

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/stacklok/toolhive/pkg/fileutils"
	"github.com/stacklok/toolhive/pkg/skills"
)

// WriteFiles writes resolved skill files to the target directory.
// If force is true, any existing directory is removed before writing.
//
// Security: targetDir is produced by PathResolver.GetSkillPath (a trusted
// internal source that builds paths from known base directories). File paths
// within the archive are validated via containment check against targetDir.
func WriteFiles(files []FileEntry, targetDir string, force bool) error {
	// Sanitize targetDir early so all downstream os calls use the clean path.
	targetDir = filepath.Clean(targetDir)

	// Validate that no existing path component is a symlink before creating
	// the parent, taking the lock or removing anything, so a symlink at a
	// parent directory cannot redirect any of those operations. Reuses the
	// same check as the OCI installer (pkg/skills/installer.go).
	if err := skills.ValidatePathNoSymlinks(targetDir); err != nil {
		return fmt.Errorf("target path validation: %w", err)
	}

	// Ensure the parent directory exists before acquiring the lock.
	// WithFileLock opens targetDir+".lock", which requires the parent to exist.
	if err := os.MkdirAll(filepath.Dir(targetDir), skills.DirPermissions); err != nil {
		return fmt.Errorf("creating parent directory: %w", err)
	}

	return fileutils.WithFileLock(targetDir, func() error {
		// Re-validate under the lock, in case a component changed while
		// waiting for it.
		if err := skills.ValidatePathNoSymlinks(targetDir); err != nil {
			return fmt.Errorf("target path validation: %w", err)
		}

		// Handle existing directory. skills.Remove refuses a symlink at
		// targetDir itself and dangerous paths.
		if _, statErr := os.Lstat(targetDir); statErr == nil { // lgtm[go/path-injection] #nosec G304
			if !force {
				return fmt.Errorf("target directory %q already exists; use force to overwrite", targetDir)
			}
			if err := skills.Remove(targetDir); err != nil {
				return fmt.Errorf("removing existing directory: %w", err)
			}
		}

		if err := os.MkdirAll(targetDir, skills.DirPermissions); err != nil { // lgtm[go/path-injection] #nosec G304
			return fmt.Errorf("creating target directory: %w", err)
		}

		for _, f := range files {
			mode := (f.Mode & 0o777) & skills.FilePermissionMask
			if err := fileutils.WriteContainedFile(targetDir, f.Path, f.Content, skills.DirPermissions, mode); err != nil {
				return err
			}
		}

		return nil
	})
}
