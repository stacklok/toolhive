// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package fileutils

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// checkOwnedByCurrentUser fails unless dir is owned by the current user and
// cannot be written by its group or by others.
func checkOwnedByCurrentUser(dir string, info fs.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("failed to read the owner of directory %s", dir)
	}
	if int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("directory %s is not owned by the current user", dir)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("directory %s is writable by other users", dir)
	}
	return nil
}
