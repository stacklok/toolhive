// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package fileutils

import "io/fs"

// checkOwnedByCurrentUser accepts any directory on Windows, where Go reports
// no owner and synthesizes the permission bits. Callers pass a root below
// the user's profile, which other users cannot modify by default.
func checkOwnedByCurrentUser(string, fs.FileInfo) error {
	return nil
}
