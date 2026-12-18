// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package toolstore

import "testing"

func runInReadOnlyFilesystem(t *testing.T) {
	t.Helper()
	t.Skip("read-only filesystem namespaces are only set up on Linux")
}
