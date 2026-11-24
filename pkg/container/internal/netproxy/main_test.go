// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package netproxy

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestMain keeps proxy config files written by tests out of the user's XDG
// state directory.
func TestMain(m *testing.M) {
	base, err := os.MkdirTemp("", "toolhive-netproxy-test-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create test directory: %v\n", err)
		os.Exit(1)
	}
	ProxyFileRoot = filepath.Join(base, "toolhive", "proxy-configs")
	code := m.Run()
	_ = os.RemoveAll(base)
	os.Exit(code)
}
