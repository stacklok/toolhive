// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package apple_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/adrg/xdg"

	"github.com/stacklok/toolhive/pkg/container/internal/netproxy"
)

// TestMain keeps proxy config directories and deploy locks written by Apple
// runtime unit tests out of the user's XDG state directory.
func TestMain(m *testing.M) {
	base, err := os.MkdirTemp("", "toolhive-apple-test-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create test directory: %v\n", err)
		os.Exit(1)
	}
	xdg.StateHome = filepath.Join(base, "state")
	netproxy.ProxyFileRoot = filepath.Join(base, "toolhive", "proxy-configs")
	code := m.Run()
	_ = os.RemoveAll(base)
	os.Exit(code)
}
