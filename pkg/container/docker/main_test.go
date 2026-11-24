// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stacklok/toolhive/pkg/container/internal/netproxy"
)

// TestMain keeps the proxy config files the tests write out of the user's
// state directory.
func TestMain(m *testing.M) {
	base, err := os.MkdirTemp("", "toolhive-docker-test-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create test directory: %v\n", err)
		os.Exit(1)
	}
	netproxy.ProxyFileRoot = filepath.Join(base, "toolhive", "proxy-configs")
	code := m.Run()
	_ = os.RemoveAll(base)
	os.Exit(code)
}
