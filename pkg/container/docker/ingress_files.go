// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/adrg/xdg"

	"github.com/stacklok/toolhive/pkg/fileutils"
)

// newIngressToken returns a random per-deployment ingress token: 256 bits from
// crypto/rand, hex-encoded so it needs no escaping in proxy configurations.
func newIngressToken() string {
	b := make([]byte, 32)
	// crypto/rand.Read never returns an error: it crashes the program if the
	// operating system cannot supply randomness.
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// validateIngressToken fails unless token has newIngressToken's form, 64 hex
// characters. The ingress rules match the header against it exactly, so an
// empty token would admit a request that sends an empty header.
func validateIngressToken(token string) error {
	if _, err := hex.DecodeString(token); err != nil || len(token) != 64 {
		return errors.New("invalid ingress token: want 64 hex characters")
	}
	return nil
}

// proxyFileRoot is the directory below which writeProxyFile creates a new
// directory for every file it writes.
var proxyFileRoot = filepath.Join(xdg.StateHome, "toolhive", "proxy-configs")

// writeProxyFile writes content, a file that a proxy container bind-mounts,
// to a file called name in a new private directory below the user's state
// directory, and returns the file's path.
//
// The directory is 0700 and lives outside the shared temp directory, so that
// neither other local users nor a workload that mounts the temp directory can
// read or replace the file; ingress configurations hold the deployment's
// ingress token, and the container runtime reads the file again whenever it
// restarts the proxy (see fileutils.MkdirPrivateTemp). The file is 0644 so
// that the proxy user in the container can read it: a bind-mounted file is
// opened through the mount, not through its host parent directory. A new path
// on every deployment makes createContainer recreate the proxy rather than
// reuse one that still holds the previous token.
func writeProxyFile(name, content string) (_ string, retErr error) {
	dir, err := fileutils.MkdirPrivateTemp(proxyFileRoot, "proxy-")
	if err != nil {
		return "", fmt.Errorf("failed to create proxy config directory: %w", err)
	}
	defer func() {
		if retErr != nil {
			_ = os.RemoveAll(dir)
		}
	}()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return "", fmt.Errorf("failed to write proxy config: %w", err)
	}
	// Chmod, because WriteFile's mode is subject to the umask.
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // G302: the parent directory is 0700
		return "", fmt.Errorf("failed to set proxy config permissions: %w", err)
	}
	return path, nil
}

// removeProxyFile removes a file written by writeProxyFile, and its
// directory, after the proxy that would have used it failed to start.
func removeProxyFile(path string) {
	_ = os.RemoveAll(filepath.Dir(path))
}
