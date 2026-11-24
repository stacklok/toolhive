// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package netproxy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// NewIngressToken returns a random per-deployment ingress token: 256 bits from
// crypto/rand, hex-encoded so it needs no escaping in proxy configurations.
func NewIngressToken() string {
	b := make([]byte, 32)
	// crypto/rand.Read never returns an error: it crashes the program if the
	// operating system cannot supply randomness.
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ValidateIngressToken fails unless token has NewIngressToken's form, 64 hex
// characters. The ingress rules match the header against it exactly, so an
// empty token would admit a request that sends an empty header.
func ValidateIngressToken(token string) error {
	if _, err := hex.DecodeString(token); err != nil || len(token) != 64 {
		return errors.New("invalid ingress token: want 64 hex characters")
	}
	return nil
}

// WriteIngressConfig writes content, a proxy configuration that holds the
// deployment's ingress token, to a file called name in a new private
// directory under the OS temp directory, and returns the file's path.
//
// The directory is 0700, so other local users cannot read the token. The file
// is 0644 so that the proxy user in the container can read it: a bind-mounted
// file is opened through the mount, not through its host parent directory. A
// new path on every deployment makes container creation recreate the proxy
// rather than reuse one that still holds the previous token.
func WriteIngressConfig(name, content string) (_ string, retErr error) {
	dir, err := os.MkdirTemp("", "toolhive-ingress-")
	if err != nil {
		return "", fmt.Errorf("failed to create ingress config directory: %w", err)
	}
	defer func() {
		if retErr != nil {
			_ = os.RemoveAll(dir)
		}
	}()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return "", fmt.Errorf("failed to write ingress config: %w", err)
	}
	// Chmod, because WriteFile's mode is subject to the umask.
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // G302: the parent directory is 0700
		return "", fmt.Errorf("failed to set ingress config permissions: %w", err)
	}
	return path, nil
}

// RemoveIngressConfig removes a file written by WriteIngressConfig, and its
// directory, after the proxy that would have used it failed to start.
func RemoveIngressConfig(path string) {
	_ = os.RemoveAll(filepath.Dir(path))
}
