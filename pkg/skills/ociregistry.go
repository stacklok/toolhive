// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skills

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"

	nameref "github.com/google/go-containerregistry/pkg/name"

	"github.com/stacklok/toolhive-core/httperr"
	"github.com/stacklok/toolhive/pkg/networking"
)

// ValidateOCIRegistryHost rejects OCI references whose registry host is
// localhost or a private/loopback IP, preventing SSRF via attacker-controlled
// references. Shared by the skill and plugin services, which call it before
// every registry pull (install, content preview, upgrade). Mirrors the git
// install path's validateHost (pkg/skills/gitresolver). In dev mode (TOOLHIVE_DEV=true)
// the check is relaxed so E2E tests can pull from a local registry.
//
// Numeric host names that a system resolver reads as IPv4 addresses
// ("2130706433", "0x7f.1", "127.1") are refused as well.
//
// NOTE: This check only validates literal IPs and known localhost strings.
// Hostnames that DNS-resolve to private IPs (DNS rebinding) are NOT caught.
func ValidateOCIRegistryHost(ref nameref.Reference) error {
	host := ref.Context().RegistryStr()

	// Strip the port if present, and the brackets of an IPv6 literal without
	// a port ("[fd00::1]"), which SplitHostPort does not accept.
	hostname := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostname = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		hostname = host[1 : len(host)-1]
	}

	// Dev-mode bypass mirrors gitresolver.isDevMode() (TOOLHIVE_DEV=true);
	// that helper is unexported, so the same env-var check is replicated here.
	if strings.EqualFold(os.Getenv("TOOLHIVE_DEV"), "true") {
		return nil
	}

	if networking.IsLocalhost(hostname) {
		return httperr.WithCode(
			fmt.Errorf("registry host %q is not allowed: localhost is rejected for SSRF prevention", host),
			http.StatusBadRequest,
		)
	}

	if networking.IsNumericHost(hostname) {
		return httperr.WithCode(
			fmt.Errorf("registry host %q is not allowed: numeric host names are rejected for SSRF prevention", host),
			http.StatusBadRequest,
		)
	}

	if ip := net.ParseIP(hostname); ip != nil && networking.IsPrivateIP(ip) {
		return httperr.WithCode(
			fmt.Errorf("registry host %q is not allowed: private/loopback IPs are rejected for SSRF prevention", host),
			http.StatusBadRequest,
		)
	}

	return nil
}
