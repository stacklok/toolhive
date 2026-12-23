// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestEffectiveProxyHost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		host     string
		fallback string
		want     string
	}{
		{name: "empty uses fallback IPv4", host: "", fallback: LocalhostIPv4, want: "127.0.0.1"},
		{name: "empty uses fallback localhost", host: "", fallback: "localhost", want: "localhost"},
		{name: "wildcard IPv4 uses fallback", host: "0.0.0.0", fallback: LocalhostIPv4, want: "127.0.0.1"},
		{name: "wildcard IPv6 uses fallback", host: "::", fallback: "localhost", want: "localhost"},
		{name: "loopback IPv4 normalizes to localhost when fallback is localhost", host: "127.0.0.1", fallback: "localhost", want: "localhost"},
		{name: "loopback IPv4 preserved when fallback is IPv4", host: "127.0.0.1", fallback: LocalhostIPv4, want: "127.0.0.1"},
		{name: "loopback IPv6 bracketed when fallback is IPv4", host: "::1", fallback: LocalhostIPv4, want: "[::1]"},
		{name: "loopback IPv6 normalizes to localhost when fallback is localhost", host: "::1", fallback: "localhost", want: "localhost"},
		{name: "vmnet gateway IPv4 preserved", host: "192.168.64.1", fallback: LocalhostIPv4, want: "192.168.64.1"},
		{name: "vmnet gateway IPv4 preserved with localhost fallback", host: "192.168.64.1", fallback: "localhost", want: "192.168.64.1"},
		{name: "explicit IPv6 bracketed", host: "fd00::1", fallback: LocalhostIPv4, want: "[fd00::1]"},
		{name: "already bracketed IPv6 preserved", host: "[fd00::1]", fallback: LocalhostIPv4, want: "[fd00::1]"},
		{name: "custom hostname preserved", host: "mcp.internal", fallback: "localhost", want: "mcp.internal"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, EffectiveProxyHost(tc.host, tc.fallback))
		})
	}
}
