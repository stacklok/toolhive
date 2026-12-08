// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateProxyMaxRequestBodySize(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		maxBytes  int64
		wantError bool
	}{
		{name: "zero uses default", maxBytes: 0},
		{name: "positive value", maxBytes: 16 << 20},
		{name: "negative value", maxBytes: -1, wantError: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := validateProxyMaxRequestBodySize(tt.maxBytes)
			if tt.wantError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "max-request-body-size must be non-negative")
				return
			}
			require.NoError(t, err)
		})
	}
}

// TestBuildRemoteAuthFlowConfig_PrivateTarget pins that an internal target
// keeps the private-IP exception unless detection reached a public address.
func TestBuildRemoteAuthFlowConfig_PrivateTarget(t *testing.T) {
	t.Parallel()

	for _, reachedPublic := range []bool{false, true} {
		t.Run(fmt.Sprintf("reachedPublicAddress=%t", reachedPublic), func(t *testing.T) {
			t.Parallel()
			flags := RemoteAuthFlags{RemoteAuthClientID: "client"}
			cfg := buildRemoteAuthFlowConfig(context.Background(), &flags, "", "http://10.0.0.5/mcp", "", reachedPublic)
			assert.Equal(t, !reachedPublic, cfg.AllowPrivateIPs)
		})
	}
}

// TestBuildRemoteAuthFlowConfig_Trust covers the trust flags this function
// derives. The target URIs are IP literals so no DNS lookup is involved.
func TestBuildRemoteAuthFlowConfig_Trust(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                     string
		flags                    RemoteAuthFlags
		operatorIssuer           string
		targetURI                string
		wantIssuerTrusted        bool
		wantTokenEndpointTrusted bool
	}{
		{
			name:                     "operator-configured loopback issuer, public target",
			flags:                    RemoteAuthFlags{RemoteAuthIssuer: "http://localhost:5556/dex"},
			operatorIssuer:           "http://localhost:5556/dex",
			targetURI:                "https://93.184.216.34/mcp",
			wantIssuerTrusted:        true,
			wantTokenEndpointTrusted: true,
		},
		{
			name:                     "operator-configured token endpoint without an issuer",
			flags:                    RemoteAuthFlags{RemoteAuthTokenURL: "https://idp.example.com/token"},
			targetURI:                "https://93.184.216.34/mcp",
			wantTokenEndpointTrusted: true,
		},
		{
			name:      "endpoint named only by the remote server",
			flags:     RemoteAuthFlags{RemoteAuthClientID: "client"},
			targetURI: "https://93.184.216.34/mcp",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			flags := tt.flags
			cfg := buildRemoteAuthFlowConfig(context.Background(), &flags, "", tt.targetURI, tt.operatorIssuer, false)

			assert.Equal(t, tt.wantIssuerTrusted, cfg.IssuerTrusted)
			assert.Equal(t, tt.wantTokenEndpointTrusted, cfg.TokenEndpointTrusted)
			// Every case here uses a public target, so the discovery guard stays
			// on regardless of the trust flags above.
			assert.False(t, cfg.AllowPrivateIPs)
		})
	}
}

func TestCheckAutoDetectClientSecret(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		clientSecret string
		tokenURL     string
		wantErr      bool
	}{
		{name: "no secret"},
		{name: "secret with pinned token URL", clientSecret: "s", tokenURL: "https://idp.example.com/token"},
		{name: "secret without pinned token URL", clientSecret: "s", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := checkAutoDetectClientSecret(tt.clientSecret, tt.tokenURL)
			if tt.wantErr {
				require.Error(t, err)
				// The advice must work when the challenge carries only
				// resource_metadata, which the auto-detect path cannot follow.
				assert.Contains(t, err.Error(), "--remote-auth with --remote-auth-issuer")
				return
			}
			require.NoError(t, err)
		})
	}
}
