// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package helpers provides test utilities for auth server integration tests.
package helpers

import (
	"context"
	"fmt"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver"
	authserverrunner "github.com/stacklok/toolhive/pkg/authserver/runner"
)

// AuthServerOption is a functional option for configuring a test auth server.
type AuthServerOption func(*authServerConfig)

// authServerConfig holds configuration for creating a test auth server.
type authServerConfig struct {
	issuer               string
	upstreams            []authserver.UpstreamRunConfig
	allowedAudiences     []string
	signingKeyConfig     *authserver.SigningKeyRunConfig
	hmacSecretFiles      []string
	tokenLifespans       *authserver.TokenLifespanRunConfig
	scopesSupported      []string
	baselineClientScopes []string
	cimd                 *authserver.CIMDRunConfig
}

// WithSigningKey sets the signing key configuration.
func WithSigningKey(cfg *authserver.SigningKeyRunConfig) AuthServerOption {
	return func(c *authServerConfig) {
		c.signingKeyConfig = cfg
	}
}

// WithScopesSupported sets the supported scopes.
func WithScopesSupported(scopes []string) AuthServerOption {
	return func(c *authServerConfig) {
		c.scopesSupported = scopes
	}
}

// WithBaselineClientScopes sets the baseline client scopes that are unioned
// into every DCR registration response regardless of what the client requested.
func WithBaselineClientScopes(scopes []string) AuthServerOption {
	return func(c *authServerConfig) {
		c.baselineClientScopes = scopes
	}
}

// WithCIMD enables Client ID Metadata Document (CIMD) support on the test
// auth server. When cfg is non-nil and cfg.Enabled is true, the auth server
// accepts HTTPS URLs as client_id values and resolves them on the fly without
// requiring prior DCR registration. Because the test server's issuer is a
// plain-http loopback URL, http://localhost and http://127.0.0.1 client_ids
// (served by httptest) are fetched too.
func WithCIMD(cfg *authserver.CIMDRunConfig) AuthServerOption {
	return func(c *authServerConfig) {
		c.cimd = cfg
	}
}

// WithUpstreams overrides the default single test upstream with an explicit,
// ordered list of upstream providers. Used to exercise multi-upstream
// authorization chains.
func WithUpstreams(upstreams []authserver.UpstreamRunConfig) AuthServerOption {
	return func(c *authServerConfig) {
		c.upstreams = upstreams
	}
}

// NewOAuth2Upstream builds an OAuth2 upstream run config pointing at the given
// mock upstream base URL. It has no userinfo endpoint, so the auth server resolves
// a synthetic identity for it — sufficient for exercising chain traversal. Its
// redirect URI is left empty; NewTestAuthServerConfig fills in the default.
func NewOAuth2Upstream(name, upstreamURL string) authserver.UpstreamRunConfig {
	return authserver.UpstreamRunConfig{
		Name: name,
		Type: authserver.UpstreamProviderTypeOAuth2,
		OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
			AuthorizationEndpoint: upstreamURL + "/authorize",
			TokenEndpoint:         upstreamURL + "/token",
			ClientID:              "test-client-id",
		},
	}
}

// GetFreePort returns an available TCP port on localhost.
func GetFreePort(tb testing.TB) int {
	tb.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(tb, err, "failed to get free port")
	defer func() {
		_ = listener.Close()
	}()

	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		tb.Fatalf("failed to get TCP address from listener")
	}
	return addr.Port
}

// NewTestAuthServerConfig creates a minimal valid RunConfig for testing.
// Uses development mode defaults (ephemeral signing keys, ephemeral HMAC secrets).
func NewTestAuthServerConfig(tb testing.TB, upstreamURL string, opts ...AuthServerOption) *authserver.RunConfig {
	tb.Helper()

	port := GetFreePort(tb)
	issuer := fmt.Sprintf("http://127.0.0.1:%d", port)

	cfg := &authServerConfig{
		issuer:           issuer,
		allowedAudiences: []string{"https://mcp.test.local"},
	}

	for _, opt := range opts {
		opt(cfg)
	}

	// Build default upstream if not provided
	if len(cfg.upstreams) == 0 {
		cfg.upstreams = []authserver.UpstreamRunConfig{
			{
				Name: "test-upstream",
				Type: authserver.UpstreamProviderTypeOAuth2,
				OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
					AuthorizationEndpoint: upstreamURL + "/authorize",
					TokenEndpoint:         upstreamURL + "/token",
					ClientID:              "test-client-id",
					RedirectURI:           cfg.issuer + "/oauth/callback",
				},
			},
		}
	}

	// A pre-provisioned upstream that leaves its redirect URI empty gets the
	// default the operator gives it on the resource URL: the auth server's own
	// /oauth/callback.
	for i := range cfg.upstreams {
		if oa := cfg.upstreams[i].OAuth2Config; oa != nil && oa.RedirectURI == "" {
			withDefault := *oa
			withDefault.RedirectURI = cfg.issuer + "/oauth/callback"
			cfg.upstreams[i].OAuth2Config = &withDefault
		}
	}

	return &authserver.RunConfig{
		SchemaVersion:        authserver.CurrentSchemaVersion,
		Issuer:               cfg.issuer,
		SigningKeyConfig:     cfg.signingKeyConfig,
		HMACSecretFiles:      cfg.hmacSecretFiles,
		TokenLifespans:       cfg.tokenLifespans,
		Upstreams:            cfg.upstreams,
		ScopesSupported:      cfg.scopesSupported,
		BaselineClientScopes: cfg.baselineClientScopes,
		AllowedAudiences:     cfg.allowedAudiences,
		CIMD:                 cfg.cimd,
	}
}

// NewEmbeddedAuthServer creates an embedded auth server for testing.
// Returns the server and handles cleanup on test completion.
func NewEmbeddedAuthServer(
	ctx context.Context,
	tb testing.TB,
	cfg *authserver.RunConfig,
) *authserverrunner.EmbeddedAuthServer {
	tb.Helper()

	server, err := authserverrunner.NewEmbeddedAuthServer(ctx, cfg)
	require.NoError(tb, err, "failed to create embedded auth server")

	tb.Cleanup(func() {
		_ = server.Close()
	})

	tb.Logf("Embedded auth server created with issuer: %s", cfg.Issuer)
	return server
}
