// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/config"
)

const scopeWiringYAML = `name: scope-gateway
groupRef: backends
incomingAuth:
  type: oidc
  oidc:
    issuer: https://issuer.example
    audience: gateway-audience
    resource: https://gateway.example/mcp
  scopeAuthorization:
    claimName: scp
    tools:
      backend_read: [read]
    scopeImplications:
      admin: [read]
    responseMode: auto
    toolResultClients:
      - name: verified-client
        version: "1.2.3"
outgoingAuth:
  source: inline
aggregation:
  conflictResolution: prefix
  conflictResolutionConfig:
    prefixFormat: "{workload}_"
`

func writeScopeConfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(scopeWiringYAML), 0600))
	return path
}

func TestScopeServerConfig(t *testing.T) {
	t.Parallel()
	cfg, err := loadAndValidateConfig(writeScopeConfig(t))
	require.NoError(t, err)
	policy, challenge, err := scopeServerConfig(cfg, ServeConfig{})
	require.NoError(t, err)
	require.Equal(t, &cfg.IncomingAuth.ScopeAuthorization.ScopeAuthorizationConfig, policy)
	require.Equal(t, cfg.IncomingAuth.OIDC.Resource, challenge.ResourceURL)
	require.NotEqual(t, cfg.IncomingAuth.OIDC.Audience, challenge.ResourceURL)
	require.Equal(t, "auto", challenge.ResponseMode)
	require.Equal(t, cfg.IncomingAuth.ScopeAuthorization.ToolResultClients, challenge.ToolResultClients)

	policy.Tools["backend_read"][0] = "write"
	policy.ScopeImplications["admin"][0] = "write"
	challenge.ToolResultClients[0].Version = "changed"
	require.Equal(t, vmcp.OAuthScopeSet{"read"}, cfg.IncomingAuth.ScopeAuthorization.Tools["backend_read"])
	require.Equal(t, vmcp.OAuthScopeSet{"read"}, cfg.IncomingAuth.ScopeAuthorization.ScopeImplications["admin"])
	require.Equal(t, "1.2.3", cfg.IncomingAuth.ScopeAuthorization.ToolResultClients[0].Version)

	for _, mode := range []string{"", "http", "tool-result"} {
		cfg.IncomingAuth.ScopeAuthorization.ResponseMode = mode
		_, challenge, err = scopeServerConfig(cfg, ServeConfig{})
		require.NoError(t, err)
		require.Equal(t, mode, challenge.ResponseMode)
	}

	for _, legacy := range []*config.Config{nil, {}, {IncomingAuth: &config.IncomingAuthConfig{Type: config.IncomingAuthTypeAnonymous}}} {
		policy, challenge, err := scopeServerConfig(legacy, ServeConfig{EnableOptimizer: true, EnableEmbedding: true})
		require.NoError(t, err)
		require.Nil(t, policy)
		require.Nil(t, challenge)
	}
}

func TestScopeServeRejectsOptimizerFlagsBeforeStartup(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		flags ServeConfig
	}{
		{name: "optimizer", flags: ServeConfig{EnableOptimizer: true}},
		{name: "embedding implies optimizer", flags: ServeConfig{EnableEmbedding: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := tc.flags
			cfg.ConfigPath = writeScopeConfig(t)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			t.Cleanup(cancel)
			// The issuer and backend group are deliberately unresolved: neither
			// authentication discovery nor backend/container setup may run first.
			err := Serve(ctx, cfg)
			require.ErrorContains(t, err, "incomingAuth.scopeAuthorization does not support --enable-optimizer or --enable-embedding")
		})
	}
}

func TestScopeServerConfigRejectsInvalidRuntimeConfig(t *testing.T) {
	t.Parallel()
	cfg, err := loadAndValidateConfig(writeScopeConfig(t))
	require.NoError(t, err)
	cfg.IncomingAuth.OIDC.Resource = ""
	policy, challenge, err := scopeServerConfig(cfg, ServeConfig{})
	require.ErrorContains(t, err, "incomingAuth.oidc.resource")
	require.Nil(t, policy)
	require.Nil(t, challenge)
}
