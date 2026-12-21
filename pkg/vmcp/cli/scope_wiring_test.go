// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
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
	cfg, err := loadAndValidateConfig(ServeConfig{ConfigPath: writeScopeConfig(t)})
	require.NoError(t, err)
	policy, challenge := scopeServerConfig(cfg)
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
		_, challenge = scopeServerConfig(cfg)
		require.Equal(t, mode, challenge.ResponseMode)
	}

	for _, legacy := range []*config.Config{nil, {}, {IncomingAuth: &config.IncomingAuthConfig{Type: config.IncomingAuthTypeAnonymous}}} {
		policy, challenge := scopeServerConfig(legacy)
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
			require.ErrorContains(t, err, "incomingAuth.scopeAuthorization does not support optimizer")
		})
	}
}

func TestScopeLoaderRejectsInvalidRuntimeConfig(t *testing.T) {
	t.Parallel()
	path := writeScopeConfig(t)
	require.NoError(t, os.WriteFile(path, []byte(strings.Replace(scopeWiringYAML,
		"resource: https://gateway.example/mcp", "resource: ''", 1)), 0600))
	cfg, err := loadAndValidateConfig(ServeConfig{ConfigPath: path})
	require.ErrorContains(t, err, "incomingAuth.oidc.resource")
	require.Nil(t, cfg)
}

func TestLoadEffectiveConfigOptimizerFlags(t *testing.T) {
	t.Parallel()
	for _, quick := range []bool{false, true} {
		for _, flags := range []ServeConfig{{}, {EnableOptimizer: true}, {EnableEmbedding: true}} {
			t.Run(fmt.Sprintf("quick=%v optimizer=%v embedding=%v", quick, flags.EnableOptimizer, flags.EnableEmbedding), func(t *testing.T) {
				t.Parallel()
				cfg := flags
				if quick {
					cfg.GroupRef = "backends"
				} else {
					path := writeScopeConfig(t)
					withoutPolicy := strings.Replace(scopeWiringYAML, scopeWiringYAML[strings.Index(scopeWiringYAML, "  scopeAuthorization:"):strings.Index(scopeWiringYAML, "outgoingAuth:")], "", 1)
					require.NoError(t, os.WriteFile(path, []byte(withoutPolicy), 0600))
					cfg.ConfigPath = path
				}
				loaded, err := loadAndValidateConfig(cfg)
				require.NoError(t, err)
				if flags.EnableOptimizer || flags.EnableEmbedding {
					require.NotNil(t, loaded.Optimizer)
					require.Empty(t, loaded.Optimizer.EmbeddingService, "loading must not start TEI")
				} else {
					require.Nil(t, loaded.Optimizer)
				}
			})
		}
	}
}

func TestLoadEffectiveConfigPreservesConfiguredOptimizer(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`name: gateway
groupRef: backends
incomingAuth:
  type: anonymous
outgoingAuth:
  source: inline
aggregation:
  conflictResolution: prefix
  conflictResolutionConfig:
    prefixFormat: "{workload}_"
optimizer:
  maxToolsToReturn: 5
`), 0600))
	cfg, err := loadAndValidateConfig(ServeConfig{ConfigPath: path, EnableOptimizer: true, EnableEmbedding: true})
	require.NoError(t, err)
	require.Equal(t, 5, cfg.Optimizer.MaxToolsToReturn)
	require.Empty(t, cfg.Optimizer.EmbeddingService)
	cfg.Optimizer.MaxToolsToReturn = 100
	cfg.Aggregation.ConflictResolutionConfig.PrefixFormat = "changed"
	reloaded, err := loadAndValidateConfig(ServeConfig{ConfigPath: path})
	require.NoError(t, err)
	require.Equal(t, 5, reloaded.Optimizer.MaxToolsToReturn)
	require.Equal(t, "{workload}_", reloaded.Aggregation.ConflictResolutionConfig.PrefixFormat)
}

//nolint:paralleltest // slog.SetDefault mutates process-global state
func TestScopeConfigLoadingLogsOnlyDebug(t *testing.T) {
	validPath := writeScopeConfig(t)
	invalidPath := filepath.Join(t.TempDir(), "invalid.yaml")
	require.NoError(t, os.WriteFile(invalidPath, []byte(strings.Replace(scopeWiringYAML,
		"responseMode: auto", "responseMode: unknown", 1)), 0600))
	for _, tc := range []struct {
		name    string
		flags   ServeConfig
		wantErr string
	}{
		{name: "quick mode", flags: ServeConfig{GroupRef: "backends"}},
		{name: "file mode", flags: ServeConfig{ConfigPath: validPath}},
		{name: "missing flags", wantErr: "either --config or --group"},
		{name: "missing file", flags: ServeConfig{ConfigPath: filepath.Join(t.TempDir(), "missing.yaml")}, wantErr: "configuration loading failed"},
		{name: "invalid configuration", flags: ServeConfig{ConfigPath: invalidPath}, wantErr: "response mode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() { slog.SetDefault(previous) })
			cfg, err := loadAndValidateConfig(tc.flags)
			if tc.wantErr == "" {
				require.NoError(t, err)
				require.NotNil(t, cfg)
			} else {
				require.ErrorContains(t, err, tc.wantErr)
				require.Nil(t, cfg)
			}
			require.NotContains(t, logs.String(), `"level":"INFO"`, "configuration loading must be silent at INFO")
			require.NotContains(t, logs.String(), `"level":"ERROR"`, "the command caller owns logging returned errors")
		})
	}
}
