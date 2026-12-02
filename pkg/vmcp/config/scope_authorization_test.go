// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/stacklok/toolhive/pkg/vmcp"
)

func scopeTestConfig() *Config {
	return &Config{
		Name: "scope-gateway", Group: "backends",
		IncomingAuth: &IncomingAuthConfig{
			Type: IncomingAuthTypeOIDC,
			OIDC: &OIDCConfig{Issuer: "https://issuer.example", Audience: "gateway-audience", Resource: "https://gateway.example/mcp"},
			ScopeAuthorization: &ScopeAuthorizationConfig{
				ScopeAuthorizationConfig: vmcp.ScopeAuthorizationConfig{
					ClaimName:         "scp",
					Tools:             map[string]vmcp.OAuthScopeSet{"backend_read": {"read"}},
					ScopeImplications: map[string]vmcp.OAuthScopeSet{"admin": {"read"}},
				},
				ResponseMode: "auto", ToolResultClients: []ScopeClientProfile{{Name: "verified-client", Version: "1.2.3"}},
			},
		},
		OutgoingAuth: &OutgoingAuthConfig{Source: "inline"},
		Aggregation: &AggregationConfig{
			ConflictResolution:       vmcp.ConflictStrategyPrefix,
			ConflictResolutionConfig: &ConflictResolutionConfig{PrefixFormat: "{workload}_"},
		},
	}
}

func TestScopeAuthorizationSerialization(t *testing.T) {
	t.Parallel()
	want := scopeTestConfig()
	for _, format := range []string{"yaml", "json"} {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			var got Config
			var fields map[string]any
			if format == "yaml" {
				data, err := yaml.Marshal(want)
				require.NoError(t, err)
				path := filepath.Join(t.TempDir(), "config.yaml")
				require.NoError(t, os.WriteFile(path, data, 0600))
				loaded, err := NewYAMLLoader(path, createMockEnvReader(t, nil)).Load()
				require.NoError(t, err)
				got = *loaded
				require.NoError(t, yaml.Unmarshal(data, &fields))
			} else {
				data, err := json.Marshal(want)
				require.NoError(t, err)
				require.NoError(t, json.Unmarshal(data, &got))
				require.NoError(t, json.Unmarshal(data, &fields))
			}
			require.Equal(t, want.IncomingAuth, got.IncomingAuth)
			require.NoError(t, NewValidator().Validate(&got))
			policy := fields["incomingAuth"].(map[string]any)["scopeAuthorization"].(map[string]any)
			require.Contains(t, policy, "tools")
			require.Contains(t, policy, "scopeImplications")
			require.NotContains(t, policy, "ScopeAuthorizationConfig")
		})
	}

	cloned := want.DeepCopy()
	cloned.IncomingAuth.ScopeAuthorization.Tools["backend_read"][0] = "write"
	cloned.IncomingAuth.ScopeAuthorization.ScopeImplications["admin"][0] = "write"
	cloned.IncomingAuth.ScopeAuthorization.ToolResultClients[0].Version = "changed"
	require.Equal(t, vmcp.OAuthScopeSet{"read"}, want.IncomingAuth.ScopeAuthorization.Tools["backend_read"])
	require.Equal(t, vmcp.OAuthScopeSet{"read"}, want.IncomingAuth.ScopeAuthorization.ScopeImplications["admin"])
	require.Equal(t, "1.2.3", want.IncomingAuth.ScopeAuthorization.ToolResultClients[0].Version)
}

func TestValidateScopeAuthorization(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		change func(*Config)
		want   string
	}{
		{name: "valid auto"},
		{name: "default http", change: func(c *Config) { c.IncomingAuth.ScopeAuthorization.ResponseMode = "" }},
		{name: "explicit http", change: func(c *Config) { c.IncomingAuth.ScopeAuthorization.ResponseMode = "http" }},
		{name: "forced tool result", change: func(c *Config) { c.IncomingAuth.ScopeAuthorization.ResponseMode = "tool-result" }},
		{name: "disabled code mode", change: func(c *Config) { c.CodeMode = &CodeModeConfig{} }},
		{name: "anonymous", change: func(c *Config) { c.IncomingAuth.Type = IncomingAuthTypeAnonymous }, want: "requires OIDC"},
		{name: "local", change: func(c *Config) { c.IncomingAuth.Type = IncomingAuthTypeLocal }, want: "requires OIDC"},
		{name: "missing oidc", change: func(c *Config) { c.IncomingAuth.OIDC = nil }, want: "requires OIDC"},
		{name: "no audience fallback", change: func(c *Config) { c.IncomingAuth.OIDC.Resource = "" }, want: "incomingAuth.oidc.resource"},
		{name: "non URL resource", change: func(c *Config) { c.IncomingAuth.OIDC.Resource = "gateway-audience" }, want: "incomingAuth.oidc.resource"},
		{name: "resource query", change: func(c *Config) { c.IncomingAuth.OIDC.Resource += "?x=1" }, want: "incomingAuth.oidc.resource"},
		{name: "resource fragment", change: func(c *Config) { c.IncomingAuth.OIDC.Resource += "#part" }, want: "incomingAuth.oidc.resource"},
		{name: "resource credentials", change: func(c *Config) { c.IncomingAuth.OIDC.Resource = "https://user@gateway.example/mcp" }, want: "incomingAuth.oidc.resource"},
		{name: "malformed resource", change: func(c *Config) { c.IncomingAuth.OIDC.Resource = "https://gateway.example/%zz" }, want: "incomingAuth.oidc.resource"},
		{name: "optimizer", change: func(c *Config) { c.Optimizer = &OptimizerConfig{} }, want: "does not support"},
		{name: "code mode", change: func(c *Config) { c.CodeMode = &CodeModeConfig{Enabled: true} }, want: "does not support"},
		{name: "composite", change: func(c *Config) { c.CompositeTools = []CompositeToolConfig{{Name: "workflow"}} }, want: "does not support"},
		{name: "composite reference", change: func(c *Config) { c.CompositeToolRefs = []CompositeToolRef{{Name: "workflow"}} }, want: "does not support"},
		{name: "empty policy", change: func(c *Config) { c.IncomingAuth.ScopeAuthorization.Tools = nil }, want: "incomingAuth.scopeAuthorization"},
		{name: "cycle", change: func(c *Config) {
			c.IncomingAuth.ScopeAuthorization.ScopeImplications = map[string]vmcp.OAuthScopeSet{"read": {"admin"}, "admin": {"read"}}
		}, want: "incomingAuth.scopeAuthorization"},
		{name: "invalid response mode", change: func(c *Config) { c.IncomingAuth.ScopeAuthorization.ResponseMode = "guess" }, want: "response mode"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := scopeTestConfig()
			if tt.change != nil {
				tt.change(cfg)
			}
			err := ValidateScopeAuthorization(cfg)
			if tt.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.want)
			// The normal YAML/CLI validator must run this same opt-in validation.
			require.ErrorContains(t, NewValidator().Validate(cfg), tt.want)
		})
	}
	for _, cfg := range []*Config{nil, {}, {IncomingAuth: &IncomingAuthConfig{Type: IncomingAuthTypeAnonymous}}} {
		require.NoError(t, ValidateScopeAuthorization(cfg))
	}
}

func TestScopeResponseClientValidation(t *testing.T) {
	t.Parallel()
	profiles := make([]ScopeClientProfile, 64)
	for i := range profiles {
		profiles[i] = ScopeClientProfile{Name: "client", Version: fmt.Sprint(i)}
	}
	tests := []struct {
		name    string
		clients []ScopeClientProfile
		valid   bool
	}{
		{name: "auto without verified releases", valid: true},
		{name: "maximum distinct releases", clients: profiles, valid: true},
		{name: "too many releases", clients: append(append([]ScopeClientProfile{}, profiles...), ScopeClientProfile{Name: "other", Version: "1"})},
		{name: "duplicate exact pair", clients: []ScopeClientProfile{{Name: "client", Version: "1"}, {Name: "client", Version: "1"}}},
		{name: "missing name", clients: []ScopeClientProfile{{Version: "1"}}},
		{name: "blank version", clients: []ScopeClientProfile{{Name: "client", Version: " \t"}}},
		{name: "maximum bytes", clients: []ScopeClientProfile{{Name: strings.Repeat("a", 128), Version: strings.Repeat("1", 128)}}, valid: true},
		{name: "long name", clients: []ScopeClientProfile{{Name: strings.Repeat("a", 129), Version: "1"}}},
		{name: "long version in bytes", clients: []ScopeClientProfile{{Name: "client", Version: strings.Repeat("é", 65)}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateScopeResponse("auto", tt.clients)
			if tt.valid {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, vmcp.ErrInvalidConfig)
			}
		})
	}
}
