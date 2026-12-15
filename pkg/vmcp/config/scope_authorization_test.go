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

func TestScopeValidationCollectsBasicAndPolicyErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func(*Config)
		want   string
	}{
		{name: "missing name", change: func(c *Config) { c.Name = "" }, want: "name is required"},
		{name: "missing group", change: func(c *Config) { c.Group = "" }, want: "group reference is required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := scopeTestConfig()
			tc.change(cfg)
			cfg.IncomingAuth.ScopeAuthorization.ResponseMode = "unknown"
			err := NewValidator().Validate(cfg)
			require.ErrorIs(t, err, vmcp.ErrInvalidConfig)
			require.ErrorContains(t, err, tc.want)
			require.ErrorContains(t, err, "incomingAuth.scopeAuthorization")
			require.ErrorContains(t, err, "response mode")
		})
	}
	require.ErrorIs(t, NewValidator().Validate(nil), vmcp.ErrInvalidConfig)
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
		{name: "Unicode blank name", clients: []ScopeClientProfile{{Name: "\u0085\u00a0", Version: "1"}}},
		{name: "Unicode blank version", clients: []ScopeClientProfile{{Name: "client", Version: "\u0085\u00a0"}}},
		{name: "maximum ASCII characters", clients: []ScopeClientProfile{{Name: strings.Repeat("a", 128), Version: strings.Repeat("1", 128)}}, valid: true},
		{name: "long name", clients: []ScopeClientProfile{{Name: strings.Repeat("a", 129), Version: "1"}}},
		{name: "multibyte version", clients: []ScopeClientProfile{{Name: "client", Version: strings.Repeat("é", 65)}}, valid: true},
		{name: "CJK fifty characters", clients: []ScopeClientProfile{{Name: strings.Repeat("界", 50), Version: "1"}}, valid: true},
		{name: "maximum Unicode name", clients: []ScopeClientProfile{{Name: strings.Repeat("界", 128), Version: "1"}}, valid: true},
		{name: "long Unicode name", clients: []ScopeClientProfile{{Name: strings.Repeat("界", 129), Version: "1"}}},
		{name: "maximum Unicode version", clients: []ScopeClientProfile{{Name: "client", Version: strings.Repeat("é", 128)}}, valid: true},
		{name: "long Unicode version", clients: []ScopeClientProfile{{Name: "client", Version: strings.Repeat("é", 129)}}},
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

func TestScopeAuthorizationTokenHeader(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"", "http", "tool-result", "auto"} {
		t.Run("custom header rejected in "+mode, func(t *testing.T) {
			t.Parallel()
			cfg := scopeTestConfig()
			cfg.IncomingAuth.ScopeAuthorization.ResponseMode = mode
			cfg.IncomingAuth.OIDC.TokenHeader = "Cf-Access-Jwt-Assertion"
			require.ErrorContains(t, ValidateScopeAuthorization(cfg), "requires the Authorization token header")
			require.ErrorContains(t, NewValidator().Validate(cfg), "requires the Authorization token header")
		})
	}
	for _, header := range []string{"", "Authorization", "authorization", "aUtHoRiZaTiOn"} {
		t.Run("standard header "+header, func(t *testing.T) {
			t.Parallel()
			cfg := scopeTestConfig()
			cfg.IncomingAuth.OIDC.TokenHeader = header
			require.NoError(t, NewValidator().Validate(cfg))
		})
	}
	cfg := scopeTestConfig()
	cfg.IncomingAuth.ScopeAuthorization = nil
	cfg.IncomingAuth.OIDC.TokenHeader = "Cf-Access-Jwt-Assertion"
	require.NoError(t, NewValidator().Validate(cfg), "proxy JWT headers remain supported without scope authorization")
}

func TestScopeAuthorizationConfigValidate(t *testing.T) {
	t.Parallel()
	var absent *ScopeAuthorizationConfig
	require.NoError(t, absent.Validate())
	for _, tc := range []struct {
		name   string
		change func(*ScopeAuthorizationConfig)
		want   string
	}{
		{name: "complete valid policy"},
		{name: "core policy", change: func(c *ScopeAuthorizationConfig) { c.Tools = nil }, want: "tool"},
		{name: "response mode", change: func(c *ScopeAuthorizationConfig) { c.ResponseMode = "unknown" }, want: "response mode"},
		{name: "client profiles", change: func(c *ScopeAuthorizationConfig) {
			c.ToolResultClients = []ScopeClientProfile{{Name: "client", Version: "1"}, {Name: "client", Version: "1"}}
		}, want: "distinct"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			policy := scopeTestConfig().IncomingAuth.ScopeAuthorization
			if tc.change != nil {
				tc.change(policy)
			}
			err := policy.Validate()
			if tc.want == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.want)
			}
		})
	}
}

func TestParseScopeResourceURL(t *testing.T) {
	t.Parallel()
	for _, resource := range []string{"https://gateway.example/mcp", "https://gateway.example", "http://localhost:8080", "https://GATEWAY.example:443/mcp", "https://[::1]:8443/mcp", "https://gateway.example/a%20b/", "https://gateway.example/a..b/.hidden/mcp"} {
		t.Run(resource, func(t *testing.T) {
			t.Parallel()
			parsed, err := ParseScopeResourceURL(resource)
			require.NoError(t, err)
			require.Equal(t, resource, parsed.String())
		})
	}
	for _, resource := range []string{"", "gateway", "/mcp", "//gateway.example/mcp", "ftp://gateway.example/mcp", "https:///mcp", "https://user:pass@gateway.example/mcp", "https://gateway.example/mcp?", "https://gateway.example/mcp?x=1", "https://gateway.example/mcp#part", "https://gateway.example/%zz", " https://gateway.example/mcp"} {
		t.Run("reject "+resource, func(t *testing.T) {
			t.Parallel()
			parsed, err := ParseScopeResourceURL(resource)
			require.ErrorContains(t, err, "canonical HTTP(S)")
			require.Nil(t, parsed)
		})
	}
	for _, resource := range []string{
		"https://gateway.example/.", "https://gateway.example/..", "https://gateway.example/a/../mcp",
		"https://gateway.example/a/./mcp", "https://gateway.example/a/%2e%2e/mcp",
		"https://gateway.example/%2E/mcp", "https://gateway.example/a%2F..%2Fmcp",
	} {
		t.Run("reject dot segments "+resource, func(t *testing.T) {
			t.Parallel()
			parsed, err := ParseScopeResourceURL(resource)
			require.ErrorContains(t, err, "dot path segments")
			require.Nil(t, parsed)
		})
	}
}
