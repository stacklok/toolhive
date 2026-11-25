// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/authserver/server/tokenexchange"
	thvjson "github.com/stacklok/toolhive/pkg/json"
	"github.com/stacklok/toolhive/pkg/mcp/instructions"
	"github.com/stacklok/toolhive/pkg/vmcp"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
)

func TestValidator_ValidateBasicFields(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		cfg     *Config
		wantErr bool
		errMsg  string
	}{
		{
			name: "valid configuration",
			cfg: &Config{
				Name:  "test-vmcp",
				Group: "test-group",
				IncomingAuth: &IncomingAuthConfig{
					Type: "anonymous",
				},
				OutgoingAuth: &OutgoingAuthConfig{
					Source: "inline",
				},
				Aggregation: &AggregationConfig{
					ConflictResolution: vmcp.ConflictStrategyPrefix,
					ConflictResolutionConfig: &ConflictResolutionConfig{
						PrefixFormat: "{workload}_",
					},
				},
			},
			wantErr: false,
		},
		{
			name: "missing name",
			cfg: &Config{
				Group: "test-group",
				IncomingAuth: &IncomingAuthConfig{
					Type: "anonymous",
				},
				OutgoingAuth: &OutgoingAuthConfig{
					Source: "inline",
				},
				Aggregation: &AggregationConfig{
					ConflictResolution: vmcp.ConflictStrategyPrefix,
					ConflictResolutionConfig: &ConflictResolutionConfig{
						PrefixFormat: "{workload}_",
					},
				},
			},
			wantErr: true,
			errMsg:  "name is required",
		},
		{
			name: "missing group reference",
			cfg: &Config{
				Name: "test-vmcp",
				IncomingAuth: &IncomingAuthConfig{
					Type: "anonymous",
				},
				OutgoingAuth: &OutgoingAuthConfig{
					Source: "inline",
				},
				Aggregation: &AggregationConfig{
					ConflictResolution: vmcp.ConflictStrategyPrefix,
					ConflictResolutionConfig: &ConflictResolutionConfig{
						PrefixFormat: "{workload}_",
					},
				},
			},
			wantErr: true,
			errMsg:  "group reference is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v := NewValidator()
			err := v.Validate(tt.cfg)

			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr && err != nil {
				if tt.errMsg != "" && !strings.Contains(err.Error(), tt.errMsg) {
					t.Errorf("Validate() error message = %v, want to contain %v", err.Error(), tt.errMsg)
				}
			}
		})
	}
}

func TestValidator_ValidateIncomingAuth(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		auth    *IncomingAuthConfig
		wantErr bool
		errMsg  string
	}{
		{
			name: "valid anonymous auth",
			auth: &IncomingAuthConfig{
				Type: "anonymous",
			},
			wantErr: false,
		},
		{
			name: "valid OIDC auth",
			auth: &IncomingAuthConfig{
				Type: "oidc",
				OIDC: &OIDCConfig{
					Issuer:          "https://example.com",
					ClientID:        "test-client",
					ClientSecretEnv: "OIDC_CLIENT_SECRET",
					Audience:        "vmcp",
					Scopes:          []string{"openid"},
				},
			},
			wantErr: false,
		},
		{
			name: "valid OIDC auth without client secret (public client)",
			auth: &IncomingAuthConfig{
				Type: "oidc",
				OIDC: &OIDCConfig{
					Issuer:   "https://example.com",
					ClientID: "public-client",
					Audience: "vmcp",
				},
			},
			wantErr: false,
		},
		{
			name: "valid OIDC auth without client_id (JWT validation only)",
			auth: &IncomingAuthConfig{
				Type: "oidc",
				OIDC: &OIDCConfig{
					Issuer:   "https://example.com",
					Audience: "vmcp",
				},
			},
			wantErr: false,
		},
		{
			name: "invalid auth type",
			auth: &IncomingAuthConfig{
				Type: "invalid",
			},
			wantErr: true,
			errMsg:  "incomingAuth.type must be one of",
		},
		{
			name: "OIDC without config",
			auth: &IncomingAuthConfig{
				Type: "oidc",
			},
			wantErr: true,
			errMsg:  "incomingAuth.oidc is required",
		},
		{
			name: "OIDC missing issuer",
			auth: &IncomingAuthConfig{
				Type: "oidc",
				OIDC: &OIDCConfig{
					ClientID:        "test-client",
					ClientSecretEnv: "OIDC_CLIENT_SECRET",
					Audience:        "vmcp",
				},
			},
			wantErr: true,
			errMsg:  "issuer is required",
		},
		{
			name: "valid OIDC auth with absolute caBundlePath",
			auth: &IncomingAuthConfig{
				Type: "oidc",
				OIDC: &OIDCConfig{
					Issuer:       "https://example.com",
					Audience:     "vmcp",
					CABundlePath: "/config/certs/example-ca/ca.crt",
				},
			},
			wantErr: false,
		},
		{
			name: "OIDC rejects relative caBundlePath",
			auth: &IncomingAuthConfig{
				Type: "oidc",
				OIDC: &OIDCConfig{
					Issuer:       "https://example.com",
					Audience:     "vmcp",
					CABundlePath: "certs/ca.crt",
				},
			},
			wantErr: true,
			errMsg:  "caBundlePath must be an absolute path",
		},
		{
			name: "OIDC rejects caBundlePath with path traversal",
			auth: &IncomingAuthConfig{
				Type: "oidc",
				OIDC: &OIDCConfig{
					Issuer:       "https://example.com",
					Audience:     "vmcp",
					CABundlePath: "/config/certs/../../etc/passwd",
				},
			},
			wantErr: true,
			errMsg:  "caBundlePath contains invalid path characters",
		},
		{
			name: "OIDC rejects caBundlePath with null byte",
			auth: &IncomingAuthConfig{
				Type: "oidc",
				OIDC: &OIDCConfig{
					Issuer:       "https://example.com",
					Audience:     "vmcp",
					CABundlePath: "/config/certs/ca\x00.crt",
				},
			},
			wantErr: true,
			errMsg:  "caBundlePath contains invalid path characters",
		},
		{
			name: "valid OIDC auth with absolute jwksAuthTokenPath",
			auth: &IncomingAuthConfig{
				Type: "oidc",
				OIDC: &OIDCConfig{
					Issuer:            "https://example.com",
					Audience:          "vmcp",
					JWKSAuthTokenPath: "/var/run/secrets/kubernetes.io/serviceaccount/token",
				},
			},
			wantErr: false,
		},
		{
			name: "OIDC rejects relative jwksAuthTokenPath",
			auth: &IncomingAuthConfig{
				Type: "oidc",
				OIDC: &OIDCConfig{
					Issuer:            "https://example.com",
					Audience:          "vmcp",
					JWKSAuthTokenPath: "token",
				},
			},
			wantErr: true,
			errMsg:  "jwksAuthTokenPath must be an absolute path",
		},
		{
			name: "OIDC rejects jwksAuthTokenPath with path traversal",
			auth: &IncomingAuthConfig{
				Type: "oidc",
				OIDC: &OIDCConfig{
					Issuer:            "https://example.com",
					Audience:          "vmcp",
					JWKSAuthTokenPath: "/var/run/../../etc/passwd",
				},
			},
			wantErr: true,
			errMsg:  "jwksAuthTokenPath contains invalid path characters",
		},
		{
			name: "OIDC rejects jwksAuthTokenPath with null byte",
			auth: &IncomingAuthConfig{
				Type: "oidc",
				OIDC: &OIDCConfig{
					Issuer:            "https://example.com",
					Audience:          "vmcp",
					JWKSAuthTokenPath: "/var/run/tok\x00en",
				},
			},
			wantErr: true,
			errMsg:  "jwksAuthTokenPath contains invalid path characters",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v := NewValidator()
			err := v.validateIncomingAuth(tt.auth)

			if (err != nil) != tt.wantErr {
				t.Errorf("validateIncomingAuth() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr && err != nil && tt.errMsg != "" {
				if !strings.Contains(err.Error(), tt.errMsg) {
					t.Errorf("validateIncomingAuth() error message = %v, want to contain %v", err.Error(), tt.errMsg)
				}
			}
		})
	}
}

func TestValidateOIDCFilePaths(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		oidc   *OIDCConfig
		errMsg string
	}{
		{name: "nil config", oidc: nil},
		{name: "no paths set", oidc: &OIDCConfig{}},
		{
			name: "absolute paths",
			oidc: &OIDCConfig{
				CABundlePath:      "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
				JWKSAuthTokenPath: "/var/run/secrets/kubernetes.io/serviceaccount/token",
			},
		},
		{
			name:   "relative caBundlePath",
			oidc:   &OIDCConfig{CABundlePath: "ca.crt"},
			errMsg: "incomingAuth.oidc.caBundlePath must be an absolute path",
		},
		{
			name:   "relative jwksAuthTokenPath",
			oidc:   &OIDCConfig{JWKSAuthTokenPath: "token"},
			errMsg: "incomingAuth.oidc.jwksAuthTokenPath must be an absolute path",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateOIDCFilePaths(tt.oidc)
			if tt.errMsg == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errMsg)
		})
	}
}

func TestValidator_ValidateOutgoingAuth(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		auth    *OutgoingAuthConfig
		wantErr bool
		errMsg  string
	}{
		{
			name: "valid inline source with unauthenticated default",
			auth: &OutgoingAuthConfig{
				Source: "inline",
				Default: &authtypes.BackendAuthStrategy{
					Type: "unauthenticated",
				},
			},
			wantErr: false,
		},
		{
			name: "valid headerInjection backend",
			auth: &OutgoingAuthConfig{
				Source: "inline",
				Backends: map[string]*authtypes.BackendAuthStrategy{
					"github": {
						Type: "header_injection",
						HeaderInjection: &authtypes.HeaderInjectionConfig{
							HeaderName:  "Authorization",
							HeaderValue: "secret-token",
						},
					},
				},
			},
			wantErr: false,
		},
		// TODO: Uncomment when token_exchange strategy is implemented
		// {
		// 	name: "valid token_exchange backend",
		// 	auth: &OutgoingAuthConfig{
		// 		Source: "inline",
		// 		Backends: map[string]*authtypes.BackendAuthStrategy{
		// 			"github": {
		// 				Type: "token_exchange",
		// 				Metadata: map[string]any{
		// 					"token_url": "https://example.com/token",
		// 					"client_id": "test-client",
		// 					"audience":  "github-api",
		// 				},
		// 			},
		// 		},
		// 	},
		// 	wantErr: false,
		// },
		{
			name: "invalid source",
			auth: &OutgoingAuthConfig{
				Source: "invalid",
			},
			wantErr: true,
			errMsg:  "outgoingAuth.source must be one of",
		},
		{
			name: "invalid backend auth type",
			auth: &OutgoingAuthConfig{
				Source: "inline",
				Backends: map[string]*authtypes.BackendAuthStrategy{
					"test": {
						Type: "invalid",
					},
				},
			},
			wantErr: true,
			errMsg:  "type must be one of",
		},
		{
			name: "valid upstream_inject backend",
			auth: &OutgoingAuthConfig{
				Source: "inline",
				Backends: map[string]*authtypes.BackendAuthStrategy{
					"github": {
						Type: authtypes.StrategyTypeUpstreamInject,
						UpstreamInject: &authtypes.UpstreamInjectConfig{
							ProviderName: "github",
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "upstream_inject nil config",
			auth: &OutgoingAuthConfig{
				Source: "inline",
				Backends: map[string]*authtypes.BackendAuthStrategy{
					"github": {
						Type:           authtypes.StrategyTypeUpstreamInject,
						UpstreamInject: nil,
					},
				},
			},
			wantErr: true,
			errMsg:  "upstream_inject requires UpstreamInject configuration",
		},
		{
			name: "upstream_inject empty providerName allowed",
			auth: &OutgoingAuthConfig{
				Source: "inline",
				Backends: map[string]*authtypes.BackendAuthStrategy{
					"github": {
						Type: authtypes.StrategyTypeUpstreamInject,
						UpstreamInject: &authtypes.UpstreamInjectConfig{
							ProviderName: "",
						},
					},
				},
			},
			wantErr: false, // V-02 handles provider name resolution
		},
		{
			name: "valid xaa backend",
			auth: &OutgoingAuthConfig{
				Source: "inline",
				Backends: map[string]*authtypes.BackendAuthStrategy{
					"target": {
						Type: authtypes.StrategyTypeXAA,
						XAA: &authtypes.XAAConfig{
							IDPTokenURL:    "https://idp.example.com/token",
							TargetTokenURL: "https://target.example.com/token",
							TargetAudience: "https://target.example.com",
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "xaa nil config",
			auth: &OutgoingAuthConfig{
				Source: "inline",
				Backends: map[string]*authtypes.BackendAuthStrategy{
					"target": {
						Type: authtypes.StrategyTypeXAA,
						XAA:  nil,
					},
				},
			},
			wantErr: true,
			errMsg:  "xaa requires XAA configuration",
		},
		{
			name: "xaa missing idpTokenUrl",
			auth: &OutgoingAuthConfig{
				Source: "inline",
				Backends: map[string]*authtypes.BackendAuthStrategy{
					"target": {
						Type: authtypes.StrategyTypeXAA,
						XAA: &authtypes.XAAConfig{
							TargetTokenURL: "https://target.example.com/token",
							TargetAudience: "https://target.example.com",
						},
					},
				},
			},
			wantErr: true,
			errMsg:  "xaa requires idpTokenUrl field",
		},
		{
			name: "xaa missing targetTokenUrl",
			auth: &OutgoingAuthConfig{
				Source: "inline",
				Backends: map[string]*authtypes.BackendAuthStrategy{
					"target": {
						Type: authtypes.StrategyTypeXAA,
						XAA: &authtypes.XAAConfig{
							IDPTokenURL:    "https://idp.example.com/token",
							TargetAudience: "https://target.example.com",
						},
					},
				},
			},
			wantErr: true,
			errMsg:  "xaa requires targetTokenUrl field",
		},
		{
			name: "xaa missing targetAudience",
			auth: &OutgoingAuthConfig{
				Source: "inline",
				Backends: map[string]*authtypes.BackendAuthStrategy{
					"target": {
						Type: authtypes.StrategyTypeXAA,
						XAA: &authtypes.XAAConfig{
							IDPTokenURL:    "https://idp.example.com/token",
							TargetTokenURL: "https://target.example.com/token",
						},
					},
				},
			},
			wantErr: true,
			errMsg:  "xaa requires targetAudience field",
		},
		{
			name: "xaa unsupported subjectTokenType",
			auth: &OutgoingAuthConfig{
				Source: "inline",
				Backends: map[string]*authtypes.BackendAuthStrategy{
					"target": {
						Type: authtypes.StrategyTypeXAA,
						XAA: &authtypes.XAAConfig{
							IDPTokenURL:      "https://idp.example.com/token",
							TargetTokenURL:   "https://target.example.com/token",
							TargetAudience:   "https://target.example.com",
							SubjectTokenType: "urn:ietf:params:oauth:token-type:access_token",
						},
					},
				},
			},
			wantErr: true,
			errMsg:  "xaa: unsupported subjectTokenType",
		},
		{
			name: "xaa valid subjectTokenType id_token",
			auth: &OutgoingAuthConfig{
				Source: "inline",
				Backends: map[string]*authtypes.BackendAuthStrategy{
					"target": {
						Type: authtypes.StrategyTypeXAA,
						XAA: &authtypes.XAAConfig{
							IDPTokenURL:      "https://idp.example.com/token",
							TargetTokenURL:   "https://target.example.com/token",
							TargetAudience:   "https://target.example.com",
							SubjectTokenType: "urn:ietf:params:oauth:token-type:id_token",
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "discovered marker accepted per backend in discovered mode",
			auth: &OutgoingAuthConfig{
				Source: "discovered",
				Backends: map[string]*authtypes.BackendAuthStrategy{
					"github": {Type: authtypes.StrategyTypeDiscovered},
				},
			},
			wantErr: false,
		},
		{
			name: "discovered marker rejected in inline mode",
			auth: &OutgoingAuthConfig{
				Source: "inline",
				Backends: map[string]*authtypes.BackendAuthStrategy{
					"github": {Type: authtypes.StrategyTypeDiscovered},
				},
			},
			wantErr: true,
			errMsg:  `requires outgoingAuth.source "discovered"`,
		},
		{
			name: "discovered marker rejected as default",
			auth: &OutgoingAuthConfig{
				Source:  "discovered",
				Default: &authtypes.BackendAuthStrategy{Type: authtypes.StrategyTypeDiscovered},
			},
			wantErr: true,
			errMsg:  "outgoingAuth.default: type must be one of",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v := NewValidator()
			err := v.validateOutgoingAuth(tt.auth)

			if (err != nil) != tt.wantErr {
				t.Errorf("validateOutgoingAuth() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr && err != nil && tt.errMsg != "" {
				if !strings.Contains(err.Error(), tt.errMsg) {
					t.Errorf("validateOutgoingAuth() error message = %v, want to contain %v", err.Error(), tt.errMsg)
				}
			}
		})
	}
}

func TestValidator_ValidateAggregation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		agg     *AggregationConfig
		wantErr bool
		errMsg  string
	}{
		{
			name: "valid prefix strategy",
			agg: &AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyPrefix,
				ConflictResolutionConfig: &ConflictResolutionConfig{
					PrefixFormat: "{workload}_",
				},
			},
			wantErr: false,
		},
		{
			name: "valid priority strategy",
			agg: &AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyPriority,
				ConflictResolutionConfig: &ConflictResolutionConfig{
					PriorityOrder: []string{"github", "jira"},
				},
			},
			wantErr: false,
		},
		{
			name: "valid manual strategy",
			agg: &AggregationConfig{
				ConflictResolution:       vmcp.ConflictStrategyManual,
				ConflictResolutionConfig: &ConflictResolutionConfig{},
				Tools: []*WorkloadToolConfig{
					{
						Workload: "github",
						Overrides: map[string]*ToolOverride{
							"create_issue": {
								Name: "gh_create_issue",
							},
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "prefix strategy missing format",
			agg: &AggregationConfig{
				ConflictResolution:       vmcp.ConflictStrategyPrefix,
				ConflictResolutionConfig: &ConflictResolutionConfig{},
			},
			wantErr: true,
			errMsg:  "prefixFormat is required",
		},
		{
			name: "priority strategy missing order",
			agg: &AggregationConfig{
				ConflictResolution:       vmcp.ConflictStrategyPriority,
				ConflictResolutionConfig: &ConflictResolutionConfig{},
			},
			wantErr: true,
			errMsg:  "priorityOrder is required",
		},
		{
			name: "manual strategy missing overrides",
			agg: &AggregationConfig{
				ConflictResolution:       vmcp.ConflictStrategyManual,
				ConflictResolutionConfig: &ConflictResolutionConfig{},
			},
			wantErr: true,
			errMsg:  "tool overrides are required",
		},
		{
			// Omitted defaultToolVisibility keeps pre-existing configs valid.
			name: "unset defaultToolVisibility is valid",
			agg: &AggregationConfig{
				ConflictResolution:       vmcp.ConflictStrategyPrefix,
				ConflictResolutionConfig: &ConflictResolutionConfig{PrefixFormat: "{workload}_"},
			},
			wantErr: false,
		},
		{
			name: "defaultToolVisibility deny is valid",
			agg: &AggregationConfig{
				ConflictResolution:       vmcp.ConflictStrategyPrefix,
				ConflictResolutionConfig: &ConflictResolutionConfig{PrefixFormat: "{workload}_"},
				DefaultToolVisibility:    DefaultToolVisibilityDeny,
			},
			wantErr: false,
		},
		{
			name: "defaultToolVisibility allow is valid",
			agg: &AggregationConfig{
				ConflictResolution:       vmcp.ConflictStrategyPrefix,
				ConflictResolutionConfig: &ConflictResolutionConfig{PrefixFormat: "{workload}_"},
				DefaultToolVisibility:    DefaultToolVisibilityAllow,
			},
			wantErr: false,
		},
		{
			// The CLI path has no admission webhook, so a typo must be rejected here
			// rather than silently falling back to advertise-everything.
			name: "defaultToolVisibility rejects an unknown value",
			agg: &AggregationConfig{
				ConflictResolution:       vmcp.ConflictStrategyPrefix,
				ConflictResolutionConfig: &ConflictResolutionConfig{PrefixFormat: "{workload}_"},
				DefaultToolVisibility:    "denied",
			},
			wantErr: true,
			errMsg:  "defaultToolVisibility must be one of",
		},
		{
			// An unlisted priority backend can win a conflict and then be withheld,
			// hiding the tool from every backend that offered it.
			name: "deny with priority rejects an unlisted priorityOrder entry",
			agg: &AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyPriority,
				ConflictResolutionConfig: &ConflictResolutionConfig{
					PriorityOrder: []string{"github", "jira"},
				},
				Tools:                 []*WorkloadToolConfig{{Workload: "github"}},
				DefaultToolVisibility: DefaultToolVisibilityDeny,
			},
			wantErr: true,
			errMsg:  `priorityOrder entry "jira" has no tools entry`,
		},
		{
			name: "deny with priority accepts a fully listed priorityOrder",
			agg: &AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyPriority,
				ConflictResolutionConfig: &ConflictResolutionConfig{
					PriorityOrder: []string{"github", "jira"},
				},
				Tools: []*WorkloadToolConfig{
					{Workload: "github"},
					{Workload: "jira"},
				},
				DefaultToolVisibility: DefaultToolVisibilityDeny,
			},
			wantErr: false,
		},
		{
			// Under allow the unlisted winner is still advertised, so the
			// combination is harmless and must stay valid.
			name: "allow with priority permits an unlisted priorityOrder entry",
			agg: &AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyPriority,
				ConflictResolutionConfig: &ConflictResolutionConfig{
					PriorityOrder: []string{"github", "jira"},
				},
				Tools:                 []*WorkloadToolConfig{{Workload: "github"}},
				DefaultToolVisibility: DefaultToolVisibilityAllow,
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v := NewValidator()
			err := v.validateAggregation(tt.agg)

			if (err != nil) != tt.wantErr {
				t.Errorf("validateAggregation() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr && err != nil && tt.errMsg != "" {
				if !strings.Contains(err.Error(), tt.errMsg) {
					t.Errorf("validateAggregation() error message = %v, want to contain %v", err.Error(), tt.errMsg)
				}
			}
		})
	}
}

func TestValidator_ValidateCompositeTools(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		tools   []CompositeToolConfig
		wantErr bool
		errMsg  string
	}{
		{
			name:    "nil tools (optional)",
			tools:   nil,
			wantErr: false,
		},
		{
			name: "valid composite tool",
			tools: []CompositeToolConfig{
				{
					Name:        "deploy_workflow",
					Description: "Deploy workflow",
					Timeout:     Duration(30 * time.Minute),
					Steps: []WorkflowStepConfig{
						{
							ID:   "merge",
							Type: "tool",
							Tool: "github.merge_pr",
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "valid composite tool with annotations",
			tools: []CompositeToolConfig{
				{
					Name:        "report_workflow",
					Description: "Read-only report workflow",
					Timeout:     Duration(30 * time.Minute),
					Steps: []WorkflowStepConfig{
						{
							ID:   "fetch",
							Type: "tool",
							Tool: "github.get_pr",
						},
					},
					Annotations: &ToolAnnotationsOverride{
						Title:        ptrTo("Report Workflow"),
						ReadOnlyHint: ptrTo(true),
					},
				},
			},
			wantErr: false,
		},
		{
			name: "missing tool name",
			tools: []CompositeToolConfig{
				{
					Description: "Deploy workflow",
					Timeout:     Duration(30 * time.Minute),
					Steps: []WorkflowStepConfig{
						{
							ID:   "merge",
							Type: "tool",
							Tool: "github.merge_pr",
						},
					},
				},
			},
			wantErr: true,
			errMsg:  "name is required",
		},
		{
			name: "duplicate tool name",
			tools: []CompositeToolConfig{
				{
					Name:        "deploy",
					Description: "Deploy workflow",
					Timeout:     Duration(30 * time.Minute),
					Steps: []WorkflowStepConfig{
						{
							ID:   "merge",
							Type: "tool",
							Tool: "github.merge_pr",
						},
					},
				},
				{
					Name:        "deploy",
					Description: "Another deploy workflow",
					Timeout:     Duration(30 * time.Minute),
					Steps: []WorkflowStepConfig{
						{
							ID:   "merge",
							Type: "tool",
							Tool: "jira.create_issue",
						},
					},
				},
			},
			wantErr: true,
			errMsg:  "duplicate composite tool name",
		},
		{
			name: "type inferred from tool field",
			tools: []CompositeToolConfig{
				{
					Name:        "fetch_data",
					Description: "Fetch data workflow",
					Timeout:     Duration(5 * time.Minute),
					Steps: []WorkflowStepConfig{
						{
							ID:        "fetch",
							Type:      "tool", // Type would be inferred by loader from tool field
							Tool:      "backend.fetch",
							Arguments: thvjson.NewMap(map[string]any{"url": "https://example.com"}),
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "timeout omitted uses default",
			tools: []CompositeToolConfig{
				{
					Name:        "no_timeout",
					Description: "Workflow without explicit timeout",
					Timeout:     0, // Omitted - should use default (30 minutes)
					Steps: []WorkflowStepConfig{
						{
							ID:   "step1",
							Type: "tool", // Type would be inferred by loader from tool field
							Tool: "backend.some_tool",
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "elicitation step with explicit type",
			tools: []CompositeToolConfig{
				{
					Name:        "confirm_action",
					Description: "Confirmation workflow",
					Timeout:     Duration(5 * time.Minute),
					Steps: []WorkflowStepConfig{
						{
							ID:      "confirm",
							Type:    "elicitation", // Explicit type
							Message: "Proceed?",
							Schema:  thvjson.NewMap(map[string]any{"type": "object"}),
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "missing tool field when type defaults to tool",
			tools: []CompositeToolConfig{
				{
					Name:        "invalid_step",
					Description: "Invalid step workflow",
					Timeout:     Duration(5 * time.Minute),
					Steps: []WorkflowStepConfig{
						{
							ID: "step1",
							// No type (defaults to "tool"), no tool field
						},
					},
				},
			},
			wantErr: true,
			errMsg:  "tool is required",
		},
		{
			name: "both tool and message fields present without explicit type",
			tools: []CompositeToolConfig{
				{
					Name:        "ambiguous_step",
					Description: "Step with both tool and message",
					Timeout:     Duration(5 * time.Minute),
					Steps: []WorkflowStepConfig{
						{
							ID:      "step1",
							Tool:    "backend.some_tool", // Tool field present
							Message: "Some message",      // Message field also present
							// Type is missing - ambiguous configuration
						},
					},
				},
			},
			wantErr: true,
			errMsg:  "cannot have both tool and message fields",
		},
		{
			name: "both tool and message fields present with explicit type",
			tools: []CompositeToolConfig{
				{
					Name:        "ambiguous_step",
					Description: "Step with both tool and message",
					Timeout:     Duration(5 * time.Minute),
					Steps: []WorkflowStepConfig{
						{
							ID:      "step1",
							Tool:    "backend.some_tool", // Tool field present
							Message: "Some message",      // Message field also present
							Type:    "tool",              // Explicit type resolves ambiguity
						},
					},
				},
			},
			wantErr: false, // Explicit type makes it unambiguous
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v := NewValidator()
			err := v.validateCompositeTools(tt.tools)

			if (err != nil) != tt.wantErr {
				t.Errorf("validateCompositeTools() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr && err != nil && tt.errMsg != "" {
				if !strings.Contains(err.Error(), tt.errMsg) {
					t.Errorf("validateCompositeTools() error message = %v, want to contain %v", err.Error(), tt.errMsg)
				}
			}
		})
	}
}

func TestValidator_ValidateFailureHandling(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		fh      *FailureHandlingConfig
		wantErr bool
		errMsg  string
	}{
		{
			name: "valid configuration without circuit breaker",
			fh: &FailureHandlingConfig{
				HealthCheckInterval: Duration(30 * time.Second),
				HealthCheckTimeout:  Duration(10 * time.Second),
				UnhealthyThreshold:  3,
				PartialFailureMode:  "fail",
			},
			wantErr: false,
		},
		{
			name: "valid configuration with circuit breaker",
			fh: &FailureHandlingConfig{
				HealthCheckInterval: Duration(30 * time.Second),
				HealthCheckTimeout:  Duration(10 * time.Second),
				UnhealthyThreshold:  3,
				PartialFailureMode:  "fail",
				CircuitBreaker: &CircuitBreakerConfig{
					Enabled:          true,
					FailureThreshold: 5,
					Timeout:          Duration(60 * time.Second),
				},
			},
			wantErr: false,
		},
		{
			name: "valid configuration with circuit breaker disabled",
			fh: &FailureHandlingConfig{
				HealthCheckInterval: Duration(30 * time.Second),
				UnhealthyThreshold:  3,
				PartialFailureMode:  "best_effort",
				CircuitBreaker: &CircuitBreakerConfig{
					Enabled: false,
				},
			},
			wantErr: false,
		},
		{
			name: "valid configuration with zero health check timeout (no timeout)",
			fh: &FailureHandlingConfig{
				HealthCheckInterval: Duration(30 * time.Second),
				HealthCheckTimeout:  Duration(0),
				UnhealthyThreshold:  3,
				PartialFailureMode:  "fail",
			},
			wantErr: false,
		},
		{
			name: "health check timeout >= interval",
			fh: &FailureHandlingConfig{
				HealthCheckInterval: Duration(30 * time.Second),
				HealthCheckTimeout:  Duration(30 * time.Second),
				UnhealthyThreshold:  3,
				PartialFailureMode:  "fail",
			},
			wantErr: true,
			errMsg:  "healthCheckTimeout (30s) must be less than healthCheckInterval (30s) to prevent checks from queuing up",
		},
		{
			name: "health check timeout > interval",
			fh: &FailureHandlingConfig{
				HealthCheckInterval: Duration(30 * time.Second),
				HealthCheckTimeout:  Duration(35 * time.Second),
				UnhealthyThreshold:  3,
				PartialFailureMode:  "fail",
			},
			wantErr: true,
			errMsg:  "healthCheckTimeout (35s) must be less than healthCheckInterval (30s) to prevent checks from queuing up",
		},
		{
			name: "negative health check timeout",
			fh: &FailureHandlingConfig{
				HealthCheckInterval: Duration(30 * time.Second),
				HealthCheckTimeout:  Duration(-1 * time.Second),
				UnhealthyThreshold:  3,
				PartialFailureMode:  "fail",
			},
			wantErr: true,
			errMsg:  "healthCheckTimeout must be >= 0 (zero means no timeout), got -1s",
		},
		{
			name: "circuit breaker failureThreshold < 1",
			fh: &FailureHandlingConfig{
				HealthCheckInterval: Duration(30 * time.Second),
				UnhealthyThreshold:  3,
				PartialFailureMode:  "fail",
				CircuitBreaker: &CircuitBreakerConfig{
					Enabled:          true,
					FailureThreshold: 0,
					Timeout:          Duration(60 * time.Second),
				},
			},
			wantErr: true,
			errMsg:  "circuitBreaker.failureThreshold must be >= 1, got 0",
		},
		{
			name: "circuit breaker timeout <= 0",
			fh: &FailureHandlingConfig{
				HealthCheckInterval: Duration(30 * time.Second),
				UnhealthyThreshold:  3,
				PartialFailureMode:  "fail",
				CircuitBreaker: &CircuitBreakerConfig{
					Enabled:          true,
					FailureThreshold: 5,
					Timeout:          Duration(0),
				},
			},
			wantErr: true,
			errMsg:  "circuitBreaker.timeout must be > 0, got 0s",
		},
		{
			name: "circuit breaker timeout < 1s",
			fh: &FailureHandlingConfig{
				HealthCheckInterval: Duration(30 * time.Second),
				UnhealthyThreshold:  3,
				PartialFailureMode:  "fail",
				CircuitBreaker: &CircuitBreakerConfig{
					Enabled:          true,
					FailureThreshold: 5,
					Timeout:          Duration(500 * time.Millisecond),
				},
			},
			wantErr: true,
			errMsg:  "circuitBreaker.timeout must be >= 1s to prevent thrashing, got 500ms",
		},
		{
			name: "invalid partial failure mode",
			fh: &FailureHandlingConfig{
				HealthCheckInterval: Duration(30 * time.Second),
				UnhealthyThreshold:  3,
				PartialFailureMode:  "invalid",
			},
			wantErr: true,
			errMsg:  "partialFailureMode must be one of: fail, best_effort",
		},
		{
			name: "negative health check interval",
			fh: &FailureHandlingConfig{
				HealthCheckInterval: Duration(-1 * time.Second),
				UnhealthyThreshold:  3,
				PartialFailureMode:  "fail",
			},
			wantErr: true,
			errMsg:  "healthCheckInterval must be positive",
		},
		{
			name: "negative unhealthy threshold",
			fh: &FailureHandlingConfig{
				HealthCheckInterval: Duration(30 * time.Second),
				UnhealthyThreshold:  -1,
				PartialFailureMode:  "fail",
			},
			wantErr: true,
			errMsg:  "unhealthyThreshold must be positive",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v := NewValidator()
			err := v.validateFailureHandling(tt.fh)

			if (err != nil) != tt.wantErr {
				t.Errorf("validateFailureHandling() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr && err != nil && tt.errMsg != "" {
				if !strings.Contains(err.Error(), tt.errMsg) {
					t.Errorf("validateFailureHandling() error message = %v, want to contain %v", err.Error(), tt.errMsg)
				}
			}
		})
	}
}

func TestValidator_ValidateOperationalTimeouts(t *testing.T) {
	t.Parallel()

	const (
		def      = Duration(30 * time.Second)
		fiveSec  = Duration(5 * time.Second)
		tenSec   = Duration(10 * time.Second)
		negative = Duration(-time.Second)
	)

	tests := []struct {
		name     string
		timeouts *TimeoutConfig
		errMsg   string // empty means valid
	}{
		{name: "only default is valid", timeouts: &TimeoutConfig{Default: def}},
		{
			name:     "zero default is rejected",
			timeouts: &TimeoutConfig{},
			errMsg:   "operational.timeouts.default must be positive",
		},
		{
			name:     "non-positive per-workload timeout is rejected",
			timeouts: &TimeoutConfig{Default: def, PerWorkload: map[string]Duration{"github": 0}},
			errMsg:   "operational.timeouts.perWorkload.github must be positive",
		},
		{
			name:     "negative backendInit is rejected",
			timeouts: &TimeoutConfig{Default: def, BackendInit: negative},
			errMsg:   "operational.timeouts.backendInit must not be negative",
		},
		{
			name:     "negative sessionInit is rejected",
			timeouts: &TimeoutConfig{Default: def, SessionInit: negative},
			errMsg:   "operational.timeouts.sessionInit must not be negative",
		},
		{
			name:     "sessionInit shorter than backendInit is rejected",
			timeouts: &TimeoutConfig{Default: def, BackendInit: tenSec, SessionInit: fiveSec},
			errMsg:   "operational.timeouts.sessionInit must not be shorter than operational.timeouts.backendInit",
		},
		{
			name:     "sessionInit longer than backendInit is valid",
			timeouts: &TimeoutConfig{Default: def, BackendInit: fiveSec, SessionInit: tenSec},
		},
		{
			name:     "sessionInit equal to backendInit is valid",
			timeouts: &TimeoutConfig{Default: def, BackendInit: fiveSec, SessionInit: fiveSec},
		},
		{
			name:     "sessionInit unset with backendInit set is valid",
			timeouts: &TimeoutConfig{Default: def, BackendInit: tenSec},
		},
		{
			name:     "sessionInit set with backendInit unset is valid",
			timeouts: &TimeoutConfig{Default: def, SessionInit: fiveSec},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := NewValidator().validateOperational(&OperationalConfig{Timeouts: tt.timeouts})
			if tt.errMsg == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.errMsg)
		})
	}
}

func TestValidateCodeMode(t *testing.T) {
	t.Parallel()
	zero, two, negative := 0, 2, -1
	tests := []struct {
		name    string
		in      *CodeModeConfig
		wantErr bool
	}{
		{name: "unset", in: nil},
		{name: "maxConcurrentScripts unset", in: &CodeModeConfig{Enabled: true}},
		{name: "zero maxConcurrentScripts removes the cap", in: &CodeModeConfig{MaxConcurrentScripts: &zero}},
		{name: "positive maxConcurrentScripts", in: &CodeModeConfig{MaxConcurrentScripts: &two}},
		{name: "negative maxConcurrentScripts", in: &CodeModeConfig{MaxConcurrentScripts: &negative}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validateCodeMode(tt.in)
			if tt.wantErr {
				require.ErrorContains(t, err, "codeMode.maxConcurrentScripts must not be negative")
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestValidateAuthServerIntegration(t *testing.T) {
	t.Parallel()

	optionalUpstream := false

	// Helper to build a minimal valid auth server RunConfig.
	validASRunConfig := func(issuer string, upstreamName string) *authserver.RunConfig {
		return &authserver.RunConfig{
			Issuer: issuer,
			Upstreams: []authserver.UpstreamRunConfig{
				{Name: upstreamName, Type: authserver.UpstreamProviderTypeOIDC},
			},
			AllowedAudiences: []string{"https://my-vmcp"},
		}
	}

	tests := []struct {
		name    string
		cfg     *Config
		rc      *authserver.RunConfig
		wantErr bool
		errMsg  string
	}{
		{
			name: "mode_a_no_auth_server_passes",
			cfg: &Config{
				OutgoingAuth: &OutgoingAuthConfig{
					Source: "inline",
					Default: &authtypes.BackendAuthStrategy{
						Type: authtypes.StrategyTypeUnauthenticated,
					},
				},
			},
			rc:      nil,
			wantErr: false,
		},
		{
			name: "v01_upstream_inject_without_auth_server",
			cfg: &Config{
				OutgoingAuth: &OutgoingAuthConfig{
					Source: "inline",
					Backends: map[string]*authtypes.BackendAuthStrategy{
						"github-tools": {
							Type: authtypes.StrategyTypeUpstreamInject,
							UpstreamInject: &authtypes.UpstreamInjectConfig{
								ProviderName: "github",
							},
						},
					},
				},
			},
			rc:      nil,
			wantErr: true,
			errMsg:  "upstream_inject requires an embedded auth server",
		},
		{
			name: "v02_provider_not_in_upstreams",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{
					Type: IncomingAuthTypeOIDC,
					OIDC: &OIDCConfig{
						Issuer:   "http://localhost:9090",
						Audience: "https://my-vmcp",
					},
				},
				OutgoingAuth: &OutgoingAuthConfig{
					Source: "inline",
					Backends: map[string]*authtypes.BackendAuthStrategy{
						"github-tools": {
							Type: authtypes.StrategyTypeUpstreamInject,
							UpstreamInject: &authtypes.UpstreamInjectConfig{
								ProviderName: "github",
							},
						},
					},
				},
			},
			rc: &authserver.RunConfig{
				Issuer: "http://localhost:9090",
				Upstreams: []authserver.UpstreamRunConfig{
					{Name: "entra", Type: authserver.UpstreamProviderTypeOIDC},
				},
				AllowedAudiences: []string{"https://my-vmcp"},
			},
			wantErr: true,
			errMsg:  "not found in auth server upstreams",
		},
		{
			name: "v04_issuer_mismatch",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{
					Type: IncomingAuthTypeOIDC,
					OIDC: &OIDCConfig{
						Issuer:   "http://localhost:8080",
						Audience: "https://my-vmcp",
					},
				},
				OutgoingAuth: &OutgoingAuthConfig{
					Source: "inline",
				},
			},
			rc:      validASRunConfig("http://localhost:9090", "default"),
			wantErr: true,
			errMsg:  "issuer mismatch",
		},
		{
			name: "v05_empty_issuer",
			cfg: &Config{
				OutgoingAuth: &OutgoingAuthConfig{
					Source: "inline",
				},
			},
			rc: &authserver.RunConfig{
				Issuer: "",
				Upstreams: []authserver.UpstreamRunConfig{
					{Name: "default", Type: authserver.UpstreamProviderTypeOIDC},
				},
			},
			wantErr: true,
			errMsg:  "issuer is required",
		},
		{
			name: "v05_no_upstreams",
			cfg: &Config{
				OutgoingAuth: &OutgoingAuthConfig{
					Source: "inline",
				},
			},
			rc: &authserver.RunConfig{
				Issuer:    "http://localhost:9090",
				Upstreams: nil,
			},
			wantErr: true,
			errMsg:  "at least one upstream",
		},
		{
			name: "zero upstreams with SPIFFE client association",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{Type: IncomingAuthTypeOIDC, OIDC: &OIDCConfig{
					Issuer: "http://localhost:9090", Audience: "https://my-vmcp",
				}},
				OutgoingAuth: &OutgoingAuthConfig{Source: "inline"},
			},
			rc: &authserver.RunConfig{
				Issuer:           "http://localhost:9090",
				AllowedAudiences: []string{"https://my-vmcp"},
				InboundGrants: &authserver.InboundGrantsRunConfig{
					SPIFFEClientAuth: []authserver.SPIFFEClientAuthRunConfig{{ClientID: "spiffe-client"}},
				},
			},
			wantErr: false,
		},
		{
			name: "zero upstreams with canonical token exchange and no delegate clients",
			cfg: &Config{
				OutgoingAuth: &OutgoingAuthConfig{Source: "inline"},
			},
			rc: &authserver.RunConfig{
				Issuer: "http://localhost:9090",
				InboundGrants: &authserver.InboundGrantsRunConfig{
					TokenExchange: &authserver.TokenExchangeInboundGrantRunConfig{},
				},
			},
			wantErr: true,
			errMsg:  "at least one upstream",
		},
		{
			name: "zero upstreams with legacy and canonical delegate clients",
			cfg: &Config{
				OutgoingAuth: &OutgoingAuthConfig{Source: "inline"},
			},
			rc: &authserver.RunConfig{
				Issuer:          "http://localhost:9090",
				DelegateClients: []authserver.DelegateClientRunConfig{{ClientID: "legacy-client"}},
				InboundGrants: &authserver.InboundGrantsRunConfig{
					TokenExchange: &authserver.TokenExchangeInboundGrantRunConfig{
						DelegateClients: []authserver.DelegateClientRunConfig{{ClientID: "canonical-client"}},
					},
				},
			},
			wantErr: true,
			errMsg:  "inbound grants are invalid",
		},
		{
			name: "zero upstreams with delegate client",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{Type: IncomingAuthTypeOIDC, OIDC: &OIDCConfig{
					Issuer: "http://localhost:9090", Audience: "https://my-vmcp",
				}},
				OutgoingAuth: &OutgoingAuthConfig{Source: "inline"},
			},
			rc: &authserver.RunConfig{
				Issuer:           "http://localhost:9090",
				AllowedAudiences: []string{"https://my-vmcp"},
				DelegateClients:  []authserver.DelegateClientRunConfig{{ClientID: "delegate-client"}},
			},
			wantErr: false,
		},
		{
			name: "zero upstreams with canonical delegate client",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{Type: IncomingAuthTypeOIDC, OIDC: &OIDCConfig{
					Issuer: "http://localhost:9090", Audience: "https://my-vmcp",
				}},
				OutgoingAuth: &OutgoingAuthConfig{Source: "inline"},
			},
			rc: &authserver.RunConfig{
				Issuer:           "http://localhost:9090",
				AllowedAudiences: []string{"https://my-vmcp"},
				InboundGrants: &authserver.InboundGrantsRunConfig{
					TokenExchange: &authserver.TokenExchangeInboundGrantRunConfig{
						DelegateClients: []authserver.DelegateClientRunConfig{{ClientID: "delegate-client"}},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "zero upstreams with canonical JWT bearer policy",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{Type: IncomingAuthTypeOIDC, OIDC: &OIDCConfig{
					Issuer: "http://localhost:9090", Audience: "https://my-vmcp",
				}},
				OutgoingAuth: &OutgoingAuthConfig{Source: "inline"},
			},
			rc: &authserver.RunConfig{
				Issuer:           "http://localhost:9090",
				AllowedAudiences: []string{"https://my-vmcp"},
				TrustedIssuers: []tokenexchange.TrustedIssuer{{
					Name:      "idp",
					IssuerURL: "https://issuer.example.com",
				}},
				InboundGrants: &authserver.InboundGrantsRunConfig{
					JWTBearer: &authserver.JWTBearerInboundGrantRunConfig{
						IssuerPolicies: []authserver.JWTBearerIssuerPolicyRunConfig{{
							IssuerRef: "idp", MaxAssertionAge: "5m",
						}},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "zero upstreams with JWT bearer trusted issuer",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{Type: IncomingAuthTypeOIDC, OIDC: &OIDCConfig{
					Issuer: "http://localhost:9090", Audience: "https://my-vmcp",
				}},
				OutgoingAuth: &OutgoingAuthConfig{Source: "inline"},
			},
			rc: &authserver.RunConfig{
				Issuer:           "http://localhost:9090",
				AllowedAudiences: []string{"https://my-vmcp"},
				TrustedIssuers: []tokenexchange.TrustedIssuer{{
					IssuerURL:      "https://issuer.example.com",
					JWTBearerGrant: &tokenexchange.JWTBearerGrantPolicy{},
				}},
			},
			wantErr: false,
		},
		{
			name: "v07_audience_not_in_allowed",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{
					Type: IncomingAuthTypeOIDC,
					OIDC: &OIDCConfig{
						Issuer:   "http://localhost:9090",
						Audience: "https://my-app",
					},
				},
				OutgoingAuth: &OutgoingAuthConfig{
					Source: "inline",
				},
			},
			rc: &authserver.RunConfig{
				Issuer: "http://localhost:9090",
				Upstreams: []authserver.UpstreamRunConfig{
					{Name: "default", Type: authserver.UpstreamProviderTypeOIDC},
				},
				AllowedAudiences: []string{"https://other"},
			},
			wantErr: true,
			errMsg:  "not in auth server's allowed audiences",
		},
		{
			name: "v09_auth_server_requires_oidc_incoming",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{
					Type: IncomingAuthTypeAnonymous,
				},
				OutgoingAuth: &OutgoingAuthConfig{
					Source: "inline",
				},
			},
			rc:      validASRunConfig("http://localhost:9090", "default"),
			wantErr: true,
			errMsg:  "embedded auth server requires OIDC incoming auth",
		},
		{
			name: "v13_empty_allowed_audiences",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{
					Type: IncomingAuthTypeOIDC,
					OIDC: &OIDCConfig{
						Issuer:   "http://localhost:9090",
						Audience: "https://my-vmcp",
					},
				},
				OutgoingAuth: &OutgoingAuthConfig{
					Source: "inline",
				},
			},
			rc: &authserver.RunConfig{
				Issuer: "http://localhost:9090",
				Upstreams: []authserver.UpstreamRunConfig{
					{Name: "default", Type: authserver.UpstreamProviderTypeOIDC},
				},
				AllowedAudiences: nil,
			},
			wantErr: true,
			errMsg:  "at least one allowed audience",
		},
		{
			name: "v02_empty_upstream_name_matches_default",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{
					Type: IncomingAuthTypeOIDC,
					OIDC: &OIDCConfig{
						Issuer:   "http://localhost:9090",
						Audience: "https://my-vmcp",
					},
				},
				OutgoingAuth: &OutgoingAuthConfig{
					Source: "inline",
					Backends: map[string]*authtypes.BackendAuthStrategy{
						"my-backend": {
							Type: authtypes.StrategyTypeUpstreamInject,
							UpstreamInject: &authtypes.UpstreamInjectConfig{
								ProviderName: "default",
							},
						},
					},
				},
			},
			rc: &authserver.RunConfig{
				Issuer: "http://localhost:9090",
				Upstreams: []authserver.UpstreamRunConfig{
					{Name: "", Type: authserver.UpstreamProviderTypeOIDC}, // empty name → "default"
				},
				AllowedAudiences: []string{"https://my-vmcp"},
			},
			wantErr: false,
		},
		{
			name: "upstream_inject_as_default_strategy",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{
					Type: IncomingAuthTypeOIDC,
					OIDC: &OIDCConfig{
						Issuer:   "http://localhost:9090",
						Audience: "https://my-vmcp",
					},
				},
				OutgoingAuth: &OutgoingAuthConfig{
					Source: "inline",
					Default: &authtypes.BackendAuthStrategy{
						Type: authtypes.StrategyTypeUpstreamInject,
						UpstreamInject: &authtypes.UpstreamInjectConfig{
							ProviderName: "github",
						},
					},
				},
			},
			rc:      validASRunConfig("http://localhost:9090", "github"),
			wantErr: false,
		},
		{
			name: "upstream_inject_default_provider_not_found",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{
					Type: IncomingAuthTypeOIDC,
					OIDC: &OIDCConfig{
						Issuer:   "http://localhost:9090",
						Audience: "https://my-vmcp",
					},
				},
				OutgoingAuth: &OutgoingAuthConfig{
					Source: "inline",
					Default: &authtypes.BackendAuthStrategy{
						Type: authtypes.StrategyTypeUpstreamInject,
						UpstreamInject: &authtypes.UpstreamInjectConfig{
							ProviderName: "nonexistent",
						},
					},
				},
			},
			rc:      validASRunConfig("http://localhost:9090", "github"),
			wantErr: true,
			errMsg:  "not found in auth server upstreams",
		},
		{
			name: "upstream_callback_route_with_trailing_slash",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{
					Type: IncomingAuthTypeOIDC,
					OIDC: &OIDCConfig{
						Issuer:   "http://localhost:9090",
						Audience: "https://my-vmcp",
					},
				},
				OutgoingAuth: &OutgoingAuthConfig{
					Source: "inline",
				},
			},
			rc: &authserver.RunConfig{
				Issuer: "http://localhost:9090",
				Upstreams: []authserver.UpstreamRunConfig{
					{Name: "corp", Type: authserver.UpstreamProviderTypeOIDC},
					{Name: "github", Type: authserver.UpstreamProviderTypeOAuth2,
						OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
							RedirectURI: "http://localhost:9090/oauth/callback/github/",
						}},
				},
				AllowedAudiences: []string{"https://my-vmcp"},
			},
			wantErr: true,
			errMsg:  `upstream "github": the redirect URI`,
		},
		{
			name: "valid_mode_b_config",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{
					Type: IncomingAuthTypeOIDC,
					OIDC: &OIDCConfig{
						Issuer:   "http://localhost:9090",
						Audience: "https://my-vmcp",
					},
				},
				OutgoingAuth: &OutgoingAuthConfig{
					Source: "inline",
					Backends: map[string]*authtypes.BackendAuthStrategy{
						"github-tools": {
							Type: authtypes.StrategyTypeUpstreamInject,
							UpstreamInject: &authtypes.UpstreamInjectConfig{
								ProviderName: "github",
							},
						},
					},
				},
			},
			rc: &authserver.RunConfig{
				Issuer: "http://localhost:9090",
				Upstreams: []authserver.UpstreamRunConfig{
					{Name: "github", Type: authserver.UpstreamProviderTypeOIDC},
				},
				AllowedAudiences: []string{"https://my-vmcp"},
			},
			wantErr: false,
		},
		{
			name: "primary_upstream_optional_rejected",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{
					Type: IncomingAuthTypeOIDC,
					OIDC: &OIDCConfig{
						Issuer:   "http://localhost:9090",
						Audience: "https://my-vmcp",
					},
					Authz: &AuthzConfig{Type: "cedar", PrimaryUpstreamProvider: "partner"},
				},
			},
			rc: &authserver.RunConfig{
				Issuer: "http://localhost:9090",
				Upstreams: []authserver.UpstreamRunConfig{
					{Name: "github", Type: authserver.UpstreamProviderTypeOIDC},
					{Name: "partner", Type: authserver.UpstreamProviderTypeOIDC, Required: &optionalUpstream},
				},
				AllowedAudiences: []string{"https://my-vmcp"},
			},
			wantErr: true,
			errMsg:  "the primary upstream must be required",
		},
		{
			name: "primary_upstream_required_with_optional_sibling",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{
					Type: IncomingAuthTypeOIDC,
					OIDC: &OIDCConfig{
						Issuer:   "http://localhost:9090",
						Audience: "https://my-vmcp",
					},
					Authz: &AuthzConfig{Type: "cedar", PrimaryUpstreamProvider: "github"},
				},
			},
			rc: &authserver.RunConfig{
				Issuer: "http://localhost:9090",
				Upstreams: []authserver.UpstreamRunConfig{
					{Name: "github", Type: authserver.UpstreamProviderTypeOIDC},
					{Name: "partner", Type: authserver.UpstreamProviderTypeOIDC, Required: &optionalUpstream},
				},
				AllowedAudiences: []string{"https://my-vmcp"},
			},
			wantErr: false,
		},
		{
			name: "optional_upstream_without_primary_upstream_provider",
			cfg: &Config{
				IncomingAuth: &IncomingAuthConfig{
					Type: IncomingAuthTypeOIDC,
					OIDC: &OIDCConfig{
						Issuer:   "http://localhost:9090",
						Audience: "https://my-vmcp",
					},
					Authz: &AuthzConfig{Type: "cedar"},
				},
			},
			rc: &authserver.RunConfig{
				Issuer: "http://localhost:9090",
				Upstreams: []authserver.UpstreamRunConfig{
					{Name: "github", Type: authserver.UpstreamProviderTypeOIDC},
					{Name: "partner", Type: authserver.UpstreamProviderTypeOIDC, Required: &optionalUpstream},
				},
				AllowedAudiences: []string{"https://my-vmcp"},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateAuthServerIntegration(tt.cfg, tt.rc)

			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateAuthServerIntegration() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr && err != nil && tt.errMsg != "" {
				if !strings.Contains(err.Error(), tt.errMsg) {
					t.Errorf("ValidateAuthServerIntegration() error message = %v, want to contain %v", err.Error(), tt.errMsg)
				}
			}
		})
	}
}

func TestValidator_ValidatePassthroughHeaders(t *testing.T) {
	t.Parallel()

	// validBaseConfig returns a minimally-valid Config so that only
	// passthroughHeaders validation is under test.
	validBaseConfig := func(headers []string) *Config {
		return &Config{
			Name:  "test-vmcp",
			Group: "test-group",
			IncomingAuth: &IncomingAuthConfig{
				Type: "anonymous",
			},
			OutgoingAuth: &OutgoingAuthConfig{
				Source: "inline",
			},
			Aggregation: &AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyPrefix,
				ConflictResolutionConfig: &ConflictResolutionConfig{
					PrefixFormat: "{workload}_",
				},
			},
			PassthroughHeaders: headers,
		}
	}

	tests := []struct {
		name    string
		headers []string
		wantErr bool
		errMsg  string
	}{
		{
			// nil and []string{} both produce zero iterations in range — same code path.
			name:    "nil slice is valid",
			headers: nil,
			wantErr: false,
		},
		{
			name:    "valid header names",
			headers: []string{"x-env", "x-litellm-api-key"},
			wantErr: false,
		},
		{
			// Restricted-header check uses middleware.RestrictedHeaders[canonical]; one
			// case covers the branch. Canonicalization (e.g. "x-forwarded-for" → canonical)
			// is verified by TestCaptureForwardedHeadersMiddleware.
			name:    "X-Forwarded-For is restricted",
			headers: []string{"X-Forwarded-For"},
			wantErr: true,
			errMsg:  "X-Forwarded-For",
		},
		{
			// Documented contract (virtualmcpserver-api.md): Authorization is
			// rejected at startup. Forwarding caller-supplied credentials
			// verbatim to every backend is a credential-leak footgun.
			name:    "Authorization is restricted",
			headers: []string{"authorization"},
			wantErr: true,
			errMsg:  "Authorization",
		},
		{
			name:    "Cookie is restricted",
			headers: []string{"Cookie"},
			wantErr: true,
			errMsg:  "Cookie",
		},
		{
			name:    "empty string header name is rejected",
			headers: []string{""},
			wantErr: true,
			errMsg:  "passthroughHeaders",
		},
		{
			name:    "header name with CRLF injection is rejected",
			headers: []string{"X-My-Header\r\nX-Injected: evil"},
			wantErr: true,
			errMsg:  "passthroughHeaders",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v := NewValidator()
			err := v.Validate(validBaseConfig(tt.headers))

			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidator_ValidateInstructions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		instructions *instructions.Config
		errMsg       string
	}{
		{name: "unset is valid"},
		{name: "valid", instructions: &instructions.Config{Mode: instructions.ModePrepend, Value: "policy"}},
		{name: "unknown mode", instructions: &instructions.Config{Mode: "after", Value: "policy"}, errMsg: "instructions: invalid instructions mode"},
		{name: "empty value", instructions: &instructions.Config{}, errMsg: "instructions: instructions value must not be empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := &Config{
				Name:         "test-vmcp",
				Group:        "test-group",
				IncomingAuth: &IncomingAuthConfig{Type: "anonymous"},
				OutgoingAuth: &OutgoingAuthConfig{Source: "inline"},
				Aggregation: &AggregationConfig{
					ConflictResolution:       vmcp.ConflictStrategyPrefix,
					ConflictResolutionConfig: &ConflictResolutionConfig{PrefixFormat: "{workload}_"},
				},
				Instructions: tt.instructions,
			}
			err := NewValidator().Validate(cfg)
			if tt.errMsg == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.errMsg)
		})
	}
}

func TestValidator_ValidateStaticBackends(t *testing.T) {
	t.Parallel()
	v := NewValidator()

	tests := []struct {
		name     string
		backends []StaticBackendConfig
		wantErr  bool
		errMsg   string // substring that must appear in the error message
	}{
		{
			name:     "nil backends is valid",
			backends: nil,
			wantErr:  false,
		},
		{
			name:     "empty backends is valid",
			backends: []StaticBackendConfig{},
			wantErr:  false,
		},
		{
			name: "valid entry backend with CA bundle",
			backends: []StaticBackendConfig{
				{
					Type:         "entry",
					CABundlePath: "/etc/toolhive/ca-bundles/test/ca.crt",
				},
			},
			wantErr: false,
		},
		{
			name: "valid entry backend without CA bundle",
			backends: []StaticBackendConfig{
				{
					Type:         "entry",
					CABundlePath: "",
				},
			},
			wantErr: false,
		},
		{
			name: "valid container backend with empty type",
			backends: []StaticBackendConfig{
				{
					Type:         "",
					CABundlePath: "",
				},
			},
			wantErr: false,
		},
		{
			name: "invalid backend type",
			backends: []StaticBackendConfig{
				{
					Type: "unknown",
				},
			},
			wantErr: true,
			errMsg:  "backends[0].type must be empty or",
		},
		{
			name: "CA bundle on non-entry backend",
			backends: []StaticBackendConfig{
				{
					Type:         "",
					CABundlePath: "/some/path",
				},
			},
			wantErr: true,
			errMsg:  "caBundlePath is only valid when type is",
		},
		{
			name: "path traversal in CA bundle",
			backends: []StaticBackendConfig{
				{
					Type:         "entry",
					CABundlePath: "/etc/../secret/ca.crt",
				},
			},
			wantErr: true,
			errMsg:  "contains invalid path characters",
		},
		{
			name: "null byte in CA bundle",
			backends: []StaticBackendConfig{
				{
					Type:         "entry",
					CABundlePath: "/etc/ca\x00.crt",
				},
			},
			wantErr: true,
			errMsg:  "contains invalid path characters",
		},
		{
			name: "relative CA bundle path",
			backends: []StaticBackendConfig{
				{
					Type:         "entry",
					CABundlePath: "relative/ca.crt",
				},
			},
			wantErr: true,
			errMsg:  "must be an absolute path",
		},
		{
			name: "second backend invalid",
			backends: []StaticBackendConfig{
				{
					Type: "entry",
				},
				{
					Type: "invalid",
				},
			},
			wantErr: true,
			errMsg:  "backends[1]",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := v.validateStaticBackends(tt.backends)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidateProxyTokenHeader(t *testing.T) {
	t.Parallel()

	cfgWith := func(tokenHeader, introspectionURL string, headers ...string) *Config {
		return &Config{
			IncomingAuth: &IncomingAuthConfig{
				Type: IncomingAuthTypeOIDC,
				OIDC: &OIDCConfig{
					Issuer:           "https://team.example.com",
					Audience:         "app-audience",
					IntrospectionURL: introspectionURL,
					TokenHeader:      tokenHeader,
				},
			},
			PassthroughHeaders: headers,
		}
	}

	tests := []struct {
		name    string
		cfg     *Config
		wantErr string
	}{
		{
			name:    "the proxy token header carries the credential, so it is not forwarded",
			cfg:     cfgWith("Cf-Access-Jwt-Assertion", "", "Cf-Access-Jwt-Assertion"),
			wantErr: "cannot be forwarded",
		},
		{
			name:    "the passthrough comparison ignores case",
			cfg:     cfgWith("Cf-Access-Jwt-Assertion", "", "cf-access-jwt-assertion"),
			wantErr: "cannot be forwarded",
		},
		{
			name:    "introspection cannot be combined with a proxy header",
			cfg:     cfgWith("Cf-Access-Jwt-Assertion", "https://team.example.com/introspect"),
			wantErr: "introspectionUrl cannot be used with tokenHeader",
		},
		{
			name:    "an invalid header name is refused",
			cfg:     cfgWith("Bad Header", ""),
			wantErr: "not a valid HTTP header name",
		},
		{
			name: "other headers are still forwarded",
			cfg:  cfgWith("Cf-Access-Jwt-Assertion", "", "X-Env"),
		},
		{
			name: "without a token header the same name is an ordinary header",
			cfg:  cfgWith("", "", "Cf-Access-Jwt-Assertion"),
		},
		{
			name: "Authorization keeps introspection available",
			cfg:  cfgWith("Authorization", "https://team.example.com/introspect"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateProxyTokenHeader(tt.cfg)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestValidateAuthServerIntegration_ProxyTokenHeader(t *testing.T) {
	t.Parallel()

	rc := &authserver.RunConfig{
		Issuer: "http://localhost:9090",
		Upstreams: []authserver.UpstreamRunConfig{
			{Name: "entra", Type: authserver.UpstreamProviderTypeOIDC},
		},
		AllowedAudiences: []string{"https://my-vmcp"},
	}
	cfgWith := func(tokenHeader string) *Config {
		return &Config{
			IncomingAuth: &IncomingAuthConfig{
				Type: IncomingAuthTypeOIDC,
				OIDC: &OIDCConfig{
					Issuer:      "http://localhost:9090",
					Audience:    "https://my-vmcp",
					TokenHeader: tokenHeader,
				},
			},
		}
	}

	err := ValidateAuthServerIntegration(cfgWith("Cf-Access-Jwt-Assertion"), rc)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot be used with the embedded auth server")

	require.NoError(t, ValidateAuthServerIntegration(cfgWith("Authorization"), rc),
		"an explicit Authorization header keeps the default behaviour")
	require.NoError(t, ValidateAuthServerIntegration(cfgWith("Cf-Access-Jwt-Assertion"), nil),
		"without the embedded auth server the token header is allowed")

	// Standalone vmcp serve calls the token-header check on its own.
	require.Error(t, ValidateAuthServerTokenHeader(cfgWith("Cf-Access-Jwt-Assertion"), rc))
	require.NoError(t, ValidateAuthServerTokenHeader(cfgWith("Cf-Access-Jwt-Assertion"), nil))
}
