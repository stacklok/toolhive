// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1/v1beta1test"
	"github.com/stacklok/toolhive/cmd/thv-operator/internal/testutil"
	ctrlutil "github.com/stacklok/toolhive/cmd/thv-operator/pkg/controllerutil"
	"github.com/stacklok/toolhive/pkg/auth/obo"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	vmcpconfig "github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/workloads"
)

// TestConvertExternalAuthConfigToStrategy tests the conversion of MCPExternalAuthConfig to BackendAuthStrategy
func TestConvertExternalAuthConfigToStrategy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name               string
		externalAuthConfig *mcpv1beta1.MCPExternalAuthConfig
		expectError        bool
		validate           func(*testing.T, *authtypes.BackendAuthStrategy)
	}{
		{
			name: "obo uses a per-config client secret env var",
			externalAuthConfig: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "obo-backend-a", Namespace: "default"},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeOBO,
					OBO: &mcpv1beta1.OBOConfig{
						TenantID:        "contoso.onmicrosoft.com",
						ClientID:        "client-id",
						ClientSecretRef: &mcpv1beta1.SecretKeyRef{Name: "obo-secret", Key: "client-secret"},
						Scopes:          []string{"api://backend/.default"},
					},
				},
			},
			validate: func(t *testing.T, strategy *authtypes.BackendAuthStrategy) {
				t.Helper()
				require.NotNil(t, strategy.OBO)
				assert.Equal(t, authtypes.StrategyTypeOBO, strategy.Type)
				assert.Equal(t, "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token",
					strategy.OBO.TokenURL)
				assert.Equal(t, ctrlutil.GenerateUniqueOBOSecretEnvVarName("obo-backend-a"), strategy.OBO.ClientSecretEnv,
					"must match the env var getExternalAuthConfigSecretEnvVars mounts")
				assert.Empty(t, strategy.OBO.ClientSecret, "the secret value must not be inlined in inline mode")
			},
		},
		{
			name: "token exchange with all fields",
			externalAuthConfig: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-auth-config",
					Namespace: "default",
				},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
					TokenExchange: &mcpv1beta1.TokenExchangeConfig{
						TokenURL:                "https://oauth.example.com/token",
						ClientID:                "test-client-id",
						ClientSecretRef:         &mcpv1beta1.SecretKeyRef{Name: "test-secret", Key: "client-secret"},
						Audience:                "backend-service",
						Scopes:                  []string{"read", "write"},
						SubjectTokenType:        "access_token",
						ExternalTokenHeaderName: "X-Upstream-Token",
					},
				},
			},
			validate: func(t *testing.T, strategy *authtypes.BackendAuthStrategy) {
				t.Helper()
				assert.Equal(t, "token_exchange", strategy.Type)
				assert.NotNil(t, strategy.TokenExchange)
				assert.Equal(t, "https://oauth.example.com/token", strategy.TokenExchange.TokenURL)
				assert.Equal(t, "test-client-id", strategy.TokenExchange.ClientID)
				// Env var name is unique per ExternalAuthConfig to avoid conflicts
				assert.Equal(t, "TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_TEST_AUTH_CONFIG", strategy.TokenExchange.ClientSecretEnv)
				assert.Equal(t, "backend-service", strategy.TokenExchange.Audience)
				assert.Equal(t, []string{"read", "write"}, strategy.TokenExchange.Scopes)
				assert.Equal(t, "urn:ietf:params:oauth:token-type:access_token", strategy.TokenExchange.SubjectTokenType)
			},
		},
		{
			name: "token exchange with minimal fields",
			externalAuthConfig: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "minimal-auth",
					Namespace: "default",
				},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
					TokenExchange: &mcpv1beta1.TokenExchangeConfig{
						TokenURL: "https://oauth.example.com/token",
						Audience: "backend-service",
					},
				},
			},
			validate: func(t *testing.T, strategy *authtypes.BackendAuthStrategy) {
				t.Helper()
				assert.Equal(t, "token_exchange", strategy.Type)
				assert.NotNil(t, strategy.TokenExchange)
				assert.Equal(t, "https://oauth.example.com/token", strategy.TokenExchange.TokenURL)
				assert.Equal(t, "backend-service", strategy.TokenExchange.Audience)
				// Optional fields should not be present
				assert.Empty(t, strategy.TokenExchange.ClientID)
				assert.Empty(t, strategy.TokenExchange.ClientSecretEnv)
				assert.Nil(t, strategy.TokenExchange.Scopes)
				assert.Empty(t, strategy.TokenExchange.SubjectTokenType)
			},
		},
		{
			name: "token exchange with id_token type",
			externalAuthConfig: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "id-token-auth",
					Namespace: "default",
				},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
					TokenExchange: &mcpv1beta1.TokenExchangeConfig{
						TokenURL:         "https://oauth.example.com/token",
						Audience:         "backend-service",
						SubjectTokenType: "id_token",
					},
				},
			},
			validate: func(t *testing.T, strategy *authtypes.BackendAuthStrategy) {
				t.Helper()
				assert.NotNil(t, strategy.TokenExchange)
				assert.Equal(t, "urn:ietf:params:oauth:token-type:id_token", strategy.TokenExchange.SubjectTokenType)
			},
		},
		{
			name: "token exchange with nil TokenExchange config",
			externalAuthConfig: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "nil-config",
					Namespace: "default",
				},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
					// TokenExchange is nil
				},
			},
			expectError: true,
		},
		{
			name: "header injection",
			externalAuthConfig: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "header-auth",
					Namespace: "default",
				},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeHeaderInjection,
					HeaderInjection: &mcpv1beta1.HeaderInjectionConfig{
						HeaderName: "X-API-Key",
						ValueSecretRef: &mcpv1beta1.SecretKeyRef{
							Name: "api-key-secret",
							Key:  "api-key",
						},
					},
				},
			},
			validate: func(t *testing.T, strategy *authtypes.BackendAuthStrategy) {
				t.Helper()
				assert.Equal(t, "header_injection", strategy.Type)
				assert.NotNil(t, strategy.HeaderInjection)
				assert.Equal(t, "X-API-Key", strategy.HeaderInjection.HeaderName)
				// Secrets are mounted as env vars, not resolved into ConfigMap
				// Env var name is unique per ExternalAuthConfig to avoid conflicts
				assert.Equal(t, "TOOLHIVE_HEADER_INJECTION_VALUE_HEADER_AUTH", strategy.HeaderInjection.HeaderValueEnv)
				assert.Empty(t, strategy.HeaderInjection.HeaderValue, "HeaderValue should not be set (secrets via env vars)")
			},
		},
		{
			name: "xaa with both secret refs sets env var names",
			externalAuthConfig: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "xaa-auth",
					Namespace: "default",
				},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeXAA,
					XAA: &mcpv1beta1.XAASpec{
						IDPTokenURL: "https://idp.example.com/token",
						IDPClientID: "idp-client",
						IDPClientSecretRef: &mcpv1beta1.SecretKeyRef{
							Name: "idp-secret",
							Key:  "client-secret",
						},
						TargetTokenURL: "https://target.example.com/token",
						TargetClientID: "target-client",
						TargetClientSecretRef: &mcpv1beta1.SecretKeyRef{
							Name: "target-secret",
							Key:  "client-secret",
						},
						TargetAudience: "https://target.example.com",
						TargetResource: "https://mcp.example.com",
					},
				},
			},
			validate: func(t *testing.T, strategy *authtypes.BackendAuthStrategy) {
				t.Helper()
				assert.Equal(t, authtypes.StrategyTypeXAA, strategy.Type)
				require.NotNil(t, strategy.XAA)
				assert.Equal(t, "TOOLHIVE_XAA_IDP_CLIENT_SECRET_XAA_AUTH", strategy.XAA.IDPClientSecretEnv)
				assert.Equal(t, "TOOLHIVE_XAA_TARGET_CLIENT_SECRET_XAA_AUTH", strategy.XAA.TargetClientSecretEnv)
				assert.Empty(t, strategy.XAA.IDPClientSecret, "IDPClientSecret should not be set (secrets via env vars)")
				assert.Empty(t, strategy.XAA.TargetClientSecret, "TargetClientSecret should not be set (secrets via env vars)")
			},
		},
		{
			name: "xaa with only idp secret ref",
			externalAuthConfig: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "xaa-idp-only",
					Namespace: "default",
				},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeXAA,
					XAA: &mcpv1beta1.XAASpec{
						IDPTokenURL: "https://idp.example.com/token",
						IDPClientID: "idp-client",
						IDPClientSecretRef: &mcpv1beta1.SecretKeyRef{
							Name: "idp-secret",
							Key:  "client-secret",
						},
						TargetTokenURL: "https://target.example.com/token",
						TargetAudience: "https://target.example.com",
						TargetResource: "https://mcp.example.com",
					},
				},
			},
			validate: func(t *testing.T, strategy *authtypes.BackendAuthStrategy) {
				t.Helper()
				require.NotNil(t, strategy.XAA)
				assert.Equal(t, "TOOLHIVE_XAA_IDP_CLIENT_SECRET_XAA_IDP_ONLY", strategy.XAA.IDPClientSecretEnv)
				assert.Empty(t, strategy.XAA.TargetClientSecretEnv)
			},
		},
		{
			name: "xaa with no secret refs leaves env vars empty",
			externalAuthConfig: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "xaa-no-secrets",
					Namespace: "default",
				},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeXAA,
					XAA: &mcpv1beta1.XAASpec{
						IDPTokenURL:    "https://idp.example.com/token",
						TargetTokenURL: "https://target.example.com/token",
						TargetAudience: "https://target.example.com",
						TargetResource: "https://mcp.example.com",
					},
				},
			},
			validate: func(t *testing.T, strategy *authtypes.BackendAuthStrategy) {
				t.Helper()
				require.NotNil(t, strategy.XAA)
				assert.Empty(t, strategy.XAA.IDPClientSecretEnv)
				assert.Empty(t, strategy.XAA.TargetClientSecretEnv)
			},
		},
		{
			name: "unsupported auth type",
			externalAuthConfig: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "unsupported",
					Namespace: "default",
				},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: "unsupported_type",
				},
			},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)

			// Set up fake client (no secrets needed - secrets are mounted as env vars, not resolved)
			fakeClient := fake.NewClientBuilder().WithScheme(scheme).Build()

			r := &VirtualMCPServerReconciler{
				Client:           fakeClient,
				Scheme:           scheme,
				PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
			}

			strategy, err := r.convertExternalAuthConfigToStrategy(tt.externalAuthConfig)

			if tt.expectError {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, strategy)
			if tt.validate != nil {
				tt.validate(t, strategy)
			}
		})
	}
}

// TestBuildOutgoingAuthConfig tests the buildOutgoingAuthConfig function
func TestBuildOutgoingAuthConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		vmcp             *mcpv1beta1.VirtualMCPServer
		mcpServers       []mcpv1beta1.MCPServer
		authConfigs      []mcpv1beta1.MCPExternalAuthConfig
		workloadNames    []workloads.TypedWorkload
		expectAuthErrors bool // Set to true if test expects auth config errors (non-fatal)
		validate         func(*testing.T, *vmcpconfig.OutgoingAuthConfig)
		validateErrors   func(*testing.T, []AuthConfigError) // Validate all auth errors (default, backend-specific, discovered)
	}{
		{
			name: "discovered mode with external auth config",
			vmcp: v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
					Source: "discovered",
				}),
			),
			mcpServers: []mcpv1beta1.MCPServer{
				*v1beta1test.NewMCPServer("backend-1", "default",
					v1beta1test.WithExternalAuthConfigRef("auth-config-1"),
				),
				*v1beta1test.NewMCPServer("backend-2", "default"), // No ExternalAuthConfigRef
			},
			authConfigs: []mcpv1beta1.MCPExternalAuthConfig{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "auth-config-1",
						Namespace: "default",
					},
					Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
						Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
						TokenExchange: &mcpv1beta1.TokenExchangeConfig{
							TokenURL: "https://oauth.example.com/token",
							Audience: "backend-service",
						},
					},
				},
			},
			workloadNames: []workloads.TypedWorkload{
				{
					Name: "backend-1",
					Type: workloads.WorkloadTypeMCPServer,
				},
				{
					Name: "backend-2",
					Type: workloads.WorkloadTypeMCPServer,
				},
			},
			validate: func(t *testing.T, config *vmcpconfig.OutgoingAuthConfig) {
				t.Helper()
				assert.Equal(t, "discovered", config.Source)
				// backend-1 should have auth config
				assert.Contains(t, config.Backends, "backend-1")
				assert.Equal(t, "token_exchange", config.Backends["backend-1"].Type)
				// backend-2 should not have auth config (no ExternalAuthConfigRef)
				assert.NotContains(t, config.Backends, "backend-2")
			},
		},
		{
			// The discovered-mode case from #5930: bearerToken works on the
			// MCPRemoteProxy itself but has no vMCP converter, so fronting that
			// proxy with a discovered-mode vMCP used to drop the backend with
			// only a log line. The failure must now be a per-backend condition
			// with the UnsupportedAuthType reason instead of a silent gap.
			name: "discovered mode reports unsupported auth type per backend",
			vmcp: v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
					Source: "discovered",
				}),
			),
			mcpServers: []mcpv1beta1.MCPServer{
				*v1beta1test.NewMCPServer("backend-1", "default",
					v1beta1test.WithExternalAuthConfigRef("bearer-auth"),
				),
			},
			authConfigs: []mcpv1beta1.MCPExternalAuthConfig{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "bearer-auth",
						Namespace: "default",
					},
					Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
						Type: mcpv1beta1.ExternalAuthTypeBearerToken,
						BearerToken: &mcpv1beta1.BearerTokenConfig{
							TokenSecretRef: &mcpv1beta1.SecretKeyRef{Name: "token-secret", Key: "token"},
						},
					},
				},
			},
			workloadNames: []workloads.TypedWorkload{
				{
					Name: "backend-1",
					Type: workloads.WorkloadTypeMCPServer,
				},
			},
			expectAuthErrors: true,
			validate: func(t *testing.T, config *vmcpconfig.OutgoingAuthConfig) {
				t.Helper()
				assert.NotContains(t, config.Backends, "backend-1",
					"an unsupported auth type must not produce a strategy")
			},
			validateErrors: func(t *testing.T, authErrors []AuthConfigError) {
				t.Helper()
				require.Len(t, authErrors, 1)
				assert.Equal(t, "backend-1", authErrors[0].BackendName)
				assert.Equal(t, mcpv1beta1.ConditionReasonUnsupportedAuthType, authErrors[0].Reason)
				assert.Contains(t, authErrors[0].Error.Error(), "bearerToken")
				assert.Contains(t, authErrors[0].Error.Error(), "VirtualMCPServer")
			},
		},
		{
			name: "discovered mode with inline overrides",
			vmcp: v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
					Source: "discovered",
					Backends: map[string]mcpv1beta1.BackendAuthConfig{
						"backend-1": {
							Type: mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
							ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
								Name: "auth-config-override",
							},
						},
					},
				}),
			),
			mcpServers: []mcpv1beta1.MCPServer{
				*v1beta1test.NewMCPServer("backend-1", "default",
					v1beta1test.WithExternalAuthConfigRef("auth-config-1"),
				),
				*v1beta1test.NewMCPServer("backend-2", "default",
					v1beta1test.WithExternalAuthConfigRef("auth-config-2"),
				),
			},
			authConfigs: []mcpv1beta1.MCPExternalAuthConfig{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "auth-config-1",
						Namespace: "default",
					},
					Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
						Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
						TokenExchange: &mcpv1beta1.TokenExchangeConfig{
							TokenURL: "https://oauth.example.com/token",
							Audience: "backend-service",
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "auth-config-2",
						Namespace: "default",
					},
					Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
						Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
						TokenExchange: &mcpv1beta1.TokenExchangeConfig{
							TokenURL: "https://oauth2.example.com/token",
							Audience: "backend-service-2",
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "auth-config-override",
						Namespace: "default",
					},
					Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
						Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
						TokenExchange: &mcpv1beta1.TokenExchangeConfig{
							TokenURL: "https://oauth-override.example.com/token",
							Audience: "backend-service-override",
						},
					},
				},
			},
			workloadNames: []workloads.TypedWorkload{
				{
					Name: "backend-1",
					Type: workloads.WorkloadTypeMCPServer,
				},
				{
					Name: "backend-2",
					Type: workloads.WorkloadTypeMCPServer,
				},
			},
			validate: func(t *testing.T, config *vmcpconfig.OutgoingAuthConfig) {
				t.Helper()
				assert.Equal(t, "discovered", config.Source)
				// backend-1 should use inline override, not discovered
				assert.Contains(t, config.Backends, "backend-1")
				assert.Equal(t, "token_exchange", config.Backends["backend-1"].Type)
				assert.NotNil(t, config.Backends["backend-1"].TokenExchange)
				assert.Equal(t, "https://oauth-override.example.com/token", config.Backends["backend-1"].TokenExchange.TokenURL)
				// backend-2 should use discovered config
				assert.Contains(t, config.Backends, "backend-2")
				assert.Equal(t, "token_exchange", config.Backends["backend-2"].Type)
			},
		},
		{
			name: "inline mode ignores discovered configs",
			vmcp: v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
					Source: "inline",
					Backends: map[string]mcpv1beta1.BackendAuthConfig{
						"backend-1": {
							Type: mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
							ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
								Name: "auth-config-1",
							},
						},
					},
				}),
			),
			mcpServers: []mcpv1beta1.MCPServer{
				*v1beta1test.NewMCPServer("backend-1", "default",
					v1beta1test.WithExternalAuthConfigRef("auth-config-1"),
				),
			},
			authConfigs: []mcpv1beta1.MCPExternalAuthConfig{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "auth-config-1",
						Namespace: "default",
					},
					Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
						Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
						TokenExchange: &mcpv1beta1.TokenExchangeConfig{
							TokenURL: "https://oauth.example.com/token",
							Audience: "backend-service",
						},
					},
				},
			},
			workloadNames: []workloads.TypedWorkload{
				{
					Name: "backend-1",
					Type: workloads.WorkloadTypeMCPServer,
				},
			},
			validate: func(t *testing.T, config *vmcpconfig.OutgoingAuthConfig) {
				t.Helper()
				assert.Equal(t, "inline", config.Source)
				// Only inline config should be present
				assert.Contains(t, config.Backends, "backend-1")
				assert.Equal(t, "token_exchange", config.Backends["backend-1"].Type)
			},
		},
		{
			name: "default auth config",
			vmcp: v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
					Source: "discovered",
					Default: &mcpv1beta1.BackendAuthConfig{
						Type: mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
						ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
							Name: "default-auth-config",
						},
					},
				}),
			),
			authConfigs: []mcpv1beta1.MCPExternalAuthConfig{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "default-auth-config",
						Namespace: "default",
					},
					Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
						Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
						TokenExchange: &mcpv1beta1.TokenExchangeConfig{
							TokenURL: "https://oauth.example.com/token",
							Audience: "backend-service",
						},
					},
				},
			},
			workloadNames: []workloads.TypedWorkload{},
			validate: func(t *testing.T, config *vmcpconfig.OutgoingAuthConfig) {
				t.Helper()
				assert.NotNil(t, config.Default)
				assert.Equal(t, "token_exchange", config.Default.Type)
			},
		},
		{
			name: "inline mode with ExternalAuthConfigRef",
			vmcp: v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
					Source: "inline",
					Backends: map[string]mcpv1beta1.BackendAuthConfig{
						"backend-1": {
							Type: mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
							ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
								Name: "auth-config-1",
							},
						},
					},
				}),
			),
			authConfigs: []mcpv1beta1.MCPExternalAuthConfig{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "auth-config-1",
						Namespace: "default",
					},
					Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
						Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
						TokenExchange: &mcpv1beta1.TokenExchangeConfig{
							TokenURL: "https://oauth.example.com/token",
							Audience: "backend-service",
							ClientID: "test-client",
						},
					},
				},
			},
			workloadNames: []workloads.TypedWorkload{},
			validate: func(t *testing.T, config *vmcpconfig.OutgoingAuthConfig) {
				t.Helper()
				assert.Contains(t, config.Backends, "backend-1")
				assert.Equal(t, "token_exchange", config.Backends["backend-1"].Type)
				assert.NotNil(t, config.Backends["backend-1"].TokenExchange)
				assert.Equal(t, "https://oauth.example.com/token", config.Backends["backend-1"].TokenExchange.TokenURL)
				assert.Equal(t, "test-client", config.Backends["backend-1"].TokenExchange.ClientID)
			},
		},
		{
			name: "missing ExternalAuthConfig should be skipped gracefully",
			vmcp: v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
					Source: "discovered",
				}),
			),
			mcpServers: []mcpv1beta1.MCPServer{
				*v1beta1test.NewMCPServer("backend-1", "default",
					v1beta1test.WithExternalAuthConfigRef("missing-auth-config"),
				),
			},
			workloadNames: []workloads.TypedWorkload{
				{
					Name: "backend-1",
					Type: workloads.WorkloadTypeMCPServer,
				},
			},
			expectAuthErrors: true, // New behavior: discovered errors are returned
			validate: func(t *testing.T, config *vmcpconfig.OutgoingAuthConfig) {
				t.Helper()
				// Should not have backend-1 in config since ExternalAuthConfig is missing
				assert.NotContains(t, config.Backends, "backend-1")
			},
			validateErrors: func(t *testing.T, errors []AuthConfigError) {
				t.Helper()
				require.Len(t, errors, 1, "expected exactly one discovered auth error")
				authErr := errors[0]
				assert.Equal(t, "discovered:backend-1", authErr.Context)
				assert.Equal(t, "backend-1", authErr.BackendName)
				assert.Error(t, authErr.Error)
				assert.Contains(t, authErr.Error.Error(), "missing-auth-config")
				assert.Contains(t, authErr.Error.Error(), "not found")
			},
		},
		{
			name: "defaults to discovered mode when source not specified",
			vmcp: v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				// No OutgoingAuth specified
			),
			workloadNames: []workloads.TypedWorkload{},
			validate: func(t *testing.T, config *vmcpconfig.OutgoingAuthConfig) {
				t.Helper()
				assert.Equal(t, "discovered", config.Source)
			},
		},
		{
			name: "default auth config error is collected but doesn't fail reconciliation",
			vmcp: v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
					Source: "discovered",
					Default: &mcpv1beta1.BackendAuthConfig{
						Type: "externalAuthConfigRef",
						ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
							Name: "missing-default-auth", // Auth config doesn't exist
						},
					},
				}),
			),
			workloadNames:    []workloads.TypedWorkload{},
			expectAuthErrors: true, // Should collect default auth error
			validateErrors: func(t *testing.T, errors []AuthConfigError) {
				t.Helper()
				require.Len(t, errors, 1, "expected exactly one auth error")
				authErr := errors[0]
				assert.Equal(t, "default", authErr.Context)
				assert.Empty(t, authErr.BackendName)
				assert.Error(t, authErr.Error)
				assert.Contains(t, authErr.Error.Error(), "failed to convert default auth config")
			},
			validate: func(t *testing.T, config *vmcpconfig.OutgoingAuthConfig) {
				t.Helper()
				// Default auth should not be set due to error
				assert.Nil(t, config.Default)
			},
		},
		{
			name: "backend-specific auth config error is collected but doesn't fail reconciliation",
			vmcp: v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
					Source: "discovered",
					Backends: map[string]mcpv1beta1.BackendAuthConfig{
						"api-backend": {
							Type: "externalAuthConfigRef",
							ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
								Name: "missing-backend-auth",
							},
						},
					},
				}),
			),
			workloadNames:    []workloads.TypedWorkload{},
			expectAuthErrors: true, // Should collect backend-specific auth error
			validateErrors: func(t *testing.T, errors []AuthConfigError) {
				t.Helper()
				require.Len(t, errors, 1, "expected exactly one auth error")
				authErr := errors[0]
				assert.Equal(t, "backend:api-backend", authErr.Context)
				assert.Equal(t, "api-backend", authErr.BackendName)
				assert.Error(t, authErr.Error)
				assert.Contains(t, authErr.Error.Error(), "failed to convert backend auth config")
			},
			validate: func(t *testing.T, config *vmcpconfig.OutgoingAuthConfig) {
				t.Helper()
				// Backend-specific auth should not be set due to error
				assert.NotContains(t, config.Backends, "api-backend")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)

			// Build objects list for fake client
			objects := []client.Object{tt.vmcp}
			for i := range tt.mcpServers {
				objects = append(objects, &tt.mcpServers[i])
			}
			for i := range tt.authConfigs {
				objects = append(objects, &tt.authConfigs[i])
			}

			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(objects...).
				Build()

			r := &VirtualMCPServerReconciler{
				Client:           fakeClient,
				Scheme:           scheme,
				PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
			}

			ctx := context.Background()
			config, _, allAuthErrors := r.buildOutgoingAuthConfig(ctx, tt.vmcp, tt.workloadNames)

			require.NotNil(t, config)

			// Check auth config errors (default, backend-specific, discovered)
			if tt.expectAuthErrors {
				require.NotEmpty(t, allAuthErrors, "expected auth config errors but got none")
				if tt.validateErrors != nil {
					tt.validateErrors(t, allAuthErrors)
				}
			} else {
				require.Empty(t, allAuthErrors, "unexpected auth config errors")
			}

			if tt.validate != nil {
				tt.validate(t, config)
			}
		})
	}
}

// TestConvertBackendAuthConfigToVMCP tests the convertBackendAuthConfigToVMCP function
func TestConvertBackendAuthConfigToVMCP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		crdConfig   *mcpv1beta1.BackendAuthConfig
		authConfigs []mcpv1beta1.MCPExternalAuthConfig
		expectError bool
		validate    func(*testing.T, *authtypes.BackendAuthStrategy)
	}{
		{
			name: "externalAuthConfigRef type",
			crdConfig: &mcpv1beta1.BackendAuthConfig{
				Type: mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
				ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
					Name: "test-auth-config",
				},
			},
			authConfigs: []mcpv1beta1.MCPExternalAuthConfig{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "test-auth-config",
						Namespace: "default",
					},
					Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
						Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
						TokenExchange: &mcpv1beta1.TokenExchangeConfig{
							TokenURL: "https://oauth.example.com/token",
							Audience: "backend-service",
							ClientID: "test-client",
						},
					},
				},
			},
			validate: func(t *testing.T, strategy *authtypes.BackendAuthStrategy) {
				t.Helper()
				assert.Equal(t, "token_exchange", strategy.Type)
				assert.NotNil(t, strategy.TokenExchange)
				assert.Equal(t, "https://oauth.example.com/token", strategy.TokenExchange.TokenURL)
				assert.Equal(t, "backend-service", strategy.TokenExchange.Audience)
				assert.Equal(t, "test-client", strategy.TokenExchange.ClientID)
			},
		},
		{
			name: "missing ExternalAuthConfig",
			crdConfig: &mcpv1beta1.BackendAuthConfig{
				Type: mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
				ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
					Name: "missing-config",
				},
			},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)

			objects := []client.Object{}
			for i := range tt.authConfigs {
				objects = append(objects, &tt.authConfigs[i])
			}

			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(objects...).
				Build()

			r := &VirtualMCPServerReconciler{
				Client:           fakeClient,
				Scheme:           scheme,
				PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
			}

			ctx := context.Background()
			strategy, err := r.convertBackendAuthConfigToVMCP(ctx, "default", tt.crdConfig)

			if tt.expectError {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, strategy)
			if tt.validate != nil {
				tt.validate(t, strategy)
			}
		})
	}
}

// TestConvertBackendAuthConfigToVMCP_MirrorsInvalidExternalAuthConfig verifies
// the mirror added for #5347: when the referenced MCPExternalAuthConfig has
// Status.Conditions[Valid]=False (e.g. a malformed obo-typed config),
// the conversion must short-circuit before reaching the converter and
// return a typed error that carries the source's reason+message so callers
// (buildOutgoingAuthConfig) can propagate the reason onto the per-backend
// AuthConfigError.
func TestConvertBackendAuthConfigToVMCP_MirrorsInvalidExternalAuthConfig(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	invalidSource := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "obo-source", Namespace: "default"},
		Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
			Type: mcpv1beta1.ExternalAuthTypeOBO,
			OBO:  &mcpv1beta1.OBOConfig{},
		},
		Status: mcpv1beta1.MCPExternalAuthConfigStatus{
			Conditions: []metav1.Condition{{
				Type:    mcpv1beta1.ConditionTypeValid,
				Status:  metav1.ConditionFalse,
				Reason:  testSourceInvalidReason,
				Message: testSourceInvalidMessage,
			}},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(invalidSource).
		Build()

	r := &VirtualMCPServerReconciler{
		Client:           fakeClient,
		Scheme:           scheme,
		PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
	}

	strategy, err := r.convertBackendAuthConfigToVMCP(context.Background(), "default", &mcpv1beta1.BackendAuthConfig{
		Type:                  mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
		ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{Name: "obo-source"},
	})

	require.Error(t, err, "must short-circuit when source Valid=False")
	require.Nil(t, strategy)
	assert.Equal(t, testSourceInvalidReason, mirroredReasonFromError(err),
		"buildOutgoingAuthConfig depends on this reason flowing through mirroredReasonFromError")

	// Wrap the error exactly as buildOutgoingAuthConfig does in production
	// (fmt.Errorf("...: %w", err)) and assert the reason still survives the
	// errors.As walk. A future refactor that drops %w in favour of %v or
	// errors.New(fmt.Sprintf(...)) would silently break per-backend reason
	// propagation and surface ConversionFailed instead of the source reason.
	wrapped := fmt.Errorf("failed to convert backend auth config: %w", err)
	assert.Equal(t, testSourceInvalidReason, mirroredReasonFromError(wrapped),
		"buildOutgoingAuthConfig wraps the err once before extracting the reason; "+
			"the contract must survive that wrap")
}

// TestMirroredExternalAuthConfigInvalid verifies the source-condition probe
// returns the typed pointer exactly when Status.Conditions[Valid] is False,
// and nil otherwise. Also asserts that the typed value satisfies the error
// interface so callers can pass it through error-returning APIs (notably
// convertBackendAuthConfigToVMCP -> buildOutgoingAuthConfig) and recover the
// reason via mirroredReasonFromError.
func TestMirroredExternalAuthConfigInvalid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		conditions  []metav1.Condition
		wantReason  string
		wantMessage string
	}{
		{
			name: "Valid=False/SourceRejected returns mirrored pointer",
			conditions: []metav1.Condition{{
				Type:    mcpv1beta1.ConditionTypeValid,
				Status:  metav1.ConditionFalse,
				Reason:  testSourceInvalidReason,
				Message: testSourceInvalidMessage,
			}},
			wantReason:  testSourceInvalidReason,
			wantMessage: testSourceInvalidMessage,
		},
		{
			name: "Valid=True returns nil",
			conditions: []metav1.Condition{{
				Type:   mcpv1beta1.ConditionTypeValid,
				Status: metav1.ConditionTrue,
				Reason: "ValidationSucceeded",
			}},
		},
		{
			name:       "no Valid condition returns nil",
			conditions: nil,
		},
		{
			// F6 defense-in-depth: metav1.Condition requires Reason to be
			// non-empty (apiserver rejects empty-Reason patches). If a source
			// ever surfaces Valid=False with an empty Reason (corrupt status
			// or a bug in the source reconciler), the mirror must substitute
			// a fallback rather than copy the empty string through and trap
			// the consumer in a noisy reconcile loop.
			name: "Valid=False with empty Reason gets a fallback reason",
			conditions: []metav1.Condition{{
				Type:    mcpv1beta1.ConditionTypeValid,
				Status:  metav1.ConditionFalse,
				Reason:  "",
				Message: "source surfaced an empty Reason",
			}},
			wantReason:  fallbackInvalidReason,
			wantMessage: "source surfaced an empty Reason",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := &mcpv1beta1.MCPExternalAuthConfig{
				Status: mcpv1beta1.MCPExternalAuthConfigStatus{Conditions: tt.conditions},
			}
			mirrored := mirroredExternalAuthConfigInvalid(cfg)
			if tt.wantReason == "" {
				assert.Nil(t, mirrored)
				return
			}
			require.NotNil(t, mirrored)
			assert.Equal(t, tt.wantReason, mirrored.Reason)
			assert.Equal(t, tt.wantMessage, mirrored.Message)
			// Round-trips through error-typed APIs.
			assert.Equal(t, tt.wantReason, mirroredReasonFromError(mirrored))
		})
	}
}

// TestAuthConfigErrorReason verifies the conversion of an AuthConfigError into
// the reason string used by setAuthConfigConditions: the mirrored source
// reason when present, otherwise the generic "ConversionFailed".
func TestAuthConfigErrorReason(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   *AuthConfigError
		want string
	}{
		{
			name: "nil falls back to ConversionFailed",
			in:   nil,
			want: "ConversionFailed",
		},
		{
			name: "empty Reason falls back to ConversionFailed",
			in:   &AuthConfigError{},
			want: "ConversionFailed",
		},
		{
			name: "non-empty Reason is propagated verbatim",
			in:   &AuthConfigError{Reason: testSourceInvalidReason},
			want: testSourceInvalidReason,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, authConfigErrorReason(tt.in))
		})
	}
}

// TestGenerateUniqueTokenExchangeEnvVarName tests the generateUniqueTokenExchangeEnvVarName function
func TestGenerateUniqueTokenExchangeEnvVarName(t *testing.T) {
	t.Parallel()

	expectedPrefix := "TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET"
	tests := []struct {
		name       string
		configName string

		expectedSuffix string
	}{
		{
			name:           "simple config name",
			configName:     "test-auth",
			expectedSuffix: "TEST_AUTH",
		},
		{
			name:           "config name with hyphens",
			configName:     "my-oauth-config",
			expectedSuffix: "MY_OAUTH_CONFIG",
		},
		{
			name:           "config name with special characters",
			configName:     "test@auth#config",
			expectedSuffix: "TEST_AUTH_CONFIG",
		},
		{
			name:           "config name with numbers",
			configName:     "auth-config-123",
			expectedSuffix: "AUTH_CONFIG_123",
		},
		{
			name:           "config name with mixed case",
			configName:     "MyOAuthConfig",
			expectedSuffix: "MYOAUTHCONFIG",
		},
		{
			name:           "single character",
			configName:     "a",
			expectedSuffix: "A",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := ctrlutil.GenerateUniqueTokenExchangeEnvVarName(tt.configName)
			assert.Contains(t, result, expectedPrefix)
			assert.Contains(t, result, tt.expectedSuffix)
			// Verify format: PREFIX_SUFFIX
			assert.Contains(t, result, "_")
			// Verify all characters are valid for env vars (uppercase, alphanumeric, underscore)
			envVarPattern := regexp.MustCompile(`^[A-Z0-9_]+$`)
			assert.Regexp(t, envVarPattern, result, "Result should be a valid environment variable name")
		})
	}
}

// TestGenerateUniqueHeaderInjectionEnvVarName tests the generateUniqueHeaderInjectionEnvVarName function
func TestGenerateUniqueHeaderInjectionEnvVarName(t *testing.T) {
	t.Parallel()

	expectedPrefix := "TOOLHIVE_HEADER_INJECTION_VALUE"
	tests := []struct {
		name           string
		configName     string
		expectedSuffix string
	}{
		{
			name:           "simple config name",
			configName:     "header-auth",
			expectedSuffix: "HEADER_AUTH",
		},
		{
			name:           "config name with hyphens",
			configName:     "my-api-key-config",
			expectedSuffix: "MY_API_KEY_CONFIG",
		},
		{
			name:           "config name with special characters",
			configName:     "test@header#config",
			expectedSuffix: "TEST_HEADER_CONFIG",
		},
		{
			name:           "config name with numbers",
			configName:     "header-config-456",
			expectedSuffix: "HEADER_CONFIG_456",
		},
		{
			name:           "config name with mixed case",
			configName:     "MyHeaderConfig",
			expectedSuffix: "MYHEADERCONFIG",
		},
		{
			name:           "single character",
			configName:     "x",
			expectedSuffix: "X",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := ctrlutil.GenerateUniqueHeaderInjectionEnvVarName(tt.configName)
			assert.True(t, strings.HasPrefix(result, expectedPrefix+"_"), "Result should start with prefix")
			assert.True(t, strings.HasSuffix(result, tt.expectedSuffix), "Result should end with suffix")
			// Verify format: PREFIX_SUFFIX
			assert.Contains(t, result, "_")
			// Verify all characters are valid for env vars (uppercase, alphanumeric, underscore)
			envVarPattern := regexp.MustCompile(`^[A-Z0-9_]+$`)
			assert.Regexp(t, envVarPattern, result, "Result should be a valid environment variable name")
		})
	}
}

// tokenExchangeStrategy returns a minimal token_exchange BackendAuthStrategy
// with an empty SubjectProviderName, for tests of the defaulting wiring.
func tokenExchangeStrategy() *authtypes.BackendAuthStrategy {
	return &authtypes.BackendAuthStrategy{
		Type: authtypes.StrategyTypeTokenExchange,
		TokenExchange: &authtypes.TokenExchangeConfig{
			TokenURL: "https://oauth.example.com/token",
		},
	}
}

// xaaStrategy returns a minimal xaa BackendAuthStrategy for tests.
func xaaStrategy(subjectProviderName string) *authtypes.BackendAuthStrategy {
	return &authtypes.BackendAuthStrategy{
		Type: authtypes.StrategyTypeXAA,
		XAA: &authtypes.XAAConfig{
			IDPTokenURL:         "https://idp.example.com/token",
			TargetTokenURL:      "https://target.example.com/token",
			TargetAudience:      "https://target.example.com",
			TargetResource:      "https://mcp.example.com",
			SubjectProviderName: subjectProviderName,
		},
	}
}

// embeddedAuthServerCfg builds a minimal EmbeddedAuthServerConfig with the given upstream names.
func embeddedAuthServerCfg(upstreamNames ...string) *mcpv1beta1.EmbeddedAuthServerConfig {
	cfg := &mcpv1beta1.EmbeddedAuthServerConfig{}
	for _, name := range upstreamNames {
		cfg.UpstreamProviders = append(cfg.UpstreamProviders, mcpv1beta1.UpstreamProviderConfig{
			Name: name,
			Type: mcpv1beta1.UpstreamProviderTypeOIDC,
		})
	}
	return cfg
}

// TestInjectSubjectProviderIfNeeded tests the injectSubjectProviderIfNeeded wrapper.
// The per-strategy-type defaulting logic (nil-checks, already-set checks, copy
// semantics, xaa-ambiguity) is exhaustively covered by
// pkg/vmcp/auth/types.TestDefaultSubjectProviderName; this table covers only what
// the wrapper itself is responsible for: its own nil-strategy/nil-embeddedCfg
// guards, and correctly resolving providerName/hasMultipleUpstreams from
// embeddedCfg via resolveFirstUpstreamProvider before delegating.
func TestInjectSubjectProviderIfNeeded(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                    string
		strategy                *authtypes.BackendAuthStrategy
		embeddedCfg             *mcpv1beta1.EmbeddedAuthServerConfig
		wantSubjectProviderName string
		wantSamePointer         bool
		wantErr                 error
	}{
		{
			name:            "nil_strategy_returned_unchanged",
			strategy:        nil,
			embeddedCfg:     embeddedAuthServerCfg("github"),
			wantSamePointer: true,
		},
		{
			name:            "nil_embedded_config_returned_unchanged",
			strategy:        tokenExchangeStrategy(),
			embeddedCfg:     nil,
			wantSamePointer: true,
		},
		{
			name:            "zero_upstreams_returned_unchanged",
			strategy:        tokenExchangeStrategy(),
			embeddedCfg:     embeddedAuthServerCfg(),
			wantSamePointer: true,
		},
		{
			name:                    "named_upstream_populates_subject_provider",
			strategy:                tokenExchangeStrategy(),
			embeddedCfg:             embeddedAuthServerCfg("github"),
			wantSubjectProviderName: "github",
		},
		{
			name:                    "first_upstream_used_when_multiple_configured",
			strategy:                tokenExchangeStrategy(),
			embeddedCfg:             embeddedAuthServerCfg("first", "second"),
			wantSubjectProviderName: "first",
		},
		{
			name:        "xaa_ambiguous_multiple_upstreams_returns_error",
			strategy:    xaaStrategy(""),
			embeddedCfg: embeddedAuthServerCfg("first", "second"),
			wantErr:     authtypes.ErrAmbiguousSubjectProvider,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result, err := injectSubjectProviderIfNeeded(tt.strategy, tt.embeddedCfg)

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Nil(t, result)
				return
			}
			require.NoError(t, err)

			if tt.wantSamePointer {
				assert.Same(t, tt.strategy, result)
				if tt.strategy != nil && tt.strategy.TokenExchange != nil {
					assert.Empty(t, result.TokenExchange.SubjectProviderName)
				}
				return
			}

			require.NotNil(t, result)
			require.NotNil(t, result.TokenExchange)
			assert.Equal(t, tt.wantSubjectProviderName, result.TokenExchange.SubjectProviderName)
			// Verify the original strategy was not mutated.
			if tt.strategy != nil && tt.strategy.TokenExchange != nil {
				assert.Empty(t, tt.strategy.TokenExchange.SubjectProviderName,
					"original strategy must not be mutated")
			}
		})
	}
}

// TestBuildOutgoingAuthConfig_SubjectProviderInjection tests that buildOutgoingAuthConfig
// auto-populates SubjectProviderName on token_exchange strategies (both default and
// discovered-backend) when AuthServerConfig is set on the VirtualMCPServer.
func TestBuildOutgoingAuthConfig_SubjectProviderInjection(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	// A shared MCPExternalAuthConfig with token_exchange and no SubjectProviderName.
	defaultAuthConfig := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "default-auth",
			Namespace: "default",
		},
		Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
			Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
			TokenExchange: &mcpv1beta1.TokenExchangeConfig{
				TokenURL: "https://oauth.example.com/token",
				// SubjectProviderName intentionally left empty
			},
		},
	}

	discoveredAuthConfig := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "discovered-auth",
			Namespace: "default",
		},
		Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
			Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
			TokenExchange: &mcpv1beta1.TokenExchangeConfig{
				TokenURL: "https://oauth.example.com/token",
				// SubjectProviderName intentionally left empty
			},
		},
	}

	mcpServer := v1beta1test.NewMCPServer("backend-1", "default",
		v1beta1test.WithExternalAuthConfigRef("discovered-auth"),
	)

	vmcp := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
			Source: "discovered",
			// Default references an MCPExternalAuthConfig (the only supported form
			// for a default auth in the CRD).
			Default: &mcpv1beta1.BackendAuthConfig{
				Type: mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
				ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
					Name: "default-auth",
				},
			},
		}),
		v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{
			UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
				{
					Name: "myidp",
					Type: mcpv1beta1.UpstreamProviderTypeOIDC,
				},
			},
		}),
	)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp, mcpServer, defaultAuthConfig, discoveredAuthConfig).
		Build()

	r := &VirtualMCPServerReconciler{
		Client:           fakeClient,
		Scheme:           scheme,
		PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
	}

	workloadNames := []workloads.TypedWorkload{
		{Name: "backend-1", Type: workloads.WorkloadTypeMCPServer},
	}

	config, _, allAuthErrors := r.buildOutgoingAuthConfig(context.Background(), vmcp, workloadNames)

	require.NotNil(t, config)
	require.Empty(t, allAuthErrors)

	// Default strategy: SubjectProviderName should be auto-populated from the first upstream.
	require.NotNil(t, config.Default)
	require.NotNil(t, config.Default.TokenExchange)
	assert.Equal(t, "myidp", config.Default.TokenExchange.SubjectProviderName,
		"default strategy SubjectProviderName should be injected from first upstream")

	// Discovered backend strategy: SubjectProviderName should also be auto-populated.
	require.Contains(t, config.Backends, "backend-1")
	require.NotNil(t, config.Backends["backend-1"].TokenExchange)
	assert.Equal(t, "myidp", config.Backends["backend-1"].TokenExchange.SubjectProviderName,
		"discovered backend SubjectProviderName should be injected from first upstream")
}

// TestDiscoverExternalAuthConfigSecrets_DeterministicOrdering verifies that
// discoverExternalAuthConfigSecrets returns env vars sorted alphabetically by name regardless
// of the order in which workloads are provided. Without sorting the function appends env vars
// in the order of the typedWorkloads slice (which reflects non-deterministic informer cache
// ordering), causing reflect.DeepEqual-based update detection to fire on every reconcile.
func TestDiscoverExternalAuthConfigSecrets_DeterministicOrdering(t *testing.T) {
	t.Parallel()

	// Each auth config has a distinct name so that GenerateUniqueTokenExchangeEnvVarName
	// produces a distinct env var name, and the expected sorted order is known upfront.
	// Auth config names chosen so that alphabetical order of their generated env var names
	// differs from the order they are referenced by the workloads slice below.
	//
	// Generated env var names:
	//   "alpha-auth" → TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_ALPHA_AUTH
	//   "beta-auth"  → TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_BETA_AUTH
	//   "mu-auth"    → TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_MU_AUTH
	//   "zeta-auth"  → TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_ZETA_AUTH
	//
	// Alphabetical order: ALPHA < BETA < MU < ZETA
	//
	// The workloads slice is intentionally in reverse-alphabetical order (ZETA, MU, BETA, ALPHA)
	// so the test fails before sorting is implemented.

	tests := []struct {
		name          string
		workloadOrder []workloads.TypedWorkload // order simulates non-deterministic informer cache
	}{
		{
			name: "reverse alphabetical workload order",
			workloadOrder: []workloads.TypedWorkload{
				{Name: "server-zeta", Type: workloads.WorkloadTypeMCPServer},
				{Name: "server-mu", Type: workloads.WorkloadTypeMCPServer},
				{Name: "server-beta", Type: workloads.WorkloadTypeMCPServer},
				{Name: "server-alpha", Type: workloads.WorkloadTypeMCPServer},
			},
		},
		{
			name: "mixed non-alphabetical workload order",
			workloadOrder: []workloads.TypedWorkload{
				{Name: "server-mu", Type: workloads.WorkloadTypeMCPServer},
				{Name: "server-alpha", Type: workloads.WorkloadTypeMCPServer},
				{Name: "server-zeta", Type: workloads.WorkloadTypeMCPServer},
				{Name: "server-beta", Type: workloads.WorkloadTypeMCPServer},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)

			vmcp := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
				v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
					Source: "discovered",
				}),
			)

			// Four MCPServers each referencing a distinct MCPExternalAuthConfig.
			// The MCPServer names match the workload Names in tt.workloadOrder.
			mcpServers := []client.Object{
				v1beta1test.NewMCPServer("server-alpha", "default",
					v1beta1test.WithExternalAuthConfigRef("alpha-auth")),
				v1beta1test.NewMCPServer("server-beta", "default",
					v1beta1test.WithExternalAuthConfigRef("beta-auth")),
				v1beta1test.NewMCPServer("server-mu", "default",
					v1beta1test.WithExternalAuthConfigRef("mu-auth")),
				v1beta1test.NewMCPServer("server-zeta", "default",
					v1beta1test.WithExternalAuthConfigRef("zeta-auth")),
			}

			// One MCPExternalAuthConfig per MCPServer, each with a client secret ref so
			// getExternalAuthConfigSecretEnvVars returns a non-empty env var slice.
			authConfigs := []client.Object{
				&mcpv1beta1.MCPExternalAuthConfig{
					ObjectMeta: metav1.ObjectMeta{Name: "alpha-auth", Namespace: "default"},
					Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
						Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
						TokenExchange: &mcpv1beta1.TokenExchangeConfig{
							TokenURL:        "https://alpha.example.com/token",
							Audience:        "alpha-service",
							ClientSecretRef: &mcpv1beta1.SecretKeyRef{Name: "alpha-secret", Key: "client-secret"},
						},
					},
				},
				&mcpv1beta1.MCPExternalAuthConfig{
					ObjectMeta: metav1.ObjectMeta{Name: "beta-auth", Namespace: "default"},
					Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
						Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
						TokenExchange: &mcpv1beta1.TokenExchangeConfig{
							TokenURL:        "https://beta.example.com/token",
							Audience:        "beta-service",
							ClientSecretRef: &mcpv1beta1.SecretKeyRef{Name: "beta-secret", Key: "client-secret"},
						},
					},
				},
				&mcpv1beta1.MCPExternalAuthConfig{
					ObjectMeta: metav1.ObjectMeta{Name: "mu-auth", Namespace: "default"},
					Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
						Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
						TokenExchange: &mcpv1beta1.TokenExchangeConfig{
							TokenURL:        "https://mu.example.com/token",
							Audience:        "mu-service",
							ClientSecretRef: &mcpv1beta1.SecretKeyRef{Name: "mu-secret", Key: "client-secret"},
						},
					},
				},
				&mcpv1beta1.MCPExternalAuthConfig{
					ObjectMeta: metav1.ObjectMeta{Name: "zeta-auth", Namespace: "default"},
					Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
						Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
						TokenExchange: &mcpv1beta1.TokenExchangeConfig{
							TokenURL:        "https://zeta.example.com/token",
							Audience:        "zeta-service",
							ClientSecretRef: &mcpv1beta1.SecretKeyRef{Name: "zeta-secret", Key: "client-secret"},
						},
					},
				},
			}

			objects := []client.Object{vmcp}
			objects = append(objects, mcpServers...)
			objects = append(objects, authConfigs...)

			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(objects...).
				Build()

			r := &VirtualMCPServerReconciler{
				Client:           fakeClient,
				Scheme:           scheme,
				PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
			}

			ctx := context.Background()
			envVars := r.discoverExternalAuthConfigSecrets(ctx, vmcp, tt.workloadOrder)

			// We expect exactly one env var per auth config that has a client secret.
			require.Len(t, envVars, 4, "expected one env var per auth config with a client secret")

			// Env vars MUST be sorted alphabetically by Name.
			// assert.Equal (not assert.ElementsMatch) is intentional — order matters for
			// reflect.DeepEqual-based change detection in containerNeedsUpdate.
			expectedNames := []string{
				"TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_ALPHA_AUTH",
				"TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_BETA_AUTH",
				"TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_MU_AUTH",
				"TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_ZETA_AUTH",
			}
			actualNames := make([]string, len(envVars))
			for i, ev := range envVars {
				actualNames[i] = ev.Name
			}
			assert.Equal(t, expectedNames, actualNames,
				"env vars must be sorted alphabetically by Name to ensure deterministic reconcile behaviour")
		})
	}
}

// TestDiscoverInlineExternalAuthConfigSecrets_DeterministicOrdering verifies that
// discoverInlineExternalAuthConfigSecrets returns env vars sorted alphabetically by name
// regardless of map iteration order across reconcile loops.  Without sorting the function
// appends env vars in the non-deterministic order of Go map iteration over
// vmcp.Spec.OutgoingAuth.Backends, triggering an infinite update loop.
func TestDiscoverInlineExternalAuthConfigSecrets_DeterministicOrdering(t *testing.T) {
	t.Parallel()

	// Build a VirtualMCPServer whose Spec.OutgoingAuth.Backends map has four entries so that
	// the probability of Go map iteration producing alphabetical order by chance is low enough
	// to make a flaky pass in the unfixed code practically impossible.
	//
	// Generated env var names (token exchange):
	//   "inline-alpha-auth" → TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_INLINE_ALPHA_AUTH
	//   "inline-beta-auth"  → TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_INLINE_BETA_AUTH
	//   "inline-mu-auth"    → TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_INLINE_MU_AUTH
	//   "inline-zeta-auth"  → TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_INLINE_ZETA_AUTH
	//
	// Alphabetical order: ALPHA < BETA < MU < ZETA

	scheme := testutil.NewScheme(t)

	vmcp := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
			Source: "inline",
			// Map with four backends — Go map iteration order is non-deterministic.
			Backends: map[string]mcpv1beta1.BackendAuthConfig{
				"backend-zeta": {
					Type: mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
					ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
						Name: "inline-zeta-auth",
					},
				},
				"backend-mu": {
					Type: mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
					ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
						Name: "inline-mu-auth",
					},
				},
				"backend-beta": {
					Type: mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
					ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
						Name: "inline-beta-auth",
					},
				},
				"backend-alpha": {
					Type: mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
					ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
						Name: "inline-alpha-auth",
					},
				},
			},
		}),
	)

	authConfigs := []client.Object{
		&mcpv1beta1.MCPExternalAuthConfig{
			ObjectMeta: metav1.ObjectMeta{Name: "inline-alpha-auth", Namespace: "default"},
			Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
				Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
				TokenExchange: &mcpv1beta1.TokenExchangeConfig{
					TokenURL:        "https://alpha.example.com/token",
					Audience:        "alpha-service",
					ClientSecretRef: &mcpv1beta1.SecretKeyRef{Name: "inline-alpha-secret", Key: "client-secret"},
				},
			},
		},
		&mcpv1beta1.MCPExternalAuthConfig{
			ObjectMeta: metav1.ObjectMeta{Name: "inline-beta-auth", Namespace: "default"},
			Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
				Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
				TokenExchange: &mcpv1beta1.TokenExchangeConfig{
					TokenURL:        "https://beta.example.com/token",
					Audience:        "beta-service",
					ClientSecretRef: &mcpv1beta1.SecretKeyRef{Name: "inline-beta-secret", Key: "client-secret"},
				},
			},
		},
		&mcpv1beta1.MCPExternalAuthConfig{
			ObjectMeta: metav1.ObjectMeta{Name: "inline-mu-auth", Namespace: "default"},
			Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
				Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
				TokenExchange: &mcpv1beta1.TokenExchangeConfig{
					TokenURL:        "https://mu.example.com/token",
					Audience:        "mu-service",
					ClientSecretRef: &mcpv1beta1.SecretKeyRef{Name: "inline-mu-secret", Key: "client-secret"},
				},
			},
		},
		&mcpv1beta1.MCPExternalAuthConfig{
			ObjectMeta: metav1.ObjectMeta{Name: "inline-zeta-auth", Namespace: "default"},
			Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
				Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
				TokenExchange: &mcpv1beta1.TokenExchangeConfig{
					TokenURL:        "https://zeta.example.com/token",
					Audience:        "zeta-service",
					ClientSecretRef: &mcpv1beta1.SecretKeyRef{Name: "inline-zeta-secret", Key: "client-secret"},
				},
			},
		},
	}

	objects := []client.Object{vmcp}
	objects = append(objects, authConfigs...)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objects...).
		Build()

	r := &VirtualMCPServerReconciler{
		Client:           fakeClient,
		Scheme:           scheme,
		PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
	}

	ctx := context.Background()
	envVars := r.discoverInlineExternalAuthConfigSecrets(ctx, vmcp)

	require.Len(t, envVars, 4, "expected one env var per inline auth config with a client secret")

	// Env vars MUST be sorted alphabetically by Name.
	// assert.Equal (not assert.ElementsMatch) is intentional — order matters for
	// reflect.DeepEqual-based change detection in containerNeedsUpdate.
	expectedNames := []string{
		"TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_INLINE_ALPHA_AUTH",
		"TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_INLINE_BETA_AUTH",
		"TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_INLINE_MU_AUTH",
		"TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_INLINE_ZETA_AUTH",
	}
	actualNames := make([]string, len(envVars))
	for i, ev := range envVars {
		actualNames[i] = ev.Name
	}
	assert.Equal(t, expectedNames, actualNames,
		"env vars must be sorted alphabetically by Name to ensure deterministic reconcile behaviour")
}

// TestDiscoverExternalAuthConfigSecrets_TwoOBOBackends verifies, for both
// discovered and inline outgoing auth, that two OBO backends put two distinct
// client secret env vars on the vMCP pod, and that each name is exactly the
// ClientSecretEnv convertExternalAuthConfigToStrategy writes into the vMCP
// config, so the runtime reads the env var the pod actually carries. The two
// config names sanitize to the same string ("obo.a" and "obo-a" both become
// OBO_A), so this also covers the hash suffix keeping them apart.
func TestDiscoverExternalAuthConfigSecrets_TwoOBOBackends(t *testing.T) {
	t.Parallel()

	newOBOConfig := func(name, secretName string) *mcpv1beta1.MCPExternalAuthConfig {
		return &mcpv1beta1.MCPExternalAuthConfig{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
				Type: mcpv1beta1.ExternalAuthTypeOBO,
				OBO: &mcpv1beta1.OBOConfig{
					TenantID:        "contoso.onmicrosoft.com",
					ClientID:        "client-id",
					ClientSecretRef: &mcpv1beta1.SecretKeyRef{Name: secretName, Key: "client-secret"},
					Audience:        "api://backend/.default",
				},
			},
		}
	}
	configs := []*mcpv1beta1.MCPExternalAuthConfig{
		newOBOConfig("obo-a", "secret-dash"),
		newOBOConfig("obo.a", "secret-dot"),
	}
	inlineRef := func(name string) mcpv1beta1.BackendAuthConfig {
		return mcpv1beta1.BackendAuthConfig{
			Type:                  mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
			ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{Name: name},
		}
	}

	tests := []struct {
		name     string
		vmcp     *mcpv1beta1.VirtualMCPServer
		extra    []client.Object
		discover func(ctx context.Context, r *VirtualMCPServerReconciler, vmcp *mcpv1beta1.VirtualMCPServer) []corev1.EnvVar
	}{
		{
			name: "discovered",
			vmcp: v1beta1test.NewVirtualMCPServer("vmcp", "default",
				v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{Source: "discovered"})),
			extra: []client.Object{
				v1beta1test.NewMCPServer("server-dash", "default", v1beta1test.WithExternalAuthConfigRef("obo-a")),
				v1beta1test.NewMCPServer("server-dot", "default", v1beta1test.WithExternalAuthConfigRef("obo.a")),
			},
			discover: func(ctx context.Context, r *VirtualMCPServerReconciler, vmcp *mcpv1beta1.VirtualMCPServer) []corev1.EnvVar {
				return r.discoverExternalAuthConfigSecrets(ctx, vmcp, []workloads.TypedWorkload{
					{Name: "server-dash", Type: workloads.WorkloadTypeMCPServer},
					{Name: "server-dot", Type: workloads.WorkloadTypeMCPServer},
				})
			},
		},
		{
			name: "inline",
			vmcp: v1beta1test.NewVirtualMCPServer("vmcp", "default",
				v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
					Source: "inline",
					Backends: map[string]mcpv1beta1.BackendAuthConfig{
						"backend-dash": inlineRef("obo-a"),
						"backend-dot":  inlineRef("obo.a"),
					},
				})),
			discover: func(ctx context.Context, r *VirtualMCPServerReconciler, vmcp *mcpv1beta1.VirtualMCPServer) []corev1.EnvVar {
				return r.discoverInlineExternalAuthConfigSecrets(ctx, vmcp)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)
			objects := []client.Object{tt.vmcp}
			objects = append(objects, tt.extra...)
			for _, cfg := range configs {
				objects = append(objects, cfg.DeepCopy())
			}
			r := &VirtualMCPServerReconciler{
				Client:           fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build(),
				Scheme:           scheme,
				PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
			}

			envVars := tt.discover(t.Context(), r, tt.vmcp)
			require.Len(t, envVars, 2, "each OBO backend must contribute its own env var")
			assert.NotEqual(t, envVars[0].Name, envVars[1].Name)

			byName := make(map[string]corev1.EnvVar, len(envVars))
			for _, ev := range envVars {
				byName[ev.Name] = ev
			}
			for _, cfg := range configs {
				strategy, err := r.convertExternalAuthConfigToStrategy(cfg)
				require.NoError(t, err)
				require.NotNil(t, strategy.OBO)

				ev, ok := byName[strategy.OBO.ClientSecretEnv]
				require.True(t, ok, "the pod must carry %q, the env var the vMCP config for %q names",
					strategy.OBO.ClientSecretEnv, cfg.Name)
				require.NotNil(t, ev.ValueFrom)
				require.NotNil(t, ev.ValueFrom.SecretKeyRef)
				assert.Equal(t, cfg.Spec.OBO.ClientSecretRef.Name, ev.ValueFrom.SecretKeyRef.Name)
				assert.Equal(t, cfg.Spec.OBO.ClientSecretRef.Key, ev.ValueFrom.SecretKeyRef.Key)
			}
		})
	}
}

// TestBuildOutgoingAuthConfig_InlineBackendSubjectProviderInjection verifies that
// SubjectProviderName is auto-populated for the inline Spec.OutgoingAuth.Backends path
// (virtualmcpserver_controller.go:2007) when AuthServerConfig is set.
func TestBuildOutgoingAuthConfig_InlineBackendSubjectProviderInjection(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	// MCPExternalAuthConfig referenced by the inline Backends override.
	inlineAuthConfig := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "inline-auth",
			Namespace: "default",
		},
		Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
			Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
			TokenExchange: &mcpv1beta1.TokenExchangeConfig{
				TokenURL: "https://oauth.example.com/token",
				// SubjectProviderName intentionally left empty
			},
		},
	}

	vmcp := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
			Source: "discovered",
			// Inline Backends override — the path exercised by this test.
			Backends: map[string]mcpv1beta1.BackendAuthConfig{
				"inline-backend": {
					Type: mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
					ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
						Name: "inline-auth",
					},
				},
			},
		}),
		v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{
			UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
				{
					Name: "corporate-idp",
					Type: mcpv1beta1.UpstreamProviderTypeOIDC,
				},
			},
		}),
	)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp, inlineAuthConfig).
		Build()

	r := &VirtualMCPServerReconciler{
		Client:           fakeClient,
		Scheme:           scheme,
		PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
	}

	config, _, allAuthErrors := r.buildOutgoingAuthConfig(context.Background(), vmcp, nil)

	require.NotNil(t, config)
	require.Empty(t, allAuthErrors)

	// Inline backend override: SubjectProviderName must be auto-populated from
	// the first upstream in AuthServerConfig.
	require.Contains(t, config.Backends, "inline-backend")
	require.NotNil(t, config.Backends["inline-backend"].TokenExchange)
	assert.Equal(t, "corporate-idp", config.Backends["inline-backend"].TokenExchange.SubjectProviderName,
		"inline backend SubjectProviderName should be injected from first upstream")
}

// TestBuildOutgoingAuthConfig_XAAAmbiguousSubjectProviderError verifies the
// #5697 hard-error path: an xaa strategy with an empty SubjectProviderName
// and 2+ configured upstreams must surface a non-fatal AuthConfigError with
// Reason "AmbiguousSubjectProvider" and must NOT be assigned into the
// resulting config, for all three call-site shapes in buildOutgoingAuthConfig
// (Default, inline Backends override, discovered backend). A fourth,
// unaffected token_exchange backend in the same call must still succeed,
// proving this is a per-backend condition rather than a whole-function failure.
func TestBuildOutgoingAuthConfig_XAAAmbiguousSubjectProviderError(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	xaaSpec := func() *mcpv1beta1.XAASpec {
		return &mcpv1beta1.XAASpec{
			IDPTokenURL:    "https://idp.example.com/token",
			TargetTokenURL: "https://target.example.com/token",
			TargetAudience: "https://target.example.com",
			// SubjectProviderName intentionally left empty
		}
	}

	defaultAuthConfig := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "xaa-default-auth", Namespace: "default"},
		Spec:       mcpv1beta1.MCPExternalAuthConfigSpec{Type: mcpv1beta1.ExternalAuthTypeXAA, XAA: xaaSpec()},
	}
	inlineAuthConfig := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "xaa-inline-auth", Namespace: "default"},
		Spec:       mcpv1beta1.MCPExternalAuthConfigSpec{Type: mcpv1beta1.ExternalAuthTypeXAA, XAA: xaaSpec()},
	}
	discoveredAuthConfig := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "xaa-discovered-auth", Namespace: "default"},
		Spec:       mcpv1beta1.MCPExternalAuthConfigSpec{Type: mcpv1beta1.ExternalAuthTypeXAA, XAA: xaaSpec()},
	}
	// Unaffected backend: token_exchange never hard-errors on ambiguity, so it
	// must still be defaulted and assigned in the same buildOutgoingAuthConfig call.
	tokenExchangeAuthConfig := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "te-auth", Namespace: "default"},
		Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
			Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
			TokenExchange: &mcpv1beta1.TokenExchangeConfig{
				TokenURL: "https://oauth.example.com/token",
				// SubjectProviderName intentionally left empty
			},
		},
	}

	discoveredServer := v1beta1test.NewMCPServer("xaa-discovered-backend", "default",
		v1beta1test.WithExternalAuthConfigRef("xaa-discovered-auth"),
	)
	unaffectedServer := v1beta1test.NewMCPServer("token-exchange-backend", "default",
		v1beta1test.WithExternalAuthConfigRef("te-auth"),
	)

	vmcp := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
			Source: "discovered",
			Default: &mcpv1beta1.BackendAuthConfig{
				Type: mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
				ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
					Name: "xaa-default-auth",
				},
			},
			Backends: map[string]mcpv1beta1.BackendAuthConfig{
				"xaa-inline-backend": {
					Type: mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
					ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
						Name: "xaa-inline-auth",
					},
				},
			},
		}),
		// 2 upstreams makes the xaa strategies above ambiguous; token_exchange
		// is unaffected and defaults to the first one ("first").
		v1beta1test.WithVMCPAuthServerConfig(embeddedAuthServerCfg("first", "second")),
	)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(
			vmcp, discoveredServer, unaffectedServer,
			defaultAuthConfig, inlineAuthConfig, discoveredAuthConfig, tokenExchangeAuthConfig,
		).
		Build()

	r := &VirtualMCPServerReconciler{
		Client:           fakeClient,
		Scheme:           scheme,
		PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
	}

	workloadNames := []workloads.TypedWorkload{
		{Name: "xaa-discovered-backend", Type: workloads.WorkloadTypeMCPServer},
		{Name: "token-exchange-backend", Type: workloads.WorkloadTypeMCPServer},
	}

	config, _, allAuthErrors := r.buildOutgoingAuthConfig(context.Background(), vmcp, workloadNames)

	require.NotNil(t, config)

	// All 3 ambiguous xaa call sites produced a non-fatal AuthConfigError...
	require.Len(t, allAuthErrors, 3)
	errorsByContext := make(map[string]AuthConfigError, len(allAuthErrors))
	for _, authErr := range allAuthErrors {
		errorsByContext[authErr.Context] = authErr
	}
	for _, wantContext := range []string{
		authContextDefault,
		authContextBackendPrefix + "xaa-inline-backend",
		authContextDiscoveredPrefix + "xaa-discovered-backend",
	} {
		authErr, ok := errorsByContext[wantContext]
		require.True(t, ok, "expected an AuthConfigError with Context %q", wantContext)
		assert.Equal(t, authReasonAmbiguousSubjectProvider, authErr.Reason)
		assert.ErrorIs(t, authErr.Error, authtypes.ErrAmbiguousSubjectProvider)
	}

	// ...and none of them were assigned into the resulting config.
	assert.Nil(t, config.Default)
	assert.NotContains(t, config.Backends, "xaa-inline-backend")
	assert.NotContains(t, config.Backends, "xaa-discovered-backend")

	// The unaffected token_exchange backend still reconciles successfully in
	// the same call, proving this is a per-backend condition, not a
	// whole-function failure.
	require.Contains(t, config.Backends, "token-exchange-backend")
	require.NotNil(t, config.Backends["token-exchange-backend"].TokenExchange)
	assert.Equal(t, "first", config.Backends["token-exchange-backend"].TokenExchange.SubjectProviderName)
}

// TestGetExternalAuthConfigSecretEnvVars_XAA verifies the XAA arm of
// getExternalAuthConfigSecretEnvVars: it must return one env var per configured
// SecretKeyRef (IdP and/or target), sourced from the referenced Secret, with
// names generated by GenerateUniqueXAAIDPSecretEnvVarName and
// GenerateUniqueXAATargetSecretEnvVarName respectively.
func TestGetExternalAuthConfigSecretEnvVars_XAA(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		authCfg        *mcpv1beta1.MCPExternalAuthConfig
		wantEnvNames   []string
		wantSecretRefs map[string]struct{ name, key string } // env var name → secret ref
	}{
		{
			name: "both idp and target secret refs",
			authCfg: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "xaa-cfg", Namespace: "default"},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeXAA,
					XAA: &mcpv1beta1.XAASpec{
						IDPTokenURL:    "https://idp.example.com/token",
						TargetTokenURL: "https://target.example.com/token",
						TargetAudience: "https://target.example.com",
						IDPClientSecretRef: &mcpv1beta1.SecretKeyRef{
							Name: "idp-secret",
							Key:  "client-secret",
						},
						TargetClientSecretRef: &mcpv1beta1.SecretKeyRef{
							Name: "target-secret",
							Key:  "client-secret",
						},
					},
				},
			},
			wantEnvNames: []string{
				"TOOLHIVE_XAA_IDP_CLIENT_SECRET_XAA_CFG",
				"TOOLHIVE_XAA_TARGET_CLIENT_SECRET_XAA_CFG",
			},
			wantSecretRefs: map[string]struct{ name, key string }{
				"TOOLHIVE_XAA_IDP_CLIENT_SECRET_XAA_CFG":    {name: "idp-secret", key: "client-secret"},
				"TOOLHIVE_XAA_TARGET_CLIENT_SECRET_XAA_CFG": {name: "target-secret", key: "client-secret"},
			},
		},
		{
			name: "only idp secret ref",
			authCfg: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "xaa-idp", Namespace: "default"},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeXAA,
					XAA: &mcpv1beta1.XAASpec{
						IDPTokenURL:    "https://idp.example.com/token",
						TargetTokenURL: "https://target.example.com/token",
						TargetAudience: "https://target.example.com",
						IDPClientSecretRef: &mcpv1beta1.SecretKeyRef{
							Name: "idp-secret",
							Key:  "idp-key",
						},
					},
				},
			},
			wantEnvNames: []string{"TOOLHIVE_XAA_IDP_CLIENT_SECRET_XAA_IDP"},
			wantSecretRefs: map[string]struct{ name, key string }{
				"TOOLHIVE_XAA_IDP_CLIENT_SECRET_XAA_IDP": {name: "idp-secret", key: "idp-key"},
			},
		},
		{
			name: "no secret refs returns nil",
			authCfg: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "xaa-none", Namespace: "default"},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeXAA,
					XAA: &mcpv1beta1.XAASpec{
						IDPTokenURL:    "https://idp.example.com/token",
						TargetTokenURL: "https://target.example.com/token",
						TargetAudience: "https://target.example.com",
					},
				},
			},
			wantEnvNames: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)
			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(tt.authCfg).
				Build()

			r := &VirtualMCPServerReconciler{
				Client:           fakeClient,
				Scheme:           scheme,
				PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
			}

			envVars, err := r.getExternalAuthConfigSecretEnvVars(t.Context(), "default", tt.authCfg.Name)
			require.NoError(t, err)

			if len(tt.wantEnvNames) == 0 {
				assert.Empty(t, envVars)
				return
			}

			require.Len(t, envVars, len(tt.wantEnvNames))
			for _, ev := range envVars {
				assert.Contains(t, tt.wantEnvNames, ev.Name,
					"unexpected env var name %q", ev.Name)
				if ref, ok := tt.wantSecretRefs[ev.Name]; ok {
					require.NotNil(t, ev.ValueFrom)
					require.NotNil(t, ev.ValueFrom.SecretKeyRef)
					assert.Equal(t, ref.name, ev.ValueFrom.SecretKeyRef.Name)
					assert.Equal(t, ref.key, ev.ValueFrom.SecretKeyRef.Key)
				}
			}
		})
	}
}

// TestGetExternalAuthConfigSecretEnvVars_OBO proves the obo arm of the
// getExternalAuthConfigSecretEnvVars switch mounts each OBO backend's client
// secret under a per-config env var name, so two OBO backends in one vMCP pod
// never collide, and that a config without a secret reference is an error
// rather than a silent no-op.
func TestGetExternalAuthConfigSecretEnvVars_OBO(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	newOBOConfig := func(name, secretName string) *mcpv1beta1.MCPExternalAuthConfig {
		return &mcpv1beta1.MCPExternalAuthConfig{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
				Type: mcpv1beta1.ExternalAuthTypeOBO,
				OBO: &mcpv1beta1.OBOConfig{
					TenantID:        "contoso.onmicrosoft.com",
					ClientID:        "client-id",
					ClientSecretRef: &mcpv1beta1.SecretKeyRef{Name: secretName, Key: "client-secret"},
					Audience:        "api://backend/.default",
				},
			},
		}
	}
	backendA := newOBOConfig("obo-a", "secret-a")
	backendB := newOBOConfig("obo-b", "secret-b")
	noSecret := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "obo-no-secret", Namespace: "default"},
		Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
			Type: mcpv1beta1.ExternalAuthTypeOBO,
			OBO:  &mcpv1beta1.OBOConfig{},
		},
	}

	r := &VirtualMCPServerReconciler{
		Client:           fake.NewClientBuilder().WithScheme(scheme).WithObjects(backendA, backendB, noSecret).Build(),
		Scheme:           scheme,
		PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
	}

	envA, err := r.getExternalAuthConfigSecretEnvVars(t.Context(), "default", backendA.Name)
	require.NoError(t, err)
	envB, err := r.getExternalAuthConfigSecretEnvVars(t.Context(), "default", backendB.Name)
	require.NoError(t, err)

	require.Len(t, envA, 1)
	require.Len(t, envB, 1)
	assert.Equal(t, ctrlutil.GenerateUniqueOBOSecretEnvVarName(backendA.Name), envA[0].Name)
	assert.Equal(t, ctrlutil.GenerateUniqueOBOSecretEnvVarName(backendB.Name), envB[0].Name)
	assert.NotEqual(t, envA[0].Name, envB[0].Name, "two OBO backends must get distinct env vars")
	assert.Equal(t, "secret-a", envA[0].ValueFrom.SecretKeyRef.Name)
	assert.Equal(t, "secret-b", envB[0].ValueFrom.SecretKeyRef.Name)

	envVars, err := r.getExternalAuthConfigSecretEnvVars(t.Context(), "default", noSecret.Name)
	require.Error(t, err)
	var vErr *obo.ValidationError
	assert.ErrorAs(t, err, &vErr)
	assert.Empty(t, envVars)
}

// headerInjectionAuthConfig builds an MCPExternalAuthConfig of type headerInjection
// whose value comes from a Secret, so getExternalAuthConfigSecretEnvVars emits
// TOOLHIVE_HEADER_INJECTION_VALUE_<NAME>.
func headerInjectionAuthConfig(name, secretName string) *mcpv1beta1.MCPExternalAuthConfig {
	return &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
			Type: mcpv1beta1.ExternalAuthTypeHeaderInjection,
			HeaderInjection: &mcpv1beta1.HeaderInjectionConfig{
				HeaderName:     "Authorization",
				ValueSecretRef: &mcpv1beta1.SecretKeyRef{Name: secretName, Key: "token"},
			},
		},
	}
}

// mcpServerEntryWithAuthRef builds a remote MCPServerEntry carrying
// spec.externalAuthConfigRef, the shape reported in #6837.
func mcpServerEntryWithAuthRef(name, authConfigName string) *mcpv1beta1.MCPServerEntry {
	return &mcpv1beta1.MCPServerEntry{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: mcpv1beta1.MCPServerEntrySpec{
			RemoteURL:             "https://" + name + ".example.com/mcp",
			Transport:             "streamable-http",
			GroupRef:              &mcpv1beta1.MCPGroupRef{Name: "test-group"},
			ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{Name: authConfigName},
		},
	}
}

// TestBuildOutgoingAuthEnvVars_WorkloadRefsAcrossSourceModes covers the mismatch
// reported in #6837: buildOutgoingAuthConfig embeds a workload's
// spec.externalAuthConfigRef strategy into the vMCP config in both source modes,
// but buildOutgoingAuthEnvVars only mounted the secret it names in discovered
// mode. With outgoingAuth.source: inline the vMCP then exited at startup with
// "environment variable TOOLHIVE_HEADER_INJECTION_VALUE_<CONFIG> not set or empty".
//
// The two paths must agree, including on the inline-override skip: a backend
// overridden under spec.outgoingAuth.backends gets the override's strategy in the
// config, so only the override's secret belongs on the Deployment.
func TestBuildOutgoingAuthEnvVars_WorkloadRefsAcrossSourceModes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		source      string
		backends    map[string]mcpv1beta1.BackendAuthConfig
		entries     []*mcpv1beta1.MCPServerEntry
		authConfigs []*mcpv1beta1.MCPExternalAuthConfig
		workloads   []workloads.TypedWorkload
		// expectEnvVars maps expected env var name to the "secretName/key" it reads.
		expectEnvVars map[string]string
	}{
		{
			// The exact combination from the issue: entry carries the ref, the
			// vMCP has no inline entry for that backend.
			name:   "inline mode mounts secret for entry without inline override",
			source: "inline",
			entries: []*mcpv1beta1.MCPServerEntry{
				mcpServerEntryWithAuthRef("my-backend", "my-backend-auth"),
			},
			authConfigs: []*mcpv1beta1.MCPExternalAuthConfig{
				headerInjectionAuthConfig("my-backend-auth", "my-backend-secret"),
			},
			workloads: []workloads.TypedWorkload{
				{Name: "my-backend", Type: workloads.WorkloadTypeMCPServerEntry},
			},
			expectEnvVars: map[string]string{
				"TOOLHIVE_HEADER_INJECTION_VALUE_MY_BACKEND_AUTH": "my-backend-secret/token",
			},
		},
		{
			name:   "discovered mode mounts secret for entry",
			source: "discovered",
			entries: []*mcpv1beta1.MCPServerEntry{
				mcpServerEntryWithAuthRef("my-backend", "my-backend-auth"),
			},
			authConfigs: []*mcpv1beta1.MCPExternalAuthConfig{
				headerInjectionAuthConfig("my-backend-auth", "my-backend-secret"),
			},
			workloads: []workloads.TypedWorkload{
				{Name: "my-backend", Type: workloads.WorkloadTypeMCPServerEntry},
			},
			expectEnvVars: map[string]string{
				"TOOLHIVE_HEADER_INJECTION_VALUE_MY_BACKEND_AUTH": "my-backend-secret/token",
			},
		},
		{
			// The override's strategy is what buildOutgoingAuthConfig writes for
			// this backend, so the entry's own secret must stay unmounted.
			name:   "inline override replaces the workload secret",
			source: "inline",
			backends: map[string]mcpv1beta1.BackendAuthConfig{
				"my-backend": {
					Type:                  mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
					ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{Name: "override-auth"},
				},
			},
			entries: []*mcpv1beta1.MCPServerEntry{
				mcpServerEntryWithAuthRef("my-backend", "my-backend-auth"),
			},
			authConfigs: []*mcpv1beta1.MCPExternalAuthConfig{
				headerInjectionAuthConfig("my-backend-auth", "my-backend-secret"),
				headerInjectionAuthConfig("override-auth", "override-secret"),
			},
			workloads: []workloads.TypedWorkload{
				{Name: "my-backend", Type: workloads.WorkloadTypeMCPServerEntry},
			},
			expectEnvVars: map[string]string{
				"TOOLHIVE_HEADER_INJECTION_VALUE_OVERRIDE_AUTH": "override-secret/token",
			},
		},
		{
			// The override wins in discovered mode too, so the vMCP runs the
			// override's strategy and only its secret is mounted.
			name:   "discovered override replaces the workload secret",
			source: "discovered",
			backends: map[string]mcpv1beta1.BackendAuthConfig{
				"my-backend": {
					Type:                  mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
					ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{Name: "override-auth"},
				},
			},
			entries: []*mcpv1beta1.MCPServerEntry{
				mcpServerEntryWithAuthRef("my-backend", "my-backend-auth"),
			},
			authConfigs: []*mcpv1beta1.MCPExternalAuthConfig{
				headerInjectionAuthConfig("my-backend-auth", "my-backend-secret"),
				headerInjectionAuthConfig("override-auth", "override-secret"),
			},
			workloads: []workloads.TypedWorkload{
				{Name: "my-backend", Type: workloads.WorkloadTypeMCPServerEntry},
			},
			expectEnvVars: map[string]string{
				"TOOLHIVE_HEADER_INJECTION_VALUE_OVERRIDE_AUTH": "override-secret/token",
			},
		},
		{
			// A "discovered" entry defers to the workload's auth, so it is not an
			// override and the workload's secret stays mounted.
			name:   "discovered entry keeps the workload secret",
			source: "inline",
			backends: map[string]mcpv1beta1.BackendAuthConfig{
				"my-backend": {Type: mcpv1beta1.BackendAuthTypeDiscovered},
			},
			entries: []*mcpv1beta1.MCPServerEntry{
				mcpServerEntryWithAuthRef("my-backend", "my-backend-auth"),
			},
			authConfigs: []*mcpv1beta1.MCPExternalAuthConfig{
				headerInjectionAuthConfig("my-backend-auth", "my-backend-secret"),
			},
			workloads: []workloads.TypedWorkload{
				{Name: "my-backend", Type: workloads.WorkloadTypeMCPServerEntry},
			},
			expectEnvVars: map[string]string{
				"TOOLHIVE_HEADER_INJECTION_VALUE_MY_BACKEND_AUTH": "my-backend-secret/token",
			},
		},
		{
			// The skip is per workload, not per config: backend-b still needs
			// shared-auth even though backend-a is overridden.
			name:   "shared config still mounted for a non-overridden workload",
			source: "inline",
			backends: map[string]mcpv1beta1.BackendAuthConfig{
				"backend-a": {
					Type:                  mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
					ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{Name: "override-auth"},
				},
			},
			entries: []*mcpv1beta1.MCPServerEntry{
				mcpServerEntryWithAuthRef("backend-a", "shared-auth"),
				mcpServerEntryWithAuthRef("backend-b", "shared-auth"),
			},
			authConfigs: []*mcpv1beta1.MCPExternalAuthConfig{
				headerInjectionAuthConfig("shared-auth", "shared-secret"),
				headerInjectionAuthConfig("override-auth", "override-secret"),
			},
			workloads: []workloads.TypedWorkload{
				{Name: "backend-a", Type: workloads.WorkloadTypeMCPServerEntry},
				{Name: "backend-b", Type: workloads.WorkloadTypeMCPServerEntry},
			},
			expectEnvVars: map[string]string{
				"TOOLHIVE_HEADER_INJECTION_VALUE_SHARED_AUTH":   "shared-secret/token",
				"TOOLHIVE_HEADER_INJECTION_VALUE_OVERRIDE_AUTH": "override-secret/token",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)

			vmcp := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
					Source:   tt.source,
					Backends: tt.backends,
				}),
			)

			objects := []client.Object{vmcp}
			for _, entry := range tt.entries {
				objects = append(objects, entry)
			}
			for _, cfg := range tt.authConfigs {
				objects = append(objects, cfg)
			}

			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(objects...).
				Build()

			r := &VirtualMCPServerReconciler{
				Client:           fakeClient,
				Scheme:           scheme,
				PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
			}

			envVars := r.buildOutgoingAuthEnvVars(context.Background(), vmcp, tt.workloads)

			got := make(map[string]string, len(envVars))
			for _, ev := range envVars {
				require.NotNil(t, ev.ValueFrom, "env var %s must come from a secret", ev.Name)
				require.NotNil(t, ev.ValueFrom.SecretKeyRef, "env var %s must come from a secret", ev.Name)
				_, duplicate := got[ev.Name]
				assert.False(t, duplicate, "env var %s emitted twice", ev.Name)
				got[ev.Name] = ev.ValueFrom.SecretKeyRef.Name + "/" + ev.ValueFrom.SecretKeyRef.Key
			}

			assert.Equal(t, tt.expectEnvVars, got)
		})
	}
}

// TestBuildOutgoingAuthConfig_InlineModeKeepsWorkloadRefWithoutOverride pins the
// config half of #6837: in inline mode a backend whose workload carries
// spec.externalAuthConfigRef and has no entry under spec.outgoingAuth.backends
// still gets that strategy written into the vMCP config. The pre-existing
// "inline mode ignores discovered configs" case uses one MCPExternalAuthConfig
// for both the workload ref and the inline override, so it cannot tell the two
// paths apart or cover this combination.
func TestBuildOutgoingAuthConfig_InlineModeKeepsWorkloadRefWithoutOverride(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	vmcp := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
			Source: "inline",
			Backends: map[string]mcpv1beta1.BackendAuthConfig{
				"other-backend": {
					Type:                  mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
					ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{Name: "override-auth"},
				},
			},
		}),
	)

	objects := []client.Object{
		vmcp,
		mcpServerEntryWithAuthRef("my-backend", "my-backend-auth"),
		headerInjectionAuthConfig("my-backend-auth", "my-backend-secret"),
		headerInjectionAuthConfig("override-auth", "override-secret"),
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objects...).
		Build()

	r := &VirtualMCPServerReconciler{
		Client:           fakeClient,
		Scheme:           scheme,
		PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
	}

	config, _, authErrors := r.buildOutgoingAuthConfig(context.Background(), vmcp, []workloads.TypedWorkload{
		{Name: "my-backend", Type: workloads.WorkloadTypeMCPServerEntry},
	})

	require.Empty(t, authErrors)
	require.NotNil(t, config)
	require.Contains(t, config.Backends, "my-backend",
		"inline mode must keep the workload-referenced strategy for a backend with no inline override")
	assert.Equal(t, "header_injection", config.Backends["my-backend"].Type)
}

// TestBuildOutgoingAuthConfig_DiscoveredEntryDefersToWorkload pins the meaning of
// a spec.outgoingAuth.backends entry of type "discovered": use the workload's own
// auth. It must not suppress the workload's strategy, must not leave an
// unrunnable "discovered" strategy in the config, and must not turn a workload
// whose reference failed to resolve into an unauthenticated backend.
func TestBuildOutgoingAuthConfig_DiscoveredEntryDefersToWorkload(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		entry     *mcpv1beta1.MCPServerEntry
		wantType  string
		wantEnv   string
		wantEntry bool
	}{
		{
			name:      "workload with auth keeps its strategy",
			entry:     mcpServerEntryWithAuthRef("my-backend", "my-backend-auth"),
			wantType:  authtypes.StrategyTypeHeaderInjection,
			wantEnv:   ctrlutil.GenerateUniqueHeaderInjectionEnvVarName("my-backend-auth"),
			wantEntry: true,
		},
		{
			name:      "workload without auth is unauthenticated",
			entry:     mcpServerEntryWithAuthRef("my-backend", ""),
			wantType:  authtypes.StrategyTypeUnauthenticated,
			wantEntry: true,
		},
		{
			name:      "workload with an unresolvable reference gets no entry",
			entry:     mcpServerEntryWithAuthRef("my-backend", "missing-auth"),
			wantEntry: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)
			vmcp := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
					Source: "inline",
					Backends: map[string]mcpv1beta1.BackendAuthConfig{
						"my-backend": {Type: mcpv1beta1.BackendAuthTypeDiscovered},
					},
				}),
			)

			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(vmcp, tt.entry, headerInjectionAuthConfig("my-backend-auth", "my-backend-secret")).
				Build()

			r := &VirtualMCPServerReconciler{
				Client:           fakeClient,
				Scheme:           scheme,
				PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
			}

			config, _, _ := r.buildOutgoingAuthConfig(context.Background(), vmcp, []workloads.TypedWorkload{
				{Name: "my-backend", Type: workloads.WorkloadTypeMCPServerEntry},
			})
			require.NotNil(t, config)

			strategy, ok := config.Backends["my-backend"]
			require.Equal(t, tt.wantEntry, ok)
			if !tt.wantEntry {
				return
			}
			assert.Equal(t, tt.wantType, strategy.Type)
			if tt.wantEnv != "" {
				require.NotNil(t, strategy.HeaderInjection)
				assert.Equal(t, tt.wantEnv, strategy.HeaderInjection.HeaderValueEnv)
			}
		})
	}
}
