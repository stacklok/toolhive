// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oidc

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
)

func TestResolveFromConfigRef_NilInputs(t *testing.T) {
	t.Parallel()

	resolver := NewResolver(nil)

	t.Run("nil ref", func(t *testing.T) {
		t.Parallel()
		result, err := resolver.ResolveFromConfigRef(
			t.Context(), nil, &mcpv1beta1.MCPOIDCConfig{},
			"s", "ns", 8080,
		)
		require.NoError(t, err)
		assert.Nil(t, result)
	})

	t.Run("nil config", func(t *testing.T) {
		t.Parallel()
		result, err := resolver.ResolveFromConfigRef(
			t.Context(),
			&mcpv1beta1.MCPOIDCConfigReference{Name: "x", Audience: "a"},
			nil, "s", "ns", 8080,
		)
		require.NoError(t, err)
		assert.Nil(t, result)
	})
}

func TestResolveFromConfigRef_KubernetesServiceAccountType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		ref      *mcpv1beta1.MCPOIDCConfigReference
		oidcCfg  *mcpv1beta1.MCPOIDCConfig
		expected *OIDCConfig
	}{
		{
			name: "audience and scopes from ref with explicit issuer",
			ref: &mcpv1beta1.MCPOIDCConfigReference{
				Name: "k", Audience: "my-aud", Scopes: []string{"openid"},
			},
			oidcCfg: &mcpv1beta1.MCPOIDCConfig{
				Spec: mcpv1beta1.MCPOIDCConfigSpec{
					Type: mcpv1beta1.MCPOIDCConfigTypeKubernetesServiceAccount,
					KubernetesServiceAccount: &mcpv1beta1.KubernetesServiceAccountOIDCConfig{
						Issuer: "https://kubernetes.default.svc",
					},
				},
			},
			expected: &OIDCConfig{
				Issuer: "https://kubernetes.default.svc", Audience: "my-aud",
				Scopes:             []string{"openid"},
				ResourceURL:        "http://srv.default.svc.cluster.local:8080",
				ThvCABundlePath:    defaultK8sCABundlePath,
				JWKSAuthTokenPath:  defaultK8sTokenPath,
				JWKSAllowPrivateIP: true,
			},
		},
		{
			name: "empty resourceUrl falls back to derived service URL",
			ref: &mcpv1beta1.MCPOIDCConfigReference{
				Name: "k", Audience: "my-aud", Scopes: []string{"openid"},
				ResourceURL: "",
			},
			oidcCfg: &mcpv1beta1.MCPOIDCConfig{
				Spec: mcpv1beta1.MCPOIDCConfigSpec{
					Type: mcpv1beta1.MCPOIDCConfigTypeKubernetesServiceAccount,
					KubernetesServiceAccount: &mcpv1beta1.KubernetesServiceAccountOIDCConfig{
						Issuer: "https://kubernetes.default.svc",
					},
				},
			},
			expected: &OIDCConfig{
				Issuer: "https://kubernetes.default.svc", Audience: "my-aud",
				Scopes:             []string{"openid"},
				ResourceURL:        "http://srv.default.svc.cluster.local:8080",
				ThvCABundlePath:    defaultK8sCABundlePath,
				JWKSAuthTokenPath:  defaultK8sTokenPath,
				JWKSAllowPrivateIP: true,
			},
		},
		{
			name: "nil KSA config falls back to all defaults",
			ref: &mcpv1beta1.MCPOIDCConfigReference{
				Name: "k", Audience: "aud",
			},
			oidcCfg: &mcpv1beta1.MCPOIDCConfig{
				Spec: mcpv1beta1.MCPOIDCConfigSpec{
					Type:                     mcpv1beta1.MCPOIDCConfigTypeKubernetesServiceAccount,
					KubernetesServiceAccount: nil,
				},
			},
			expected: &OIDCConfig{
				Issuer: defaultK8sIssuer, Audience: "aud",
				ResourceURL:        "http://srv.default.svc.cluster.local:8080",
				ThvCABundlePath:    defaultK8sCABundlePath,
				JWKSAuthTokenPath:  defaultK8sTokenPath,
				JWKSAllowPrivateIP: true,
			},
		},
		{
			name: "explicit resourceUrl overrides derived service URL",
			ref: &mcpv1beta1.MCPOIDCConfigReference{
				Name: "k", Audience: "my-aud", Scopes: []string{"openid"},
				ResourceURL: "https://mcp-gateway.example.com/mcp",
			},
			oidcCfg: &mcpv1beta1.MCPOIDCConfig{
				Spec: mcpv1beta1.MCPOIDCConfigSpec{
					Type: mcpv1beta1.MCPOIDCConfigTypeKubernetesServiceAccount,
					KubernetesServiceAccount: &mcpv1beta1.KubernetesServiceAccountOIDCConfig{
						Issuer: "https://kubernetes.default.svc",
					},
				},
			},
			expected: &OIDCConfig{
				Issuer: "https://kubernetes.default.svc", Audience: "my-aud",
				Scopes:             []string{"openid"},
				ResourceURL:        "https://mcp-gateway.example.com/mcp",
				ThvCABundlePath:    defaultK8sCABundlePath,
				JWKSAuthTokenPath:  defaultK8sTokenPath,
				JWKSAllowPrivateIP: true,
			},
		},
		{
			name: "UseClusterAuth false omits CA and token paths",
			ref: &mcpv1beta1.MCPOIDCConfigReference{
				Name: "k", Audience: "aud",
			},
			oidcCfg: &mcpv1beta1.MCPOIDCConfig{
				Spec: mcpv1beta1.MCPOIDCConfigSpec{
					Type: mcpv1beta1.MCPOIDCConfigTypeKubernetesServiceAccount,
					KubernetesServiceAccount: &mcpv1beta1.KubernetesServiceAccountOIDCConfig{
						Issuer:         "https://custom",
						UseClusterAuth: boolPtr(false),
					},
				},
			},
			expected: &OIDCConfig{
				Issuer: "https://custom", Audience: "aud",
				ResourceURL: "http://srv.default.svc.cluster.local:8080",
			},
		},
	}

	// Default useClusterAuth: the service account token is attached only when
	// every OIDC endpoint is the in-cluster API server. The CA bundle and
	// private-IP allowance are unaffected.
	ksa := func(cfg mcpv1beta1.KubernetesServiceAccountOIDCConfig) *mcpv1beta1.MCPOIDCConfig {
		return &mcpv1beta1.MCPOIDCConfig{Spec: mcpv1beta1.MCPOIDCConfigSpec{
			Type:                     mcpv1beta1.MCPOIDCConfigTypeKubernetesServiceAccount,
			KubernetesServiceAccount: &cfg,
		}}
	}
	clusterAuth := func(issuer, jwksURL, introspectionURL string, withToken bool) *OIDCConfig {
		c := &OIDCConfig{
			Issuer: issuer, JWKSURL: jwksURL, IntrospectionURL: introspectionURL, Audience: "aud",
			ResourceURL:        "http://srv.default.svc.cluster.local:8080",
			ThvCABundlePath:    defaultK8sCABundlePath,
			JWKSAllowPrivateIP: true,
		}
		if withToken {
			c.JWKSAuthTokenPath = defaultK8sTokenPath
		}
		return c
	}
	const (
		inCluster      = "https://kubernetes.default.svc.cluster.local"
		inClusterJWKS  = "https://kubernetes.default.svc.cluster.local:443/openid/v1/jwks"
		externalIssuer = "https://oidc.eks.us-east-1.amazonaws.com/id/ABC"
	)
	ref := &mcpv1beta1.MCPOIDCConfigReference{Name: "k", Audience: "aud"}
	tests = append(tests, []struct {
		name     string
		ref      *mcpv1beta1.MCPOIDCConfigReference
		oidcCfg  *mcpv1beta1.MCPOIDCConfig
		expected *OIDCConfig
	}{
		{
			name:     "default sends token to in-cluster issuer and JWKS",
			ref:      ref,
			oidcCfg:  ksa(mcpv1beta1.KubernetesServiceAccountOIDCConfig{Issuer: inCluster, JWKSURL: inClusterJWKS}),
			expected: clusterAuth(inCluster, inClusterJWKS, "", true),
		},
		{
			name:     "default withholds token from an external issuer",
			ref:      ref,
			oidcCfg:  ksa(mcpv1beta1.KubernetesServiceAccountOIDCConfig{Issuer: externalIssuer}),
			expected: clusterAuth(externalIssuer, "", "", false),
		},
		{
			name: "default withholds token when JWKS URL is external",
			ref:  ref,
			oidcCfg: ksa(mcpv1beta1.KubernetesServiceAccountOIDCConfig{
				Issuer: inCluster, JWKSURL: "https://attacker.example/jwks",
			}),
			expected: clusterAuth(inCluster, "https://attacker.example/jwks", "", false),
		},
		{
			name: "default sends token to an in-cluster JWKS URL even with an external issuer",
			ref:  ref,
			oidcCfg: ksa(mcpv1beta1.KubernetesServiceAccountOIDCConfig{
				Issuer: externalIssuer, JWKSURL: inClusterJWKS,
			}),
			expected: clusterAuth(externalIssuer, inClusterJWKS, "", true),
		},
		{
			// Introspection never carries the token for these configs (no client
			// credentials), so an external introspection URL must not turn it off.
			name: "default ignores introspection URL",
			ref:  ref,
			oidcCfg: ksa(mcpv1beta1.KubernetesServiceAccountOIDCConfig{
				Issuer: inCluster, IntrospectionURL: "https://idp.example/introspect",
			}),
			expected: clusterAuth(inCluster, "", "https://idp.example/introspect", true),
		},
		{
			name:     "default withholds token from a lookalike in-cluster host",
			ref:      ref,
			oidcCfg:  ksa(mcpv1beta1.KubernetesServiceAccountOIDCConfig{Issuer: "https://kubernetes.default.svc.example.com"}),
			expected: clusterAuth("https://kubernetes.default.svc.example.com", "", "", false),
		},
		{
			name:     "default withholds token from a plain-http in-cluster issuer",
			ref:      ref,
			oidcCfg:  ksa(mcpv1beta1.KubernetesServiceAccountOIDCConfig{Issuer: "http://kubernetes.default.svc"}),
			expected: clusterAuth("http://kubernetes.default.svc", "", "", false),
		},
		{
			name: "explicit useClusterAuth true sends token to an external issuer",
			ref:  ref,
			oidcCfg: ksa(mcpv1beta1.KubernetesServiceAccountOIDCConfig{
				Issuer: externalIssuer, UseClusterAuth: boolPtr(true),
			}),
			expected: clusterAuth(externalIssuer, "", "", true),
		},
	}...)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			resolver := NewResolver(nil)
			result, err := resolver.ResolveFromConfigRef(
				t.Context(), tt.ref, tt.oidcCfg,
				"srv", "default", 8080,
			)
			require.NoError(t, err)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestResolveFromConfigRef_KubernetesServiceAccountSubject(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		ksa            *mcpv1beta1.KubernetesServiceAccountOIDCConfig
		wantSubject    string
		wantSubjPrefix string
	}{
		{
			name: "neither serviceAccount nor namespace leaves subject unrestricted",
			ksa:  &mcpv1beta1.KubernetesServiceAccountOIDCConfig{},
		},
		{
			name:        "serviceAccount only uses the workload namespace",
			ksa:         &mcpv1beta1.KubernetesServiceAccountOIDCConfig{ServiceAccount: "agent"},
			wantSubject: "system:serviceaccount:workload-ns:agent",
		},
		{
			name: "serviceAccount and namespace require exact subject",
			ksa: &mcpv1beta1.KubernetesServiceAccountOIDCConfig{
				ServiceAccount: "agent", Namespace: "clients",
			},
			wantSubject: "system:serviceaccount:clients:agent",
		},
		{
			name:           "namespace only requires subject prefix",
			ksa:            &mcpv1beta1.KubernetesServiceAccountOIDCConfig{Namespace: "clients"},
			wantSubjPrefix: "system:serviceaccount:clients:",
		},
		{
			name: "nil config leaves subject unrestricted",
			ksa:  nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result, err := NewResolver(nil).ResolveFromConfigRef(
				t.Context(),
				&mcpv1beta1.MCPOIDCConfigReference{Name: "k", Audience: "aud"},
				&mcpv1beta1.MCPOIDCConfig{
					Spec: mcpv1beta1.MCPOIDCConfigSpec{
						Type:                     mcpv1beta1.MCPOIDCConfigTypeKubernetesServiceAccount,
						KubernetesServiceAccount: tt.ksa,
					},
				},
				"srv", "workload-ns", 8080,
			)
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, tt.wantSubject, result.RequiredSubject)
			assert.Equal(t, tt.wantSubjPrefix, result.RequiredSubjectPrefix)
		})
	}
}

func TestResolveFromConfigRef_InlineType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		ref      *mcpv1beta1.MCPOIDCConfigReference
		oidcCfg  *mcpv1beta1.MCPOIDCConfig
		expected *OIDCConfig
	}{
		{
			name: "audience and scopes from ref with shared inline config",
			ref: &mcpv1beta1.MCPOIDCConfigReference{
				Name: "i", Audience: "inline-aud", Scopes: []string{"openid", "email"},
			},
			oidcCfg: &mcpv1beta1.MCPOIDCConfig{
				Spec: mcpv1beta1.MCPOIDCConfigSpec{
					Type: mcpv1beta1.MCPOIDCConfigTypeInline,
					Inline: &mcpv1beta1.InlineOIDCSharedConfig{
						Issuer:   "https://accounts.google.com",
						ClientID: "gid",
					},
				},
			},
			expected: &OIDCConfig{
				Issuer: "https://accounts.google.com", Audience: "inline-aud",
				ClientID:    "gid",
				ResourceURL: "http://srv.default.svc.cluster.local:8080",
				Scopes:      []string{"openid", "email"},
			},
		},
		{
			name: "token header from ref for an identity-aware proxy",
			ref: &mcpv1beta1.MCPOIDCConfigReference{
				Name: "i", Audience: "proxy-app-aud", TokenHeader: "Cf-Access-Jwt-Assertion",
			},
			oidcCfg: &mcpv1beta1.MCPOIDCConfig{
				Spec: mcpv1beta1.MCPOIDCConfigSpec{
					Type: mcpv1beta1.MCPOIDCConfigTypeInline,
					Inline: &mcpv1beta1.InlineOIDCSharedConfig{
						Issuer:  "https://team.cloudflareaccess.com",
						JWKSURL: "https://team.cloudflareaccess.com/cdn-cgi/access/certs",
					},
				},
			},
			expected: &OIDCConfig{
				Issuer:      "https://team.cloudflareaccess.com",
				JWKSURL:     "https://team.cloudflareaccess.com/cdn-cgi/access/certs",
				Audience:    "proxy-app-aud",
				ResourceURL: "http://srv.default.svc.cluster.local:8080",
				TokenHeader: "Cf-Access-Jwt-Assertion",
			},
		},
		{
			name: "protectedResourceAllowPrivateIP propagated from shared inline config",
			ref: &mcpv1beta1.MCPOIDCConfigReference{
				Name: "i", Audience: "inline-aud",
			},
			oidcCfg: &mcpv1beta1.MCPOIDCConfig{
				Spec: mcpv1beta1.MCPOIDCConfigSpec{
					Type: mcpv1beta1.MCPOIDCConfigTypeInline,
					Inline: &mcpv1beta1.InlineOIDCSharedConfig{
						Issuer:                          "https://accounts.google.com",
						ClientID:                        "gid",
						ProtectedResourceAllowPrivateIP: true,
						JWKSAllowPrivateIP:              false,
					},
				},
			},
			expected: &OIDCConfig{
				Issuer:                          "https://accounts.google.com",
				Audience:                        "inline-aud",
				ClientID:                        "gid",
				ResourceURL:                     "http://srv.default.svc.cluster.local:8080",
				ProtectedResourceAllowPrivateIP: true,
				JWKSAllowPrivateIP:              false,
			},
		},
		{
			name: "explicit resourceUrl overrides derived service URL for inline config",
			ref: &mcpv1beta1.MCPOIDCConfigReference{
				Name: "i", Audience: "inline-aud", Scopes: []string{"openid"},
				ResourceURL: "https://mcp.corp.internal/tools",
			},
			oidcCfg: &mcpv1beta1.MCPOIDCConfig{
				Spec: mcpv1beta1.MCPOIDCConfigSpec{
					Type: mcpv1beta1.MCPOIDCConfigTypeInline,
					Inline: &mcpv1beta1.InlineOIDCSharedConfig{
						Issuer:   "https://accounts.google.com",
						ClientID: "gid",
					},
				},
			},
			expected: &OIDCConfig{
				Issuer: "https://accounts.google.com", Audience: "inline-aud",
				ClientID:    "gid",
				ResourceURL: "https://mcp.corp.internal/tools",
				Scopes:      []string{"openid"},
			},
		},
		{
			name: "nil inline config returns nil",
			ref: &mcpv1beta1.MCPOIDCConfigReference{
				Name: "i", Audience: "aud",
			},
			oidcCfg: &mcpv1beta1.MCPOIDCConfig{
				Spec: mcpv1beta1.MCPOIDCConfigSpec{
					Type: mcpv1beta1.MCPOIDCConfigTypeInline, Inline: nil,
				},
			},
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			resolver := NewResolver(nil)
			result, err := resolver.ResolveFromConfigRef(
				t.Context(), tt.ref, tt.oidcCfg,
				"srv", "default", 8080,
			)
			require.NoError(t, err)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestResolveFromConfigRef_UnknownType(t *testing.T) {
	t.Parallel()

	resolver := NewResolver(nil)
	result, err := resolver.ResolveFromConfigRef(
		t.Context(),
		&mcpv1beta1.MCPOIDCConfigReference{Name: "x", Audience: "a"},
		&mcpv1beta1.MCPOIDCConfig{
			Spec: mcpv1beta1.MCPOIDCConfigSpec{Type: "bad"},
		},
		"srv", "default", 8080,
	)

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unknown MCPOIDCConfig type")
	assert.Nil(t, result)
}

// boolPtr returns a pointer to a bool value.
func boolPtr(b bool) *bool {
	return &b
}
