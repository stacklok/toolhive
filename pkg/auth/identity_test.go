// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"maps"
	"slices"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/audit"
)

func TestIdentity_AdmitDirect(t *testing.T) {
	t.Parallel()

	const provider, token = "okta", "private-inbound-bearer"
	for _, tc := range []struct {
		name         string
		provider     string
		change       func(*Identity) *Identity
		alreadyAdmit bool
		wantErr      bool
	}{
		{name: "success", provider: provider},
		{name: "other provider entries", provider: provider, change: func(id *Identity) *Identity {
			id.UpstreamTokens = map[string]string{"other": "access"}
			id.UpstreamIDTokens = map[string]string{"other": "id"}
			return id
		}},
		{name: "nil receiver", provider: provider, wantErr: true, change: func(*Identity) *Identity { return nil }},
		{name: "empty token", provider: provider, wantErr: true, change: func(id *Identity) *Identity { id.Token = ""; return id }},
		{name: "empty provider", wantErr: true},
		{name: "interactive", provider: provider, wantErr: true, change: withTestAdmissionRoute(AdmissionRouteInteractive)},
		{name: "delegated", provider: provider, wantErr: true, change: withTestAdmissionRoute(AdmissionRouteDelegated)},
		{name: "hand-set direct", provider: provider, wantErr: true, change: withTestAdmissionRoute(AdmissionRouteDirect)},
		{name: "double admission", provider: provider, wantErr: true, alreadyAdmit: true},
		{name: "unknown route", provider: provider, wantErr: true, change: withTestAdmissionRoute("custom")},
		{name: "sessionless grant", provider: provider, wantErr: true, change: func(id *Identity) *Identity {
			id.SessionlessGrant = true
			return id
		}},
		{name: "access token collision", provider: provider, wantErr: true, change: func(id *Identity) *Identity {
			id.UpstreamTokens = map[string]string{provider: "access"}
			return id
		}},
		{name: "empty access token collision", provider: provider, wantErr: true, change: func(id *Identity) *Identity {
			id.UpstreamTokens = map[string]string{provider: ""}
			return id
		}},
		{name: "ID token collision", provider: provider, wantErr: true, change: func(id *Identity) *Identity {
			id.UpstreamIDTokens = map[string]string{provider: "id"}
			return id
		}},
		{name: "empty ID token collision", provider: provider, wantErr: true, change: func(id *Identity) *Identity {
			id.UpstreamIDTokens = map[string]string{provider: ""}
			return id
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			newIdentity := func() *Identity {
				id := &Identity{Token: token, PrincipalInfo: PrincipalInfo{Subject: "user"}}
				if tc.change != nil {
					id = tc.change(id)
				}
				if tc.alreadyAdmit {
					require.NoError(t, id.AdmitDirect("original-provider"))
				}
				return id
			}
			id, before := newIdentity(), newIdentity()
			err := id.AdmitDirect(tc.provider)
			if tc.wantErr {
				require.Error(t, err)
				assert.Equal(t, before, id)
				assert.NotContains(t, err.Error(), token)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, AdmissionRouteDirect, id.AdmissionRoute)
			got, ok := id.DirectProvider()
			assert.True(t, ok)
			assert.Equal(t, tc.provider, got)
		})
	}
}

func withTestAdmissionRoute(route AdmissionRoute) func(*Identity) *Identity {
	return func(id *Identity) *Identity {
		id.AdmissionRoute = route
		return id
	}
}

func TestIdentity_DirectProvider(t *testing.T) {
	t.Parallel()

	id := &Identity{Token: "tok"}
	require.NoError(t, id.AdmitDirect("okta"))
	copied := *id
	id.AdmissionRoute = AdmissionRouteUnspecified
	for _, tc := range []struct {
		name string
		id   *Identity
		want string
	}{
		{name: "nil"},
		{name: "zero value", id: &Identity{}},
		{name: "hand-set direct", id: &Identity{Token: "tok", AdmissionRoute: AdmissionRouteDirect}},
		{name: "changed route", id: id},
		{name: "shallow copy", id: &copied, want: "okta"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			provider, ok := tc.id.DirectProvider()
			assert.Equal(t, tc.want, provider)
			assert.Equal(t, tc.want != "", ok)
		})
	}
}

func TestIdentity_DirectRedaction(t *testing.T) {
	t.Parallel()

	const token = "secret-direct-bearer-token"
	id := &Identity{
		PrincipalInfo: PrincipalInfo{
			Subject: "subject", PlatformUserID: "user", Name: "Alice", Email: "alice@example.com",
			Groups: []string{"team"}, Claims: map[string]any{"iss": "issuer"},
			DelegationChain: audit.ParseDelegationChain(map[string]any{"iss": "issuer", "sub": "actor"}, DefaultMaxDelegationDepth),
		},
		Token: token, TokenType: "Bearer", Metadata: map[string]string{"key": "value"},
		UpstreamTokens: map[string]string{"other": "private-access"}, UpstreamIDTokens: map[string]string{"other": "private-id"},
	}
	require.NoError(t, id.AdmitDirect("direct-idp"))
	data, err := json.Marshal(id)
	require.NoError(t, err)
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &fields))
	assert.ElementsMatch(t, []string{
		"subject", "platformUserId", "name", "email", "groups", "claims", "delegation",
		"token", "tokenType", "metadata", "upstreamTokens", "upstreamIDTokens",
	}, slices.Collect(maps.Keys(fields)))
	forbidden := []string{`"direct"`, "direct-idp", "directProvider", token, "private-access", "private-id"}
	for _, s := range forbidden {
		assert.NotContains(t, string(data), s)
	}

	principalJSON, err := json.Marshal(id.GetPrincipalInfo())
	require.NoError(t, err)
	for _, s := range forbidden {
		assert.NotContains(t, string(principalJSON), s)
	}

	var jsonLogs bytes.Buffer
	slog.New(slog.NewJSONHandler(&jsonLogs, nil)).Info("identity redaction", "identity", id)
	assert.Contains(t, jsonLogs.String(), `"identity":`)
	var textLogs bytes.Buffer
	slog.New(slog.NewTextHandler(&textLogs, nil)).Info("identity redaction", "identity", id)
	for _, out := range []string{jsonLogs.String(), textLogs.String(), id.String()} {
		for _, s := range []string{"direct-idp", "directProvider", token, "private-access", "private-id"} {
			assert.NotContains(t, out, s)
		}
	}
}

func TestAdmissionPolicyIdentity_IdentityFields(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		claims    jwt.MapClaims
		token     string
		checkFunc func(t *testing.T, identity *Identity)
	}{
		{
			name: "valid_oidc_claims",
			claims: jwt.MapClaims{
				"sub":   "user123",
				"name":  "John Doe",
				"email": "john@example.com",
			},
			token: "test-token",
			checkFunc: func(t *testing.T, identity *Identity) {
				t.Helper()

				assert.Equal(t, "user123", identity.Subject)
				assert.Equal(t, "John Doe", identity.Name)
				assert.Equal(t, "john@example.com", identity.Email)
				assert.Equal(t, "test-token", identity.Token)
				assert.Equal(t, "Bearer", identity.TokenType)
				assert.Empty(t, identity.Groups, "Groups should not be populated")
			},
		},
		{
			name: "minimal_claims_only_sub",
			claims: jwt.MapClaims{
				"sub": "user123",
			},
			token: "",
			checkFunc: func(t *testing.T, identity *Identity) {
				t.Helper()

				assert.Equal(t, "user123", identity.Subject)
				assert.Empty(t, identity.Name)
				assert.Empty(t, identity.Email)
				assert.Empty(t, identity.Token)
			},
		},
		{
			name: "groups_claim_not_populated",
			claims: jwt.MapClaims{
				"sub":    "user123",
				"groups": []string{"admin", "developers"},
			},
			token: "test-token",
			checkFunc: func(t *testing.T, identity *Identity) {
				t.Helper()

				assert.Equal(t, "user123", identity.Subject)
				assert.Empty(t, identity.Groups, "Groups should not be auto-populated")
				assert.Contains(t, identity.Claims, "groups", "groups claim should be in Claims map")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			identity, err := AdmissionPolicy{}.Identity(VerifiedToken{Claims: tt.claims, Raw: tt.token})

			require.NoError(t, err)
			require.NotNil(t, identity)
			if tt.checkFunc != nil {
				tt.checkFunc(t, identity)
			}
		})
	}
}

func TestIdentity_String(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		identity *Identity
		want     string
	}{
		{
			name: "normal_identity",
			identity: &Identity{
				PrincipalInfo: PrincipalInfo{
					Subject: "user123",
					Name:    "Alice",
				},
				Token: "secret-token",
			},
			want: `Identity{Subject:"user123"}`,
		},
		{
			name:     "nil_identity",
			identity: nil,
			want:     "<nil>",
		},
		{
			name: "does_not_leak_upstream_tokens",
			identity: &Identity{
				PrincipalInfo: PrincipalInfo{Subject: "user123"},
				UpstreamTokens: map[string]string{
					"github": "gho_secret123",
				},
			},
			want: `Identity{Subject:"user123"}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result := tt.identity.String()
			assert.Equal(t, tt.want, result)
		})
	}
}

func TestIdentity_GetPrincipalInfo(t *testing.T) {
	t.Parallel()

	t.Run("projects_non_sensitive_fields", func(t *testing.T) {
		t.Parallel()

		identity := &Identity{
			PrincipalInfo: PrincipalInfo{
				Subject: "user123",
				Name:    "Alice",
				Email:   "alice@example.com",
				Groups:  []string{"admins"},
				Claims:  map[string]any{"org_id": "org456"},
			},
			Token:     "secret-token",
			TokenType: "Bearer",
			Metadata:  map[string]string{"source": "oidc"},
		}

		pi := identity.GetPrincipalInfo()

		require.NotNil(t, pi)
		assert.Equal(t, "user123", pi.Subject)
		assert.Equal(t, "Alice", pi.Name)
		assert.Equal(t, "alice@example.com", pi.Email)
		assert.Equal(t, []string{"admins"}, pi.Groups)
		assert.Equal(t, map[string]any{"org_id": "org456"}, pi.Claims)

		// Verify token/tokenType/metadata are structurally absent.
		data, err := json.Marshal(pi)
		require.NoError(t, err)
		assert.NotContains(t, string(data), "token")
		assert.NotContains(t, string(data), "tokenType")
		assert.NotContains(t, string(data), "metadata")
		assert.NotContains(t, string(data), "secret-token")
	})

	t.Run("nil_identity", func(t *testing.T) {
		t.Parallel()

		var identity *Identity
		pi := identity.GetPrincipalInfo()
		assert.Nil(t, pi)
	})

	t.Run("minimal_identity", func(t *testing.T) {
		t.Parallel()

		identity := &Identity{PrincipalInfo: PrincipalInfo{Subject: "user1"}}
		pi := identity.GetPrincipalInfo()

		require.NotNil(t, pi)
		assert.Equal(t, "user1", pi.Subject)

		// Verify omitempty: empty fields should not appear in JSON.
		data, err := json.Marshal(pi)
		require.NoError(t, err)
		assert.NotContains(t, string(data), "name")
		assert.NotContains(t, string(data), "email")
		assert.NotContains(t, string(data), "groups")
		assert.NotContains(t, string(data), "claims")
	})
}

func TestIdentity_MarshalJSON(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		identity  *Identity
		wantErr   bool
		checkFunc func(t *testing.T, data []byte)
	}{
		{
			name: "redacts_token",
			identity: &Identity{
				PrincipalInfo: PrincipalInfo{
					Subject: "user123",
					Name:    "Alice",
					Email:   "alice@example.com",
					Claims: map[string]any{
						"org_id": "org456",
					},
				},
				Token:     "secret-token",
				TokenType: "Bearer",
			},
			wantErr: false,
			checkFunc: func(t *testing.T, data []byte) {
				t.Helper()

				var result map[string]any
				err := json.Unmarshal(data, &result)
				require.NoError(t, err)

				assert.Equal(t, "user123", result["subject"])
				assert.Equal(t, "Alice", result["name"])
				assert.Equal(t, "alice@example.com", result["email"])
				assert.Equal(t, "REDACTED", result["token"])
				assert.Equal(t, "Bearer", result["tokenType"])
				assert.NotContains(t, string(data), "secret-token")
			},
		},
		{
			name: "empty_token_not_redacted",
			identity: &Identity{
				PrincipalInfo: PrincipalInfo{
					Subject: "user123",
				},
				Token: "",
			},
			wantErr: false,
			checkFunc: func(t *testing.T, data []byte) {
				t.Helper()

				var result map[string]any
				err := json.Unmarshal(data, &result)
				require.NoError(t, err)

				assert.Equal(t, "", result["token"])
			},
		},
		{
			name:     "nil_identity",
			identity: nil,
			wantErr:  false,
			checkFunc: func(t *testing.T, data []byte) {
				t.Helper()
				assert.Equal(t, "null", string(data))
			},
		},
		{
			name: "redacts_upstream_tokens",
			identity: &Identity{
				PrincipalInfo: PrincipalInfo{Subject: "user123"},
				UpstreamTokens: map[string]string{
					"github":    "gho_secret123",
					"atlassian": "atl_secret456",
				},
			},
			wantErr: false,
			checkFunc: func(t *testing.T, data []byte) {
				t.Helper()

				var result map[string]any
				err := json.Unmarshal(data, &result)
				require.NoError(t, err)

				tokens, ok := result["upstreamTokens"].(map[string]any)
				require.True(t, ok, "upstreamTokens should be a map")
				assert.Equal(t, "REDACTED", tokens["github"])
				assert.Equal(t, "REDACTED", tokens["atlassian"])
				assert.NotContains(t, string(data), "gho_secret123")
				assert.NotContains(t, string(data), "atl_secret456")
			},
		},
		{
			name: "empty_upstream_tokens_omitted",
			identity: &Identity{
				PrincipalInfo:  PrincipalInfo{Subject: "user123"},
				UpstreamTokens: map[string]string{},
			},
			wantErr: false,
			checkFunc: func(t *testing.T, data []byte) {
				t.Helper()

				var result map[string]any
				err := json.Unmarshal(data, &result)
				require.NoError(t, err)

				// Empty map should be omitted because len() == 0 produces nil redacted map
				_, exists := result["upstreamTokens"]
				assert.False(t, exists, "empty upstreamTokens should be omitted")
			},
		},
		{
			name: "nil_upstream_tokens_omitted",
			identity: &Identity{
				PrincipalInfo:  PrincipalInfo{Subject: "user123"},
				UpstreamTokens: nil,
			},
			wantErr: false,
			checkFunc: func(t *testing.T, data []byte) {
				t.Helper()

				var result map[string]any
				err := json.Unmarshal(data, &result)
				require.NoError(t, err)

				_, exists := result["upstreamTokens"]
				assert.False(t, exists, "nil upstreamTokens should be omitted")
			},
		},
		{
			name: "upstream_tokens_mixed_empty_and_populated",
			identity: &Identity{
				PrincipalInfo: PrincipalInfo{Subject: "user123"},
				UpstreamTokens: map[string]string{
					"github":  "gho_secret123",
					"pending": "",
				},
			},
			wantErr: false,
			checkFunc: func(t *testing.T, data []byte) {
				t.Helper()

				var result map[string]any
				err := json.Unmarshal(data, &result)
				require.NoError(t, err)

				tokens, ok := result["upstreamTokens"].(map[string]any)
				require.True(t, ok, "upstreamTokens should be a map")
				assert.Equal(t, "REDACTED", tokens["github"])
				assert.Equal(t, "", tokens["pending"])
				assert.NotContains(t, string(data), "gho_secret123")
			},
		},
		{
			name: "redacts_upstream_id_tokens",
			identity: &Identity{
				PrincipalInfo: PrincipalInfo{Subject: "user123"},
				UpstreamIDTokens: map[string]string{
					"github":    "eyJhbGciOiJSUzI1NiJ9.github-id-token",
					"atlassian": "eyJhbGciOiJSUzI1NiJ9.atlassian-id-token",
				},
			},
			wantErr: false,
			checkFunc: func(t *testing.T, data []byte) {
				t.Helper()

				var result map[string]any
				err := json.Unmarshal(data, &result)
				require.NoError(t, err)

				tokens, ok := result["upstreamIDTokens"].(map[string]any)
				require.True(t, ok, "upstreamIDTokens should be a map")
				assert.Equal(t, "REDACTED", tokens["github"])
				assert.Equal(t, "REDACTED", tokens["atlassian"])
				assert.NotContains(t, string(data), "eyJhbGciOiJSUzI1NiJ9")
			},
		},
		{
			name: "empty_upstream_id_tokens_omitted",
			identity: &Identity{
				PrincipalInfo:    PrincipalInfo{Subject: "user123"},
				UpstreamIDTokens: map[string]string{},
			},
			wantErr: false,
			checkFunc: func(t *testing.T, data []byte) {
				t.Helper()

				var result map[string]any
				err := json.Unmarshal(data, &result)
				require.NoError(t, err)

				_, exists := result["upstreamIDTokens"]
				assert.False(t, exists, "empty upstreamIDTokens should be omitted")
			},
		},
		{
			name: "nil_upstream_id_tokens_omitted",
			identity: &Identity{
				PrincipalInfo:    PrincipalInfo{Subject: "user123"},
				UpstreamIDTokens: nil,
			},
			wantErr: false,
			checkFunc: func(t *testing.T, data []byte) {
				t.Helper()

				var result map[string]any
				err := json.Unmarshal(data, &result)
				require.NoError(t, err)

				_, exists := result["upstreamIDTokens"]
				assert.False(t, exists, "nil upstreamIDTokens should be omitted")
			},
		},
		{
			name: "upstream_id_tokens_round_trip_preserves_keys_redacts_values",
			identity: &Identity{
				PrincipalInfo: PrincipalInfo{Subject: "user123"},
				UpstreamIDTokens: map[string]string{
					"github":    "eyJhbGciOiJSUzI1NiJ9.github-id-token",
					"atlassian": "eyJhbGciOiJSUzI1NiJ9.atlassian-id-token",
				},
			},
			wantErr: false,
			checkFunc: func(t *testing.T, data []byte) {
				t.Helper()

				// Unmarshal into the same SafeIdentity shape that MarshalJSON produces
				// so we can verify the round-trip preserves the key set and the
				// redaction replaces every non-empty value with "REDACTED".
				var roundTrip struct {
					Subject          string            `json:"subject"`
					UpstreamIDTokens map[string]string `json:"upstreamIDTokens,omitempty"`
				}
				require.NoError(t, json.Unmarshal(data, &roundTrip))

				assert.Equal(t, "user123", roundTrip.Subject)
				assert.Equal(t, map[string]string{
					"github":    "REDACTED",
					"atlassian": "REDACTED",
				}, roundTrip.UpstreamIDTokens,
					"round-trip must preserve all provider keys with redacted values")
				assert.NotContains(t, string(data), "eyJhbGciOiJSUzI1NiJ9",
					"raw ID token material must not appear in marshaled output")
			},
		},
		{
			name: "strips_internal_claims_from_serialized_claims",
			identity: &Identity{
				PrincipalInfo: PrincipalInfo{
					Subject: "user123",
					Claims: map[string]any{
						"tsid":   "session-xyz",
						"sub":    "user123",
						"org_id": "org456",
						"https://toolhive.dev/claims/delegated_access": "true",
					},
				},
			},
			wantErr: false,
			checkFunc: func(t *testing.T, data []byte) {
				t.Helper()

				var result map[string]any
				require.NoError(t, json.Unmarshal(data, &result))

				claims, ok := result["claims"].(map[string]any)
				require.True(t, ok, "claims should be a map")
				_, hasTsid := claims["tsid"]
				assert.False(t, hasTsid, "tsid must be stripped from serialized claims")
				_, hasDelegated := claims["https://toolhive.dev/claims/delegated_access"]
				assert.False(t, hasDelegated, "delegated-access marker must be stripped from serialized claims")
				assert.NotContains(t, string(data), "session-xyz",
					"tsid value must not appear anywhere in marshaled output")
				assert.NotContains(t, string(data), "https://toolhive.dev/claims/delegated_access",
					"delegated-access marker must not appear anywhere in marshaled output")
				// Guard: co-resident claims must be preserved
				assert.Equal(t, "user123", claims["sub"], "sub claim must be preserved")
				assert.Equal(t, "org456", claims["org_id"], "org_id claim must be preserved")
			},
		},
		{
			name: "includes_delegation_chain",
			identity: &Identity{
				PrincipalInfo: PrincipalInfo{
					Subject: "user123",
					DelegationChain: audit.ParseDelegationChain(map[string]any{
						"sub": "agent-1",
						"iss": "https://issuer.example",
						"act": map[string]any{"sub": "agent-2"},
					}, DefaultMaxDelegationDepth),
				},
			},
			wantErr: false,
			checkFunc: func(t *testing.T, data []byte) {
				t.Helper()

				var result map[string]any
				require.NoError(t, json.Unmarshal(data, &result))

				chain, ok := result["delegation"].(map[string]any)
				require.True(t, ok, "delegation should be a map")
				assert.Equal(t, false, chain["truncated"])
				assert.Equal(t, float64(0), chain["omitted"])
				assert.Equal(t, false, chain["malformed"])

				hops, ok := chain["chain"].([]any)
				require.True(t, ok, "chain should be an array")
				require.Len(t, hops, 2)

				first, ok := hops[0].(map[string]any)
				require.True(t, ok)
				assert.Equal(t, "agent-1", first["sub"])
				assert.Equal(t, "https://issuer.example", first["iss"])

				second, ok := hops[1].(map[string]any)
				require.True(t, ok)
				assert.Equal(t, "agent-2", second["sub"])
			},
		},
		{
			name: "omits_empty_delegation_chain",
			identity: &Identity{
				PrincipalInfo: PrincipalInfo{Subject: "user123"},
			},
			wantErr: false,
			checkFunc: func(t *testing.T, data []byte) {
				t.Helper()

				var result map[string]any
				require.NoError(t, json.Unmarshal(data, &result))

				_, exists := result["delegation"]
				assert.False(t, exists, "delegation key should be omitted when no chain is present")
			},
		},
		{
			name: "omits_admission_route",
			identity: &Identity{
				PrincipalInfo:  PrincipalInfo{Subject: "user123"},
				AdmissionRoute: AdmissionRouteDelegated,
			},
			wantErr: false,
			checkFunc: func(t *testing.T, data []byte) {
				t.Helper()
				assert.NotContains(t, string(data), "delegated", "admission route must not be serialized")
			},
		},
		{
			name: "marshals_claims_without_tsid_unchanged",
			identity: &Identity{
				PrincipalInfo: PrincipalInfo{
					Subject: "user123",
					Claims: map[string]any{
						"sub":    "user123",
						"org_id": "org456",
					},
				},
			},
			wantErr: false,
			checkFunc: func(t *testing.T, data []byte) {
				t.Helper()

				var result map[string]any
				require.NoError(t, json.Unmarshal(data, &result))

				claims, ok := result["claims"].(map[string]any)
				require.True(t, ok, "claims should be a map")
				assert.Equal(t, "user123", claims["sub"], "sub must pass through verbatim")
				assert.Equal(t, "org456", claims["org_id"], "org_id must pass through verbatim")
				assert.Len(t, claims, 2, "no claims should be added or dropped when tsid is absent")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var before map[string]any
			if tt.identity != nil {
				before = maps.Clone(tt.identity.Claims)
			}
			data, err := tt.identity.MarshalJSON()
			if tt.identity != nil {
				// Stripping internal claims for output must not touch the caller's map.
				require.Equal(t, before, tt.identity.Claims, "MarshalJSON must leave the caller's claims intact")
			}

			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				if tt.checkFunc != nil {
					tt.checkFunc(t, data)
				}
			}
		})
	}
}
