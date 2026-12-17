// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive-core/authn"
	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
	"github.com/stacklok/toolhive/pkg/authserver/server/keys"
	keysmocks "github.com/stacklok/toolhive/pkg/authserver/server/keys/mocks"
)

const (
	admissionIssuer   = "https://issuer.example"
	admissionAudience = "https://resource.example/mcp"
	// embeddedKeyID is the kid of the in-process key, distinct from the HTTP
	// JWKS key, so the validator resolves it through the key provider.
	embeddedKeyID = "embedded-key"
)

// authnKeyProvider adapts a keys.PublicKeyProvider to authn.KeyProvider, the
// way an external verifier would wire the embedded server's in-process keys.
type authnKeyProvider struct {
	provider keys.PublicKeyProvider
}

func (a authnKeyProvider) PublicKeys(ctx context.Context) ([]authn.PublicKey, error) {
	data, err := a.provider.PublicKeys(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]authn.PublicKey, 0, len(data))
	for _, k := range data {
		out = append(out, authn.PublicKey{KeyID: k.KeyID, Alg: k.Algorithm, Key: k.PublicKey})
	}
	return out, nil
}

// validClaims returns claims that pass an embedded-issuer, audience-bound
// verifier. Callers add or delete members.
func validClaims() map[string]any {
	return map[string]any{
		"iss": admissionIssuer,
		"sub": "alice",
		"aud": admissionAudience,
		"exp": float64(time.Now().Add(time.Hour).Unix()),
	}
}

func boundPolicy() AdmissionPolicy {
	return AdmissionPolicy{EmbeddedIssuer: admissionIssuer, Audience: admissionAudience}
}

func admitEmbedded(t *testing.T, policy AdmissionPolicy, claims map[string]any) (*Identity, error) {
	t.Helper()
	return policy.Identity(VerifiedToken{Raw: "raw", Claims: claims, KeySource: KeySourceEmbedded})
}

func withClaims(base map[string]any, mutate func(map[string]any)) map[string]any {
	out := make(map[string]any, len(base)+4)
	for k, v := range base {
		out[k] = v
	}
	mutate(out)
	return out
}

func validAct() map[string]any {
	return map[string]any{"iss": "https://actor.example", "sub": "spiffe://example.org/agent"}
}

// TestAdmissionPolicyIdentity_ExternalVerifierEquivalence checks that a
// verifier built from toolhive-core's authn package, calling the builder,
// yields the same Identity as TokenValidator.Middleware.
func TestAdmissionPolicyIdentity_ExternalVerifierEquivalence(t *testing.T) {
	t.Parallel()

	jwksKey, jwksServer, caCertPath := newTestRSAJWKSServer(t)
	embeddedKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ctrl := gomock.NewController(t)
	embeddedKeys := keysmocks.NewMockPublicKeyProvider(ctrl)
	embeddedKeys.EXPECT().PublicKeys(gomock.Any()).
		Return([]*keys.PublicKeyData{{KeyID: embeddedKeyID, Algorithm: "RS256", PublicKey: &embeddedKey.PublicKey}}, nil).
		AnyTimes()

	ctx := t.Context()
	middleware, err := NewTokenValidator(ctx, TokenValidatorConfig{
		Issuer: admissionIssuer, Audience: admissionAudience, JWKSURL: jwksServer.URL,
		ClientID: "c", CACertPath: caCertPath, AllowPrivateIP: true,
	}, WithKeyProvider(embeddedKeys), WithEmbeddedAuthServerIssuer(admissionIssuer))
	require.NoError(t, err)
	require.NoError(t, middleware.ensureJWKSRegistered(ctx))

	external, err := authn.NewValidator(ctx, authn.Config{
		Issuer:       admissionIssuer,
		Audiences:    []string{admissionAudience},
		KeyProvider:  authnKeyProvider{provider: embeddedKeys},
		ProviderOnly: true,
	})
	require.NoError(t, err)
	t.Cleanup(external.Close)

	// Give the external verifier only the public key served by the HTTP JWKS.
	jwksKeys := keysmocks.NewMockPublicKeyProvider(ctrl)
	jwksKeys.EXPECT().PublicKeys(gomock.Any()).
		Return([]*keys.PublicKeyData{{KeyID: testKeyID, Algorithm: "RS256", PublicKey: &jwksKey.PublicKey}}, nil).
		AnyTimes()
	externalJWKS, err := authn.NewValidator(ctx, authn.Config{
		Issuer:       admissionIssuer,
		Audiences:    []string{admissionAudience},
		KeyProvider:  authnKeyProvider{provider: jwksKeys},
		ProviderOnly: true,
	})
	require.NoError(t, err)
	t.Cleanup(externalJWKS.Close)

	exp := time.Now().Add(time.Hour).Unix()
	base := map[string]any{
		"iss": admissionIssuer, "aud": admissionAudience, "sub": "alice",
		"name": "Alice", "email": "alice@example.com", "exp": exp, "iat": time.Now().Unix(),
		"groups": []any{"a", "b"},
	}
	interactive := withClaims(base, func(c map[string]any) { c[claimnames.TokenSessionIDKey] = "tsid-1" })
	tests := []struct {
		name      string
		claims    map[string]any
		keySource KeySource
		wantRoute AdmissionRoute
		wantGrant bool
	}{
		{
			name:      "interactive",
			claims:    interactive,
			keySource: KeySourceEmbedded,
			wantRoute: AdmissionRouteInteractive,
		},
		{
			name: "delegated",
			claims: withClaims(base, func(c map[string]any) {
				c[claimnames.DelegatedAccessKey] = true
				c["act"] = validAct()
			}),
			keySource: KeySourceEmbedded,
			wantRoute: AdmissionRouteDelegated,
			wantGrant: true,
		},
		{
			name:      "session-less",
			claims:    withClaims(base, func(c map[string]any) { c[claimnames.NoUpstreamSessionKey] = true }),
			keySource: KeySourceEmbedded,
			wantRoute: AdmissionRouteUnspecified,
			wantGrant: true,
		},
		{
			name:      "machine",
			claims:    base,
			keySource: KeySourceEmbedded,
			wantRoute: AdmissionRouteUnspecified,
		},
		{
			name:      "jwks key (not in-process)",
			claims:    interactive,
			keySource: KeySourceOther,
			wantRoute: AdmissionRouteUnspecified,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			verifier := external
			var raw string
			if tt.keySource == KeySourceOther {
				verifier = externalJWKS
				raw = signTestRS256(t, jwksKey, jwt.MapClaims(tt.claims))
			} else {
				raw = signAdmissionToken(t, embeddedKey, tt.claims)
			}

			var viaMiddleware *Identity
			handler := middleware.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				viaMiddleware, _ = IdentityFromContext(r.Context())
			}))
			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			req.Header.Set("Authorization", "Bearer "+raw)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			require.NotNil(t, viaMiddleware)

			principal, err := verifier.Validate(t.Context(), raw)
			require.NoError(t, err)
			viaBuilder, err := boundPolicy().Identity(VerifiedToken{
				Raw: raw, Claims: principal.Claims, KeySource: tt.keySource,
			})
			require.NoError(t, err)

			assert.Equal(t, tt.wantRoute, viaBuilder.AdmissionRoute)
			assert.Equal(t, tt.wantGrant, viaBuilder.SessionlessGrant)
			assert.Equal(t, viaMiddleware, viaBuilder)
		})
	}
}

func signAdmissionToken(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims(claims))
	tok.Header["kid"] = embeddedKeyID
	raw, err := tok.SignedString(key)
	require.NoError(t, err)
	return raw
}

// TestAdmissionPolicyIdentity_NoRouteWithoutEmbeddedKey checks that a route
// needs a bound policy and KeySourceEmbedded, whatever the claims say, and
// that a SessionlessGrant needs a bound policy, KeySourceEmbedded and a
// configured audience plus proof of a session-less mint. Every row here uses a
// source that lacks one of those, so no row grants.
func TestAdmissionPolicyIdentity_NoRouteWithoutEmbeddedKey(t *testing.T) {
	t.Parallel()

	const wrongKey = "not_verified_with_in_process_key"
	sources := []struct {
		name       string
		policy     AdmissionPolicy
		keySource  KeySource
		wantReason string // non-empty when a delegated-access marker must be refused
	}{
		{"KeySourceNone", boundPolicy(), KeySourceNone, wrongKey},
		{"KeySourceOther", boundPolicy(), KeySourceOther, wrongKey},
		{"out of range 3", boundPolicy(), KeySource(3), wrongKey},
		{"out of range -1", boundPolicy(), KeySource(-1), wrongKey},
		{"empty policy, embedded key", AdmissionPolicy{}, KeySourceEmbedded, ""},
		{"empty policy, other key", AdmissionPolicy{}, KeySourceOther, ""},
		{"empty policy, zero source", AdmissionPolicy{}, KeySourceNone, ""},
		{"audience only, embedded key", AdmissionPolicy{Audience: admissionAudience}, KeySourceEmbedded, ""},
	}
	shapes := []struct {
		name   string
		claims map[string]any
		marked bool
	}{
		{
			name:   "interactive",
			claims: map[string]any{claimnames.TokenSessionIDKey: "tsid-1"},
		},
		{
			name:   "delegated",
			claims: map[string]any{claimnames.DelegatedAccessKey: true, "act": validAct()},
			marked: true,
		},
		{
			name:   "session-less via act",
			claims: map[string]any{"act": validAct()},
		},
		{
			name:   "session-less via no_upstream_session",
			claims: map[string]any{claimnames.NoUpstreamSessionKey: true},
		},
		{
			name:   "tsid with marker",
			claims: map[string]any{claimnames.TokenSessionIDKey: "tsid-1", claimnames.DelegatedAccessKey: true},
			marked: true,
		},
		{
			name:   "tsid with act",
			claims: map[string]any{claimnames.TokenSessionIDKey: "tsid-1", "act": validAct()},
		},
		{name: "machine"},
	}
	for _, src := range sources {
		for _, shape := range shapes {
			t.Run(src.name+"/"+shape.name, func(t *testing.T) {
				t.Parallel()
				claims := validClaims()
				for key, value := range shape.claims {
					claims[key] = value
				}
				id, err := src.policy.Identity(VerifiedToken{Raw: "raw", Claims: claims, KeySource: src.keySource})
				if shape.marked && src.wantReason != "" {
					var markerErr *UndelegatedMarkerError
					require.ErrorAs(t, err, &markerErr)
					assert.Equal(t, src.wantReason, markerErr.Reason)
					assert.Nil(t, id)
					return
				}
				require.NoError(t, err)
				require.NotNil(t, id)
				assert.Equal(t, AdmissionRouteUnspecified, id.AdmissionRoute)
				assert.False(t, id.SessionlessGrant)
			})
		}
	}
}

func TestAdmissionPolicyIdentity_IssuerAndAudienceGates(t *testing.T) {
	t.Parallel()

	delegated := func(c map[string]any) {
		c[claimnames.DelegatedAccessKey] = true
		c["act"] = validAct()
	}
	interactive := func(c map[string]any) { c[claimnames.TokenSessionIDKey] = "tsid-1" }
	sessionless := func(c map[string]any) { c[claimnames.NoUpstreamSessionKey] = true }

	tests := []struct {
		name       string
		mutate     func(map[string]any) // the mismatch
		wantReason string
	}{
		{"iss other", func(c map[string]any) { c["iss"] = "https://other.example" }, "issuer_mismatch"},
		{"iss missing", func(c map[string]any) { delete(c, "iss") }, "issuer_mismatch"},
		{"iss not a string", func(c map[string]any) { c["iss"] = 42 }, "issuer_mismatch"},
		{"aud other string", func(c map[string]any) { c["aud"] = "https://other.example" }, "audience_mismatch"},
		{"aud other array", func(c map[string]any) { c["aud"] = []any{"a", "b"} }, "audience_mismatch"},
		{"aud empty array", func(c map[string]any) { c["aud"] = []any{} }, "audience_mismatch"},
		{"aud missing", func(c map[string]any) { delete(c, "aud") }, "audience_mismatch"},
		{"aud with trailing space", func(c map[string]any) { c["aud"] = admissionAudience + " " }, "audience_mismatch"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			for kind, shape := range map[string]func(map[string]any){
				"interactive": interactive, "sessionless": sessionless,
			} {
				claims := withClaims(validClaims(), func(c map[string]any) { shape(c); tt.mutate(c) })
				id, err := admitEmbedded(t, boundPolicy(), claims)
				require.NoError(t, err, kind)
				assert.Equal(t, AdmissionRouteUnspecified, id.AdmissionRoute, kind)
				assert.False(t, id.SessionlessGrant, kind)
			}

			claims := withClaims(validClaims(), func(c map[string]any) { delegated(c); tt.mutate(c) })
			id, err := admitEmbedded(t, boundPolicy(), claims)
			require.ErrorIs(t, err, ErrUndelegatedMarker)
			assert.Nil(t, id)
			var markerErr *UndelegatedMarkerError
			require.ErrorAs(t, err, &markerErr)
			assert.Equal(t, tt.wantReason, markerErr.Reason)
		})
	}

	t.Run("matching aud forms are admitted", func(t *testing.T) {
		t.Parallel()
		for name, aud := range map[string]any{
			"string": admissionAudience,
			"array":  []any{"other", admissionAudience},
		} {
			claims := withClaims(validClaims(), func(c map[string]any) { delegated(c); c["aud"] = aud })
			id, err := admitEmbedded(t, boundPolicy(), claims)
			require.NoError(t, err, name)
			assert.Equal(t, AdmissionRouteDelegated, id.AdmissionRoute, name)
			assert.True(t, id.SessionlessGrant, name)
		}
	})

	t.Run("whitespace-only issuer is unbound", func(t *testing.T) {
		t.Parallel()
		policy := AdmissionPolicy{EmbeddedIssuer: "  \t", Audience: admissionAudience}
		for name, shape := range map[string]func(map[string]any){
			"interactive": interactive, "sessionless": sessionless, "marked": delegated,
		} {
			claims := withClaims(validClaims(), shape)
			id, err := admitEmbedded(t, policy, claims)
			require.NoError(t, err, name)
			assert.Equal(t, AdmissionRouteUnspecified, id.AdmissionRoute, name)
			assert.False(t, id.SessionlessGrant, name)
		}
	})

	t.Run("whitespace-only audience is unconfigured", func(t *testing.T) {
		t.Parallel()
		policy := AdmissionPolicy{EmbeddedIssuer: admissionIssuer, Audience: "  \t"}

		claims := withClaims(validClaims(), interactive)
		id, err := admitEmbedded(t, policy, claims)
		require.NoError(t, err)
		assert.Equal(t, AdmissionRouteUnspecified, id.AdmissionRoute)

		claims = withClaims(validClaims(), delegated)
		id, err = admitEmbedded(t, policy, claims)
		var markerErr *UndelegatedMarkerError
		require.ErrorAs(t, err, &markerErr)
		assert.Equal(t, "no_audience", markerErr.Reason)
		assert.Nil(t, id)
	})

	t.Run("whitespace-only audience does not grant a session-less token", func(t *testing.T) {
		t.Parallel()
		policy := AdmissionPolicy{EmbeddedIssuer: admissionIssuer, Audience: " "}
		claims := withClaims(validClaims(), sessionless)
		id, err := admitEmbedded(t, policy, claims)
		require.NoError(t, err)
		assert.Equal(t, AdmissionRouteUnspecified, id.AdmissionRoute)
		assert.False(t, id.SessionlessGrant)
	})

	t.Run("policy audience is compared exactly", func(t *testing.T) {
		t.Parallel()
		policy := AdmissionPolicy{EmbeddedIssuer: admissionIssuer, Audience: admissionAudience + " "}
		id, err := admitEmbedded(t, policy, withClaims(validClaims(), interactive))
		require.NoError(t, err)
		assert.Equal(t, AdmissionRouteUnspecified, id.AdmissionRoute)
		assert.False(t, id.SessionlessGrant)
	})

	t.Run("whitespace around iss claim still matches", func(t *testing.T) {
		t.Parallel()
		claims := withClaims(validClaims(), func(c map[string]any) {
			interactive(c)
			c["iss"] = "  " + admissionIssuer + "\t"
		})
		id, err := admitEmbedded(t, boundPolicy(), claims)
		require.NoError(t, err)
		assert.Equal(t, AdmissionRouteInteractive, id.AdmissionRoute)
	})

	t.Run("whitespace around policy issuer still binds", func(t *testing.T) {
		t.Parallel()
		policy := AdmissionPolicy{EmbeddedIssuer: " " + admissionIssuer + "  ", Audience: admissionAudience}
		id, err := admitEmbedded(t, policy, withClaims(validClaims(), interactive))
		require.NoError(t, err)
		assert.Equal(t, AdmissionRouteInteractive, id.AdmissionRoute)
	})

	t.Run("reason precedence", func(t *testing.T) {
		t.Parallel()
		tests := []struct {
			name       string
			policy     AdmissionPolicy
			keySource  KeySource
			mutate     func(map[string]any)
			wantReason string
		}{
			{
				"not_verified_with_in_process_key over no_audience",
				AdmissionPolicy{EmbeddedIssuer: admissionIssuer},
				KeySourceOther,
				func(map[string]any) {},
				"not_verified_with_in_process_key",
			},
			{
				"issuer_mismatch over audience_mismatch",
				boundPolicy(),
				KeySourceEmbedded,
				func(c map[string]any) { c["iss"] = "https://other.example"; c["aud"] = "https://other.example" },
				"issuer_mismatch",
			},
			{
				"no_audience over token_session_present",
				AdmissionPolicy{EmbeddedIssuer: admissionIssuer},
				KeySourceEmbedded,
				func(c map[string]any) { c[claimnames.TokenSessionIDKey] = "tsid-1" },
				"no_audience",
			},
			{
				"token_session_present over issuer_mismatch",
				boundPolicy(),
				KeySourceEmbedded,
				func(c map[string]any) { c[claimnames.TokenSessionIDKey] = "tsid-1"; c["iss"] = "https://other.example" },
				"token_session_present",
			},
			{
				"not_verified_with_in_process_key over marker_not_true",
				boundPolicy(),
				KeySourceOther,
				func(c map[string]any) { c[claimnames.DelegatedAccessKey] = false },
				"not_verified_with_in_process_key",
			},
			{
				"no_audience over marker_not_true",
				AdmissionPolicy{EmbeddedIssuer: admissionIssuer},
				KeySourceEmbedded,
				func(c map[string]any) { c[claimnames.DelegatedAccessKey] = false },
				"no_audience",
			},
			{
				"token_session_present over marker_not_true",
				boundPolicy(),
				KeySourceEmbedded,
				func(c map[string]any) {
					c[claimnames.DelegatedAccessKey] = false
					c[claimnames.TokenSessionIDKey] = "tsid-1"
				},
				"token_session_present",
			},
			{
				"marker_not_true over issuer_mismatch",
				boundPolicy(),
				KeySourceEmbedded,
				func(c map[string]any) { c[claimnames.DelegatedAccessKey] = false; c["iss"] = "https://other.example" },
				"marker_not_true",
			},
			{
				"marker_not_true over audience_mismatch",
				boundPolicy(),
				KeySourceEmbedded,
				func(c map[string]any) { c[claimnames.DelegatedAccessKey] = false; c["aud"] = "https://other.example" },
				"marker_not_true",
			},
		}
		for _, tt := range tests {
			claims := withClaims(validClaims(), func(c map[string]any) { delegated(c); tt.mutate(c) })
			_, err := tt.policy.Identity(VerifiedToken{Raw: "raw", Claims: claims, KeySource: tt.keySource})
			var markerErr *UndelegatedMarkerError
			require.ErrorAs(t, err, &markerErr, tt.name)
			assert.Equal(t, tt.wantReason, markerErr.Reason, tt.name)
		}
	})
}

func TestAdmissionPolicyIdentity_AdmittedAfterExpiry(t *testing.T) {
	t.Parallel()

	past := time.Now().Add(-time.Minute).Truncate(time.Second)
	future := time.Now().Add(time.Hour).Truncate(time.Second)
	expClaims := func(exp time.Time) map[string]any {
		return withClaims(validClaims(), func(c map[string]any) { c["exp"] = float64(exp.Unix()) })
	}
	noExp := withClaims(validClaims(), func(c map[string]any) { delete(c, "exp") })

	tests := []struct {
		name     string
		claims   map[string]any
		admitted time.Time
		wantErr  bool
	}{
		{"zero is not admitted after expiry", expClaims(future), time.Time{}, false},
		{"zero is not inferred from a past exp", expClaims(past), time.Time{}, false},
		{"equals past exp", expClaims(past), past, false},
		{"differs from exp", expClaims(past), past.Add(time.Second), true},
		{"exp missing", noExp, past, true},
		{"exp in the future", expClaims(future), future, true},
		{"exp not numeric", withClaims(validClaims(), func(c map[string]any) { c["exp"] = "x" }), past, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			id, err := boundPolicy().Identity(VerifiedToken{
				Raw: "raw", Claims: tt.claims, KeySource: KeySourceEmbedded, AdmittedAfterExpiry: tt.admitted,
			})
			if tt.wantErr {
				require.ErrorIs(t, err, ErrAdmittedAfterExpiryMismatch)
				assert.Nil(t, id)
				return
			}
			require.NoError(t, err)
			assert.True(t, tt.admitted.Equal(id.AdmittedAfterExpiry))
		})
	}
}

func TestAdmissionPolicyIdentity_Subject(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"missing", func(c map[string]any) { delete(c, "sub") }},
		{"empty", func(c map[string]any) { c["sub"] = "" }},
		{"not a string", func(c map[string]any) { c["sub"] = 42 }},
		{"null", func(c map[string]any) { c["sub"] = nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			id, err := admitEmbedded(t, boundPolicy(), withClaims(validClaims(), tt.mutate))
			require.ErrorIs(t, err, ErrMissingSubject)
			assert.Nil(t, id)
		})
	}
}

func TestUndelegatedMarkerError(t *testing.T) {
	t.Parallel()

	claims := withClaims(validClaims(), func(c map[string]any) {
		c[claimnames.DelegatedAccessKey] = "any value"
		c[claimnames.TokenSessionIDKey] = "tsid-1"
	})
	_, err := admitEmbedded(t, boundPolicy(), claims)

	require.ErrorIs(t, err, ErrUndelegatedMarker)
	var markerErr *UndelegatedMarkerError
	require.ErrorAs(t, err, &markerErr)
	assert.Equal(t, "token_session_present", markerErr.Reason)
}

func TestAdmissionPolicyIdentity_ClaimsHandling(t *testing.T) {
	t.Parallel()

	claims := withClaims(validClaims(), func(c map[string]any) {
		c[claimnames.TokenSessionIDKey] = "tsid-1"
		c["groups"] = []any{"a", "b"}
		c["nested"] = map[string]any{"k": []any{"v"}}
	})
	before := deepCopyJSON(t, claims)

	id, err := admitEmbedded(t, boundPolicy(), claims)
	require.NoError(t, err)
	assert.Equal(t, before, deepCopyJSON(t, claims), "builder must not modify VerifiedToken.Claims")
	assert.NotContains(t, id.Claims, claimnames.TokenSessionIDKey)
	assert.Equal(t, "alice", id.Claims["sub"])

	marked := withClaims(validClaims(), func(c map[string]any) {
		c[claimnames.DelegatedAccessKey] = true
		c["act"] = validAct()
	})
	before = deepCopyJSON(t, marked)
	id, err = admitEmbedded(t, boundPolicy(), marked)
	require.NoError(t, err)
	assert.Equal(t, AdmissionRouteDelegated, id.AdmissionRoute)
	assert.Equal(t, before, deepCopyJSON(t, marked))
	assert.NotContains(t, id.Claims, claimnames.DelegatedAccessKey)
	assert.Contains(t, marked, claimnames.DelegatedAccessKey)
	assert.Contains(t, id.Claims, "act")
}

func deepCopyJSON(t *testing.T, v map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

// nestedAct returns an act claim nested depth hops deep, each naming a sub.
func nestedAct(depth int) map[string]any {
	act := map[string]any{"sub": "actor-0"}
	for i := 1; i < depth; i++ {
		act = map[string]any{"sub": fmt.Sprintf("actor-%d", i), "act": act}
	}
	return act
}

// TestAdmissionPolicyIdentity_ActClaim covers how the act claim feeds the two
// predicates. A grant needs a well-formed chain whose current actor names a
// sub. The interactive route needs the act key to be absent altogether.
func TestAdmissionPolicyIdentity_ActClaim(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		act       any
		hasAct    bool
		tsid      bool
		wantGrant bool
		wantRoute AdmissionRoute
	}{
		{"no act, no tsid", nil, false, false, false, AdmissionRouteUnspecified},
		{"no act, tsid", nil, false, true, false, AdmissionRouteInteractive},
		{"valid act", validAct(), true, false, true, AdmissionRouteUnspecified},
		{"valid act, tsid", validAct(), true, true, false, AdmissionRouteUnspecified},
		{"empty act", map[string]any{}, true, false, false, AdmissionRouteUnspecified},
		{"empty act, tsid", map[string]any{}, true, true, false, AdmissionRouteUnspecified},
		{"act without sub", map[string]any{"iss": "x"}, true, false, false, AdmissionRouteUnspecified},
		{"act without sub, tsid", map[string]any{"iss": "x"}, true, true, false, AdmissionRouteUnspecified},
		{"empty nested hop", map[string]any{"sub": "a", "act": map[string]any{}}, true, false, false, AdmissionRouteUnspecified},
		{"nested hop with iss only", map[string]any{"sub": "a", "act": map[string]any{"iss": "x"}}, true, false, true, AdmissionRouteUnspecified},
		{"nested hop with sub only", map[string]any{"sub": "a", "act": map[string]any{"sub": "b"}}, true, false, true, AdmissionRouteUnspecified},
		{"null act, tsid", nil, true, true, false, AdmissionRouteUnspecified},
		{"malformed act, tsid", "not-an-object", true, true, false, AdmissionRouteUnspecified},
		{"malformed nested act with sub", map[string]any{"sub": "agent", "act": "x"}, true, false, false, AdmissionRouteUnspecified},
		{"malformed nested act with sub, tsid", map[string]any{"sub": "agent", "act": "x"}, true, true, false, AdmissionRouteUnspecified},
		{"malformed iss with sub", map[string]any{"sub": "agent", "iss": 5}, true, false, false, AdmissionRouteUnspecified},
		{"malformed iss with sub, tsid", map[string]any{"sub": "agent", "iss": 5}, true, true, false, AdmissionRouteUnspecified},
		{"truncated chain", nestedAct(DefaultMaxDelegationDepth + 1), true, false, false, AdmissionRouteUnspecified},
		{"chain at the depth cap", nestedAct(DefaultMaxDelegationDepth), true, false, true, AdmissionRouteUnspecified},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			claims := withClaims(validClaims(), func(c map[string]any) {
				if tt.hasAct {
					c["act"] = tt.act
				}
				if tt.tsid {
					c[claimnames.TokenSessionIDKey] = "tsid-1"
				}
			})
			id, err := boundPolicy().Identity(VerifiedToken{Raw: "raw", Claims: claims, KeySource: KeySourceEmbedded})
			require.NoError(t, err)
			assert.Equal(t, tt.wantGrant, id.SessionlessGrant)
			assert.Equal(t, tt.wantRoute, id.AdmissionRoute)
		})
	}
}

// TestAdmissionPolicyIdentity_MarkerMustBeTrue checks that on a bound policy
// the delegated route needs the marker to be the boolean true: any other value
// is refused with marker_not_true, and a true marker is admitted as delegated.
func TestAdmissionPolicyIdentity_MarkerMustBeTrue(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		marker     any
		wantReason string
	}{
		{"true", true, ""},
		{"false", false, "marker_not_true"},
		{"string true", "true", "marker_not_true"},
		{"null", nil, "marker_not_true"},
		{"number", 1, "marker_not_true"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			claims := withClaims(validClaims(), func(c map[string]any) {
				c[claimnames.DelegatedAccessKey] = tt.marker
				c["act"] = validAct()
			})
			id, err := boundPolicy().Identity(VerifiedToken{Raw: "raw", Claims: claims, KeySource: KeySourceEmbedded})
			if tt.wantReason == "" {
				require.NoError(t, err)
				assert.Equal(t, AdmissionRouteDelegated, id.AdmissionRoute)
				assert.True(t, id.SessionlessGrant)
				return
			}
			require.ErrorIs(t, err, ErrUndelegatedMarker)
			assert.Nil(t, id)
			var markerErr *UndelegatedMarkerError
			require.ErrorAs(t, err, &markerErr)
			assert.Equal(t, tt.wantReason, markerErr.Reason)
		})
	}
}

// TestAdmissionPolicyIdentity_SessionlessGrantGate pins the grant gate, which
// matches the route's: the in-process key, a matching bound issuer, a
// configured and matching audience, no usable tsid, and proof.
func TestAdmissionPolicyIdentity_SessionlessGrantGate(t *testing.T) {
	t.Parallel()

	proof := func(c map[string]any) { c[claimnames.NoUpstreamSessionKey] = true }
	tests := []struct {
		name      string
		policy    AdmissionPolicy
		keySource KeySource
		claims    map[string]any
		wantGrant bool
	}{
		{"embedded key, bound, audience matches", boundPolicy(), KeySourceEmbedded, withClaims(validClaims(), proof), true},
		{"other key, bound, audience matches", boundPolicy(), KeySourceOther, withClaims(validClaims(), proof), false},
		{
			"embedded key, no audience configured",
			AdmissionPolicy{EmbeddedIssuer: admissionIssuer}, KeySourceEmbedded,
			withClaims(validClaims(), proof), false,
		},
		{
			"embedded key, no audience configured, aud absent",
			AdmissionPolicy{EmbeddedIssuer: admissionIssuer}, KeySourceEmbedded,
			withClaims(validClaims(), func(c map[string]any) { proof(c); delete(c, "aud") }), false,
		},
		{
			"embedded key, audience configured but wrong",
			boundPolicy(), KeySourceEmbedded,
			withClaims(validClaims(), func(c map[string]any) { proof(c); c["aud"] = "elsewhere" }), false,
		},
		{"no proof", boundPolicy(), KeySourceEmbedded, validClaims(), false},
		{"act with sub and a tsid", boundPolicy(), KeySourceEmbedded,
			withClaims(validClaims(), func(c map[string]any) {
				c["act"] = validAct()
				c[claimnames.TokenSessionIDKey] = "tsid-1"
			}), false},
		{"no_upstream_session true and a tsid", boundPolicy(), KeySourceEmbedded,
			withClaims(validClaims(), func(c map[string]any) {
				proof(c)
				c[claimnames.TokenSessionIDKey] = "tsid-1"
			}), false},
		{"no_upstream_session true and an empty tsid", boundPolicy(), KeySourceEmbedded,
			withClaims(validClaims(), func(c map[string]any) {
				proof(c)
				c[claimnames.TokenSessionIDKey] = ""
			}), true},
		{"malformed act", boundPolicy(), KeySourceEmbedded,
			withClaims(validClaims(), func(c map[string]any) { c["act"] = "not-an-object" }), false},
		{"proof marker false", boundPolicy(), KeySourceEmbedded,
			withClaims(validClaims(), func(c map[string]any) { c[claimnames.NoUpstreamSessionKey] = false }), false},
		{"unbound policy", AdmissionPolicy{Audience: admissionAudience}, KeySourceEmbedded,
			withClaims(validClaims(), proof), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			id, err := tt.policy.Identity(VerifiedToken{Raw: "raw", Claims: tt.claims, KeySource: tt.keySource})
			require.NoError(t, err)
			assert.Equal(t, tt.wantGrant, id.SessionlessGrant)
			assert.Equal(t, AdmissionRouteUnspecified, id.AdmissionRoute)
		})
	}
}

// TestAdmissionPolicyAndMiddleware_NeverYieldDirect pins that neither
// AdmissionPolicy.Identity nor TokenValidator.Middleware ever produces
// AdmissionRouteDirect or populates DirectProvider, even for tokens carrying
// direct-shaped claims or verified against a third-party JWKS.
func TestAdmissionPolicyAndMiddleware_NeverYieldDirect(t *testing.T) {
	t.Parallel()

	jwksKey, jwksServer, caCertPath := newTestRSAJWKSServer(t)
	ctx := t.Context()
	thirdPartyIssuer := "https://idp.example"
	validator, err := NewTokenValidator(ctx, TokenValidatorConfig{
		Issuer: thirdPartyIssuer, Audience: admissionAudience, JWKSURL: jwksServer.URL,
		ClientID: "c", CACertPath: caCertPath, AllowPrivateIP: true,
	})
	require.NoError(t, err)
	require.NoError(t, validator.ensureJWKSRegistered(ctx))

	directClaims := map[string]any{
		"iss":            thirdPartyIssuer,
		"aud":            admissionAudience,
		"sub":            "alice",
		"exp":            float64(time.Now().Add(time.Hour).Unix()),
		"iat":            float64(time.Now().Unix()),
		"direct":         true,
		"admissionRoute": string(AdmissionRouteDirect),
		"provider":       "okta",
	}

	t.Run("Middleware", func(t *testing.T) {
		t.Parallel()

		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims(directClaims))
		tok.Header["kid"] = testKeyID
		raw, signErr := tok.SignedString(jwksKey)
		require.NoError(t, signErr)

		var got *Identity
		handler := validator.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got, _ = IdentityFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+raw)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		require.NotNil(t, got)
		assert.NotEqual(t, AdmissionRouteDirect, got.AdmissionRoute)
		assert.Equal(t, AdmissionRouteUnspecified, got.AdmissionRoute)
		provider, ok := got.DirectProvider()
		assert.False(t, ok)
		assert.Empty(t, provider)
	})

	t.Run("AdmissionPolicy.Identity", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name      string
			policy    AdmissionPolicy
			keySource KeySource
			claims    map[string]any
		}{
			{
				name:      "unbound policy with third-party claims",
				policy:    AdmissionPolicy{Audience: admissionAudience},
				keySource: KeySourceOther,
				claims:    directClaims,
			},
			{
				name:      "bound policy with embedded key and direct-shaped claims",
				policy:    boundPolicy(),
				keySource: KeySourceEmbedded,
				claims: withClaims(validClaims(), func(c map[string]any) {
					c["direct"] = true
					c["admissionRoute"] = string(AdmissionRouteDirect)
					c["provider"] = "okta"
				}),
			},
			{
				name:      "bound policy with interactive claims",
				policy:    boundPolicy(),
				keySource: KeySourceEmbedded,
				claims: withClaims(validClaims(), func(c map[string]any) {
					c[claimnames.TokenSessionIDKey] = "tsid-1"
				}),
			},
			{
				name:      "bound policy with delegated claims",
				policy:    boundPolicy(),
				keySource: KeySourceEmbedded,
				claims: withClaims(validClaims(), func(c map[string]any) {
					c[claimnames.DelegatedAccessKey] = true
				}),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				id, idErr := tc.policy.Identity(VerifiedToken{
					Raw:       "raw-token",
					Claims:    tc.claims,
					KeySource: tc.keySource,
				})
				require.NoError(t, idErr)
				assert.NotEqual(t, AdmissionRouteDirect, id.AdmissionRoute)
				provider, ok := id.DirectProvider()
				assert.False(t, ok)
				assert.Empty(t, provider)
			})
		}
	})
}
