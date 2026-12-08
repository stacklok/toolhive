// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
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
	upstreamtokenmocks "github.com/stacklok/toolhive/pkg/auth/upstreamtoken/mocks"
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

	privateKey, jwksServer, caCertPath := newTestRSAJWKSServer(t)
	embeddedKeys := keysmocks.NewMockPublicKeyProvider(gomock.NewController(t))
	embeddedKeys.EXPECT().PublicKeys(gomock.Any()).
		Return([]*keys.PublicKeyData{{KeyID: embeddedKeyID, Algorithm: "RS256", PublicKey: &privateKey.PublicKey}}, nil).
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

	exp := time.Now().Add(time.Hour).Unix()
	base := map[string]any{
		"iss": admissionIssuer, "aud": admissionAudience, "sub": "alice",
		"name": "Alice", "email": "alice@example.com", "exp": exp, "iat": time.Now().Unix(),
		"groups": []any{"a", "b"},
	}
	tests := []struct {
		name      string
		claims    map[string]any
		wantRoute AdmissionRoute
		wantGrant bool
	}{
		{
			name:      "interactive",
			claims:    withClaims(base, func(c map[string]any) { c[claimnames.TokenSessionIDKey] = "tsid-1" }),
			wantRoute: AdmissionRouteInteractive,
		},
		{
			name: "delegated",
			claims: withClaims(base, func(c map[string]any) {
				c[claimnames.DelegatedAccessKey] = true
				c["act"] = validAct()
			}),
			wantRoute: AdmissionRouteDelegated,
			wantGrant: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			raw := signAdmissionToken(t, privateKey, tt.claims)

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

			principal, err := external.Validate(t.Context(), raw)
			require.NoError(t, err)
			viaBuilder, err := boundPolicy().Identity(VerifiedToken{
				Raw: raw, Claims: principal.Claims, KeySource: KeySourceEmbedded,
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
// that a SessionlessGrant needs a bound policy and a signed key source
// (KeySourceOther or KeySourceEmbedded) plus proof of a session-less mint.
func TestAdmissionPolicyIdentity_NoRouteWithoutEmbeddedKey(t *testing.T) {
	t.Parallel()

	sources := []struct {
		name       string
		policy     AdmissionPolicy
		keySource  KeySource
		wantReason string // for a marked token; empty when the policy is unbound
	}{
		{"KeySourceNone", boundPolicy(), KeySourceNone, "not_verified_with_in_process_key"},
		{"KeySourceOther", boundPolicy(), KeySourceOther, "not_verified_with_in_process_key"},
		{"out of range 3", boundPolicy(), KeySource(3), "not_verified_with_in_process_key"},
		{"out of range -1", boundPolicy(), KeySource(-1), "not_verified_with_in_process_key"},
		{"empty policy, embedded key", AdmissionPolicy{}, KeySourceEmbedded, ""},
		{"empty policy, other key", AdmissionPolicy{}, KeySourceOther, ""},
		{"empty policy, zero source", AdmissionPolicy{}, KeySourceNone, ""},
		{"audience only, embedded key", AdmissionPolicy{Audience: admissionAudience}, KeySourceEmbedded, ""},
	}
	for _, src := range sources {
		for _, tsid := range []bool{false, true} {
			for _, marker := range []bool{false, true} {
				for _, act := range []bool{false, true} {
					for _, nus := range []bool{false, true} {
						name := fmt.Sprintf("%s/tsid=%t/marker=%t/act=%t/nus=%t", src.name, tsid, marker, act, nus)
						t.Run(name, func(t *testing.T) {
							t.Parallel()
							claims := validClaims()
							if tsid {
								claims[claimnames.TokenSessionIDKey] = "tsid-1"
							}
							if marker {
								claims[claimnames.DelegatedAccessKey] = true
							}
							if act {
								claims["act"] = validAct()
							}
							if nus {
								claims[claimnames.NoUpstreamSessionKey] = true
							}
							id, err := src.policy.Identity(VerifiedToken{Raw: "raw", Claims: claims, KeySource: src.keySource})
							if marker && src.policy.EmbeddedIssuer != "" {
								var markerErr *UndelegatedMarkerError
								require.ErrorAs(t, err, &markerErr)
								assert.Equal(t, src.wantReason, markerErr.Reason)
								assert.Nil(t, id)
								return
							}
							require.NoError(t, err)
							assert.Equal(t, AdmissionRouteUnspecified, id.AdmissionRoute)
							wantGrant := src.keySource == KeySourceOther && src.policy.EmbeddedIssuer != "" && (act || nus)
							assert.Equal(t, wantGrant, id.SessionlessGrant)
						})
					}
				}
			}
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
				id, err := boundPolicy().Identity(VerifiedToken{Raw: "raw", Claims: claims, KeySource: KeySourceEmbedded})
				require.NoError(t, err, kind)
				assert.Equal(t, AdmissionRouteUnspecified, id.AdmissionRoute, kind)
				assert.False(t, id.SessionlessGrant, kind)
			}

			claims := withClaims(validClaims(), func(c map[string]any) { delegated(c); tt.mutate(c) })
			id, err := boundPolicy().Identity(VerifiedToken{Raw: "raw", Claims: claims, KeySource: KeySourceEmbedded})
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
			id, err := boundPolicy().Identity(VerifiedToken{Raw: "raw", Claims: claims, KeySource: KeySourceEmbedded})
			require.NoError(t, err, name)
			assert.Equal(t, AdmissionRouteDelegated, id.AdmissionRoute, name)
			assert.True(t, id.SessionlessGrant, name)
		}
	})

	t.Run("whitespace-only audience is unconfigured", func(t *testing.T) {
		t.Parallel()
		policy := AdmissionPolicy{EmbeddedIssuer: admissionIssuer, Audience: "  \t"}

		claims := withClaims(validClaims(), interactive)
		id, err := policy.Identity(VerifiedToken{Raw: "raw", Claims: claims, KeySource: KeySourceEmbedded})
		require.NoError(t, err)
		assert.Equal(t, AdmissionRouteUnspecified, id.AdmissionRoute)

		claims = withClaims(validClaims(), delegated)
		id, err = policy.Identity(VerifiedToken{Raw: "raw", Claims: claims, KeySource: KeySourceEmbedded})
		var markerErr *UndelegatedMarkerError
		require.ErrorAs(t, err, &markerErr)
		assert.Equal(t, "no_audience", markerErr.Reason)
		assert.Nil(t, id)
	})

	t.Run("whitespace-only audience still grants a session-less token", func(t *testing.T) {
		t.Parallel()
		policy := AdmissionPolicy{EmbeddedIssuer: admissionIssuer, Audience: " "}
		claims := withClaims(validClaims(), sessionless)
		id, err := policy.Identity(VerifiedToken{Raw: "raw", Claims: claims, KeySource: KeySourceEmbedded})
		require.NoError(t, err)
		assert.Equal(t, AdmissionRouteUnspecified, id.AdmissionRoute)
		assert.True(t, id.SessionlessGrant)
	})

	t.Run("policy audience is compared exactly", func(t *testing.T) {
		t.Parallel()
		policy := AdmissionPolicy{EmbeddedIssuer: admissionIssuer, Audience: admissionAudience + " "}
		id, err := policy.Identity(VerifiedToken{Raw: "raw", Claims: withClaims(validClaims(), interactive), KeySource: KeySourceEmbedded})
		require.NoError(t, err)
		assert.Equal(t, AdmissionRouteUnspecified, id.AdmissionRoute)
		assert.False(t, id.SessionlessGrant)
	})

	t.Run("whitespace around iss claim still matches", func(t *testing.T) {
		t.Parallel()
		claims := withClaims(validClaims(), func(c map[string]any) { interactive(c); c["iss"] = "  " + admissionIssuer + "\t" })
		id, err := boundPolicy().Identity(VerifiedToken{Raw: "raw", Claims: claims, KeySource: KeySourceEmbedded})
		require.NoError(t, err)
		assert.Equal(t, AdmissionRouteInteractive, id.AdmissionRoute)
	})

	t.Run("whitespace around policy issuer still binds", func(t *testing.T) {
		t.Parallel()
		policy := AdmissionPolicy{EmbeddedIssuer: " " + admissionIssuer + "  ", Audience: admissionAudience}
		id, err := policy.Identity(VerifiedToken{Raw: "raw", Claims: withClaims(validClaims(), interactive), KeySource: KeySourceEmbedded})
		require.NoError(t, err)
		assert.Equal(t, AdmissionRouteInteractive, id.AdmissionRoute)
	})

	t.Run("marker with value false is still refused when not admitted as delegated", func(t *testing.T) {
		t.Parallel()
		claims := withClaims(validClaims(), func(c map[string]any) {
			c[claimnames.DelegatedAccessKey] = false
			c["act"] = validAct()
		})
		id, err := boundPolicy().Identity(VerifiedToken{Raw: "raw", Claims: claims, KeySource: KeySourceOther})
		require.ErrorIs(t, err, ErrUndelegatedMarker)
		assert.Nil(t, id)
	})

	t.Run("reason precedence", func(t *testing.T) {
		t.Parallel()
		tests := []struct {
			name       string
			policy     AdmissionPolicy
			mutate     func(map[string]any)
			wantReason string
		}{
			{
				"no_audience over token_session_present",
				AdmissionPolicy{EmbeddedIssuer: admissionIssuer},
				func(c map[string]any) { c[claimnames.TokenSessionIDKey] = "tsid-1" },
				"no_audience",
			},
			{
				"token_session_present over issuer_mismatch",
				boundPolicy(),
				func(c map[string]any) { c[claimnames.TokenSessionIDKey] = "tsid-1"; c["iss"] = "https://other.example" },
				"token_session_present",
			},
		}
		for _, tt := range tests {
			claims := withClaims(validClaims(), func(c map[string]any) { delegated(c); tt.mutate(c) })
			_, err := tt.policy.Identity(VerifiedToken{Raw: "raw", Claims: claims, KeySource: KeySourceEmbedded})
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
			id, err := boundPolicy().Identity(VerifiedToken{
				Raw: "raw", Claims: withClaims(validClaims(), tt.mutate), KeySource: KeySourceEmbedded,
			})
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
	_, err := boundPolicy().Identity(VerifiedToken{Raw: "raw", Claims: claims, KeySource: KeySourceEmbedded})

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

	id, err := boundPolicy().Identity(VerifiedToken{Raw: "raw", Claims: claims, KeySource: KeySourceEmbedded})
	require.NoError(t, err)
	assert.Equal(t, before, deepCopyJSON(t, claims), "builder must not modify VerifiedToken.Claims")
	assert.NotContains(t, id.Claims, claimnames.TokenSessionIDKey)
	assert.Equal(t, "alice", id.Claims["sub"])

	marked := withClaims(validClaims(), func(c map[string]any) {
		c[claimnames.DelegatedAccessKey] = true
		c["act"] = validAct()
	})
	before = deepCopyJSON(t, marked)
	id, err = boundPolicy().Identity(VerifiedToken{Raw: "raw", Claims: marked, KeySource: KeySourceEmbedded})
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

// TestAdmissionPolicyIdentity_SessionlessGrantGate pins the documented looser
// gate: a grant needs a verified signature, a matching bound issuer, a matching
// audience when one is configured, and proof, but neither the in-process key
// nor an audience.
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
		{"other key, bound, audience matches", boundPolicy(), KeySourceOther, withClaims(validClaims(), proof), true},
		{
			"embedded key, no audience configured",
			AdmissionPolicy{EmbeddedIssuer: admissionIssuer}, KeySourceEmbedded,
			withClaims(validClaims(), proof), true,
		},
		{
			"other key, no audience configured, aud absent",
			AdmissionPolicy{EmbeddedIssuer: admissionIssuer}, KeySourceOther,
			withClaims(validClaims(), func(c map[string]any) { proof(c); delete(c, "aud") }), true,
		},
		{
			"other key, audience configured but wrong",
			boundPolicy(), KeySourceOther,
			withClaims(validClaims(), func(c map[string]any) { proof(c); c["aud"] = "elsewhere" }), false,
		},
		{"no proof", boundPolicy(), KeySourceOther, validClaims(), false},
		{"malformed act", boundPolicy(), KeySourceOther,
			withClaims(validClaims(), func(c map[string]any) { c["act"] = "not-an-object" }), false},
		{"proof marker false", boundPolicy(), KeySourceOther,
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

func TestApplySessionlessBackstop(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		withReader     bool
		upstreamTokens map[string]string
		tsid           any // nil means absent
		wantGrant      bool
	}{
		{"nothing to clear", false, nil, nil, true},
		{"upstream tokens present", false, map[string]string{"github": "x"}, nil, false},
		{"empty non-nil upstream tokens", false, map[string]string{}, nil, false},
		{"reader and usable tsid", true, nil, "tsid-1", false},
		{"reader and empty tsid", true, nil, "", true},
		{"reader and non-string tsid", true, nil, 42, true},
		{"reader and no tsid", true, nil, nil, true},
		{"no reader and usable tsid", false, nil, "tsid-1", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v := &TokenValidator{}
			if tt.withReader {
				v.upstreamTokenReader = upstreamtokenmocks.NewMockTokenReader(gomock.NewController(t))
			}
			claims := jwt.MapClaims{"sub": "alice"}
			if tt.tsid != nil {
				claims[claimnames.TokenSessionIDKey] = tt.tsid
			}
			identity := &Identity{SessionlessGrant: true, UpstreamTokens: tt.upstreamTokens}

			v.applySessionlessBackstop(identity, claims)

			assert.Equal(t, tt.wantGrant, identity.SessionlessGrant)
		})
	}
}
