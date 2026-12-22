// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/networking"
)

const (
	testExternalIssuer   = "https://keycloak.example.com/realms/test"
	testExternalAudience = "toolhive-authserver"
)

// startJWKSServer creates a test HTTP server that serves a JWKS endpoint.
// The returned server must be closed by the caller.
func startJWKSServer(t *testing.T, tj *testJWKS) *httptest.Server {
	t.Helper()

	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		// Serve only the public keys.
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tj.publicJWKS())
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// writeTLSCABundle writes srv's self-signed certificate as a PEM CA bundle.
func writeTLSCABundle(t *testing.T, srv *httptest.Server) string {
	t.Helper()

	caPath := filepath.Join(t.TempDir(), "ca.crt")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	require.NoError(t, os.WriteFile(caPath, caPEM, 0600))
	return caPath
}

// startTLSJWKSServer creates a TLS test server that serves a JWKS endpoint and
// returns the path to a CA bundle that trusts its certificate.
func startTLSJWKSServer(t *testing.T, tj *testJWKS) (*httptest.Server, string) {
	t.Helper()

	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tj.publicJWKS())
	})

	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv, writeTLSCABundle(t, srv)
}

// newMultiValidator creates a MultiIssuerTokenValidator configured for testing.
// The external JWKS URL is pre-resolved (no discovery needed) unless jwksURL is empty.
func newMultiValidator(
	t *testing.T,
	selfJWKS *testJWKS,
	trustedIssuers []TrustedIssuer,
) *MultiIssuerTokenValidator {
	t.Helper()

	selfValidator, err := NewSelfIssuedTokenValidator(selfJWKS.publicJWKS(), testIssuer, []string{testIssuer})
	require.NoError(t, err)

	// Copy rather than mutate the caller's slice: give every test issuer
	// permissive flags so its httptest discovery/JWKS server, which runs on
	// loopback over plain HTTP, is reachable.
	issuers := make([]TrustedIssuer, len(trustedIssuers))
	for i, ti := range trustedIssuers {
		ti.InsecureAllowHTTP = true
		ti.AllowPrivateIPs = true
		issuers[i] = ti
	}

	v, err := NewMultiIssuerTokenValidator(selfValidator, testIssuer, issuers, nil)
	require.NoError(t, err)
	// Release each issuer's JWKS worker pool at test end — Close is idempotent,
	// so tests that also close explicitly are unaffected. Without this the suite
	// leaks the very worker pools this validator's Close exists to release.
	t.Cleanup(func() { _ = v.Close() })
	return v
}

// externalClaims returns standard JWT claims for a token issued by the external issuer.
func externalClaims() jwt.Claims {
	now := time.Now()
	return jwt.Claims{
		Subject:   "ext-user-456",
		Issuer:    testExternalIssuer,
		Audience:  jwt.Audience{testExternalAudience},
		Expiry:    jwt.NewNumericDate(now.Add(time.Hour)),
		IssuedAt:  jwt.NewNumericDate(now),
		NotBefore: jwt.NewNumericDate(now.Add(-time.Minute)),
		ID:        "jti-ext-789",
	}
}

func TestMultiIssuerTokenValidator_ExternalIssuerCABundle(t *testing.T) {
	t.Parallel()

	t.Run("trusts private TLS JWKS with configured bundle", func(t *testing.T) {
		t.Parallel()

		selfJWKS := newTestJWKS(t)
		externalJWKS := newTestJWKS(t)
		srv, caPath := startTLSJWKSServer(t, externalJWKS)
		validator := newMultiValidator(t, selfJWKS, []TrustedIssuer{{
			IssuerURL:              testExternalIssuer,
			ExpectedAudience:       testExternalAudience,
			JWKSURL:                srv.URL + "/jwks",
			CAFilePath:             caPath,
			AllowedActors:          []string{"ext-agent"},
			AllowedDelegateClients: []string{anyDelegateClient},
		}})

		result, err := validator.Validate(context.Background(), externalJWKS.signToken(t, externalClaims(), map[string]any{"azp": "ext-agent"}))
		require.NoError(t, err)
		assert.Equal(t, "ext-user-456", result.Subject)
	})

	t.Run("rejects private TLS JWKS without configured bundle", func(t *testing.T) {
		t.Parallel()

		selfJWKS := newTestJWKS(t)
		externalJWKS := newTestJWKS(t)
		srv, _ := startTLSJWKSServer(t, externalJWKS)
		validator := newMultiValidator(t, selfJWKS, []TrustedIssuer{{
			IssuerURL:              testExternalIssuer,
			ExpectedAudience:       testExternalAudience,
			JWKSURL:                srv.URL + "/jwks",
			AllowedActors:          []string{"ext-agent"},
			AllowedDelegateClients: []string{anyDelegateClient},
		}})

		result, err := validator.Validate(context.Background(), externalJWKS.signToken(t, externalClaims(), map[string]any{"azp": "ext-agent"}))
		require.Error(t, err)
		assert.Nil(t, result)
		// jwx's httprc layer does not propagate the x509 cause: the registration
		// fails as "resource registered but not ready" once the fetch times out.
		// Assert on the stage that failed instead, which together with the
		// success case above pins the bundle as the load-bearing difference.
		assert.Contains(t, err.Error(), "failed to fetch JWKS")
		// This subtest waits out httpTimeout (10s) because the fetch context is
		// detached from the caller's, so a shorter context here cannot bound it.
	})

	t.Run("unreadable bundle fails construction", func(t *testing.T) {
		t.Parallel()

		selfJWKS := newTestJWKS(t)
		selfValidator, err := NewSelfIssuedTokenValidator(selfJWKS.publicJWKS(), testIssuer, []string{testIssuer})
		require.NoError(t, err)

		_, err = NewMultiIssuerTokenValidator(selfValidator, testIssuer, []TrustedIssuer{{
			IssuerURL:              testExternalIssuer,
			ExpectedAudience:       testExternalAudience,
			JWKSURL:                "https://issuer.example.com/jwks",
			CAFilePath:             filepath.Join(t.TempDir(), "missing-ca.crt"),
			AllowedDelegateClients: []string{anyDelegateClient},
		}}, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), testExternalIssuer)
		assert.Contains(t, err.Error(), "failed to read CA certificate bundle")
	})
}

func TestMultiIssuerTokenValidator_DiscoverJWKSURLWithCABundle(t *testing.T) {
	t.Parallel()

	mux := http.NewServeMux()
	srv := httptest.NewUnstartedServer(mux)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":   srv.URL,
			"jwks_uri": srv.URL + "/jwks",
		})
	})
	srv.StartTLS()
	t.Cleanup(srv.Close)

	issuerConfig, err := newExternalIssuerConfig(context.Background(), TrustedIssuer{
		IssuerURL:              srv.URL,
		CAFilePath:             writeTLSCABundle(t, srv),
		AllowPrivateIPs:        true,
		AllowedDelegateClients: []string{anyDelegateClient},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = issuerConfig.shutdownJWKSCache(context.Background()) })

	jwksURL, err := (&MultiIssuerTokenValidator{}).discoverJWKSURL(context.Background(), issuerConfig)
	require.NoError(t, err)
	assert.Equal(t, srv.URL+"/jwks", jwksURL)
}

func TestMultiIssuerTokenValidator_PrivateTLSKeyRotationRefreshesImmediately(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	keyV1 := newECDSAJWK(t, "v1")
	keyV2 := newECDSAJWK(t, "v2")

	var mu sync.Mutex
	currentKey := keyV1
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		key := currentKey
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(publicJWKSOf(key))
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)

	validator := newMultiValidator(t, selfJWKS, []TrustedIssuer{{
		IssuerURL:              testExternalIssuer,
		ExpectedAudience:       testExternalAudience,
		JWKSURL:                srv.URL + "/jwks",
		CAFilePath:             writeTLSCABundle(t, srv),
		AllowedDelegateClients: []string{"some-toolhive-client"},
		AllowMayAct:            true,
	}})

	_, err := validator.Validate(context.Background(), signExternalToken(t, keyV1, externalClaims()))
	require.NoError(t, err)

	mu.Lock()
	currentKey = keyV2
	mu.Unlock()

	claims := externalClaims()
	claims.ID = "jti-post-private-tls-rotation"
	result, err := validator.Validate(context.Background(), signExternalToken(t, keyV2, claims))
	require.NoError(t, err)
	assert.Equal(t, "ext-user-456", result.Subject)
}

// TestCompileActorMatcher_AcceptsAnyWellTypedExpression confirms
// compileActorMatcher does not check an expression's output type: any
// expression that parses and type-checks against the "claims" variable
// compiles successfully, even one that can never return bool. The only
// place a non-bool result is caught is at evaluation, via EvaluateBool's
// runtime type assertion — see
// TestCompileActorMatcher_NonBoolResultDeniesAtEvaluation.
func TestCompileActorMatcher_AcceptsAnyWellTypedExpression(t *testing.T) {
	t.Parallel()

	for _, expression := range []string{`"engineering"`, "1", "true", "claims.foo"} {
		t.Run(expression, func(t *testing.T) {
			t.Parallel()

			expr, err := compileActorMatcher(expression)
			require.NoError(t, err)
			assert.NotNil(t, expr)
		})
	}
}

// TestCompileActorMatcher_NonBoolResultDeniesAtEvaluation confirms a
// syntactically- and type-valid ActorMatcher that can never return bool
// (here, "claims.foo" where foo is a string claim) is accepted at compile
// time — see TestCompileActorMatcher_AcceptsAnyWellTypedExpression — but
// every evaluation against it fails, via EvaluateBool's runtime type
// assertion. A regression that treated this evaluation error as "no
// match" rather than surfacing it would be indistinguishable from this test
// passing, which is why it asserts on the error directly rather than only
// on the boolean result.
func TestCompileActorMatcher_NonBoolResultDeniesAtEvaluation(t *testing.T) {
	t.Parallel()

	expr, err := compileActorMatcher("claims.foo")
	require.NoError(t, err)

	matched, err := expr.EvaluateBool(map[string]any{"claims": map[string]any{"foo": "a-string-value"}})
	require.Error(t, err)
	assert.False(t, matched)
}

func TestMultiIssuerTokenValidator_Validate(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	externalJWKS := newTestJWKS(t)
	jwksServer := startJWKSServer(t, externalJWKS)

	tests := []struct {
		name           string
		trustedIssuers []TrustedIssuer
		token          func(t *testing.T) string
		wantErr        bool
		errContains    string
		check          func(t *testing.T, vc *ValidatedClaims)
	}{
		{
			name: "self-issued token routes to self validator",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return selfJWKS.signToken(t, validClaims(), validExtraClaims())
			},
			check: func(t *testing.T, vc *ValidatedClaims) {
				t.Helper()
				assert.Equal(t, "user-123", vc.Subject)
				assert.Equal(t, testIssuer, vc.Issuer)
				assert.Equal(t, []string{testIssuer}, vc.Audience)
				assert.Equal(t, "Test User", vc.Name)
				assert.Equal(t, "test@example.com", vc.Email)
				assert.Empty(t, vc.ExternalIssuer, "self-issued path must never set ExternalIssuer")
			},
		},
		{
			name: "external token allowed actor bypasses a non-matching actor matcher",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				ActorMatcher:           `false`,
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]interface{}{
					"name":  "External User",
					"email": "ext@keycloak.example.com",
					"azp":   "ext-agent",
				})
			},
			check: func(t *testing.T, vc *ValidatedClaims) {
				t.Helper()
				assert.Equal(t, "ext-user-456", vc.Subject)
				assert.Equal(t, testExternalIssuer, vc.Issuer)
				assert.Equal(t, []string{testExternalAudience}, vc.Audience)
				assert.Equal(t, "jti-ext-789", vc.JWTID)
				assert.Equal(t, "External User", vc.Name)
				assert.Equal(t, "ext@keycloak.example.com", vc.Email)
				assert.False(t, vc.Expiry.IsZero())
				assert.False(t, vc.IssuedAt.IsZero())
				assert.Equal(t, "ext-agent", vc.ExternalActor, "actor claim matched via default azp")
				assert.True(t, vc.ExternalActorAuthorized)
				assert.Equal(t, testExternalIssuer, vc.ExternalIssuer)
			},
		},
		{
			// Neither of the other two ActorMatcher: "false" cases in this
			// table actually exercises rejection: the one above has a
			// matching AllowedActors entry, and the may_act one below has
			// may_act. A regression that treated an ActorMatcher evaluation
			// of false as authorized (instead of returning a matcher-specific
			// authorization error when no allowlist exists) would slip past both.
			// This case has no AllowedActors entry and no may_act claim, so a
			// false matcher result is the only signal in play and must reject.
			name: "external token actor matcher false with no other consent signal rejected",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				ActorMatcher:           `false`,
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{"azp": "ext-agent"})
			},
			wantErr:     true,
			errContains: "was not authorized by actor matcher",
		},
		{
			name: "external token actor matcher receives complete standard and nested custom claims",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:        testExternalIssuer,
				ExpectedAudience: testExternalAudience,
				JWKSURL:          jwksServer.URL + "/jwks",
				AllowedActors:    []string{"different-external-actor"},
				ActorMatcher: `claims.iss == "https://keycloak.example.com/realms/test" && claims.sub == "ext-user-456" && ` +
					`claims.azp == "ext-agent" && claims.client_metadata.trust_tier == "high"`,
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{
					"azp":             "ext-agent",
					"client_metadata": map[string]any{"trust_tier": "high"},
				})
			},
			check: func(t *testing.T, vc *ValidatedClaims) {
				t.Helper()
				assert.True(t, vc.ExternalActorAuthorized)
				assert.Empty(t, vc.ExternalActor, "a matcher need not resolve an external actor claim")
			},
		},
		{
			name: "external token surfaces configured AllowedDelegateClients",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{"toolhive-agent-a", "toolhive-agent-b"},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]interface{}{"azp": "ext-agent"})
			},
			check: func(t *testing.T, vc *ValidatedClaims) {
				t.Helper()
				assert.Equal(t, "ext-agent", vc.ExternalActor)
				assert.Equal(t, []string{"toolhive-agent-a", "toolhive-agent-b"}, vc.AllowedDelegateClients,
					"the validator surfaces the issuer's configured allowlist for the handler to enforce")
			},
		},
		{
			// #5989 hardening: AllowedDelegateClients is required (validateTrustedIssuer
			// rejects an empty one), so the permissive case is now the wildcard,
			// declared explicitly, rather than an absent field.
			name: "external token surfaces the wildcard AllowedDelegateClients when the issuer opts into it",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]interface{}{"azp": "ext-agent"})
			},
			check: func(t *testing.T, vc *ValidatedClaims) {
				t.Helper()
				assert.Equal(t, []string{anyDelegateClient}, vc.AllowedDelegateClients)
			},
		},
		{
			// #5989 fix: an issuer emitting may_act with no way to populate
			// AllowedActors (e.g. Entra, Okta) previously had no per-client
			// containment at all. AllowedDelegateClients must now surface on
			// the may_act path too, for checkDelegationConsent to enforce.
			name: "external token with may_act still surfaces configured AllowedDelegateClients",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				ActorMatcher:           `false`,
				AllowedDelegateClients: []string{"toolhive-agent-a"},
				AllowMayAct:            true,
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(),
					map[string]any{"may_act": map[string]any{"sub": "some-toolhive-client", "iss": testIssuer}})
			},
			check: func(t *testing.T, vc *ValidatedClaims) {
				t.Helper()
				require.NotNil(t, vc.MayAct)
				assert.Equal(t, []string{"toolhive-agent-a"}, vc.AllowedDelegateClients,
					"may_act bypasses the AllowedActors allowlist, but not per-client containment")
			},
		},
		{
			name: "external token custom actor claim appid accepted",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				ActorClaim:             "appid",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{"appid": "ext-agent"})
			},
			check: func(t *testing.T, vc *ValidatedClaims) {
				t.Helper()
				assert.Equal(t, "ext-agent", vc.ExternalActor)
			},
		},
		{
			name: "external token custom actor claim cid accepted",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				ActorClaim:             "cid",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{"cid": "ext-agent"})
			},
			check: func(t *testing.T, vc *ValidatedClaims) {
				t.Helper()
				assert.Equal(t, "ext-agent", vc.ExternalActor)
			},
		},
		{
			name: "external token actor claim client_id resolves from ClientID field",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				ActorClaim:             "client_id",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				// "client_id" is routed to ValidatedClaims.ClientID by assignClaim, so
				// it never lands in Extra — resolveAllowedActor must fall back to
				// reading the structured field instead.
				return externalJWKS.signToken(t, externalClaims(), map[string]any{"client_id": "ext-agent"})
			},
			check: func(t *testing.T, vc *ValidatedClaims) {
				t.Helper()
				assert.Equal(t, "ext-agent", vc.ClientID)
				assert.Equal(t, "ext-agent", vc.ExternalActor)
			},
		},
		{
			name: "external token actor not in allowed actors rejected",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{"azp": "some-other-client"})
			},
			wantErr:     true,
			errContains: "not in the allowed actors list",
		},
		{
			name: "external token missing actor claim rejected",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), nil)
			},
			wantErr:     true,
			errContains: "required for delegation consent",
		},
		{
			name: "external token actor claim is a number rejected",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{"azp": 123})
			},
			wantErr:     true,
			errContains: "required for delegation consent",
		},
		{
			name: "external token actor claim is a bool rejected",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{"azp": true})
			},
			wantErr:     true,
			errContains: "required for delegation consent",
		},
		{
			name: "external token actor claim is an array rejected",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{"azp": []string{"ext-agent"}})
			},
			wantErr:     true,
			errContains: "required for delegation consent",
		},
		{
			name: "external token actor claim is a nested object rejected",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(),
					map[string]any{"azp": map[string]any{"id": "ext-agent"}})
			},
			wantErr:     true,
			errContains: "required for delegation consent",
		},
		{
			name: "external token actor claim empty string rejected",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{"azp": ""})
			},
			wantErr:     true,
			errContains: "required for delegation consent",
		},
		{
			name: "external token no may_act and empty allowed actors rejected",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:        testExternalIssuer,
				ExpectedAudience: testExternalAudience,
				JWKSURL:          jwksServer.URL + "/jwks",
				// AllowedActors intentionally empty.
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{"azp": "ext-agent"})
			},
			wantErr:     true,
			errContains: "not in the allowed actors list",
		},
		{
			name: "external token with may_act and empty allowed actors accepted",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:        testExternalIssuer,
				ExpectedAudience: testExternalAudience,
				JWKSURL:          jwksServer.URL + "/jwks",
				// AllowedActors intentionally empty: permitted may_act is authoritative
				// and skips the allowlist entirely.
				AllowedDelegateClients: []string{"some-toolhive-client"},
				AllowMayAct:            true,
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(),
					map[string]any{"may_act": map[string]any{"sub": "some-toolhive-client", "iss": testIssuer}})
			},
			check: func(t *testing.T, vc *ValidatedClaims) {
				t.Helper()
				require.NotNil(t, vc.MayAct)
				assert.Equal(t, "some-toolhive-client", vc.MayAct.Sub)
				assert.Empty(t, vc.ExternalActor, "allowlist is skipped whenever may_act is present")
				assert.Equal(t, testExternalIssuer, vc.ExternalIssuer,
					"provenance must still be recorded on the may_act path, which bypasses the allowlist")
			},
		},
		{
			// #5989 fix: the external path cannot leave may_act.iss optional
			// the way the self-issued path does (see
			// TestSelfIssuedTokenValidator_Validate's "token with may_act
			// claim extracts MayAct" for the self-issued equivalent, which
			// omits iss and is accepted). Without this, an external issuer
			// could authorize ANY ToolHive client via a bare may_act.sub,
			// bypassing AllowedActors/AllowedDelegateClients entirely.
			name: "external token may_act missing iss rejected",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedDelegateClients: []string{"some-toolhive-client"},
				AllowMayAct:            true,
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(),
					map[string]any{"may_act": map[string]any{"sub": "some-toolhive-client"}})
			},
			wantErr:     true,
			errContains: "missing required 'iss'",
		},
		{
			name: "external token may_act wins even when azp is not allowlisted",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"someone-else"},
				AllowedDelegateClients: []string{"some-toolhive-client"},
				AllowMayAct:            true,
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{
					"azp":     "not-in-the-allowlist",
					"may_act": map[string]any{"sub": "some-toolhive-client", "iss": testIssuer},
				})
			},
			check: func(t *testing.T, vc *ValidatedClaims) {
				t.Helper()
				require.NotNil(t, vc.MayAct)
				assert.Empty(t, vc.ExternalActor)
				assert.Equal(t, testExternalIssuer, vc.ExternalIssuer)
			},
		},
		{
			name: "external token malformed may_act — JSON string, not object — rejected outright",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{"some-toolhive-client"},
				AllowMayAct:            true,
			}},
			token: func(t *testing.T) string {
				t.Helper()
				// azp is allowlisted, so a regression that fell through to the
				// allowlist instead of rejecting would wrongly accept this.
				return externalJWKS.signToken(t, externalClaims(), map[string]any{
					"azp":     "ext-agent",
					"may_act": "agent-a",
				})
			},
			wantErr:     true,
			errContains: "malformed 'may_act' claim",
		},
		{
			name: "external token malformed may_act — non-string sub — rejected outright",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{"some-toolhive-client"},
				AllowMayAct:            true,
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{
					"azp":     "ext-agent",
					"may_act": map[string]any{"sub": 123},
				})
			},
			wantErr:     true,
			errContains: "malformed 'may_act' claim",
		},
		{
			name: "external token malformed may_act — empty sub — rejected outright",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{"some-toolhive-client"},
				AllowMayAct:            true,
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{
					"azp":     "ext-agent",
					"may_act": map[string]any{"sub": ""},
				})
			},
			wantErr:     true,
			errContains: "malformed 'may_act' claim",
		},
		{
			name: "external token malformed may_act — array sub — rejected outright",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{"some-toolhive-client"},
				AllowMayAct:            true,
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{
					"azp":     "ext-agent",
					"may_act": map[string]any{"sub": []string{"agent-a"}},
				})
			},
			wantErr:     true,
			errContains: "malformed 'may_act' claim",
		},
		{
			name: "external token malformed may_act — object with no sub key — rejected outright",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{"some-toolhive-client"},
				AllowMayAct:            true,
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{
					"azp":     "ext-agent",
					"may_act": map[string]any{"subject": "agent-a"},
				})
			},
			wantErr:     true,
			errContains: "malformed 'may_act' claim",
		},
		{
			// Proves validateMayActShape is passed v.selfIssuer, not
			// issuerConfig.IssuerURL: may_act.sub is always compared against
			// a ToolHive client ID by checkDelegationConsent, regardless of
			// which external issuer validated the surrounding token, so its
			// optional iss must be checked against THIS server's own
			// issuer.
			name: "external token may_act.iss matching this server's own issuer accepted",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedDelegateClients: []string{"some-toolhive-client"},
				AllowMayAct:            true,
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(),
					map[string]any{"may_act": map[string]any{"sub": "some-toolhive-client", "iss": testIssuer}})
			},
			check: func(t *testing.T, vc *ValidatedClaims) {
				t.Helper()
				require.NotNil(t, vc.MayAct)
				assert.Equal(t, testIssuer, vc.MayAct.Iss)
			},
		},
		{
			name: "external token may_act without issuer opt-in rejected before allowlist fallback",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{"some-toolhive-client"},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{
					"azp":     "ext-agent",
					"may_act": map[string]any{"sub": "some-toolhive-client", "iss": testIssuer},
				})
			},
			wantErr:     true,
			errContains: "allow_may_act is disabled",
		},
		{
			// The external issuer's own URL is never a valid may_act.iss
			// value: a regression that compared against issuerConfig.IssuerURL
			// instead of v.selfIssuer would wrongly accept this.
			name: "external token may_act.iss matching the external issuer's own URL rejected",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedDelegateClients: []string{"some-toolhive-client"},
				AllowMayAct:            true,
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(),
					map[string]any{"may_act": map[string]any{"sub": "some-toolhive-client", "iss": testExternalIssuer}})
			},
			wantErr:     true,
			errContains: "malformed 'may_act' claim",
		},
		{
			name: "external token carrying c_hash (an ID token) rejected",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{
					"azp":    "ext-agent",
					"c_hash": "some-hash-value",
				})
			},
			wantErr:     true,
			errContains: "'c_hash'",
		},
		{
			name: "external token wrong audience",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				claims := externalClaims()
				claims.Audience = jwt.Audience{"wrong-audience"}
				return externalJWKS.signToken(t, claims, nil)
			},
			wantErr:     true,
			errContains: "claims validation failed",
		},
		{
			name: "unknown issuer rejected",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				claims := externalClaims()
				claims.Issuer = "https://evil.example.com"
				return externalJWKS.signToken(t, claims, nil)
			},
			wantErr:     true,
			errContains: "untrusted issuer",
		},
		{
			name: "external token bad signature",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				// Sign with a different key than the one the JWKS server serves.
				wrongJWKS := newTestJWKS(t)
				return wrongJWKS.signToken(t, externalClaims(), nil)
			},
			wantErr:     true,
			errContains: "signature verification failed",
		},
		{
			name: "self-issued token signed by external key fails",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				// Token claims say iss=self, but signed by the external key.
				// Routes to self validator, which rejects the signature.
				return externalJWKS.signToken(t, validClaims(), nil)
			},
			wantErr:     true,
			errContains: "signature verification failed",
		},
		{
			name: "external token missing subject",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				claims := externalClaims()
				claims.Subject = ""
				return externalJWKS.signToken(t, claims, nil)
			},
			wantErr:     true,
			errContains: "missing required 'sub' claim",
		},
		{
			name: "external token missing exp claim",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				claims := externalClaims()
				claims.Expiry = nil
				return externalJWKS.signToken(t, claims, map[string]any{"azp": "ext-agent"})
			},
			wantErr:     true,
			errContains: "missing required 'exp' claim",
		},
		{
			// Distinct from "malformed token" below: that hits the JWT parse
			// failure inside peekIssuer, this hits its separate empty-issuer
			// check on an otherwise well-formed token. Both wrap to the same
			// outer "failed to determine token issuer" message, so assert on
			// the distinct inner text instead.
			name: "token missing iss claim",
			token: func(t *testing.T) string {
				t.Helper()
				claims := externalClaims()
				claims.Issuer = ""
				return externalJWKS.signToken(t, claims, nil)
			},
			wantErr:     true,
			errContains: "missing 'iss' claim",
		},
		{
			// Proves the allowlist is skipped (not just "would have failed
			// anyway") whenever may_act is present: both azp and
			// AllowedActors would satisfy resolveAllowedActor if it ran, so
			// a regression that calls it unconditionally and only gates the
			// error on MayAct==nil would still populate ExternalActor here.
			name: "external token may_act present alongside an allowlisted azp still yields empty ExternalActor",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{"some-toolhive-client"},
				AllowMayAct:            true,
			}},
			token: func(t *testing.T) string {
				t.Helper()
				return externalJWKS.signToken(t, externalClaims(), map[string]any{
					"azp":     "ext-agent",
					"may_act": map[string]any{"sub": "some-toolhive-client", "iss": testIssuer},
				})
			},
			check: func(t *testing.T, vc *ValidatedClaims) {
				t.Helper()
				require.NotNil(t, vc.MayAct)
				assert.Empty(t, vc.ExternalActor, "allowlist must be skipped entirely when may_act is present")
			},
		},
		{
			name: "external token expired",
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                jwksServer.URL + "/jwks",
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			token: func(t *testing.T) string {
				t.Helper()
				claims := externalClaims()
				claims.Expiry = jwt.NewNumericDate(time.Now().Add(-time.Hour))
				claims.IssuedAt = jwt.NewNumericDate(time.Now().Add(-2 * time.Hour))
				return externalJWKS.signToken(t, claims, nil)
			},
			wantErr:     true,
			errContains: "claims validation failed",
		},
		{
			name:           "malformed token",
			trustedIssuers: nil,
			token: func(_ *testing.T) string {
				return "not-a-jwt"
			},
			wantErr:     true,
			errContains: "failed to determine token issuer",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			validator := newMultiValidator(t, selfJWKS, tt.trustedIssuers)
			rawToken := tt.token(t)

			result, err := validator.Validate(context.Background(), rawToken)

			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errContains)
				assert.Nil(t, result)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, result)
			if tt.check != nil {
				tt.check(t, result)
			}
		})
	}
}

// TestMultiIssuerTokenValidator_AuthorizationGrantSubjectToken pins that an ID-JAG or WAG from a
// trusted issuer is refused as an RFC 8693 subject token even when its audience
// matches ExpectedAudience, so only the typ stops it (RFC 8725 Section 3.12).
func TestMultiIssuerTokenValidator_AuthorizationGrantSubjectToken(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	externalJWKS := newTestJWKS(t)
	jwksServer := startJWKSServer(t, externalJWKS)
	validator := newMultiValidator(t, selfJWKS, []TrustedIssuer{{
		IssuerURL:              testExternalIssuer,
		ExpectedAudience:       testExternalAudience,
		JWKSURL:                jwksServer.URL + "/jwks",
		AllowedActors:          []string{"ext-agent"},
		AllowedDelegateClients: []string{anyDelegateClient},
	}})

	tests := []struct {
		name    string
		typ     string
		wantErr bool
	}{
		{name: "ID-JAG typ", typ: "Application/OAuth-ID-JAG+JWT", wantErr: true},
		{name: "WAG typ", typ: "Application/OAuth-WAG+JWT", wantErr: true},
		{name: "absent typ", typ: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			raw := externalJWKS.signTokenWithType(t, tt.typ, externalClaims(), map[string]any{"azp": "ext-agent"})

			claims, err := validator.Validate(context.Background(), raw)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "authorization grant")
				assert.Nil(t, claims)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, testExternalIssuer, claims.ExternalIssuer)
		})
	}
}

// TestMultiIssuerTokenValidator_TrailingSlashIssuerExactMatch covers a
// trailing-slash issuer_url (e.g. Microsoft Entra ID v1's
// "https://sts.windows.net/{tenant}/") being accepted as an exact "iss"
// match. JWKSURL is set explicitly rather than left for discovery to resolve:
// validateTrustedIssuer rejects {AllowPrivateIPs: true, JWKSURL: ""} (the
// combination newMultiValidator forces on every test issuer to reach its
// loopback server), so an empty JWKSURL would fail construction here.
// discoverJWKSURL's own trailing-slash trim is covered directly by
// TestMultiIssuerTokenValidator_DiscoverJWKSURL instead; this test is only
// about the trailing-slash IssuerURL matching the token's "iss" claim exactly
// (per OIDC Core §3.1.3.3), which happens regardless of how JWKSURL was
// resolved.
func TestMultiIssuerTokenValidator_TrailingSlashIssuerExactMatch(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	externalJWKS := newTestJWKS(t)
	jwksServer := startJWKSServer(t, externalJWKS)

	trailingSlashIssuer := "https://tenant.example.com/realm/"
	trustedIssuers := []TrustedIssuer{{
		IssuerURL:              trailingSlashIssuer,
		ExpectedAudience:       testExternalAudience,
		JWKSURL:                jwksServer.URL + "/jwks",
		AllowedActors:          []string{"ext-agent"},
		AllowedDelegateClients: []string{anyDelegateClient},
	}}

	validator := newMultiValidator(t, selfJWKS, trustedIssuers)

	claims := jwt.Claims{
		Subject:   "trailing-slash-user",
		Issuer:    trailingSlashIssuer,
		Audience:  jwt.Audience{testExternalAudience},
		Expiry:    jwt.NewNumericDate(time.Now().Add(time.Hour)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
		NotBefore: jwt.NewNumericDate(time.Now().Add(-time.Minute)),
		ID:        "jti-trailing-slash-001",
	}
	rawToken := externalJWKS.signToken(t, claims, map[string]any{"azp": "ext-agent"})

	result, err := validator.Validate(context.Background(), rawToken)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "trailing-slash-user", result.Subject)
	assert.Equal(t, trailingSlashIssuer, result.Issuer)
}

func TestMultiIssuerTokenValidator_JWKSCaching(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	externalJWKS := newTestJWKS(t)

	// Track how many times the JWKS endpoint is hit.
	var fetchCount atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		fetchCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(externalJWKS.publicJWKS())
	})
	jwksServer := httptest.NewServer(mux)
	t.Cleanup(jwksServer.Close)

	trustedIssuers := []TrustedIssuer{{
		IssuerURL:              testExternalIssuer,
		ExpectedAudience:       testExternalAudience,
		JWKSURL:                jwksServer.URL + "/jwks",
		AllowedActors:          []string{"ext-agent"},
		AllowedDelegateClients: []string{anyDelegateClient},
	}}

	validator := newMultiValidator(t, selfJWKS, trustedIssuers)

	// Validate two tokens — the JWKS should be fetched only once (cached).
	for i := range 2 {
		claims := externalClaims()
		claims.ID = fmt.Sprintf("jti-cache-%d", i)
		rawToken := externalJWKS.signToken(t, claims, map[string]any{"azp": "ext-agent"})

		result, err := validator.Validate(context.Background(), rawToken)
		require.NoError(t, err)
		require.NotNil(t, result)
		assert.Equal(t, "ext-user-456", result.Subject)
	}

	assert.Equal(t, int32(1), fetchCount.Load(), "JWKS should be fetched only once due to caching")
}

// TestMultiIssuerTokenValidator_JWKSRefreshIntervalIsPinned confirms
// registerOrRefresh actually threads jwk.WithConstantInterval(jwksRefreshInterval)
// through to the underlying httprc.Resource, even though the JWKS endpoint
// advertises a much longer Cache-Control max-age. Without the constant
// interval, httprc would derive the refresh schedule from that header
// instead — see jwksRefreshInterval's doc comment for why an external
// issuer must not get to choose how long we keep its keys cached.
//
// This can't be observed by waiting for a second fetch without a wall-clock
// sleep (forbidden by this repo's testing rules), so it asserts directly on
// the registered resource's ConstantInterval() instead of on fetch timing.
func TestMultiIssuerTokenValidator_JWKSRefreshIntervalIsPinned(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	externalJWKS := newTestJWKS(t)

	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		// A long max-age that would push httprc's derived interval far past
		// jwksRefreshInterval if the constant interval were not applied.
		w.Header().Set("Cache-Control", "max-age=2592000") // 30 days
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(externalJWKS.publicJWKS())
	})
	jwksServer := httptest.NewServer(mux)
	t.Cleanup(jwksServer.Close)

	trustedIssuers := []TrustedIssuer{{
		IssuerURL:              testExternalIssuer,
		ExpectedAudience:       testExternalAudience,
		JWKSURL:                jwksServer.URL + "/jwks",
		AllowedActors:          []string{"ext-agent"},
		AllowedDelegateClients: []string{anyDelegateClient},
	}}

	validator := newMultiValidator(t, selfJWKS, trustedIssuers)

	rawToken := externalJWKS.signToken(t, externalClaims(), map[string]any{"azp": "ext-agent"})
	_, err := validator.Validate(context.Background(), rawToken)
	require.NoError(t, err)

	issuerConfig := validator.issuers[testExternalIssuer]
	resource, err := issuerConfig.jwksCache.LookupResource(context.Background(), issuerConfig.jwksURL)
	require.NoError(t, err)
	assert.Equal(t, jwksRefreshInterval, resource.ConstantInterval(),
		"registered resource must ignore the endpoint's own Cache-Control max-age")
}

func TestNewMultiIssuerTokenValidator_Validation(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	selfValidator, err := NewSelfIssuedTokenValidator(selfJWKS.publicJWKS(), testIssuer, []string{testIssuer})
	require.NoError(t, err)

	tests := []struct {
		name             string
		selfValidator    *SelfIssuedTokenValidator
		selfIssuer       string
		trustedIssuers   []TrustedIssuer
		allowedAudiences []string
		errContains      string
	}{
		{
			name:        "nil selfValidator rejected",
			selfIssuer:  testIssuer,
			errContains: "selfValidator must not be nil",
		},
		{
			name:          "empty selfIssuer rejected",
			selfValidator: selfValidator,
			selfIssuer:    "",
			errContains:   "selfIssuer must not be empty",
		},
		{
			name:          "empty IssuerURL rejected",
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              "",
				ExpectedAudience:       testExternalAudience,
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			errContains: "issuer_url is required",
		},
		{
			name:          "empty ExpectedAudience rejected",
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       "",
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			errContains: "expected_audience is required",
		},
		{
			name:          "IssuerURL equal to selfIssuer rejected",
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testIssuer,
				ExpectedAudience:       testExternalAudience,
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			errContains: "must not equal the authorization server's own issuer",
		},
		{
			name:          "duplicate IssuerURL rejected",
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{
				{IssuerURL: testExternalIssuer, ExpectedAudience: testExternalAudience, AllowedDelegateClients: []string{anyDelegateClient}},
				{IssuerURL: testExternalIssuer, ExpectedAudience: testExternalAudience, AllowedDelegateClients: []string{anyDelegateClient}},
			},
			errContains: "configured more than once",
		},
		{
			name:          `ActorClaim "sub" rejected — assignClaim never leaves it in Extra`,
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				ActorClaim:             "sub",
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			errContains: "actor_claim",
		},
		{
			name:          `ActorClaim "scope" rejected — rerouted to a structured field`,
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				ActorClaim:             "scope",
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			errContains: "actor_claim",
		},
		{
			name:          `ActorClaim "may_act" rejected — rerouted to a structured field`,
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				ActorClaim:             "may_act",
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			errContains: "actor_claim",
		},
		{
			name:          "malformed ActorMatcher rejected",
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				ActorMatcher:           "claims.",
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			errContains: "actor_matcher",
		},
		{
			// Each link doubles the inferred type; the shape check rejects
			// the expression before the type checker builds it.
			name:          "ActorMatcher ranging over another macro's result rejected",
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				ActorMatcher:           "[1]" + strings.Repeat(".map(a, {a: a})", 10) + ".size() > 0",
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			errContains: "invalid actor_matcher: CEL expression check failed: unsupported matcher shape",
		},
		{
			name:          "AllowedDelegateClients with an empty entry rejected",
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				AllowedDelegateClients: []string{"toolhive-agent-a", ""},
			}},
			errContains: "allowed_delegate_clients must not contain an empty client ID",
		},
		{
			// #5989 hardening: permissiveness must be declared with the
			// wildcard, not obtained by omission — pins the fail-closed
			// default this PR introduces.
			name:          "AllowedDelegateClients absent rejected",
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:        testExternalIssuer,
				ExpectedAudience: testExternalAudience,
				// AllowedDelegateClients intentionally unset.
			}},
			errContains: "allowed_delegate_clients is required",
		},
		{
			name:          "AllowedDelegateClients empty (non-nil) slice rejected",
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				AllowedDelegateClients: []string{},
			}},
			errContains: "allowed_delegate_clients is required",
		},
		{
			// The wildcard authorizes every ToolHive client explicitly; mixing
			// it with specific IDs would either be redundant or, worse, give
			// the false impression that only the listed IDs are bound.
			// Rejecting outright avoids silently ignoring the specific IDs.
			name:          "AllowedDelegateClients wildcard mixed with a specific client ID rejected",
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				AllowedDelegateClients: []string{anyDelegateClient, "toolhive-agent-a"},
			}},
			errContains: "must not combine the wildcard",
		},
		{
			name:          "AllowMayAct with wildcard AllowedDelegateClients rejected",
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				AllowedDelegateClients: []string{anyDelegateClient},
				AllowMayAct:            true,
			}},
			errContains: "allow_may_act",
		},
		{
			// AllowPrivateIPs without a hand-configured jwks_url would let
			// OIDC discovery choose the private target the dial is allowed to
			// reach; validateTrustedIssuer must reject it so a caller that
			// skips Config.Validate (factory, tests) cannot bypass the
			// config-time check in pkg/authserver/config.go.
			name:          "AllowPrivateIPs without JWKSURL rejected",
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				AllowPrivateIPs:        true,
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			errContains: "allow_private_ips requires jwks_url",
		},
		{
			// A jwtBearerGrant issuer that also sets an RFC 8693-delegation-only
			// field (actorClaim here) must still supply expected_audience: the
			// delegation logic validates the subject token's audience against
			// it, and an empty ExpectedAudience can never match (#6391 review).
			name:          "jwtBearerGrant with ActorClaim but no ExpectedAudience rejected",
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ActorClaim:             "client_id",
				AllowedDelegateClients: []string{anyDelegateClient},
				JWTBearerGrant: &JWTBearerGrantPolicy{
					MaxAssertionAge: "1h",
					SubjectBindings: []JWTBearerSubjectBinding{
						{Subject: "agent", AllowedResources: []string{"https://api.example.com/resource"}},
					},
				},
			}},
			errContains: "expected_audience is required",
		},
		{
			// AllowedActors is also an RFC 8693-delegation-only signal, and must
			// be caught by the same check even though ActorClaim defaults to
			// "azp" and is never itself set here (#6391 review follow-up).
			name:          "jwtBearerGrant with AllowedActors but no ExpectedAudience rejected",
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				AllowedActors:          []string{"ext-agent"},
				AllowedDelegateClients: []string{anyDelegateClient},
				JWTBearerGrant: &JWTBearerGrantPolicy{
					MaxAssertionAge: "1h",
					SubjectBindings: []JWTBearerSubjectBinding{
						{Subject: "agent", AllowedResources: []string{"https://api.example.com/resource"}},
					},
				},
			}},
			errContains: "expected_audience is required",
		},
		{
			// AcceptedAudiences identifies this authorization server, not a
			// resource; an entry shared with a resource audience would let
			// an upstream resource-scoped access token be replayed as a
			// JWT-bearer assertion (see validateJWTBearerAcceptedAudiences).
			name:          "accepted_audiences overlapping a resource audience rejected",
			selfValidator: selfValidator,
			selfIssuer:    testIssuer,
			trustedIssuers: []TrustedIssuer{{
				IssuerURL: testExternalIssuer,
				JWTBearerGrant: &JWTBearerGrantPolicy{
					MaxAssertionAge: "1h",
					SubjectBindings: []JWTBearerSubjectBinding{
						{Subject: "agent", AllowedResources: []string{"https://api.example.com/resource"}},
					},
					AcceptedAudiences: []string{"https://api.example.com/resource"},
				},
			}},
			allowedAudiences: []string{"https://api.example.com/resource"},
			errContains:      "must not also be a configured resource audience",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v, err := NewMultiIssuerTokenValidator(tt.selfValidator, tt.selfIssuer, tt.trustedIssuers, tt.allowedAudiences)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errContains)
			assert.Nil(t, v)
		})
	}
}

func TestResolveJWTBearerGrantPolicies_RedactsCredentialIssuerOnInvalidDuration(t *testing.T) {
	t.Parallel()

	const credentialIssuerURL = "https://sentinel-user:sentinel-password@issuer.example.com"
	resolved, err := ResolveJWTBearerGrantPolicies([]TrustedIssuer{{
		IssuerURL: credentialIssuerURL,
		JWTBearerGrant: &JWTBearerGrantPolicy{
			MaxAssertionAge: "not-a-duration",
		},
	}})
	require.ErrorContains(t, err, "trusted_issuers[0].jwt_bearer_grant.max_assertion_age")
	assert.Nil(t, resolved)
	assert.NotContains(t, err.Error(), credentialIssuerURL)
	assert.NotContains(t, err.Error(), "sentinel-user")
	assert.NotContains(t, err.Error(), "sentinel-password")
}

func TestNewMultiIssuerTokenValidator_TrustedIssuerEndpointValidation(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	selfValidator, err := NewSelfIssuedTokenValidator(selfJWKS.publicJWKS(), testIssuer, []string{testIssuer})
	require.NoError(t, err)

	const credentialIssuerURL = "https://sentinel-user:sentinel-password@issuer.example.com"
	tests := []struct {
		name            string
		issuerURL       string
		jwksURL         string
		allowPrivateIPs bool
		wantErr         string
		wantValid       bool
	}{
		{name: "credential-bearing issuer rejected without leaking credentials", issuerURL: credentialIssuerURL, wantErr: "must not contain userinfo"},
		{name: "unsafe issuer scheme rejected", issuerURL: "ftp://issuer.example.com", wantErr: "scheme must be https"},
		{name: "HTTP localhost without per issuer opt in rejected", issuerURL: "http://localhost:8080", wantErr: "scheme must be https"},
		{name: "credential-bearing JWKS rejected without leaking credentials", issuerURL: testExternalIssuer, jwksURL: "https://sentinel-user:sentinel-password@issuer.example.com/keys", wantErr: "jwks_url: must not contain userinfo"},
		{name: "JWKS unsafe scheme rejected", issuerURL: testExternalIssuer, jwksURL: "ftp://issuer.example.com/keys", wantErr: "jwks_url: must use HTTPS"},
		{name: "private JWKS rejected without opt in", issuerURL: testExternalIssuer, jwksURL: "https://10.0.0.5/keys", wantErr: "jwks_url: must not point to a private or loopback address"},
		{name: "private JWKS accepted with opt in", issuerURL: testExternalIssuer, jwksURL: "https://10.0.0.5/keys", allowPrivateIPs: true, wantValid: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			validator, err := NewMultiIssuerTokenValidator(selfValidator, testIssuer, []TrustedIssuer{{
				IssuerURL: tt.issuerURL, JWKSURL: tt.jwksURL, AllowPrivateIPs: tt.allowPrivateIPs,
				ExpectedAudience: testExternalAudience, AllowedDelegateClients: []string{anyDelegateClient},
			}}, nil)
			if tt.wantValid {
				require.NoError(t, err)
				require.NoError(t, validator.Close())
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
			assert.Nil(t, validator)
			assert.NotContains(t, err.Error(), credentialIssuerURL)
			assert.NotContains(t, err.Error(), "sentinel-user")
			assert.NotContains(t, err.Error(), "sentinel-password")
		})
	}
}

func TestValidateJWTBearerAcceptedAudiences_RejectsResourceAudienceOverlap(t *testing.T) {
	t.Parallel()

	err := validateJWTBearerAcceptedAudiences(
		TrustedIssuer{IssuerURL: testExternalIssuer},
		[]string{"https://api.example.com/resource"},
		[]string{"https://api.example.com/resource"},
	)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "must not also be a configured resource audience")
}

func TestValidateJWTBearerGrantPolicy_IDJAGRequirements(t *testing.T) {
	t.Parallel()

	policy := func(assertionTypes []JWTBearerAssertionType, audiences []string) TrustedIssuer {
		return TrustedIssuer{
			IssuerURL: testExternalIssuer,
			JWTBearerGrant: &JWTBearerGrantPolicy{
				MaxAssertionAge: "1h",
				SubjectBindings: []JWTBearerSubjectBinding{{
					Subject: "user", AllowedResources: []string{"https://api.example.com/resource"},
				}},
				AcceptedAssertionTypes: assertionTypes,
				AcceptedAudiences:      audiences,
			},
		}
	}

	tests := []struct {
		name            string
		issuer          TrustedIssuer
		allowed         []string
		wantErrContains string
	}{
		{
			name:   "ID-JAG with no accepted audiences is accepted, the issuer is the default",
			issuer: policy([]JWTBearerAssertionType{JWTBearerAssertionTypeIDJAG}, nil),
		},
		{
			name:            "ID-JAG with no accepted audiences is rejected when the issuer is also an allowed audience",
			issuer:          policy([]JWTBearerAssertionType{JWTBearerAssertionTypeIDJAG}, nil),
			allowed:         []string{testIssuer},
			wantErrContains: "is also an allowed audience",
		},
		{
			name:            "ID-JAG with another audience is rejected",
			issuer:          policy([]JWTBearerAssertionType{JWTBearerAssertionTypeIDJAG}, []string{"https://other-auth.example.com"}),
			wantErrContains: "accepted_audiences must include the authorization server issuer",
		},
		{
			name:   "ID-JAG with this authorization server audience is accepted",
			issuer: policy([]JWTBearerAssertionType{JWTBearerAssertionTypeIDJAG}, []string{testIssuer}),
		},
		{
			name:   "unset assertion types with only the token endpoint audience are accepted",
			issuer: policy(nil, []string{testIssuer + "/oauth/token"}),
		},
		{
			name:   "explicit jwt_bearer without an audience for this authorization server is accepted",
			issuer: policy([]JWTBearerAssertionType{JWTBearerAssertionTypeJWTBearer}, []string{testIssuer + "/oauth/token"}),
		},
		{
			name:            "unknown assertion type is rejected",
			issuer:          policy([]JWTBearerAssertionType{"id-jag"}, nil),
			wantErrContains: "contains unsupported value",
		},
		{
			name:   "plain and ID-JAG assertions together are accepted",
			issuer: policy([]JWTBearerAssertionType{JWTBearerAssertionTypeJWTBearer, JWTBearerAssertionTypeIDJAG}, []string{testIssuer}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validateJWTBearerGrantPolicy(tt.issuer, testIssuer, tt.allowed)
			if tt.wantErrContains == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErrContains)
		})
	}
}

func TestValidateJWTBearerGrantPolicy_SubjectMode(t *testing.T) {
	t.Parallel()

	idJAGOnly := []JWTBearerAssertionType{JWTBearerAssertionTypeIDJAG}
	bindings := []JWTBearerSubjectBinding{{Subject: "user", AllowedResources: []string{"https://api.example.com/resource"}}}
	prefix := `issuer_url "` + testExternalIssuer + `": jwt_bearer_grant.`
	tests := []struct {
		name    string
		policy  JWTBearerGrantPolicy
		allowed []string
		wantErr string
	}{
		{name: "empty mode with bindings", policy: JWTBearerGrantPolicy{SubjectBindings: bindings}},
		{name: "namespaced with bindings", policy: JWTBearerGrantPolicy{SubjectMode: SubjectModeNamespaced, SubjectBindings: bindings}},
		{
			name:    "namespaced without bindings",
			policy:  JWTBearerGrantPolicy{SubjectMode: SubjectModeNamespaced},
			wantErr: prefix + "subject_bindings is required",
		},
		{
			name:    "unknown mode",
			policy:  JWTBearerGrantPolicy{SubjectMode: "Resolve", SubjectBindings: bindings},
			wantErr: prefix + `subject_mode has unsupported value "Resolve"`,
		},
		{
			name:    "actor issuers with empty mode",
			policy:  JWTBearerGrantPolicy{SubjectBindings: bindings, ActorIssuers: []string{"https://actor.example.com"}},
			wantErr: prefix + "actor_issuers requires subject_mode resolve",
		},
		{
			name: "actor issuers with namespaced",
			policy: JWTBearerGrantPolicy{
				SubjectMode: SubjectModeNamespaced, SubjectBindings: bindings, ActorIssuers: []string{"https://actor.example.com"},
			},
			wantErr: prefix + "actor_issuers requires subject_mode resolve",
		},
		{
			name:   "resolve without bindings",
			policy: JWTBearerGrantPolicy{SubjectMode: SubjectModeResolve, AcceptedAssertionTypes: idJAGOnly},
		},
		{
			name: "resolve with actor issuers",
			policy: JWTBearerGrantPolicy{
				SubjectMode: SubjectModeResolve, AcceptedAssertionTypes: idJAGOnly, ActorIssuers: []string{"https://actor.example.com"},
			},
		},
		{
			name:    "resolve with bindings",
			policy:  JWTBearerGrantPolicy{SubjectMode: SubjectModeResolve, AcceptedAssertionTypes: idJAGOnly, SubjectBindings: bindings},
			wantErr: prefix + "subject_bindings must be empty when subject_mode is resolve",
		},
		{
			name:    "resolve with unset assertion types",
			policy:  JWTBearerGrantPolicy{SubjectMode: SubjectModeResolve},
			wantErr: prefix + "subject_mode resolve requires accepted_assertion_types [id_jag]",
		},
		{
			name: "resolve with both assertion types",
			policy: JWTBearerGrantPolicy{
				SubjectMode:            SubjectModeResolve,
				AcceptedAssertionTypes: []JWTBearerAssertionType{JWTBearerAssertionTypeJWTBearer, JWTBearerAssertionTypeIDJAG},
			},
			wantErr: prefix + "subject_mode resolve requires accepted_assertion_types [id_jag]",
		},
		{
			name: "resolve with a repeated id_jag",
			policy: JWTBearerGrantPolicy{
				SubjectMode:            SubjectModeResolve,
				AcceptedAssertionTypes: []JWTBearerAssertionType{JWTBearerAssertionTypeIDJAG, JWTBearerAssertionTypeIDJAG},
			},
		},
		{
			name: "resolve with id_jag and wag",
			policy: JWTBearerGrantPolicy{
				SubjectMode:            SubjectModeResolve,
				AcceptedAssertionTypes: []JWTBearerAssertionType{JWTBearerAssertionTypeIDJAG, JWTBearerAssertionTypeWAG},
			},
			wantErr: prefix + "subject_mode resolve requires accepted_assertion_types [id_jag]",
		},
		{
			name: "resolve still needs this authorization server as an accepted audience",
			policy: JWTBearerGrantPolicy{
				SubjectMode: SubjectModeResolve, AcceptedAssertionTypes: idJAGOnly,
				AcceptedAudiences: []string{"https://other-auth.example.com"},
			},
			wantErr: prefix + `accepted_audiences must include the authorization server issuer "` + testIssuer + `" when id_jag is enabled`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.policy.MaxAssertionAge = "1h"
			err := validateJWTBearerGrantPolicy(
				TrustedIssuer{IssuerURL: testExternalIssuer, JWTBearerGrant: &tt.policy}, testIssuer, tt.allowed)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tt.wantErr)
		})
	}
}

func TestResolveJWTBearerGrantPolicies_ClonesActorIssuers(t *testing.T) {
	t.Parallel()

	actors := []string{"https://actor.example.com"}
	resolved, err := ResolveJWTBearerGrantPolicies([]TrustedIssuer{{
		IssuerURL: testExternalIssuer,
		JWTBearerGrant: &JWTBearerGrantPolicy{
			MaxAssertionAge: "1h", SubjectMode: SubjectModeResolve, ActorIssuers: actors,
		},
	}})
	require.NoError(t, err)

	actors[0] = "https://changed.example.com"

	assert.Equal(t, []string{"https://actor.example.com"}, resolved[0].JWTBearerGrant.ActorIssuers)
	assert.Equal(t, SubjectModeResolve, resolved[0].JWTBearerGrant.SubjectMode)
}

func TestJWTBearerSubjectBinding_Clone(t *testing.T) {
	t.Parallel()

	original := JWTBearerSubjectBinding{
		Claim:            &JWTBearerClaimMatch{Name: "roles", Value: "db"},
		AllowedResources: []string{"https://a.example.com", "https://b.example.com"},
		Scopes:           []string{"tickets:read", "comments:write"},
	}
	clone := original.Clone()
	assert.Equal(t, original, clone)

	clone.AllowedResources[0] = "https://changed.example.com"
	clone.Claim.Value = "changed"
	clone.Scopes[0] = "changed"

	assert.Equal(t, "https://a.example.com", original.AllowedResources[0])
	assert.Equal(t, "tickets:read", original.Scopes[0])
	assert.Equal(t, "db", original.Claim.Value)
}

// withTestWAGTenancy declares tenancy on a policy that lists wag: a tenant
// claim for exactly [wag], single_tenant_issuer for a mixed list.
func withTestWAGTenancy(policy *JWTBearerGrantPolicy) {
	if !slices.Contains(policy.AcceptedAssertionTypes, JWTBearerAssertionTypeWAG) {
		return
	}
	if len(policy.AcceptedAssertionTypes) == 1 {
		policy.TenantClaim = &JWTBearerClaimMatch{Name: "tenant", Value: "acme"}
		return
	}
	policy.SingleTenantIssuer = true
}

func TestValidateJWTBearerGrantPolicy_Tenancy(t *testing.T) {
	t.Parallel()

	const resource = "https://api.example.com/resource"
	wagOnly := []JWTBearerAssertionType{JWTBearerAssertionTypeWAG}
	plainAndWAG := []JWTBearerAssertionType{JWTBearerAssertionTypeJWTBearer, JWTBearerAssertionTypeWAG}
	subjectBinding := JWTBearerSubjectBinding{Subject: "agent", AllowedResources: []string{resource}}
	claimBinding := func(name string) JWTBearerSubjectBinding {
		return JWTBearerSubjectBinding{Claim: &JWTBearerClaimMatch{Name: name, Value: "db"}, AllowedResources: []string{resource}}
	}
	tenant := func(name, value string) *JWTBearerClaimMatch { return &JWTBearerClaimMatch{Name: name, Value: value} }
	prefix := `issuer_url "` + testExternalIssuer + `": jwt_bearer_grant`
	const missingTenancy = " accepts wag, so it must set tenant_claim (the claim that names this server's tenant at a shared agent platform) " +
		"or single_tenant_issuer: true (the issuer signs for this server's tenant only)"
	tests := []struct {
		name     string
		types    []JWTBearerAssertionType
		bindings []JWTBearerSubjectBinding
		tenant   *JWTBearerClaimMatch
		single   bool
		wantErr  string
	}{
		{name: "tenant claim on a [wag] policy", types: wagOnly, tenant: tenant("tenant", "acme")},
		{name: "single-tenant issuer on a [wag] policy", types: wagOnly, single: true},
		{name: "single-tenant issuer on a mixed policy", types: plainAndWAG, single: true},
		{name: "no wag and no tenancy", types: []JWTBearerAssertionType{JWTBearerAssertionTypeJWTBearer}},
		{name: "unset types and no tenancy"},
		{
			name: "binding on another claim than the tenant claim", types: wagOnly,
			bindings: []JWTBearerSubjectBinding{claimBinding("roles")}, tenant: tenant("tenant", "acme"),
		},
		{name: "wag without tenancy", types: wagOnly, wantErr: prefix + missingTenancy},
		{name: "mixed types without tenancy", types: plainAndWAG, wantErr: prefix + missingTenancy},
		{
			name: "both fields", types: wagOnly, tenant: tenant("tenant", "acme"), single: true,
			wantErr: prefix + " must not set both tenant_claim and single_tenant_issuer",
		},
		{
			name: "tenant claim with a mixed list", types: plainAndWAG, tenant: tenant("tenant", "acme"),
			wantErr: prefix + ".tenant_claim requires accepted_assertion_types [wag]",
		},
		{
			name: "tenant claim with unset types", tenant: tenant("tenant", "acme"),
			wantErr: prefix + ".tenant_claim requires accepted_assertion_types [wag]",
		},
		{
			name: "single-tenant issuer without wag", types: []JWTBearerAssertionType{JWTBearerAssertionTypeJWTBearer}, single: true,
			wantErr: prefix + ".single_tenant_issuer requires wag in accepted_assertion_types",
		},
		{
			name: "single-tenant issuer with unset types", single: true,
			wantErr: prefix + ".single_tenant_issuer requires wag in accepted_assertion_types",
		},
		{
			name: "empty tenant name", types: wagOnly, tenant: tenant("", "acme"),
			wantErr: prefix + ".tenant_claim.name is required",
		},
		{
			name: "tenant name with leading space", types: wagOnly, tenant: tenant(" tenant", "acme"),
			wantErr: prefix + ".tenant_claim.name must not have leading or trailing whitespace",
		},
		{
			name: "tenant name with trailing space", types: wagOnly, tenant: tenant("tenant ", "acme"),
			wantErr: prefix + ".tenant_claim.name must not have leading or trailing whitespace",
		},
		{
			name: "reserved tenant name", types: wagOnly, tenant: tenant("sub", "acme"),
			wantErr: prefix + `.tenant_claim name "sub" is reserved`,
		},
		{
			name: "empty tenant value", types: wagOnly, tenant: tenant("tenant", ""),
			wantErr: prefix + ".tenant_claim.value is required",
		},
		{
			name: "binding selects on the tenant claim", types: wagOnly,
			bindings: []JWTBearerSubjectBinding{claimBinding("roles"), claimBinding("tenant")}, tenant: tenant("tenant", "acme"),
			wantErr: prefix + `.subject_bindings[1] selects on the tenant claim "tenant"; ` +
				"the tenant claim is checked for every WAG before any binding, so remove this binding",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			bindings := tt.bindings
			if bindings == nil {
				bindings = []JWTBearerSubjectBinding{subjectBinding}
			}
			err := validateJWTBearerGrantPolicy(TrustedIssuer{IssuerURL: testExternalIssuer, JWTBearerGrant: &JWTBearerGrantPolicy{
				MaxAssertionAge:        "1h",
				SubjectBindings:        bindings,
				AcceptedAssertionTypes: tt.types,
				TenantClaim:            tt.tenant,
				SingleTenantIssuer:     tt.single,
			}}, testIssuer, nil)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tt.wantErr)
		})
	}
}

func TestCloneJWTBearerGrantPolicy_DeepCopiesTenantClaim(t *testing.T) {
	t.Parallel()

	policy := &JWTBearerGrantPolicy{MaxAssertionAge: "1h", TenantClaim: &JWTBearerClaimMatch{Name: "tenant", Value: "acme"}}
	clone := cloneJWTBearerGrantPolicy(policy)

	clone.TenantClaim.Value = "changed"

	assert.Equal(t, "acme", policy.TenantClaim.Value)
	assert.Nil(t, cloneJWTBearerGrantPolicy(&JWTBearerGrantPolicy{MaxAssertionAge: "1h"}).TenantClaim)
}

func TestValidateJWTBearerSubjectBindings_Claims(t *testing.T) {
	t.Parallel()

	const resource = "https://api.example.com/resource"
	wagOnly := []JWTBearerAssertionType{JWTBearerAssertionTypeWAG}
	claim := func(name, value string, resources ...string) JWTBearerSubjectBinding {
		return JWTBearerSubjectBinding{Claim: &JWTBearerClaimMatch{Name: name, Value: value}, AllowedResources: resources}
	}
	prefix := `issuer_url "` + testExternalIssuer + `": jwt_bearer_grant`
	const needsWAG = "subject_bindings with a claim require accepted_assertion_types [wag]"
	tests := []struct {
		name     string
		types    []JWTBearerAssertionType
		bindings []JWTBearerSubjectBinding
		wantErr  string
	}{
		{
			name:  "claim and subject together",
			types: wagOnly,
			bindings: []JWTBearerSubjectBinding{{
				Subject: "agent", Claim: &JWTBearerClaimMatch{Name: "roles", Value: "db"}, AllowedResources: []string{resource},
			}},
			wantErr: prefix + ".subject_bindings[0] must set exactly one of subject and claim",
		},
		{
			name:     "neither claim nor subject",
			types:    wagOnly,
			bindings: []JWTBearerSubjectBinding{{AllowedResources: []string{resource}}},
			wantErr:  prefix + ".subject_bindings contains an empty or wildcard subject",
		},
		{
			name:     "empty claim name",
			types:    wagOnly,
			bindings: []JWTBearerSubjectBinding{claim("roles", "db", resource), claim("", "db", resource)},
			wantErr:  prefix + ".subject_bindings[1].claim.name is required",
		},
		{
			name:     "claim name with leading space",
			types:    wagOnly,
			bindings: []JWTBearerSubjectBinding{claim(" roles", "db", resource)},
			wantErr:  prefix + ".subject_bindings[0].claim.name must not have leading or trailing whitespace",
		},
		{
			name:     "claim name with trailing space",
			types:    wagOnly,
			bindings: []JWTBearerSubjectBinding{claim("roles ", "db", resource)},
			wantErr:  prefix + ".subject_bindings[0].claim.name must not have leading or trailing whitespace",
		},
		{
			name:     "whitespace-only claim name",
			types:    wagOnly,
			bindings: []JWTBearerSubjectBinding{claim(" ", "db", resource)},
			wantErr:  prefix + ".subject_bindings[0].claim.name is required",
		},
		{
			name:     "padded nickname is a whitespace error, not a reserved one",
			types:    wagOnly,
			bindings: []JWTBearerSubjectBinding{claim(" nickname", "db", resource)},
			wantErr:  prefix + ".subject_bindings[0].claim.name must not have leading or trailing whitespace",
		},
		{
			name:     "padded sub is a whitespace error, not a reserved one",
			types:    wagOnly,
			bindings: []JWTBearerSubjectBinding{claim(" sub", "agent", resource)},
			wantErr:  prefix + ".subject_bindings[0].claim.name must not have leading or trailing whitespace",
		},
		{
			name:     "nickname is reserved",
			types:    wagOnly,
			bindings: []JWTBearerSubjectBinding{claim("nickname", "db", resource)},
			wantErr:  prefix + `.subject_bindings[0] claim name "nickname" is reserved and cannot select a binding`,
		},
		{
			name:     "sub is reserved",
			types:    wagOnly,
			bindings: []JWTBearerSubjectBinding{claim("sub", "agent", resource)},
			wantErr:  prefix + `.subject_bindings[0] claim name "sub" is reserved and cannot select a binding`,
		},
		{
			name:     "empty claim value",
			types:    wagOnly,
			bindings: []JWTBearerSubjectBinding{claim("roles", "", resource)},
			wantErr:  prefix + ` claim "roles"="" has an empty claim value`,
		},
		{name: "claim with unset types", bindings: []JWTBearerSubjectBinding{claim("roles", "db", resource)}, wantErr: prefix + "." + needsWAG},
		{
			name:     "claim with jwt_bearer",
			types:    []JWTBearerAssertionType{JWTBearerAssertionTypeJWTBearer},
			bindings: []JWTBearerSubjectBinding{claim("roles", "db", resource)},
			wantErr:  prefix + "." + needsWAG,
		},
		{
			name:     "claim with id_jag",
			types:    []JWTBearerAssertionType{JWTBearerAssertionTypeIDJAG},
			bindings: []JWTBearerSubjectBinding{claim("roles", "db", resource)},
			wantErr:  prefix + "." + needsWAG,
		},
		{
			name:     "claim with jwt_bearer and wag",
			types:    []JWTBearerAssertionType{JWTBearerAssertionTypeJWTBearer, JWTBearerAssertionTypeWAG},
			bindings: []JWTBearerSubjectBinding{claim("roles", "db", resource)},
			wantErr:  prefix + "." + needsWAG,
		},
		{name: "claim with wag", types: wagOnly, bindings: []JWTBearerSubjectBinding{claim("roles", "db", resource)}},
		{
			name:  "identical claim bindings with different resources",
			types: wagOnly,
			bindings: []JWTBearerSubjectBinding{
				claim("roles", "db", resource), claim("roles", "db", "https://api.example.com/other"),
			},
		},
		{
			name:     "invalid resource on a claim binding",
			types:    wagOnly,
			bindings: []JWTBearerSubjectBinding{claim("roles", "x", "*")},
			wantErr:  prefix + ` claim "roles"="x" has an empty or wildcard resource`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			policy := &JWTBearerGrantPolicy{
				MaxAssertionAge: "1h", SubjectBindings: tt.bindings, AcceptedAssertionTypes: tt.types,
			}
			withTestWAGTenancy(policy)
			err := validateJWTBearerGrantPolicy(TrustedIssuer{IssuerURL: testExternalIssuer, JWTBearerGrant: policy}, testIssuer, nil)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tt.wantErr)
		})
	}
}

func TestValidateJWTBearerSubjectBindings_Scopes(t *testing.T) {
	t.Parallel()

	const resource = "https://api.example.com/resource"
	scoped := []JWTBearerSubjectBinding{{
		Claim:            &JWTBearerClaimMatch{Name: "roles", Value: "db"},
		AllowedResources: []string{resource},
		Scopes:           []string{"tickets:read"},
	}}
	subjectScoped := []JWTBearerSubjectBinding{{
		Subject: "agent", AllowedResources: []string{resource}, Scopes: []string{"tickets:read"},
	}}
	unscoped := []JWTBearerSubjectBinding{{Subject: "agent", AllowedResources: []string{resource}}}
	wantErr := `issuer_url "` + testExternalIssuer +
		`": jwt_bearer_grant.subject_bindings with scopes require accepted_assertion_types [wag]`
	tests := []struct {
		name     string
		types    []JWTBearerAssertionType
		bindings []JWTBearerSubjectBinding
		wantErr  string
	}{
		{name: "scopes with unset types", bindings: subjectScoped, wantErr: wantErr},
		{
			name:     "scopes with jwt_bearer",
			types:    []JWTBearerAssertionType{JWTBearerAssertionTypeJWTBearer},
			bindings: subjectScoped,
			wantErr:  wantErr,
		},
		{
			name:     "scopes with id_jag",
			types:    []JWTBearerAssertionType{JWTBearerAssertionTypeIDJAG},
			bindings: subjectScoped,
			wantErr:  wantErr,
		},
		{
			name:     "scopes with jwt_bearer and wag",
			types:    []JWTBearerAssertionType{JWTBearerAssertionTypeJWTBearer, JWTBearerAssertionTypeWAG},
			bindings: subjectScoped,
			wantErr:  wantErr,
		},
		{
			name:  "scopes on a later binding with id_jag",
			types: []JWTBearerAssertionType{JWTBearerAssertionTypeIDJAG},
			bindings: []JWTBearerSubjectBinding{
				unscoped[0], {Subject: "other", AllowedResources: []string{resource}, Scopes: []string{"a"}},
			},
			wantErr: wantErr,
		},
		{
			name:     "no scopes with id_jag",
			types:    []JWTBearerAssertionType{JWTBearerAssertionTypeIDJAG},
			bindings: unscoped,
		},
		{
			name:     "scopes on a subject binding with wag",
			types:    []JWTBearerAssertionType{JWTBearerAssertionTypeWAG},
			bindings: subjectScoped,
		},
		{
			name:     "scopes on a claim binding with wag",
			types:    []JWTBearerAssertionType{JWTBearerAssertionTypeWAG},
			bindings: scoped,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			policy := &JWTBearerGrantPolicy{
				MaxAssertionAge: "1h", SubjectBindings: tt.bindings, AcceptedAssertionTypes: tt.types,
			}
			// A policy with wag must declare its tenancy, so only the scope
			// rule under test can refuse a row.
			withTestWAGTenancy(policy)
			err := validateJWTBearerGrantPolicy(TrustedIssuer{IssuerURL: testExternalIssuer, JWTBearerGrant: policy}, testIssuer, nil)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tt.wantErr)
		})
	}
}

func TestValidateJWTBearerGrantPolicy_WAGRequirements(t *testing.T) {
	t.Parallel()

	subjectBindings := []JWTBearerSubjectBinding{{Subject: "agent", AllowedResources: []string{"https://api.example.com/resource"}}}
	wagOnly := []JWTBearerAssertionType{JWTBearerAssertionTypeWAG}
	plainAndWAG := []JWTBearerAssertionType{JWTBearerAssertionTypeJWTBearer, JWTBearerAssertionTypeWAG}
	plainAndIDJAG := []JWTBearerAssertionType{JWTBearerAssertionTypeJWTBearer, JWTBearerAssertionTypeIDJAG}
	const plainAndWAGWithList = `issuer_url "` + testExternalIssuer + `": jwt_bearer_grant.accepted_audiences must be empty ` +
		"when accepted_assertion_types lists both jwt_bearer and wag; a configured list also applies to plain assertions, " +
		"which would then accept the authorization server issuer as aud"
	tests := []struct {
		name      string
		types     []JWTBearerAssertionType
		audiences []string
		allowed   []string
		wantErr   string
	}{
		{
			name: "jwt_bearer and wag with the issuer listed", types: plainAndWAG,
			audiences: []string{testIssuer}, wantErr: plainAndWAGWithList,
		},
		{
			name: "jwt_bearer and wag with another audience listed fails before the issuer check", types: plainAndWAG,
			audiences: []string{"https://other-auth.example.com"}, wantErr: plainAndWAGWithList,
		},
		{name: "jwt_bearer and wag with no list", types: plainAndWAG},
		{name: "jwt_bearer and id_jag with the issuer listed", types: plainAndIDJAG, audiences: []string{testIssuer}},
		{name: "no accepted audiences, the issuer is the default"},
		{
			name:    "issuer is also an allowed audience",
			allowed: []string{testIssuer},
			wantErr: `issuer_url "` + testExternalIssuer + `": wag is enabled but the authorization server issuer "` + testIssuer +
				`" is also an allowed audience, so assertions of that type naming it are refused; ` +
				"remove it from allowed_audiences or drop wag from accepted_assertion_types",
		},
		{
			name:      "accepted audiences lack the issuer",
			audiences: []string{"https://other-auth.example.com"},
			wantErr: `issuer_url "` + testExternalIssuer + `": jwt_bearer_grant.accepted_audiences must include the authorization server issuer "` +
				testIssuer + `" when wag is enabled`,
		},
		{name: "accepted audiences include the issuer", audiences: []string{testIssuer}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			types := tt.types
			if types == nil {
				types = wagOnly
			}
			policy := &JWTBearerGrantPolicy{
				MaxAssertionAge:        "1h",
				SubjectBindings:        subjectBindings,
				AcceptedAssertionTypes: types,
				AcceptedAudiences:      tt.audiences,
			}
			withTestWAGTenancy(policy)
			err := validateJWTBearerGrantPolicy(TrustedIssuer{IssuerURL: testExternalIssuer, JWTBearerGrant: policy}, testIssuer, tt.allowed)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tt.wantErr)
		})
	}
}

func TestCloneJWTBearerGrantPolicy_DeepCopiesBindings(t *testing.T) {
	t.Parallel()

	policy := &JWTBearerGrantPolicy{
		MaxAssertionAge: "1h",
		SubjectBindings: []JWTBearerSubjectBinding{
			{Subject: "alice", AllowedResources: []string{"https://a.example.com"}},
		},
	}
	clone := cloneJWTBearerGrantPolicy(policy)

	clone.SubjectBindings[0].AllowedResources[0] = "https://changed.example.com"

	assert.Equal(t, "https://a.example.com", policy.SubjectBindings[0].AllowedResources[0])
}

func TestNewMultiIssuerTokenValidator_EmptyAllowedActorsAccepted(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	selfValidator, err := NewSelfIssuedTokenValidator(selfJWKS.publicJWKS(), testIssuer, []string{testIssuer})
	require.NoError(t, err)

	// Empty AllowedActors must be accepted by the constructor: a may_act-only
	// issuer (no allowlisted actors at all) is a legitimate configuration.
	v, err := NewMultiIssuerTokenValidator(selfValidator, testIssuer, []TrustedIssuer{{
		IssuerURL:              testExternalIssuer,
		ExpectedAudience:       testExternalAudience,
		AllowedDelegateClients: []string{anyDelegateClient},
	}}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = v.Close() })
	assert.NotNil(t, v)
}

// TestNewMultiIssuerTokenValidator_GrantOnlyIssuerAccepted pins the case this
// PR exists for: a jwtBearerGrant-only issuer (none of ExpectedAudience,
// ActorClaim, ActorMatcher, AllowMayAct, or AllowedActors set) needs neither
// ExpectedAudience nor AllowedDelegateClients, since RFC 8693 delegation is
// not in play.
func TestNewMultiIssuerTokenValidator_GrantOnlyIssuerAccepted(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	selfValidator, err := NewSelfIssuedTokenValidator(selfJWKS.publicJWKS(), testIssuer, []string{testIssuer})
	require.NoError(t, err)

	v, err := NewMultiIssuerTokenValidator(selfValidator, testIssuer, []TrustedIssuer{{
		IssuerURL: testExternalIssuer,
		JWTBearerGrant: &JWTBearerGrantPolicy{
			MaxAssertionAge: "1h",
			SubjectBindings: []JWTBearerSubjectBinding{
				{Subject: "agent", AllowedResources: []string{"https://api.example.com/resource"}},
			},
		},
	}}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = v.Close() })
	assert.NotNil(t, v)
}

// TestMultiIssuerTokenValidator_Close verifies Close releases each issuer's
// JWKS refresh worker pool (issue #6482). jwkfetch.Cache.Shutdown returns nil only
// once its controller's goroutines have drained — it waits on the controller's
// shutdown channel, and returns its context's error if they do not finish in
// time — so Close returning nil well within its per-cache timeout is proof the
// workers were stopped rather than left running for the life of the process.
func TestMultiIssuerTokenValidator_Close(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	externalJWKS := newTestJWKS(t)
	jwksServer := startJWKSServer(t, externalJWKS)

	validator := newMultiValidator(t, selfJWKS, []TrustedIssuer{{
		IssuerURL:              testExternalIssuer,
		ExpectedAudience:       testExternalAudience,
		JWKSURL:                jwksServer.URL + "/jwks",
		AllowedActors:          []string{"ext-agent"},
		AllowedDelegateClients: []string{anyDelegateClient},
	}})

	// Drive a real validation so the issuer's cache is registered and its
	// worker pool is actively running before shutdown.
	rawToken := externalJWKS.signToken(t, externalClaims(), map[string]any{"azp": "ext-agent"})
	_, err := validator.Validate(context.Background(), rawToken)
	require.NoError(t, err)

	require.NoError(t, validator.Close(), "Close must drain the JWKS worker pool")
	// Idempotent: a second Close is a no-op, not a panic or error.
	require.NoError(t, validator.Close())
}

// TestMultiIssuerTokenValidator_CloseReleasesGoroutines is the guard the
// nil-return check in TestMultiIssuerTokenValidator_Close cannot provide: a
// Close that stopped calling Shutdown (or cancel) would still return nil, but
// would leave the per-issuer worker pool running. This counts goroutines and
// asserts they drop back after Close.
//
// Deliberately not parallel: Go holds t.Parallel() tests paused while
// non-parallel tests run, so the goroutine count is not perturbed by the rest
// of the suite.
//
//nolint:paralleltest // counts live goroutines; must not run concurrently with other tests
func TestMultiIssuerTokenValidator_CloseReleasesGoroutines(t *testing.T) {
	selfJWKS := newTestJWKS(t)
	selfValidator, err := NewSelfIssuedTokenValidator(selfJWKS.publicJWKS(), testIssuer, []string{testIssuer})
	require.NoError(t, err)

	before := runtime.NumGoroutine()

	v, err := NewMultiIssuerTokenValidator(selfValidator, testIssuer, []TrustedIssuer{{
		IssuerURL:              testExternalIssuer,
		ExpectedAudience:       testExternalAudience,
		JWKSURL:                "https://external-idp.example.com/jwks",
		AllowedActors:          []string{"ext-agent"},
		AllowedDelegateClients: []string{anyDelegateClient},
	}}, nil)
	require.NoError(t, err)

	// The per-issuer jwkfetch.Cache starts its worker pool at construction (no fetch
	// needed), so the goroutines are already running.
	require.Greater(t, runtime.NumGoroutine(), before, "the JWKS worker pool should be running before Close")

	require.NoError(t, v.Close())
	requireGoroutinesReleased(t, before)
}

// requireGoroutinesReleased fails unless the live goroutine count drops to at
// most want within a short window. It polls with a plain sleep loop rather than
// require.Eventually because Eventually runs its condition in its own goroutine,
// which would itself inflate runtime.NumGoroutine() and mask the very count it
// is checking. Callers rely on Close/construction cleanup being synchronous
// (Shutdown waits for the pool to drain), so this only absorbs the brief lag
// between a goroutine returning and the runtime deregistering it.
func requireGoroutinesReleased(t *testing.T, want int) {
	t.Helper()
	var last int
	for range 200 {
		last = runtime.NumGoroutine()
		if last <= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	require.LessOrEqualf(t, last, want, "JWKS worker pool goroutines not released: have %d, want <= %d", last, want)
}

// TestNewMultiIssuerTokenValidator_PartialConstructionDrainsStartedPools drives
// the constructor's cleanup loop — #6482's reachable leak: a reconstruction that
// fails partway must not abandon the caches it already started. The first issuer
// is valid (its worker pool starts); the second fails inside
// newExternalIssuerConfig (its CA bundle path does not exist), so construction
// returns an error with the first pool live. The pool must then be drained.
//
// Not parallel, for the same goroutine-counting reason as
// TestMultiIssuerTokenValidator_CloseReleasesGoroutines.
//
//nolint:paralleltest // counts live goroutines; must not run concurrently with other tests
func TestNewMultiIssuerTokenValidator_PartialConstructionDrainsStartedPools(t *testing.T) {
	selfJWKS := newTestJWKS(t)
	selfValidator, err := NewSelfIssuedTokenValidator(selfJWKS.publicJWKS(), testIssuer, []string{testIssuer})
	require.NoError(t, err)

	before := runtime.NumGoroutine()

	_, err = NewMultiIssuerTokenValidator(selfValidator, testIssuer, []TrustedIssuer{
		{
			IssuerURL:              "https://issuer-one.example.com",
			ExpectedAudience:       testExternalAudience,
			JWKSURL:                "https://issuer-one.example.com/jwks",
			AllowedActors:          []string{"ext-agent"},
			AllowedDelegateClients: []string{anyDelegateClient},
		},
		{
			IssuerURL:              "https://issuer-two.example.com",
			ExpectedAudience:       testExternalAudience,
			JWKSURL:                "https://issuer-two.example.com/jwks",
			CAFilePath:             filepath.Join(t.TempDir(), "does-not-exist.pem"),
			AllowedActors:          []string{"ext-agent"},
			AllowedDelegateClients: []string{anyDelegateClient},
		},
	}, nil)
	require.Error(t, err, "construction must fail when the second issuer's CA bundle is unreadable")

	// The constructor's cleanup runs synchronously before it returns the error,
	// so the first issuer's pool is already draining.
	requireGoroutinesReleased(t, before)
}

// TestMultiIssuerTokenValidator_CloseWithoutExternalIssuers pins that Close is
// safe on a validator that started no per-issuer caches, and on a nil receiver.
func TestMultiIssuerTokenValidator_CloseWithoutExternalIssuers(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	selfValidator, err := NewSelfIssuedTokenValidator(selfJWKS.publicJWKS(), testIssuer, []string{testIssuer})
	require.NoError(t, err)

	v, err := NewMultiIssuerTokenValidator(selfValidator, testIssuer, nil, nil)
	require.NoError(t, err)
	require.NoError(t, v.Close())

	var nilValidator *MultiIssuerTokenValidator
	require.NoError(t, nilValidator.Close())
}

// syncBuffer is a concurrency-safe io.Writer over a bytes.Buffer, used by
// TestNewMultiIssuerTokenValidator_AudienceShapeWarning to capture
// slog.Default() output. slog.SetDefault is process-global, so a plain
// bytes.Buffer would race against any other goroutine that logs while a
// capturing handler is installed. Mirrors the identically-named helper in
// pkg/authserver/runner/embeddedauthserver_test.go; kept as a separate copy
// since it is an unexported test type not worth exporting across packages.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestNewMultiIssuerTokenValidator_AudienceShapeWarning pins
// looksLikeResourceIdentifier's startup warning: a TrustedIssuer whose
// ExpectedAudience has no URI scheme (e.g. a bare client-ID-shaped value)
// logs a slog.Warn naming the issuer, since that audience shape cannot
// distinguish an ID token from an access token for that issuer (the token
// itself may carry neither "at_hash" nor "c_hash", which OIDC permits — see
// rejectIDTokenClaims's doc comment). A URI-shaped audience (has a "://"
// scheme) must NOT trigger the warning.
//
// NOT t.Parallel(): swaps the package-global slog.Default() and restores it
// via t.Cleanup; see syncBuffer's doc comment for why a concurrent writer
// alone would be safe but an overlapping swap/restore pair would not be.
//
//nolint:paralleltest // mutates the package-global slog.Default()
func TestNewMultiIssuerTokenValidator_AudienceShapeWarning(t *testing.T) {
	tests := []struct {
		name             string
		expectedAudience string
		wantWarning      bool
	}{
		{
			name:             "bare client-ID-shaped audience warns",
			expectedAudience: "toolhive-authserver",
			wantWarning:      true,
		},
		{
			name:             "bare GUID audience warns",
			expectedAudience: "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
			wantWarning:      true,
		},
		{
			name:             "https URI audience does not warn",
			expectedAudience: "https://api.example.com",
			wantWarning:      false,
		},
		{
			name:             "api URI audience does not warn",
			expectedAudience: "api://3f2504e0-4f89-11d3-9a0c-0305e82c3301",
			wantWarning:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			selfJWKS := newTestJWKS(t)
			selfValidator, err := NewSelfIssuedTokenValidator(selfJWKS.publicJWKS(), testIssuer, []string{testIssuer})
			require.NoError(t, err)

			var buf syncBuffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() { slog.SetDefault(prev) })

			v, err := NewMultiIssuerTokenValidator(selfValidator, testIssuer, []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       tt.expectedAudience,
				AllowedActors:          []string{"ext-agent"}, // avoid the unrelated AllowedActors warning
				AllowedDelegateClients: []string{anyDelegateClient},
			}}, nil)
			require.NoError(t, err)
			t.Cleanup(func() { _ = v.Close() })
			require.NotNil(t, v)

			logged := buf.String()
			const wantSubstring = "does not look like a resource identifier"
			if tt.wantWarning {
				assert.Contains(t, logged, wantSubstring)
				assert.Contains(t, logged, testExternalIssuer)
			} else {
				assert.NotContains(t, logged, wantSubstring)
			}
		})
	}
}

// TestNewMultiIssuerTokenValidator_GrantOnlyIssuerWarnings pins that startup
// RFC 8693 warnings (no allowed actors / audience shape) are suppressed for
// JWT-bearer / WAG-only issuers (ExpectedAudience == ""), while WAG-specific
// warnings (single_tenant_issuer with claim bindings) and RFC 8693 warnings for
// delegation issuers still fire.
//
//nolint:paralleltest // mutates the package-global slog.Default()
func TestNewMultiIssuerTokenValidator_GrantOnlyIssuerWarnings(t *testing.T) {
	const (
		actorWarn        = "no allowed actors or actor matcher configured"
		audienceWarn     = "does not look like a resource identifier"
		singleTenantWarn = "single_tenant_issuer with claim bindings"
	)

	tests := []struct {
		name             string
		issuers          []TrustedIssuer
		wantActorWarn    bool
		wantAudienceWarn bool
		wantSingleTenant bool
	}{
		{
			name: "plain JWT-bearer-only issuer emits neither RFC 8693 warning",
			issuers: []TrustedIssuer{{
				IssuerURL: testExternalIssuer,
				JWTBearerGrant: &JWTBearerGrantPolicy{
					MaxAssertionAge: "1h",
					SubjectBindings: []JWTBearerSubjectBinding{
						{Subject: "agent", AllowedResources: []string{"https://api.example.com/resource"}},
					},
				},
			}},
		},
		{
			name: "WAG-only issuer with tenant claim emits no startup warnings",
			issuers: []TrustedIssuer{{
				IssuerURL: testExternalIssuer,
				JWTBearerGrant: &JWTBearerGrantPolicy{
					MaxAssertionAge:        "5m",
					AcceptedAssertionTypes: []JWTBearerAssertionType{JWTBearerAssertionTypeWAG},
					TenantClaim:            &JWTBearerClaimMatch{Name: "tenant", Value: "acme"},
					SubjectBindings: []JWTBearerSubjectBinding{
						{
							Claim:            &JWTBearerClaimMatch{Name: "roles", Value: "db"},
							AllowedResources: []string{"https://api.example.com/resource"},
						},
					},
				},
			}},
		},
		{
			name: "WAG-only issuer with single_tenant_issuer and claim bindings emits only single-tenant warning",
			issuers: []TrustedIssuer{{
				IssuerURL: testExternalIssuer,
				JWTBearerGrant: &JWTBearerGrantPolicy{
					MaxAssertionAge:        "5m",
					AcceptedAssertionTypes: []JWTBearerAssertionType{JWTBearerAssertionTypeWAG},
					SingleTenantIssuer:     true,
					SubjectBindings: []JWTBearerSubjectBinding{
						{
							Claim:            &JWTBearerClaimMatch{Name: "roles", Value: "db"},
							AllowedResources: []string{"https://api.example.com/resource"},
						},
					},
				},
			}},
			wantSingleTenant: true,
		},
		{
			name: "RFC 8693 issuer with empty actors and bare audience still emits both warnings",
			issuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       "bare-client-id",
				AllowedDelegateClients: []string{anyDelegateClient},
			}},
			wantActorWarn:    true,
			wantAudienceWarn: true,
		},
		{
			name: "dual-use issuer still emits RFC 8693 warnings",
			issuers: []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       "bare-client-id",
				AllowedDelegateClients: []string{anyDelegateClient},
				JWTBearerGrant: &JWTBearerGrantPolicy{
					MaxAssertionAge: "1h",
					SubjectBindings: []JWTBearerSubjectBinding{
						{Subject: "agent", AllowedResources: []string{"https://api.example.com/resource"}},
					},
				},
			}},
			wantActorWarn:    true,
			wantAudienceWarn: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			selfJWKS := newTestJWKS(t)
			selfValidator, err := NewSelfIssuedTokenValidator(selfJWKS.publicJWKS(), testIssuer, []string{testIssuer})
			require.NoError(t, err)

			var buf syncBuffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
			t.Cleanup(func() { slog.SetDefault(prev) })

			v, err := NewMultiIssuerTokenValidator(selfValidator, testIssuer, tt.issuers, nil)
			require.NoError(t, err)
			t.Cleanup(func() { _ = v.Close() })
			require.NotNil(t, v)

			logged := buf.String()
			if tt.wantActorWarn {
				assert.Contains(t, logged, actorWarn)
			} else {
				assert.NotContains(t, logged, actorWarn)
			}
			if tt.wantAudienceWarn {
				assert.Contains(t, logged, audienceWarn)
			} else {
				assert.NotContains(t, logged, audienceWarn)
			}
			if tt.wantSingleTenant {
				assert.Contains(t, logged, singleTenantWarn)
			} else {
				assert.NotContains(t, logged, singleTenantWarn)
			}
		})
	}
}

//nolint:paralleltest // mutates the package-global slog.Default()
func TestMultiIssuerTokenValidator_ActorMatcherEvaluationFailure(t *testing.T) {
	selfJWKS := newTestJWKS(t)
	externalJWKS := newTestJWKS(t)
	jwksServer := startJWKSServer(t, externalJWKS)

	var buf syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	validator := newMultiValidator(t, selfJWKS, []TrustedIssuer{{
		IssuerURL:        testExternalIssuer,
		ExpectedAudience: testExternalAudience,
		JWKSURL:          jwksServer.URL + "/jwks",
		// timestamp() on a malformed value is CEL's own example of an
		// evaluation error that quotes the offending value verbatim —
		// this exercises that the claim value never reaches the error
		// or the log, not just an attribute-missing error that never
		// carried a value to begin with.
		ActorMatcher:           `timestamp(claims["sensitive"]) > timestamp("2000-01-01T00:00:00Z")`,
		AllowedDelegateClients: []string{anyDelegateClient},
	}})

	rawToken := externalJWKS.signToken(t, externalClaims(), map[string]any{"sensitive": "sensitive-claim-value"})
	_, err := validator.Validate(context.Background(), rawToken)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "actor matcher evaluation failed")
	assert.Contains(t, buf.String(), "level=DEBUG")
	assert.NotContains(t, err.Error(), "sensitive-claim-value", "returned error must not carry claim values")
	assert.NotContains(t, buf.String(), "sensitive-claim-value", "diagnostics must not log claims")
	assert.NotContains(t, buf.String(), rawToken, "diagnostics must not log tokens")
}

func TestNewMultiIssuerTokenValidator_ClonesAllowedActors(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	externalJWKS := newTestJWKS(t)
	jwksServer := startJWKSServer(t, externalJWKS)

	allowedActors := []string{"ext-agent"}
	trustedIssuers := []TrustedIssuer{{
		IssuerURL:              testExternalIssuer,
		ExpectedAudience:       testExternalAudience,
		JWKSURL:                jwksServer.URL + "/jwks",
		AllowedActors:          allowedActors,
		AllowedDelegateClients: []string{anyDelegateClient},
	}}
	validator := newMultiValidator(t, selfJWKS, trustedIssuers)

	// Mutate the caller's slice after construction. If the constructor didn't
	// clone it, this would change what the validator accepts.
	allowedActors[0] = "someone-else"

	rawToken := externalJWKS.signToken(t, externalClaims(), map[string]any{"azp": "ext-agent"})
	result, err := validator.Validate(context.Background(), rawToken)
	require.NoError(t, err, "post-construction mutation of the caller's slice must not affect validation")
	require.NotNil(t, result)
	assert.Equal(t, "ext-agent", result.ExternalActor)
}

// TestMultiIssuerTokenValidator_ClockSkewLeeway exercises externalClockSkewLeeway
// (60s): nbf/iat tolerate it, but exp is enforced strictly by an independent
// check in validateExternalToken, since go-jose's leeway would otherwise widen
// exp too and let a genuinely expired subject token through.
func TestMultiIssuerTokenValidator_ClockSkewLeeway(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	externalJWKS := newTestJWKS(t)
	jwksServer := startJWKSServer(t, externalJWKS)

	trustedIssuers := []TrustedIssuer{{
		IssuerURL:              testExternalIssuer,
		ExpectedAudience:       testExternalAudience,
		JWKSURL:                jwksServer.URL + "/jwks",
		AllowedActors:          []string{"ext-agent"},
		AllowedDelegateClients: []string{anyDelegateClient},
	}}
	validator := newMultiValidator(t, selfJWKS, trustedIssuers)

	tests := []struct {
		name        string
		claims      func() jwt.Claims
		wantErr     bool
		errContains string
	}{
		{
			name: "nbf ~30s in the future is within leeway",
			claims: func() jwt.Claims {
				c := externalClaims()
				c.NotBefore = jwt.NewNumericDate(time.Now().Add(30 * time.Second))
				return c
			},
		},
		{
			name: "nbf ~5m in the future exceeds leeway",
			claims: func() jwt.Claims {
				c := externalClaims()
				c.NotBefore = jwt.NewNumericDate(time.Now().Add(5 * time.Minute))
				return c
			},
			wantErr:     true,
			errContains: "claims validation failed",
		},
		{
			// go-jose's leeway also widens exp, so a naive implementation would
			// accept this. validateExternalToken's independent strict check
			// must reject it instead.
			name: "expired ~30s ago is rejected by the strict expiry check, not the leeway",
			claims: func() jwt.Claims {
				c := externalClaims()
				c.Expiry = jwt.NewNumericDate(time.Now().Add(-30 * time.Second))
				return c
			},
			wantErr:     true,
			errContains: "subject token has expired",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rawToken := externalJWKS.signToken(t, tt.claims(), map[string]any{"azp": "ext-agent"})
			result, err := validator.Validate(context.Background(), rawToken)

			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errContains)
				assert.Nil(t, result)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, result)
		})
	}
}

// TestMultiIssuerTokenValidator_DiscoverJWKSURL exercises discoverJWKSURL
// directly via the externalIssuerConfig seam, bypassing constructor
// validation so an empty JWKSURL can be tested at all.
// NewMultiIssuerTokenValidator can no longer exercise OIDC discovery through
// its own constructor: validateTrustedIssuer rejects {AllowPrivateIPs: true,
// JWKSURL: ""}, and every test issuer built through it runs on a loopback
// httptest server, which requires AllowPrivateIPs: true to be reachable at
// all. discoverJWKSURL itself only reads issuerConfig.IssuerURL and
// .httpClient, so it needs neither a real validator nor a registered issuer.
func TestMultiIssuerTokenValidator_DiscoverJWKSURL(t *testing.T) {
	t.Parallel()

	newDiscoveryServer := func(t *testing.T, handler http.HandlerFunc) *httptest.Server {
		t.Helper()
		mux := http.NewServeMux()
		mux.HandleFunc("/.well-known/openid-configuration", handler)
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		return srv
	}

	tests := []struct {
		name string
		// build returns the issuerConfig to call discoverJWKSURL with, and
		// (only for the no-error cases) the jwks_uri it must return.
		build       func(t *testing.T) (issuerConfig *externalIssuerConfig, wantJWKSURI string)
		errContains string
	}{
		{
			name: "happy path returns the advertised jwks_uri",
			build: func(t *testing.T) (*externalIssuerConfig, string) {
				t.Helper()
				srv := newDiscoveryServer(t, func(w http.ResponseWriter, r *http.Request) {
					base := "http://" + r.Host
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]string{
						"issuer":   base,
						"jwks_uri": base + "/jwks",
					})
				})
				return &externalIssuerConfig{
					TrustedIssuer: TrustedIssuer{IssuerURL: srv.URL, AllowedDelegateClients: []string{anyDelegateClient}},
					httpClient:    srv.Client(),
				}, srv.URL + "/jwks"
			},
		},
		{
			// Proves two things at once: the well-known path is built by
			// trimming the trailing slash (a client that refuses to follow
			// redirects would see a 301 from http.ServeMux's path-cleaning if
			// the trim were dropped, since the request path would then
			// contain "//"), and the issuer-match comparison below that use
			// the *untrimmed* IssuerURL (the discovery document's own
			// "issuer" here still carries the trailing slash).
			name: "trailing-slash issuer_url is trimmed before the well-known path is appended",
			build: func(t *testing.T) (*externalIssuerConfig, string) {
				t.Helper()
				srv := newDiscoveryServer(t, func(w http.ResponseWriter, r *http.Request) {
					base := "http://" + r.Host + "/"
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]string{
						"issuer":   base,
						"jwks_uri": base + "jwks",
					})
				})
				client := srv.Client()
				client.CheckRedirect = func(*http.Request, []*http.Request) error {
					return fmt.Errorf("unexpected redirect: issuer_url trailing slash was not trimmed")
				}
				return &externalIssuerConfig{
					TrustedIssuer: TrustedIssuer{IssuerURL: srv.URL + "/", AllowedDelegateClients: []string{anyDelegateClient}},
					httpClient:    client,
				}, srv.URL + "/jwks"
			},
		},
		{
			name: "invalid issuer_url fails to build the discovery request",
			build: func(t *testing.T) (*externalIssuerConfig, string) {
				t.Helper()
				return &externalIssuerConfig{
					// A raw control character is rejected by url.Parse inside
					// http.NewRequestWithContext, before any network I/O.
					TrustedIssuer: TrustedIssuer{IssuerURL: "http://example.com/\x00", AllowedDelegateClients: []string{anyDelegateClient}},
					httpClient:    &http.Client{},
				}, ""
			},
			errContains: "failed to create discovery request",
		},
		{
			name: "unreachable issuer fails the discovery request",
			build: func(t *testing.T) (*externalIssuerConfig, string) {
				t.Helper()
				srv := httptest.NewServer(http.NotFoundHandler())
				srv.Close() // closed before use: the port is now guaranteed unreachable.
				return &externalIssuerConfig{
					TrustedIssuer: TrustedIssuer{IssuerURL: srv.URL, AllowedDelegateClients: []string{anyDelegateClient}},
					httpClient:    srv.Client(),
				}, ""
			},
			errContains: "discovery request failed",
		},
		{
			name: "non-200 response",
			build: func(t *testing.T) (*externalIssuerConfig, string) {
				t.Helper()
				srv := newDiscoveryServer(t, func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusInternalServerError)
				})
				return &externalIssuerConfig{
					TrustedIssuer: TrustedIssuer{IssuerURL: srv.URL, AllowedDelegateClients: []string{anyDelegateClient}},
					httpClient:    srv.Client(),
				}, ""
			},
			errContains: "discovery endpoint returned status 500",
		},
		{
			name: "malformed JSON body fails to parse",
			build: func(t *testing.T) (*externalIssuerConfig, string) {
				t.Helper()
				srv := newDiscoveryServer(t, func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte("{not-json"))
				})
				return &externalIssuerConfig{
					TrustedIssuer: TrustedIssuer{IssuerURL: srv.URL, AllowedDelegateClients: []string{anyDelegateClient}},
					httpClient:    srv.Client(),
				}, ""
			},
			// The distinguishing substring from json.Unmarshal itself, not
			// just the wrapping "failed to parse discovery document": the
			// oversized-body case below wraps the same outer message but
			// fails for a different underlying reason.
			errContains: "invalid character",
		},
		{
			// A body over maxResponseBodySize (1 MiB) is not its own error
			// branch: io.LimitReader silently truncates it, and the
			// truncated bytes then fail to parse as JSON — so this exercises
			// the same "failed to parse discovery document" wrapper as the
			// malformed-JSON case above, but for a distinct underlying
			// reason (an unterminated value, not a syntax error), which is
			// what's asserted on below.
			name: "oversized discovery document is truncated and fails JSON parsing",
			build: func(t *testing.T) (*externalIssuerConfig, string) {
				t.Helper()
				srv := newDiscoveryServer(t, func(w http.ResponseWriter, r *http.Request) {
					issuer := "http://" + r.Host
					w.Header().Set("Content-Type", "application/json")
					// Deliberately WELL-FORMED and complete: issuer matches and
					// jwks_uri is present, so if the whole body were read this
					// document would parse and discovery would succeed. Only the
					// maxResponseBodySize cap cutting inside the padding makes it
					// fail. That is what pins the cap — an unterminated body
					// would fail the same way with the cap deleted.
					_, _ = w.Write([]byte(`{"issuer":"` + issuer + `","jwks_uri":"` + issuer + `/jwks","padding":"`))
					_, _ = w.Write([]byte(strings.Repeat("a", 2*maxResponseBodySize)))
					_, _ = w.Write([]byte(`"}`))
				})
				return &externalIssuerConfig{
					TrustedIssuer: TrustedIssuer{IssuerURL: srv.URL, AllowedDelegateClients: []string{anyDelegateClient}},
					httpClient:    srv.Client(),
				}, ""
			},
			errContains: "unexpected end of JSON input",
		},
		{
			name: "issuer mismatch is rejected",
			build: func(t *testing.T) (*externalIssuerConfig, string) {
				t.Helper()
				srv := newDiscoveryServer(t, func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]string{
						"issuer":   "https://different-issuer.example.com",
						"jwks_uri": "http://" + r.Host + "/jwks",
					})
				})
				return &externalIssuerConfig{
					TrustedIssuer: TrustedIssuer{IssuerURL: srv.URL, AllowedDelegateClients: []string{anyDelegateClient}},
					httpClient:    srv.Client(),
				}, ""
			},
			errContains: "discovery document issuer does not match configured issuer",
		},
		{
			name: "missing jwks_uri is rejected",
			build: func(t *testing.T) (*externalIssuerConfig, string) {
				t.Helper()
				srv := newDiscoveryServer(t, func(w http.ResponseWriter, r *http.Request) {
					// Issuer must match so discovery reaches the jwks_uri check.
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]string{
						"issuer": "http://" + r.Host,
					})
				})
				return &externalIssuerConfig{
					TrustedIssuer: TrustedIssuer{IssuerURL: srv.URL, AllowedDelegateClients: []string{anyDelegateClient}},
					httpClient:    srv.Client(),
				}, ""
			},
			errContains: "missing 'jwks_uri'",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			issuerConfig, wantJWKSURI := tt.build(t)
			gotJWKSURI, err := (&MultiIssuerTokenValidator{}).discoverJWKSURL(context.Background(), issuerConfig)

			if tt.errContains != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errContains)
				assert.Empty(t, gotJWKSURI)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, wantJWKSURI, gotJWKSURI)
		})
	}
}

// TestMultiIssuerTokenValidator_DiscoveryRefusesPrivateAddress proves the
// dial-time private-IP guard on the strict (AllowPrivateIPs: false) path: an
// issuer with an empty JWKSURL forces OIDC discovery, and every test server
// in this file runs on loopback — so with AllowPrivateIPs left false,
// discovery must be refused before any response is even read, regardless of
// what the discovery endpoint would have returned. The content-level failure
// modes of discoverJWKSURL itself (non-200, malformed doc, issuer mismatch,
// missing jwks_uri) are exercised directly by
// TestMultiIssuerTokenValidator_DiscoverJWKSURL instead, since none of them
// can be reached through this constructor path anymore.
func TestMultiIssuerTokenValidator_DiscoveryRefusesPrivateAddress(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	externalJWKS := newTestJWKS(t)

	// The handler would, if reached, serve a valid discovery document — this
	// confirms the failure happens at the dial, not because the endpoint
	// itself is broken.
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":   base,
			"jwks_uri": base + "/jwks",
		})
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	// JWKSURL is left empty to force discovery. AllowPrivateIPs is
	// deliberately false: newMultiValidator would force it true to reach the
	// loopback server, defeating the point of this test, so the constructor
	// is called directly here instead.
	trustedIssuers := []TrustedIssuer{{
		IssuerURL:              server.URL,
		ExpectedAudience:       testExternalAudience,
		InsecureAllowHTTP:      true,
		AllowPrivateIPs:        false,
		AllowedDelegateClients: []string{anyDelegateClient},
	}}
	selfValidator, err := NewSelfIssuedTokenValidator(selfJWKS.publicJWKS(), testIssuer, []string{testIssuer})
	require.NoError(t, err)
	validator, err := NewMultiIssuerTokenValidator(selfValidator, testIssuer, trustedIssuers, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = validator.Close() })

	claims := externalClaims()
	claims.Issuer = server.URL
	rawToken := externalJWKS.signToken(t, claims, nil)

	result, err := validator.Validate(context.Background(), rawToken)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "OIDC discovery failed")
	assert.Contains(t, err.Error(), networking.ErrPrivateIpAddress,
		"the failure must be the dial-time private-IP guard specifically, not just any discovery error")
	assert.Nil(t, result)
}

func TestMultiIssuerTokenValidator_KidMismatch(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	externalJWKS := newTestJWKS(t)
	jwksServer := startJWKSServer(t, externalJWKS)

	trustedIssuers := []TrustedIssuer{{
		IssuerURL:              testExternalIssuer,
		ExpectedAudience:       testExternalAudience,
		JWKSURL:                jwksServer.URL + "/jwks",
		AllowedDelegateClients: []string{anyDelegateClient},
	}}
	validator := newMultiValidator(t, selfJWKS, trustedIssuers)

	// Sign with a key whose public half is NOT in the served JWKS and whose
	// kid does not match any served key. The kid lookup misses, so the
	// validator falls back to trying every served key and fails verification.
	unknownKey := newECDSAJWK(t, "unknown-kid")
	claims := externalClaims()
	rawToken := signWithJWK(t, unknownKey, jose.ES256, claims)

	result, err := validator.Validate(context.Background(), rawToken)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "signature verification failed")
	assert.Nil(t, result)
}

// TestValidateJWKSURL exercises ValidateJWKSURL directly: this is the SSRF
// guard applied in ensureRegistered to every JWKS URL for a given issuer, whether
// hand-configured on TrustedIssuer or resolved via discovery, and shared
// verbatim with pkg/authserver/config.go's config-time check
// (validateJWKSEndpointURL) so the two can't drift out of sync. The
// equivalent check on redirect hops (networking.SameHostRedirectPolicy) and
// the dial-time IP guard (networking.NewHostScopedClientBuilder) are
// exercised via the networking package's own tests, not here. These cases
// all pass insecureAllowHTTP=false, allowPrivateIPs=false — the strict
// defaults — since every other test in this file goes through
// newMultiValidator, which sets both permissive flags on its test issuers to
// reach their httptest servers over plain HTTP on loopback; the
// insecureAllowHTTP=true cases below are the exception, covering the laxity
// that must not extend beyond "http" to every other non-https scheme.
func TestValidateJWKSURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		url               string
		insecureAllowHTTP bool
		wantErr           string
	}{
		{name: "https accepted", url: "https://issuer.example.com/jwks"},
		{name: "fragment rejected", url: "https://issuer.example.com/jwks#fragment", wantErr: "must not contain fragment"},
		{name: "query string accepted", url: "https://issuer.example.com/jwks?p=B2C_1_signin"},
		{name: "http rejected", url: "http://issuer.example.com/jwks", wantErr: "must use HTTPS"},
		{
			name:    "userinfo with password rejected",
			url:     "https://user:hunter2@issuer.example.com/jwks",
			wantErr: "must not contain userinfo",
		},
		{
			// url.Parse sets User for a bare username too, and net/http would
			// still send it as a Basic auth header.
			name:    "userinfo without password rejected",
			url:     "https://user@issuer.example.com/jwks",
			wantErr: "must not contain userinfo",
		},
		{
			name:              "userinfo rejected even with insecureAllowHTTP",
			url:               "http://user:hunter2@issuer.example.com/jwks",
			insecureAllowHTTP: true,
			wantErr:           "must not contain userinfo",
		},
		{
			name:              "http accepted with insecureAllowHTTP",
			url:               "http://issuer.example.com/jwks",
			insecureAllowHTTP: true,
		},
		{
			name:              "ftp rejected even with insecureAllowHTTP",
			url:               "ftp://issuer.example.com/jwks",
			insecureAllowHTTP: true,
			wantErr:           "must use HTTPS",
		},
		{
			name:              "no scheme rejected even with insecureAllowHTTP",
			url:               "//issuer.example.com/jwks",
			insecureAllowHTTP: true,
			wantErr:           "must use HTTPS",
		},
		{name: "loopback IP literal rejected", url: "https://127.0.0.1/jwks", wantErr: "private or loopback"},
		{name: "private IP literal rejected", url: "https://10.1.2.3/jwks", wantErr: "private or loopback"},
		{name: "malformed URL rejected", url: "://not-a-url", wantErr: "invalid URL"},
		{name: "missing host rejected", url: "https:///jwks", wantErr: "host is required"},
		{name: "empty hostname with port rejected", url: "https://:443/jwks", wantErr: "host is required"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := ValidateJWKSURL(tt.url, tt.insecureAllowHTTP, false)
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

// TestMultiIssuerTokenValidator_FetchJWKS exercises ensureRegistered's and
// lookupJWKS's error paths through the full Validate path, bypassing OIDC
// discovery via a preconfigured JWKSURL. Registration and the JWKS's own
// zero-keys/too-many-keys checks now go through the issuer's own jwkfetch.Cache and
// lookupJWKS respectively rather than a private HTTP fetch.
//
// For "non-200 response" and "malformed JSON body", verified empirically:
// httprc.Resource's `ready` channel only ever closes on a *successful*
// fetch, so Register's WithWaitReady(true) wait (ensureRegistered's
// first-ever-registration path) can't distinguish "still fetching" from
// "fetch failed" — it just blocks until fetchCtx's own deadline and returns
// a generic timeout, discarding the real HTTP/parse error, which is why
// these two cases assert on "context deadline exceeded" rather than on
// jwx's own status-code or parse-error text (that text only ever surfaces
// on a *later* validation of the same never-yet-succeeded issuer, via
// ensureRegistered's Refresh-based retry branch — not exercised by a single
// Validate call here). "zero keys" and "too many keys" are unaffected: a
// JWKS that parses but fails this file's own key-count checks still
// registers successfully, so lookupJWKS's checks run immediately.
func TestMultiIssuerTokenValidator_FetchJWKS(t *testing.T) {
	t.Parallel()

	// Built once: maxJWKSKeys+1 distinct public keys for the "too many keys" case.
	tooManyKeys := make([]jose.JSONWebKey, maxJWKSKeys+1)
	for i := range tooManyKeys {
		key := newECDSAJWK(t, fmt.Sprintf("k%d", i))
		tooManyKeys[i] = key.Public()
	}

	// A complete, otherwise-valid JWKS document padded past
	// maxResponseBodySize with an unrelated field — see its use below for why
	// that matters.
	oversizedJWKSDoc := func() []byte {
		paddingKey := newECDSAJWK(t, "padding-kid")
		raw, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{paddingKey.Public()}})
		require.NoError(t, err)
		var doc map[string]any
		require.NoError(t, json.Unmarshal(raw, &doc))
		doc["padding"] = strings.Repeat("a", 4*1024*1024)
		padded, err := json.Marshal(doc)
		require.NoError(t, err)
		return padded
	}()

	tests := []struct {
		name    string
		handler http.HandlerFunc
		wantErr string
	}{
		{
			name: "non-200 response",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
			wantErr: "context deadline exceeded",
		},
		{
			name: "malformed JSON body",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte("{not-json"))
			},
			wantErr: "context deadline exceeded",
		},
		{
			name: "zero keys",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}})
			},
			wantErr: "contains no keys",
		},
		{
			name: "too many keys",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: tooManyKeys})
			},
			wantErr: "too many keys",
		},
		{
			// Pins jwkfetch's body-size cap on the JWKS fetch path.
			// Deliberately WELL-FORMED and complete, unlike the other failure
			// cases above: the padding field is oversized but the document would
			// parse successfully if read in full. The 4 MiB padding size is a
			// fixed literal independent of maxResponseBodySize (1 MiB), so a
			// broken cap cannot be hidden by changing the production limit.
			name: "oversized JWKS response is rejected rather than parsed",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(oversizedJWKSDoc)
			},
			wantErr: "context deadline exceeded",
		},
	}

	selfJWKS := newTestJWKS(t)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			mux := http.NewServeMux()
			mux.HandleFunc("/jwks", tt.handler)
			srv := httptest.NewServer(mux)
			t.Cleanup(srv.Close)

			trustedIssuers := []TrustedIssuer{{
				IssuerURL:              testExternalIssuer,
				ExpectedAudience:       testExternalAudience,
				JWKSURL:                srv.URL + "/jwks",
				AllowedDelegateClients: []string{anyDelegateClient},
			}}
			validator := newMultiValidator(t, selfJWKS, trustedIssuers)

			rawToken := signExternalToken(t, newECDSAJWK(t, "any-kid"), externalClaims())
			_, err := validator.Validate(context.Background(), rawToken)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

// signExternalToken signs claims with the given key for the external-issuer
// path, adding a may_act claim so the token satisfies delegation consent
// without needing an AllowedActors allowlist match — signWithJWK doesn't
// support extra claims like azp.
func signExternalToken(t *testing.T, key jose.JSONWebKey, claims jwt.Claims) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	require.NoError(t, err)
	raw, err := jwt.Signed(signer).
		Claims(claims).
		Claims(map[string]any{"may_act": map[string]any{"sub": "some-toolhive-client", "iss": testIssuer}}).
		Serialize()
	require.NoError(t, err)
	return raw
}

// TestMultiIssuerTokenValidator_KeyRotationRefreshesImmediately is the test
// that demonstrates the point of the cache rewrite: a subject token signed
// with a newly rotated key, carrying a kid the validator has never seen, must
// validate successfully on the very first attempt — not after jwx's own
// 15-minute-minimum background refresh, and not only on a second, separate
// request.
func TestMultiIssuerTokenValidator_KeyRotationRefreshesImmediately(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	keyV1 := newECDSAJWK(t, "v1")
	keyV2 := newECDSAJWK(t, "v2")

	var mu sync.Mutex
	currentKey := keyV1
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		key := currentKey
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(publicJWKSOf(key))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	trustedIssuers := []TrustedIssuer{{
		IssuerURL:              testExternalIssuer,
		ExpectedAudience:       testExternalAudience,
		JWKSURL:                srv.URL + "/jwks",
		AllowedDelegateClients: []string{"some-toolhive-client"},
		AllowMayAct:            true,
	}}
	validator := newMultiValidator(t, selfJWKS, trustedIssuers)

	// Prime the cache: validate successfully against v1.
	_, err := validator.Validate(context.Background(), signExternalToken(t, keyV1, externalClaims()))
	require.NoError(t, err)

	// Rotate: the server now serves only v2's public key, under a new kid.
	mu.Lock()
	currentKey = keyV2
	mu.Unlock()

	claims := externalClaims()
	claims.ID = "jti-post-rotation"
	tokenV2 := signExternalToken(t, keyV2, claims)

	done := make(chan struct {
		result *ValidatedClaims
		err    error
	}, 1)
	go func() {
		result, err := validator.Validate(context.Background(), tokenV2)
		done <- struct {
			result *ValidatedClaims
			err    error
		}{result, err}
	}()

	select {
	case out := <-done:
		require.NoError(t, out.err)
		require.NotNil(t, out.result)
		assert.Equal(t, "ext-user-456", out.result.Subject)
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for validation after key rotation")
	}
}

// TestMultiIssuerTokenValidator_UnknownKidRefreshIsRateLimited proves
// refreshOnUnknownKid's minKidRefreshInterval gate: repeated subject tokens
// naming a kid absent from the cached JWKS must not force a fetch per
// request — only the first ever unknown-kid attempt (within the interval)
// may do so.
func TestMultiIssuerTokenValidator_UnknownKidRefreshIsRateLimited(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	keyV1 := newECDSAJWK(t, "v1")

	var fetchCount atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		fetchCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(publicJWKSOf(keyV1))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	trustedIssuers := []TrustedIssuer{{
		IssuerURL:              testExternalIssuer,
		ExpectedAudience:       testExternalAudience,
		JWKSURL:                srv.URL + "/jwks",
		AllowedDelegateClients: []string{"some-toolhive-client"},
		AllowMayAct:            true,
	}}
	validator := newMultiValidator(t, selfJWKS, trustedIssuers)

	// Prime the cache with a first, successful validation.
	_, err := validator.Validate(context.Background(), signExternalToken(t, keyV1, externalClaims()))
	require.NoError(t, err)
	primedFetches := fetchCount.Load()

	// Repeatedly present a token naming a kid absent from the served JWKS.
	unknownKey := newECDSAJWK(t, "unknown-kid")
	for i := range 5 {
		claims := externalClaims()
		claims.ID = fmt.Sprintf("jti-unknown-%d", i)
		rawToken := signExternalToken(t, unknownKey, claims)
		_, err := validator.Validate(context.Background(), rawToken)
		require.Error(t, err)
	}

	// Only the first unknown-kid attempt should have forced a refresh; the
	// gate must hold for the remaining four within minKidRefreshInterval.
	assert.Equal(t, primedFetches+1, fetchCount.Load(),
		"repeated unknown-kid tokens within the window must not each force a fetch")
}

// TestMultiIssuerTokenValidator_NeverFetchedRetryIsRateLimited proves
// ensureRegistered's jwksFetchFailureBackoff gate: an issuer whose endpoint
// has never once succeeded must not be re-fetched on every request — key
// resolution runs before signature verification, so without this gate any
// client holding a subject token naming this issuer could drive one real
// outbound fetch per request.
func TestMultiIssuerTokenValidator_NeverFetchedRetryIsRateLimited(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)

	var fetchCount atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		fetchCount.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	trustedIssuers := []TrustedIssuer{{
		IssuerURL:              testExternalIssuer,
		ExpectedAudience:       testExternalAudience,
		JWKSURL:                srv.URL + "/jwks",
		AllowedDelegateClients: []string{anyDelegateClient},
	}}
	validator := newMultiValidator(t, selfJWKS, trustedIssuers)

	rawToken := signExternalToken(t, newECDSAJWK(t, "any-kid"), externalClaims())

	// First attempt: no cached value yet, so this one genuinely fetches (and
	// blocks on Register's own wait — see ensureRegistered's doc comment).
	_, err := validator.Validate(context.Background(), rawToken)
	require.Error(t, err)
	require.Equal(t, int32(1), fetchCount.Load())

	// Further attempts within jwksFetchFailureBackoff must replay the stored
	// error instead of fetching again.
	for range 3 {
		_, err := validator.Validate(context.Background(), rawToken)
		require.Error(t, err)
	}
	assert.Equal(t, int32(1), fetchCount.Load(),
		"repeated requests against a never-successfully-fetched issuer must not each force a fetch")
}

// TestMultiIssuerTokenValidator_SharedJWKSURL_SamePolicy proves that two
// issuers resolving to the identical jwksURL under the identical HTTP
// transport policy both validate successfully — each through its own
// jwkfetch.Cache and *http.Client (see externalIssuerConfig.jwksCache). This is
// the common real-world case: Microsoft Entra v1 tenants share one
// tenant-independent JWKS endpoint, so two Entra tenants configured as
// separate trusted issuers collide on the same jwks_url by construction.
func TestMultiIssuerTokenValidator_SharedJWKSURL_SamePolicy(t *testing.T) {
	t.Parallel()

	const (
		issuerAURL = "https://issuer-a.example.com"
		issuerBURL = "https://issuer-b.example.com"
		audienceA  = "aud-a"
		audienceB  = "aud-b"
	)

	selfJWKS := newTestJWKS(t)
	sharedJWKS := newTestJWKS(t)
	jwksServer := startJWKSServer(t, sharedJWKS)

	trustedIssuers := []TrustedIssuer{
		{
			IssuerURL:              issuerAURL,
			ExpectedAudience:       audienceA,
			JWKSURL:                jwksServer.URL + "/jwks",
			AllowedActors:          []string{"agent-a"},
			AllowedDelegateClients: []string{anyDelegateClient},
		},
		{
			IssuerURL:              issuerBURL,
			ExpectedAudience:       audienceB,
			JWKSURL:                jwksServer.URL + "/jwks",
			AllowedActors:          []string{"agent-b"},
			AllowedDelegateClients: []string{anyDelegateClient},
		},
	}
	validator := newMultiValidator(t, selfJWKS, trustedIssuers)

	tokenFor := func(issuer, audience, actor, jti string) string {
		now := time.Now()
		claims := jwt.Claims{
			Subject:   "shared-user",
			Issuer:    issuer,
			Audience:  jwt.Audience{audience},
			Expiry:    jwt.NewNumericDate(now.Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now.Add(-time.Minute)),
			ID:        jti,
		}
		return sharedJWKS.signToken(t, claims, map[string]any{"azp": actor})
	}

	resultA, err := validator.Validate(context.Background(), tokenFor(issuerAURL, audienceA, "agent-a", "jti-a"))
	require.NoError(t, err, "first issuer to register the shared jwks_url must validate")
	assert.Equal(t, issuerAURL, resultA.ExternalIssuer)

	resultB, err := validator.Validate(context.Background(), tokenFor(issuerBURL, audienceB, "agent-b", "jti-b"))
	require.NoError(t, err, "second issuer sharing the same jwks_url under the same policy must also validate")
	assert.Equal(t, issuerBURL, resultB.ExternalIssuer)
}

// TestMultiIssuerTokenValidator_SharedJWKSURL_DifferingPolicy confirms that
// configured JWKS endpoints are validated against each issuer's own transport
// policy before construction starts.
func TestMultiIssuerTokenValidator_SharedJWKSURL_DifferingPolicy(t *testing.T) {
	t.Parallel()

	const (
		issuerAURL = "https://issuer-a.example.com"
		issuerBURL = "https://issuer-b.example.com"
		audienceA  = "aud-a"
		audienceB  = "aud-b"
	)

	selfJWKS := newTestJWKS(t)
	sharedJWKS := newTestJWKS(t)
	jwksServer := startJWKSServer(t, sharedJWKS)
	sharedJWKSURL := jwksServer.URL + "/jwks"

	// The first issuer does not permit the shared plain-HTTP endpoint, so
	// construction must fail before either cache is created.
	selfValidator, err := NewSelfIssuedTokenValidator(selfJWKS.publicJWKS(), testIssuer, []string{testIssuer})
	require.NoError(t, err)
	validator, err := NewMultiIssuerTokenValidator(selfValidator, testIssuer, []TrustedIssuer{
		{
			IssuerURL:              issuerAURL,
			ExpectedAudience:       audienceA,
			JWKSURL:                sharedJWKSURL,
			AllowedActors:          []string{"agent-a"},
			AllowPrivateIPs:        true,
			InsecureAllowHTTP:      false,
			AllowedDelegateClients: []string{anyDelegateClient},
		},
		{
			IssuerURL:              issuerBURL,
			ExpectedAudience:       audienceB,
			JWKSURL:                sharedJWKSURL,
			AllowedActors:          []string{"agent-b"},
			AllowPrivateIPs:        true,
			InsecureAllowHTTP:      true,
			AllowedDelegateClients: []string{anyDelegateClient},
		},
	}, nil)
	require.ErrorContains(t, err, "jwks_url: must use HTTPS")
	assert.Nil(t, validator)
}

// TestMultiIssuerTokenValidator_RetryAfterFetchFailureRefreshes proves the
// regression-safety half of the ensureRegistered rewrite (removing
// externalIssuerConfig.added in favor of asking issuerConfig.jwksCache.IsRegistered
// directly): once a JWKS fetch has failed but the resource was genuinely
// registered with the issuer's own cache, a later retry — once
// jwksFetchFailureBackoff has elapsed — must refresh the existing
// registration rather than attempt to register it again, which would fail
// with "already registered".
func TestMultiIssuerTokenValidator_RetryAfterFetchFailureRefreshes(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	externalJWKS := newTestJWKS(t)

	var succeed atomic.Bool
	var fetchCount atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		fetchCount.Add(1)
		if !succeed.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(externalJWKS.publicJWKS())
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	trustedIssuers := []TrustedIssuer{{
		IssuerURL:              testExternalIssuer,
		ExpectedAudience:       testExternalAudience,
		JWKSURL:                srv.URL + "/jwks",
		AllowedActors:          []string{"ext-agent"},
		AllowedDelegateClients: []string{anyDelegateClient},
	}}
	validator := newMultiValidator(t, selfJWKS, trustedIssuers)

	tokenWithID := func(jti string) string {
		claims := externalClaims()
		claims.ID = jti
		return externalJWKS.signToken(t, claims, map[string]any{"azp": "ext-agent"})
	}

	// First attempt: the endpoint is broken. This genuinely registers the
	// resource with the issuer's own cache (per httprc.Controller.Add's own
	// ordering), but the fetch itself fails.
	_, err := validator.Validate(context.Background(), tokenWithID("jti-1"))
	require.Error(t, err)
	require.Equal(t, int32(1), fetchCount.Load())

	// Force the backoff gate open, as if jwksFetchFailureBackoff had elapsed,
	// without waiting the real 30s out.
	issuerConfig := validator.issuers[testExternalIssuer]
	issuerConfig.mu.Lock()
	issuerConfig.fetchFailedAt = time.Now().Add(-jwksFetchFailureBackoff - time.Second)
	issuerConfig.mu.Unlock()

	// The endpoint now recovers. The retry must go through Refresh — a
	// second Register call against the same URL would fail with "already
	// registered".
	succeed.Store(true)
	result, err := validator.Validate(context.Background(), tokenWithID("jti-2"))
	require.NoError(t, err, "retry after a registered-but-failed fetch must refresh, not re-register")
	require.NotNil(t, result)
}

func parseJWKS(t *testing.T, keys ...string) jwk.Set {
	t.Helper()
	raw := fmt.Sprintf(`{"keys":[%s]}`, strings.Join(keys, ","))
	set, err := jwk.Parse([]byte(raw))
	require.NoError(t, err)
	return set
}

func mustECJWKJSON(t *testing.T, kid string) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	key, err := jwk.Import[jwk.Key](&priv.PublicKey)
	require.NoError(t, err)
	require.NoError(t, key.Set(jwk.KeyIDKey, kid))
	b, err := json.Marshal(key)
	require.NoError(t, err)
	return string(b)
}

func mustRSAJWKJSON(t *testing.T, bits int, kid string) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)
	n := base64.RawURLEncoding.EncodeToString(priv.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes())
	return fmt.Sprintf(`{"kty":"RSA","kid":%q,"n":%q,"e":%q}`, kid, n, e)
}

// TestBridgeJWKSet_DropsUnsupportedKeys pins the conversion that lookupJWKS
// uses to hand a jwx set to go-jose. v4 retains unparsable JWKS entries as
// UnsupportedKey placeholders whose original JSON round-trips losslessly;
// go-jose then either rejects the whole set (unknown kty) or accepts a key
// jwx already refused (RSA below the 2048-bit floor). Dropping placeholders
// keeps usable keys and applies the same floor on the token-exchange path.
func TestBridgeJWKSet_DropsUnsupportedKeys(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		keys       []string
		wantKids   []string
		wantEmpty  bool
		wantUnsupp int
	}{
		{
			name:       "unknown kty next to a usable EC key is dropped, not fatal",
			keys:       []string{mustECJWKJSON(t, "good"), `{"kty":"UNKNOWN","kid":"pq"}`},
			wantKids:   []string{"good"},
			wantUnsupp: 1,
		},
		{
			name:       "RSA below 2048 bits is dropped rather than rehydrated for go-jose",
			keys:       []string{mustRSAJWKJSON(t, 1024, "weak")},
			wantEmpty:  true,
			wantUnsupp: 1,
		},
		{
			name:     "usable RSA is kept",
			keys:     []string{mustRSAJWKJSON(t, 2048, "ok")},
			wantKids: []string{"ok"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			set := parseJWKS(t, tt.keys...)
			gotUnsupp := 0
			for _, key := range set.All() {
				if jwk.IsUnsupportedKey(key) {
					gotUnsupp++
				}
			}
			require.Equal(t, tt.wantUnsupp, gotUnsupp)

			jwks, err := bridgeJWKSet(set)
			require.NoError(t, err)
			if tt.wantEmpty {
				assert.Empty(t, jwks.Keys)
				return
			}
			require.Len(t, jwks.Keys, len(tt.wantKids))
			gotKids := make([]string, 0, len(jwks.Keys))
			for _, k := range jwks.Keys {
				gotKids = append(gotKids, k.KeyID)
			}
			assert.Equal(t, tt.wantKids, gotKids)
		})
	}
}

// TestWarnSingleTenantClaimBindings pins the startup warning for the one
// combination that turns the tenant check off while a claim binding such as a
// role name can still admit a WAG.
//
//nolint:paralleltest // slog.SetDefault is process-wide, so this test cannot run in parallel.
func TestWarnSingleTenantClaimBindings(t *testing.T) {
	const resource = "https://api.example.com/resource"
	claimBinding := JWTBearerSubjectBinding{
		Claim: &JWTBearerClaimMatch{Name: "roles", Value: "db"}, AllowedResources: []string{resource},
	}
	subjectBinding := JWTBearerSubjectBinding{Subject: "agent", AllowedResources: []string{resource}}
	tests := []struct {
		name     string
		policy   *JWTBearerGrantPolicy
		wantWarn bool
	}{
		{
			name: "single-tenant issuer with a claim binding",
			policy: &JWTBearerGrantPolicy{
				SingleTenantIssuer: true, SubjectBindings: []JWTBearerSubjectBinding{claimBinding},
			},
			wantWarn: true,
		},
		{
			name: "single-tenant issuer with subject bindings only",
			policy: &JWTBearerGrantPolicy{
				SingleTenantIssuer: true, SubjectBindings: []JWTBearerSubjectBinding{subjectBinding},
			},
		},
		{
			name: "tenant claim with a claim binding",
			policy: &JWTBearerGrantPolicy{
				TenantClaim:     &JWTBearerClaimMatch{Name: "tenant", Value: "acme"},
				SubjectBindings: []JWTBearerSubjectBinding{claimBinding},
			},
		},
		{name: "no JWT-bearer policy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf syncBuffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })

			warnSingleTenantClaimBindings(TrustedIssuer{IssuerURL: testExternalIssuer, JWTBearerGrant: tt.policy})

			if !tt.wantWarn {
				assert.Empty(t, buf.String())
				return
			}
			assert.Contains(t, buf.String(), "single_tenant_issuer with claim bindings")
			assert.Contains(t, buf.String(), testExternalIssuer)
		})
	}
}
