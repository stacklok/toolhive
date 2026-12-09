// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/authserver/server/tokenexchange"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// wagPlatformIssuer is a second trusted issuer, accepting only WAGs and
// binding by claim.
const wagPlatformIssuer = "https://agents.platform.example.com"

// TestWAGGrantThroughEmbeddedAuthServer redeems a Workload Authorization Grant
// at a running embedded auth server whose trusted issuers accept only WAGs.
func TestWAGGrantThroughEmbeddedAuthServer(t *testing.T) {
	t.Parallel()

	idpKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwksServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: &idpKey.PublicKey, KeyID: "idp-key", Use: "sig", Algorithm: string(jose.RS256),
		}}})
	}))
	t.Cleanup(jwksServer.Close)

	srv, issuer, embedded, _ := startEmbeddedAuthServer(t, func(cfg *authserver.RunConfig, _ string) {
		cfg.AllowedAudiences = []string{cfgAudienceA}
		cfg.InboundGrants = &authserver.InboundGrantsRunConfig{
			JWTBearer: &authserver.JWTBearerInboundGrantRunConfig{
				IssuerPolicies: []authserver.JWTBearerIssuerPolicyRunConfig{{
					IssuerRef:              "mock-idp",
					MaxAssertionAge:        "5m",
					AcceptedAssertionTypes: []tokenexchange.JWTBearerAssertionType{tokenexchange.JWTBearerAssertionTypeWAG},
					SingleTenantIssuer:     true,
					SubjectBindings: []tokenexchange.JWTBearerSubjectBinding{{
						Subject: cfgSubject, AllowedResources: []string{cfgAudienceA},
					}},
				}, {
					IssuerRef:              "agent-platform",
					MaxAssertionAge:        "5m",
					AcceptedAssertionTypes: []tokenexchange.JWTBearerAssertionType{tokenexchange.JWTBearerAssertionTypeWAG},
					TenantClaim:            &tokenexchange.JWTBearerClaimMatch{Name: "tenant", Value: "acme"},
					SubjectBindings: []tokenexchange.JWTBearerSubjectBinding{{
						Claim:            &tokenexchange.JWTBearerClaimMatch{Name: "roles", Value: "databases-team"},
						AllowedResources: []string{cfgAudienceA},
					}},
				}},
			},
		}
		cfg.TrustedIssuers = []tokenexchange.TrustedIssuer{{
			Name: "mock-idp", IssuerURL: cfgIDJAGIssuer, JWKSURL: jwksServer.URL,
			InsecureAllowHTTP: true, AllowPrivateIPs: true,
		}, {
			Name: "agent-platform", IssuerURL: wagPlatformIssuer, JWKSURL: jwksServer.URL,
			InsecureAllowHTTP: true, AllowPrivateIPs: true,
		}}
	}, newStorageForBackend(t, "memory"))

	redeem := func(t *testing.T, assertion string) tokenResult {
		t.Helper()
		return postToken(t, srv.URL, clientAuth{}, url.Values{
			"grant_type": {oauthproto.GrantTypeJWTBearer},
			"assertion":  {assertion},
			"resource":   {cfgAudienceA},
		})
	}

	t.Run("a WAG redeems once for an access token only", func(t *testing.T) {
		t.Parallel()
		wag := signAssertionOfType(t, idpKey, oauthproto.JWTTypeWAG, issuer, "", "wag-jti-once")

		first := redeem(t, wag)
		require.Equal(t, http.StatusOK, first.status, first.body)
		assert.NotContains(t, first.body, "refresh_token")
		claims := accessTokenClaims(t, embedded, first.str(t, "access_token"))
		assert.Equal(t, cfgIDJAGIssuer+"#"+cfgSubject, claims["sub"])
		clientID, _ := claims["client_id"].(string)
		assert.True(t, strings.HasPrefix(clientID, storage.SyntheticClientIDPrefix+"jwt-bearer-"), clientID)

		replay := redeem(t, wag)
		assert.Equal(t, http.StatusBadRequest, replay.status, replay.body)
		assert.Equal(t, "invalid_grant", replay.body["error"])
		assert.Equal(t, "invalid_assertion: The JWT bearer assertion has already been used.", replay.body["error_description"])
	})

	t.Run("a claim binding decides a WAG addressed to the issuer", func(t *testing.T) {
		t.Parallel()
		platformWAG := func(jti string, roles ...string) string {
			return signAssertionClaims(t, idpKey, oauthproto.JWTTypeWAG, jwt.Claims{
				Issuer: wagPlatformIssuer, Subject: "agent-never-seen", Audience: jwt.Audience{issuer}, ID: jti,
			}, map[string]any{"roles": roles, "tenant": "acme"})
		}

		granted := redeem(t, platformWAG("platform-jti-granted", "databases-team"))
		require.Equal(t, http.StatusOK, granted.status, granted.body)
		claims := accessTokenClaims(t, embedded, granted.str(t, "access_token"))
		assert.Equal(t, wagPlatformIssuer+"#agent-never-seen", claims["sub"])
		assert.NotContains(t, claims, "roles")

		denied := redeem(t, platformWAG("platform-jti-denied", "other"))
		assert.Equal(t, http.StatusBadRequest, denied.status, denied.body)
		assert.Equal(t, "invalid_target", denied.body["error"])
		assert.Equal(t, "resource_denied", denied.body["error_description"])
	})

	t.Run("a WAG for another tenant is refused and not consumed", func(t *testing.T) {
		t.Parallel()
		platformWAG := func(tenant string) string {
			return signAssertionClaims(t, idpKey, oauthproto.JWTTypeWAG, jwt.Claims{
				Issuer: wagPlatformIssuer, Subject: "agent-never-seen", Audience: jwt.Audience{issuer}, ID: "tenant-jti",
			}, map[string]any{"roles": []string{"databases-team"}, "tenant": tenant})
		}

		foreign := redeem(t, platformWAG("evil"))
		assert.Equal(t, http.StatusBadRequest, foreign.status, foreign.body)
		assert.Equal(t, "invalid_grant", foreign.body["error"])
		assert.Equal(t, "invalid_assertion: The WAG assertion issuer is not enabled for this grant.",
			foreign.body["error_description"])

		// The refusal did not consume the jti: the same jti from the right
		// tenant still redeems.
		own := redeem(t, platformWAG("acme"))
		assert.Equal(t, http.StatusOK, own.status, own.body)
	})

	t.Run("a plain assertion from a WAG-only issuer is refused", func(t *testing.T) {
		t.Parallel()
		plain := signAssertionOfType(t, idpKey, "JWT", issuer, "", "plain-jti")

		result := redeem(t, plain)

		assert.Equal(t, http.StatusBadRequest, result.status, result.body)
		assert.Equal(t, "invalid_grant", result.body["error"])
		assert.Equal(t, "invalid_assertion: The JWT bearer assertion issuer is not enabled for this grant.",
			result.body["error_description"])
	})

	t.Run("discovery advertises the WAG profile beside the JWT bearer grant", func(t *testing.T) {
		t.Parallel()
		metadata := fetchDiscovery(t, srv.URL)

		assert.Equal(t, []string{oauthproto.GrantProfileWAG}, metadata.AuthorizationGrantProfilesSupported)
		assert.Contains(t, metadata.GrantTypesSupported, oauthproto.GrantTypeJWTBearer)
	})
}
