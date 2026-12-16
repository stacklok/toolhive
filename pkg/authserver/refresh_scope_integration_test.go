// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	servercrypto "github.com/stacklok/toolhive/pkg/authserver/server/crypto"
)

// loginWithRefreshToken runs the authorization code flow for the openid,
// profile and offline_access scopes and returns the token response body.
func loginWithRefreshToken(t *testing.T, ts *testServer) map[string]any {
	t.Helper()

	verifier := servercrypto.GeneratePKCEVerifier()
	authCode, _ := completeAuthorizationFlow(t, ts.Server.URL, authorizationParams{
		ClientID:     testClientID,
		RedirectURI:  testRedirectURI,
		State:        "refresh-scope-state",
		Challenge:    servercrypto.ComputePKCEChallenge(verifier),
		Scope:        "openid profile offline_access",
		ResponseType: "code",
	})
	tokens := exchangeCodeForTokens(t, ts.Server.URL, authCode, verifier, "")
	require.NotEmpty(t, tokens["refresh_token"])
	return tokens
}

// refreshResult is one refresh_token grant response.
type refreshResult struct {
	status    int
	body      map[string]any
	challenge string
}

// refreshWithScope redeems a refresh token, sending scope only when it is
// not empty.
func refreshWithScope(t *testing.T, ts *testServer, refreshToken, scope string) refreshResult {
	t.Helper()

	params := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {testClientID},
	}
	if scope != "" {
		params.Set("scope", scope)
	}
	resp := makeTokenRequest(t, ts.Server.URL, params)
	defer resp.Body.Close()
	return refreshResult{
		status:    resp.StatusCode,
		body:      parseTokenResponse(t, resp),
		challenge: resp.Header.Get("WWW-Authenticate"),
	}
}

// signedScopes fetches the server's JWKS, verifies the access token signature
// against the published key set, and returns its scp claim.
func signedScopes(t *testing.T, ts *testServer, accessToken string) []string {
	t.Helper()

	jwksResp, err := http.Get(ts.Server.URL + "/.well-known/jwks.json")
	require.NoError(t, err)
	defer jwksResp.Body.Close()
	require.Equal(t, http.StatusOK, jwksResp.StatusCode)

	var jwks jose.JSONWebKeySet
	require.NoError(t, json.NewDecoder(jwksResp.Body).Decode(&jwks))
	require.NotEmpty(t, jwks.Keys, "JWKS endpoint must publish at least one signing key")

	parsed, err := jwt.ParseSigned(accessToken, []jose.SignatureAlgorithm{jose.RS256})
	require.NoError(t, err)
	require.NotEmpty(t, parsed.Headers)
	keys := jwks.Key(parsed.Headers[0].KeyID)
	require.NotEmpty(t, keys, "JWKS must contain key matching token kid %q", parsed.Headers[0].KeyID)

	var claims struct {
		Scp []string `json:"scp"`
	}
	require.NoError(t, parsed.Claims(keys[0].Key, &claims), "JWT signature should verify against JWKS")
	return claims.Scp
}

// wireScopes splits the space-delimited scope member of a token response.
func wireScopes(t *testing.T, body map[string]any) []string {
	t.Helper()

	scope, ok := body["scope"].(string)
	require.True(t, ok, "token response must carry a scope member: %v", body)
	return strings.Fields(scope)
}

// TestIntegration_RefreshToken_ScopeNarrowing pins the RFC 6749 section 6
// scope semantics on the refresh_token grant, on both storage backends. The
// previous provider ignored scope on a refresh. A requested subset narrows both
// the wire scope member and the signed scp claim, and the rotated successor
// keeps the originally granted scope. A scope the grant never held is refused
// with invalid_scope, and the refusal neither issues tokens nor consumes the
// refresh token.
func TestIntegration_RefreshToken_ScopeNarrowing(t *testing.T) {
	t.Parallel()

	for _, backend := range refreshReuseBackends() {
		t.Run(backend.name, func(t *testing.T) {
			t.Parallel()

			t.Run("subset narrows wire scope and scp, successor keeps full scope", func(t *testing.T) {
				t.Parallel()

				m := startMockOIDC(t)
				ts := setupTestServerWithMockOIDC(t, m, backend.opts...).testServer

				login := loginWithRefreshToken(t, ts)
				grantedWire := wireScopes(t, login)
				loginAccess, ok := login["access_token"].(string)
				require.True(t, ok)
				grantedSigned := signedScopes(t, ts, loginAccess)
				require.Contains(t, grantedWire, "openid")
				require.Greater(t, len(grantedWire), 1, "the login must grant more than openid")

				loginRefresh, ok := login["refresh_token"].(string)
				require.True(t, ok)
				narrowed := refreshWithScope(t, ts, loginRefresh, "openid")
				require.Equal(t, http.StatusOK, narrowed.status, narrowed.body)
				assert.Equal(t, []string{"openid"}, wireScopes(t, narrowed.body))
				narrowedAccess, ok := narrowed.body["access_token"].(string)
				require.True(t, ok)
				assert.Equal(t, []string{"openid"}, signedScopes(t, ts, narrowedAccess))

				successor, ok := narrowed.body["refresh_token"].(string)
				require.True(t, ok, "the narrowed refresh must rotate to a successor")

				full := refreshWithScope(t, ts, successor, "")
				require.Equal(t, http.StatusOK, full.status, full.body)
				assert.ElementsMatch(t, grantedWire, wireScopes(t, full.body))
				fullAccess, ok := full.body["access_token"].(string)
				require.True(t, ok)
				assert.ElementsMatch(t, grantedSigned, signedScopes(t, ts, fullAccess))
			})

			t.Run("ungranted scope is refused and keeps the refresh token", func(t *testing.T) {
				t.Parallel()

				m := startMockOIDC(t)
				ts := setupTestServerWithMockOIDC(t, m, backend.opts...).testServer

				login := loginWithRefreshToken(t, ts)
				grantedWire := wireScopes(t, login)
				require.NotContains(t, grantedWire, "email", "email must not be part of the grant")
				refreshToken, ok := login["refresh_token"].(string)
				require.True(t, ok)

				refused := refreshWithScope(t, ts, refreshToken, "email")
				assert.Equal(t, http.StatusBadRequest, refused.status, refused.body)
				assert.Equal(t, "invalid_scope", refused.body["error"])
				assert.Empty(t, refused.challenge, "a 400 must not carry a WWW-Authenticate challenge")
				assert.NotContains(t, refused.body, "access_token")
				assert.NotContains(t, refused.body, "refresh_token")

				retry := refreshWithScope(t, ts, refreshToken, "")
				require.Equal(t, http.StatusOK, retry.status, "the refusal must not consume the refresh token: %v", retry.body)
				assert.ElementsMatch(t, grantedWire, wireScopes(t, retry.body))
			})
		})
	}
}
