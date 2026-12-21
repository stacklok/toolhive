// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oauth2-proxy/mockoidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth/upstreamtoken"
)

const deadRefreshToken = "dead-rt"

// connectIdP is a mock provider whose token endpoint rejects deadRefreshToken
// with invalid_grant, counts refresh grants and, once omitRefreshToken is set,
// leaves the refresh token out of authorization-code responses.
type connectIdP struct {
	*mockoidc.MockOIDC
	refreshGrants    atomic.Int32
	omitRefreshToken atomic.Bool
}

func startConnectIdP(t *testing.T) *connectIdP {
	t.Helper()
	idp := &connectIdP{}
	m, err := mockoidc.NewServer(nil)
	require.NoError(t, err)
	idp.MockOIDC = m
	require.NoError(t, m.AddMiddleware(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			if req.URL.Path == mockoidc.TokenEndpoint {
				require.NoError(t, req.ParseForm())
				if req.Form.Get("grant_type") == "authorization_code" && idp.omitRefreshToken.Load() {
					rec := httptest.NewRecorder()
					next.ServeHTTP(rec, req)
					var body map[string]any
					require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
					delete(body, "refresh_token")
					rw.Header().Set("Content-Type", "application/json")
					rw.WriteHeader(rec.Code)
					require.NoError(t, json.NewEncoder(rw).Encode(body))
					return
				}
				if req.Form.Get("grant_type") == "refresh_token" {
					idp.refreshGrants.Add(1)
					if req.Form.Get("refresh_token") == deadRefreshToken {
						rw.Header().Set("Content-Type", "application/json")
						rw.WriteHeader(http.StatusBadRequest)
						_, _ = rw.Write([]byte(`{"error":"invalid_grant"}`))
						return
					}
				}
			}
			next.ServeHTTP(rw, req)
		})
	}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, m.Start(ln, nil))
	t.Cleanup(func() { require.NoError(t, m.Shutdown()) })
	return idp
}

// followConnect walks a connect for provider-2 through both upstream legs and
// returns the ending response body.
func followConnect(t *testing.T, serverURL string) string {
	t.Helper()
	parsed, err := url.Parse(serverURL)
	require.NoError(t, err)
	client := noRedirectClient()

	resp, err := client.Get(serverURL + "/oauth/connect?provider=provider-2")
	require.NoError(t, err)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	identityURL, err := resp.Location()
	require.NoError(t, err)
	cookies := resp.Cookies()
	_ = resp.Body.Close()

	for leg := 0; leg < 2; leg++ {
		resp, err = client.Get(identityURL.String())
		require.NoError(t, err)
		require.Equal(t, http.StatusFound, resp.StatusCode)
		callback, err := resp.Location()
		require.NoError(t, err)
		_ = resp.Body.Close()
		callback.Scheme, callback.Host = parsed.Scheme, parsed.Host

		resp = getWithCookies(t, client, callback.String(), cookies)
		if leg == 0 {
			require.Equal(t, http.StatusSeeOther, resp.StatusCode, "the identity leg continues to the provider")
			identityURL, err = resp.Location()
			require.NoError(t, err)
			cookies = resp.Cookies()
			_ = resp.Body.Close()
			continue
		}
		require.Equal(t, http.StatusOK, resp.StatusCode)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		_ = resp.Body.Close()
		return string(body)
	}
	return ""
}

// startConnectChain starts the two-provider server with user-keyed storage and
// signs a user in through both providers.
func startConnectChain(t *testing.T) (*mockoidc.MockOIDC, *connectIdP, *testServer, *server, string) {
	t.Helper()
	m1, err := mockoidc.Run()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m1.Shutdown()) })
	m2 := startConnectIdP(t)
	queueChainUsers(m1, m2.MockOIDC, 1)
	ts := setupTestServerWithTwoUpstreams(t, m1, m2.MockOIDC, withUserKeyedUpstreamStorage(), withConnectEntryPoint())
	srv := serverOf(t, ts)
	sub := stringClaim(t, fullChainLogin(t, ts, testClientID), "sub")
	return m1, m2, ts, srv, sub
}

// queueConnectUsers queues the two accounts a connect signs in with: the same
// ones the chain login used.
func queueConnectUsers(m1 *mockoidc.MockOIDC, m2 *connectIdP) {
	m1.QueueUser(&mockoidc.MockUser{Subject: "user-from-provider-1", Email: "user1@provider1.example.com"})
	m2.QueueUser(&mockoidc.MockUser{Subject: "user-from-provider-2", Email: "user2@provider2.example.com"})
}

// TestConnectTokens_AfterRememberedRejection connects a provider whose stored
// refresh token the refresher already remembers as rejected. The provider
// returns a refresh token for the connect, so the connect's tokens replace the
// row, and the next read returns the connect's token without a refresh.
func TestConnectTokens_AfterRememberedRejection(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	m1, m2, ts, srv, sub := startConnectChain(t)
	svc := upstreamtoken.NewInProcessService(srv.storage, srv.upstreamRefresher)

	// The signed-in row dies: expired access token, refresh token rejected.
	userCtx := canonicalUserCtx(sub)
	signedIn, err := srv.storage.GetUpstreamTokens(userCtx, "ignored", "provider-2")
	require.NoError(t, err)
	dead := *signedIn
	dead.RefreshToken = deadRefreshToken
	dead.ExpiresAt = time.Now().Add(-time.Minute)
	require.NoError(t, srv.storage.StoreUpstreamTokens(userCtx, "ignored", "provider-2", &dead))

	_, err = svc.GetValidTokensForUser(ctx, sub, "provider-2")
	require.ErrorIs(t, err, upstreamtoken.ErrNeedsAuthorization)
	rejectedAt := m2.refreshGrants.Load()
	require.Equal(t, int32(1), rejectedAt)
	_, err = svc.GetValidTokensForUser(ctx, sub, "provider-2")
	require.ErrorIs(t, err, upstreamtoken.ErrNeedsAuthorization)
	require.True(t, isRememberedRejection(err), "the second read is answered from the memory")
	require.Equal(t, rejectedAt, m2.refreshGrants.Load(), "the rejection is remembered")

	// The user connects the provider again, as the same upstream account.
	queueConnectUsers(m1, m2)
	body := followConnect(t, ts.Server.URL)
	assert.Contains(t, body, "Connected.")
	assert.NotContains(t, body, sub)

	stored, err := srv.storage.GetUpstreamTokens(userCtx, "ignored", "provider-2")
	require.NoError(t, err)
	assert.NotEqual(t, deadRefreshToken, stored.RefreshToken, "the provider's new refresh token replaces the dead one")
	assert.NotEmpty(t, stored.RefreshToken)
	assert.NotEqual(t, signedIn.AccessToken, stored.AccessToken)

	cred, err := svc.GetValidTokensForUser(ctx, sub, "provider-2")
	require.NoError(t, err)
	assert.Equal(t, stored.AccessToken, cred.AccessToken)
	assert.Equal(t, rejectedAt, m2.refreshGrants.Load(), "reading the connected row calls no refresh")
}

// TestConnectTokens_ProviderReturnsNoRefreshToken connects a provider that sends
// no refresh token on the re-consent, as the same upstream account. The old
// grant is still live, so the row keeps the old refresh token with the connect's
// new access token.
func TestConnectTokens_ProviderReturnsNoRefreshToken(t *testing.T) {
	t.Parallel()
	m1, m2, ts, srv, sub := startConnectChain(t)
	userCtx := canonicalUserCtx(sub)
	signedIn, err := srv.storage.GetUpstreamTokens(userCtx, "ignored", "provider-2")
	require.NoError(t, err)
	require.NotEmpty(t, signedIn.RefreshToken)

	m2.omitRefreshToken.Store(true)
	queueConnectUsers(m1, m2)
	body := followConnect(t, ts.Server.URL)
	assert.Contains(t, body, "Connected.")

	stored, err := srv.storage.GetUpstreamTokens(userCtx, "ignored", "provider-2")
	require.NoError(t, err)
	assert.Equal(t, signedIn.RefreshToken, stored.RefreshToken, "the old refresh token is kept")
	assert.NotEqual(t, signedIn.AccessToken, stored.AccessToken, "the connect's access token is stored")
	assert.Zero(t, m2.refreshGrants.Load())
}

// TestConnectTokens_NoRefreshTokenForAnotherAccount connects a different
// upstream account at a provider that returns no refresh token. The row is
// replaced by the connect's tokens and ends without the first account's refresh
// token, which belongs to an account the user no longer connects.
func TestConnectTokens_NoRefreshTokenForAnotherAccount(t *testing.T) {
	t.Parallel()
	m1, m2, ts, srv, sub := startConnectChain(t)
	userCtx := canonicalUserCtx(sub)
	signedIn, err := srv.storage.GetUpstreamTokens(userCtx, "ignored", "provider-2")
	require.NoError(t, err)
	require.NotEmpty(t, signedIn.RefreshToken)

	m2.omitRefreshToken.Store(true)
	m1.QueueUser(&mockoidc.MockUser{Subject: "user-from-provider-1", Email: "user1@provider1.example.com"})
	m2.QueueUser(&mockoidc.MockUser{Subject: "another-provider-2-account", Email: "other@provider2.example.com"})
	body := followConnect(t, ts.Server.URL)
	assert.Contains(t, body, "Connected.")

	stored, err := srv.storage.GetUpstreamTokens(userCtx, "ignored", "provider-2")
	require.NoError(t, err)
	assert.Empty(t, stored.RefreshToken, "the first account's refresh token is not carried to another account")
	assert.Equal(t, "another-provider-2-account", stored.UpstreamSubject)
	assert.NotEqual(t, signedIn.AccessToken, stored.AccessToken)
}
