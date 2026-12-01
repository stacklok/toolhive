// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver/storage"
)

const connectIdentityKey = "provider-1:user-from-provider1"

// seedConnectPending stores an identity-leg connect record under state and
// returns the cookie its callback must carry.
func seedConnectPending(t *testing.T, state *testStorageState) *http.Cookie {
	t.Helper()
	const id = "connect-state"
	pending := &storage.PendingAuthorization{
		InternalState:        id,
		UpstreamPKCEVerifier: "verifier-123456789012345678901234567890",
		UpstreamNonce:        "nonce",
		UpstreamProviderName: "provider-1",
		SessionID:            "connect-session",
		Connect:              &storage.ConnectTarget{Provider: "provider-2"},
		CreatedAt:            time.Now(),
	}
	return bindConnectPending(t, state, id, pending)
}

func seedLinkedUser(state *testStorageState) {
	state.users["linked-user"] = &storage.User{ID: "linked-user"}
	state.providerIdentities[connectIdentityKey] = &storage.ProviderIdentity{
		UserID: "linked-user", ProviderID: "provider-1", ProviderSubject: "user-from-provider1",
	}
}

func TestConnectCallback_IdentityLeg(t *testing.T) {
	t.Parallel()

	t.Run("an existing user is sent on to the provider", func(t *testing.T) {
		t.Parallel()
		h, state, idp1 := newConnectTestHandler(t, true)
		seedLinkedUser(state)
		idp2 := h.upstreams[1].Provider.(*mockIDPProvider)
		cookie := seedConnectPending(t, state)
		usersBefore := len(state.users)
		createdAt := state.pendingAuths["connect-state"].CreatedAt

		rec := httptest.NewRecorder()
		h.CallbackHandler(rec, newCallbackRequest("code=idp-code&state=connect-state", cookie))

		require.Equal(t, http.StatusSeeOther, rec.Code)
		assert.Len(t, state.users, usersBefore, "no user is created")
		loc, err := url.Parse(rec.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "idp2.example.com", loc.Host)
		assert.Equal(t, "idp-code", idp1.capturedCode)
		assert.NotContains(t, state.pendingAuths, "connect-state", "the identity leg's record is consumed")
		assert.Empty(t, state.upstreamTokens, "the identity leg stores no tokens")
		assert.NotNil(t, bindingCookieFrom(t, rec, idp2.capturedState))
		assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		assert.Equal(t, "no-referrer", rec.Header().Get("Referrer-Policy"))

		require.Len(t, state.pendingAuths, 1)
		next := state.pendingAuths[idp2.capturedState]
		require.NotNil(t, next)
		assert.True(t, next.SingleLeg)
		assert.Equal(t, "linked-user", next.ResolvedUserID)
		assert.Equal(t, "provider-2", next.UpstreamProviderName)
		require.NotNil(t, next.Connect)
		assert.Equal(t, "provider-2", next.Connect.Provider)
		assert.Equal(t, "connect-session", next.SessionID)
		assert.True(t, next.CreatedAt.Equal(createdAt), "the original deadline is carried")
		assert.Empty(t, next.ClientID)
		assert.Empty(t, next.RedirectURI)
		assert.Empty(t, next.ConsentStage)
		assert.False(t, state.providerIdentities[connectIdentityKey].LastUsedAt.IsZero())
	})

	for _, tc := range []struct {
		name        string
		setup       func(idp *mockIDPProvider, state *testStorageState)
		mutate      func(*storage.PendingAuthorization)
		storageOpts []baseTestSetupOption
		noExchange  bool
	}{
		{name: "unknown subject"},
		{name: "synthetic subject", setup: func(idp *mockIDPProvider, s *testStorageState) {
			seedLinkedUser(s)
			idp.exchangeResult.Synthetic = true
		}},
		{name: "exchange failure", setup: func(idp *mockIDPProvider, s *testStorageState) {
			seedLinkedUser(s)
			idp.exchangeErr = assert.AnError
		}},
		{
			name:       "a record for a provider other than the identity provider",
			mutate:     func(p *storage.PendingAuthorization) { p.UpstreamProviderName = "provider-2" },
			noExchange: true,
		},
		{
			name:       "a connect to the identity provider",
			mutate:     func(p *storage.PendingAuthorization) { p.Connect.Provider = "provider-1" },
			noExchange: true,
		},
		{
			name:       "a connect to an unknown provider",
			mutate:     func(p *storage.PendingAuthorization) { p.Connect.Provider = "nope" },
			noExchange: true,
		},
	} {
		t.Run(tc.name+" ends not connected", func(t *testing.T) {
			t.Parallel()
			h, state, idp1 := newConnectTestHandlerWithStorage(t, true, tc.storageOpts)
			if tc.setup != nil {
				tc.setup(idp1, state)
			}
			cookie := seedConnectPending(t, state)
			if tc.mutate != nil {
				tc.mutate(state.pendingAuths["connect-state"])
			}
			usersBefore := len(state.users)
			identitiesBefore := len(state.providerIdentities)

			rec := httptest.NewRecorder()
			h.CallbackHandler(rec, newCallbackRequest("code=idp-code&state=connect-state", cookie))

			assert.Equal(t, http.StatusOK, rec.Code)
			assert.Contains(t, rec.Body.String(), notConnectedMessage)
			assert.NotContains(t, rec.Body.String(), assert.AnError.Error())
			assert.Empty(t, state.pendingAuths)
			assert.Empty(t, state.upstreamTokens)
			assert.Len(t, state.users, usersBefore)
			assert.Len(t, state.providerIdentities, identitiesBefore)
			assert.Empty(t, rec.Result().Cookies())
			if tc.noExchange {
				assert.Empty(t, idp1.capturedCode, "no code is exchanged")
				assert.Empty(t, h.upstreams[1].Provider.(*mockIDPProvider).capturedCode, "no code is exchanged")
			}
		})
	}

	// A failure on the server's side answers 500 on the fixed page, and the 303
	// with result=not_connected when a return URL is configured.
	for _, tc := range []struct {
		name        string
		storageOpts []baseTestSetupOption
		breakAuth   bool
	}{
		{
			name: "a storage failure looking up the user",
			storageOpts: []baseTestSetupOption{
				func(c *baseTestSetupConfig) { c.getProviderIdentityErr = assert.AnError },
			},
		},
		{name: "a provider leg that cannot be stored", storageOpts: []baseTestSetupOption{withStorePendingError(assert.AnError)}},
		{name: "a provider leg whose authorization URL cannot be built", breakAuth: true},
	} {
		for _, returnURL := range []string{"", "https://app.example.com/done"} {
			t.Run(tc.name+" is a server failure with return URL "+returnURL, func(t *testing.T) {
				t.Parallel()
				h, state, _ := newConnectTestHandlerWithStorage(
					t, true, tc.storageOpts, WithConnectReturnURL(returnURL))
				seedLinkedUser(state)
				cookie := seedConnectPending(t, state)
				if tc.breakAuth {
					h.upstreams[1].Provider.(*mockIDPProvider).authURLErr = assert.AnError
				}

				rec := httptest.NewRecorder()
				h.CallbackHandler(rec, newCallbackRequest("code=idp-code&state=connect-state", cookie))

				if returnURL == "" {
					assert.Equal(t, http.StatusInternalServerError, rec.Code)
					assert.Contains(t, rec.Body.String(), "internal server error")
				} else {
					require.Equal(t, http.StatusSeeOther, rec.Code)
					assert.Equal(t, returnURL+"?result=not_connected", rec.Header().Get("Location"))
				}
				assert.NotContains(t, rec.Body.String(), assert.AnError.Error())
				assert.Empty(t, state.pendingAuths)
				assert.Empty(t, state.upstreamTokens)
				assert.Empty(t, rec.Result().Cookies())
			})
		}
	}

	t.Run("a request without the binding cookie is refused and keeps the record", func(t *testing.T) {
		t.Parallel()
		h, state, idp1 := newConnectTestHandler(t, true)
		seedLinkedUser(state)
		seedConnectPending(t, state)

		rec := httptest.NewRecorder()
		h.CallbackHandler(rec, newCallbackRequest("code=idp-code&state=connect-state"))

		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, state.pendingAuths, "connect-state")
		assert.Empty(t, idp1.capturedCode, "no code is exchanged")
	})
}

func TestConnectCallback_ProviderLegStubTakesPriorityOverSingleLeg(t *testing.T) {
	t.Parallel()
	h, state, _ := newConnectTestHandler(t, true)
	idp2 := h.upstreams[1].Provider.(*mockIDPProvider)
	pending := &storage.PendingAuthorization{
		InternalState:        "leg-state",
		UpstreamPKCEVerifier: "verifier-123456789012345678901234567890",
		UpstreamNonce:        "nonce",
		UpstreamProviderName: "provider-2",
		SessionID:            "connect-session",
		SingleLeg:            true,
		ResolvedUserID:       "linked-user",
		Connect:              &storage.ConnectTarget{Provider: "provider-2"},
		CreatedAt:            time.Now(),
	}
	cookie := bindPending(t, state, "leg-state", pending)
	pending.ConsentStage = ""

	rec := httptest.NewRecorder()
	h.CallbackHandler(rec, newCallbackRequest("code=provider-code&state=leg-state", cookie))

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), notConnectedMessage)
	assert.Empty(t, state.pendingAuths)
	assert.Empty(t, state.upstreamTokens)
	assert.Empty(t, idp2.capturedCode, "the provider never exchanges a code")
}

// newHandlerWithoutEntryPoint returns a handler with user-keyed storage but
// without WithConnectEntryPoint, over the same storage as the connect tests.
func newHandlerWithoutEntryPoint(t *testing.T) (*Handler, *testStorageState, *mockIDPProvider) {
	t.Helper()
	provider, oauth2Config, stor, state := baseTestSetup(t, withUserKeyedUpstreamMocks())
	_, idp2, upstreams := multiUpstreamProviders()
	h, err := NewHandler(provider, oauth2Config, stor, upstreams)
	require.NoError(t, err)
	h.userKeyedUpstreamStorage = true
	seedLinkedUser(state)
	return h, state, idp2
}

// A connect record whose handler has the entry point turned off is refused like
// one for an unconnectable provider.
func TestConnectCallback_IdentityLegRefusedWithoutEntryPoint(t *testing.T) {
	t.Parallel()
	h, state, _ := newHandlerWithoutEntryPoint(t)
	idp1 := h.upstreams[0].Provider.(*mockIDPProvider)
	cookie := seedConnectPending(t, state)

	rec := httptest.NewRecorder()
	h.CallbackHandler(rec, newCallbackRequest("code=idp-code&state=connect-state", cookie))

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), notConnectedMessage)
	assert.Empty(t, idp1.capturedCode, "no code is exchanged")
	assert.Empty(t, h.upstreams[1].Provider.(*mockIDPProvider).capturedCode)
	assert.Empty(t, state.pendingAuths)
	assert.Empty(t, state.upstreamTokens)
}

func TestConnectCallback_UpstreamError(t *testing.T) {
	t.Parallel()

	t.Run("ends not connected, consumes the record and keeps stored tokens", func(t *testing.T) {
		t.Parallel()
		h, state, _ := newConnectTestHandler(t, true)
		cookie := seedConnectPending(t, state)
		state.upstreamTokens["kept"] = &storage.UpstreamTokens{ProviderID: "provider-2", AccessToken: "old"}

		rec := httptest.NewRecorder()
		h.CallbackHandler(rec, newCallbackRequest(
			"error=access_denied&error_description=secret-detail&state=connect-state", cookie))

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), notConnectedMessage)
		assert.NotContains(t, rec.Body.String(), "secret-detail")
		assert.Empty(t, state.pendingAuths)
		assert.Contains(t, state.upstreamTokens, "kept")
	})

	t.Run("without the binding cookie it is refused and keeps the record", func(t *testing.T) {
		t.Parallel()
		h, state, _ := newConnectTestHandler(t, true)
		seedConnectPending(t, state)

		rec := httptest.NewRecorder()
		h.CallbackHandler(rec, newCallbackRequest("error=access_denied&state=connect-state"))

		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, state.pendingAuths, "connect-state")
	})
}

// A SingleLeg record with an approved consent stage and a client, and no
// Connect, is how an embedder's own console connect works. It must keep going
// through the client-facing path.
func TestConnectCallback_SingleLegWithoutConnectKeepsClientPath(t *testing.T) {
	t.Parallel()
	h, state, _ := newConnectTestHandler(t, true)
	state.users["linked-user"] = &storage.User{ID: "linked-user"}
	pending := &storage.PendingAuthorization{
		ClientID:             testAuthClientID,
		RedirectURI:          testAuthRedirectURI,
		State:                "client-state",
		PKCEChallenge:        "challenge",
		PKCEMethod:           "S256",
		Scopes:               []string{"openid"},
		InternalState:        "pin-state",
		UpstreamPKCEVerifier: "verifier-123456789012345678901234567890",
		UpstreamNonce:        "nonce",
		UpstreamProviderName: "provider-2",
		SessionID:            "pin-session",
		SingleLeg:            true,
		ResolvedUserID:       "linked-user",
		CreatedAt:            time.Now(),
	}
	cookie := bindPending(t, state, "pin-state", pending)
	require.Equal(t, storage.ConsentStageApproved, pending.ConsentStage)

	rec := httptest.NewRecorder()
	h.CallbackHandler(rec, newCallbackRequest("code=idp-code&state=pin-state", cookie))

	require.Equal(t, http.StatusSeeOther, rec.Code)
	assert.Contains(t, rec.Header().Get("Location"), testAuthRedirectURI)
	assert.Contains(t, rec.Header().Get("Location"), "code=")
	assert.NotContains(t, rec.Body.String(), notConnectedMessage)
	assert.Contains(t, state.upstreamTokens, "pin-session:provider-2")
}

// The WARN lines are the operator's signal for a connect that did not finish, so
// they name the cause without carrying the upstream error.
//
//nolint:paralleltest // Swaps the global slog default to capture log output.
func TestConnectCallback_IdentityLegWarnings(t *testing.T) {
	const secret = "secret-exchange-detail"
	tests := []struct {
		name       string
		noCookie   bool
		exchangeEr error
		want       string
	}{
		{name: "a callback without the binding cookie names the connect flow", noCookie: true, want: "flow=connect"},
		{
			name: "a failed code exchange is logged once without its cause", exchangeEr: errors.New(secret),
			want: "upstream_provider=provider-1",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() { slog.SetDefault(prev) })

			h, state, idp1 := newConnectTestHandler(t, true)
			seedLinkedUser(state)
			idp1.exchangeErr = tc.exchangeEr
			cookie := seedConnectPending(t, state)
			if tc.noCookie {
				cookie = nil
			}
			req := newCallbackRequest("code=idp-code&state=connect-state")
			if cookie != nil {
				req.AddCookie(cookie)
			}
			h.CallbackHandler(httptest.NewRecorder(), req)

			var warns []string
			for _, line := range strings.Split(logs.String(), "\n") {
				if strings.Contains(line, "level=WARN") {
					warns = append(warns, line)
				}
			}
			require.Len(t, warns, 1)
			assert.Contains(t, warns[0], tc.want)
			assert.NotContains(t, warns[0], secret)
		})
	}
}
