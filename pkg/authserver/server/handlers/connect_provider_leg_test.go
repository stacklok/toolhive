// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	serveridentity "github.com/stacklok/toolhive/pkg/authserver/identity"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
)

const (
	connectRowKey       = "connect-session:provider-2"
	connectProviderSub  = "user-from-provider2"
	connectProviderKey  = "provider-2:" + connectProviderSub
	connectLeakedUserID = "linked-user"
)

// newProviderLegHandler returns a connect handler over the storage mocks the
// connect's write goes through, with the linked user seeded.
func newProviderLegHandler(t *testing.T, storageOpts ...baseTestSetupOption) (*Handler, *testStorageState, *mockIDPProvider) {
	t.Helper()
	return newProviderLegHandlerWithOptions(t, storageOpts)
}

func newProviderLegHandlerWithOptions(
	t *testing.T, storageOpts []baseTestSetupOption, opts ...Option,
) (*Handler, *testStorageState, *mockIDPProvider) {
	t.Helper()
	h, state, _ := newConnectTestHandlerWithStorage(
		t, true, append([]baseTestSetupOption{withUserKeyedUpstreamMocks()}, storageOpts...), opts...)
	seedLinkedUser(state)
	return h, state, h.upstreams[1].Provider.(*mockIDPProvider)
}

// seedProviderLegPending stores the record the identity leg writes for the
// provider leg and returns the cookie its callback must carry.
func seedProviderLegPending(t *testing.T, state *testStorageState) *http.Cookie {
	t.Helper()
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
	return bindConnectPending(t, state, "leg-state", pending)
}

func seedConnectRow(state *testStorageState, upstreamSubject, refreshToken string) {
	state.upstreamTokens[connectRowKey] = &storage.UpstreamTokens{
		ProviderID:      "provider-2",
		AccessToken:     "old-access",
		RefreshToken:    refreshToken,
		ExpiresAt:       time.Now().Add(-time.Minute),
		UserID:          "linked-user",
		UpstreamSubject: upstreamSubject,
	}
}

func setProviderTokens(idp *mockIDPProvider, refreshToken string) {
	idp.exchangeResult = &upstream.Identity{
		Tokens: &upstream.Tokens{
			AccessToken:  "connect-access",
			RefreshToken: refreshToken,
			IDToken:      "connect-id",
			ExpiresAt:    time.Now().Add(time.Hour),
		},
		Subject: connectProviderSub,
	}
}

// captureLogs routes slog output, at DEBUG, to the returned buffer for the rest
// of the test. It swaps the global default, so the test must not be parallel.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &logs
}

// serveProviderLeg serves the provider leg's callback on provider-2's route.
func serveProviderLeg(h *Handler, cookie *http.Cookie, query string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.CallbackHandler(rec, newCallbackRequestAt(h.upstreams[1].callbackRoute(), query, cookie))
	return rec
}

func requireConnectEnding(t *testing.T, rec *httptest.ResponseRecorder, connected bool) {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code)
	want, notWant := connectedMessage, notConnectedMessage
	if !connected {
		want, notWant = notConnectedMessage, connectedMessage
	}
	body := rec.Body.String()
	assert.Contains(t, body, want)
	assert.NotContains(t, body, notWant)
	for _, leak := range []string{connectLeakedUserID, assert.AnError.Error(), "connect-access", "secret-detail", "old-access"} {
		assert.NotContains(t, body, leak)
	}
	assert.NotContains(t, rec.Header().Get("Location"), connectLeakedUserID)
}

func TestConnectCallback_ProviderLeg_Stores(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		seed         func(*testStorageState)
		synthetic    bool
		refreshToken string
		wantRefresh  string
	}{
		{
			name:         "a new row is stored",
			refreshToken: "connect-refresh", wantRefresh: "connect-refresh",
		},
		{
			name:         "a refresh token from the provider replaces the row's",
			seed:         func(s *testStorageState) { seedConnectRow(s, connectProviderSub, "old-refresh") },
			refreshToken: "connect-refresh", wantRefresh: "connect-refresh",
		},
		{name: "no refresh token and no row stores none"},
		{
			name:        "no refresh token keeps the same account's old one",
			seed:        func(s *testStorageState) { seedConnectRow(s, connectProviderSub, "old-refresh") },
			wantRefresh: "old-refresh",
		},
		{
			name: "no refresh token over the same account's row without one stores none",
			seed: func(s *testStorageState) { seedConnectRow(s, connectProviderSub, "") },
		},
		{
			name: "no refresh token replaces a different account's row and drops its refresh token",
			seed: func(s *testStorageState) { seedConnectRow(s, "someone-else", "old-refresh") },
		},
		{
			name:      "no refresh token never keeps the old one for a synthetic subject",
			seed:      func(s *testStorageState) { seedConnectRow(s, "someone-else", "old-refresh") },
			synthetic: true,
		},
		{
			name:      "no refresh token drops the old one even when a synthetic subject equals the row's",
			seed:      func(s *testStorageState) { seedConnectRow(s, connectProviderSub, "old-refresh") },
			synthetic: true,
		},
		{
			name:         "a refresh token from the provider replaces the row's for a synthetic subject",
			seed:         func(s *testStorageState) { seedConnectRow(s, "someone-else", "old-refresh") },
			synthetic:    true,
			refreshToken: "connect-refresh", wantRefresh: "connect-refresh",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, state, idp2 := newProviderLegHandler(t)
			setProviderTokens(idp2, tc.refreshToken)
			idp2.exchangeResult.Synthetic = tc.synthetic
			wantExpiry := idp2.exchangeResult.Tokens.ExpiresAt
			state.providerIdentities[connectProviderKey] = &storage.ProviderIdentity{
				UserID: "linked-user", ProviderID: "provider-2", ProviderSubject: connectProviderSub,
			}
			if tc.seed != nil {
				tc.seed(state)
			}
			cookie := seedProviderLegPending(t, state)

			rec := serveProviderLeg(h, cookie, "code=provider-code&state=leg-state")

			requireConnectEnding(t, rec, true)
			assert.Equal(t, "provider-code", idp2.capturedCode)
			assert.Equal(t, "verifier-123456789012345678901234567890", idp2.capturedCodeVerifier)
			assert.Equal(t, "nonce", idp2.capturedNonce)
			assert.Empty(t, state.pendingAuths)
			row := state.upstreamTokens[connectRowKey]
			require.NotNil(t, row)
			assert.Equal(t, "provider-2", row.ProviderID)
			assert.Equal(t, "connect-access", row.AccessToken)
			assert.Equal(t, "connect-id", row.IDToken)
			assert.Equal(t, tc.wantRefresh, row.RefreshToken)
			assert.Equal(t, "linked-user", row.UserID)
			assert.Equal(t, connectProviderSub, row.UpstreamSubject)
			assert.Empty(t, row.ClientID)
			assert.True(t, row.ExpiresAt.Equal(wantExpiry))
			assert.False(t, row.SessionExpiresAt.IsZero())
			assert.Len(t, state.upstreamTokens, 1)
			ctxs := append(append([]context.Context{}, state.storeUpstreamCtx...), state.casUpstreamCtx...)
			require.Len(t, ctxs, 1)
			user, ok := serveridentity.CanonicalUserFromContext(ctxs[0])
			assert.True(t, ok)
			assert.Equal(t, "linked-user", user)
			assert.Equal(t, !tc.synthetic, !state.providerIdentities[connectProviderKey].LastUsedAt.IsZero(),
				"the provider's identity is stamped as used unless the subject is synthetic")
		})
	}
}

// A concurrent write between the connect's read and its write: a refresh of the
// same account that rotated the token keeps the winner's refresh token, and a
// write of another upstream account is kept and ends the connect not connected.
func TestConnectCallback_ProviderLeg_LostWrite(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		winner        storage.UpstreamTokens
		wantConnected bool
		wantRefresh   string
		wantAccess    string
	}{
		{
			name:          "a refresh of the same account keeps its rotated refresh token",
			winner:        storage.UpstreamTokens{UpstreamSubject: connectProviderSub, RefreshToken: "rotated", AccessToken: "refreshed"},
			wantConnected: true,
			wantRefresh:   "rotated",
			wantAccess:    "connect-access",
		},
		{
			name:        "a concurrent write of another account is kept and the connect fails",
			winner:      storage.UpstreamTokens{UpstreamSubject: "someone-else", RefreshToken: "other-refresh", AccessToken: "other-access"},
			wantRefresh: "other-refresh",
			wantAccess:  "other-access",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, state, idp2 := newProviderLegHandler(t)
			setProviderTokens(idp2, "")
			seedConnectRow(state, connectProviderSub, "old-refresh")
			state.afterGetUpstreamCalls = map[int]func(){1: func() {
				winner := tc.winner
				winner.ProviderID, winner.UserID = "provider-2", "linked-user"
				state.upstreamTokens[connectRowKey] = &winner
			}}
			cookie := seedProviderLegPending(t, state)

			rec := serveProviderLeg(h, cookie, "code=provider-code&state=leg-state")

			requireConnectEnding(t, rec, tc.wantConnected)
			row := state.upstreamTokens[connectRowKey]
			require.NotNil(t, row)
			assert.Equal(t, tc.wantRefresh, row.RefreshToken)
			assert.Equal(t, tc.wantAccess, row.AccessToken)
		})
	}
}

// The per-state cookie is what stops a victim's browser from completing a
// connect an attacker started: the attacker finishes the identity leg, and the
// victim's browser, which never held the cookie, arrives at the provider leg.
func TestConnectCallback_ProviderLeg_RequiresBindingCookie(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		cookie func(*http.Cookie) *http.Cookie
	}{
		{"no cookie", func(*http.Cookie) *http.Cookie { return nil }},
		{"another browser's cookie value", func(c *http.Cookie) *http.Cookie {
			return &http.Cookie{Name: c.Name, Value: "not-the-binding-value"}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, state, idp2 := newProviderLegHandler(t)
			setProviderTokens(idp2, "connect-refresh")
			cookie := tc.cookie(seedProviderLegPending(t, state))

			req := newLegCallbackRequest(t, h, "provider-2", "code=provider-code&state=leg-state")
			if cookie != nil {
				req.AddCookie(cookie)
			}
			rec := httptest.NewRecorder()
			h.CallbackHandler(rec, req)

			assert.Equal(t, http.StatusBadRequest, rec.Code)
			assert.Contains(t, state.pendingAuths, "leg-state", "the owner's record is kept")
			assert.Empty(t, idp2.capturedCode, "no code is exchanged")
			assert.Empty(t, state.upstreamTokens, "no token row is written")
		})
	}
}

func TestConnectCallback_ProviderLeg_EndsNotConnected(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		storageOpts []baseTestSetupOption
		setup       func(*testStorageState, *mockIDPProvider)
		query       string
	}{
		{
			name:  "cancel on the provider leg",
			query: "error=access_denied&error_description=secret-detail&state=leg-state",
		},
		{
			name:  "an exchange failure",
			setup: func(_ *testStorageState, idp *mockIDPProvider) { idp.exchangeErr = assert.AnError },
			query: "code=provider-code&state=leg-state",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, state, idp2 := newProviderLegHandler(t, tc.storageOpts...)
			setProviderTokens(idp2, "connect-refresh")
			seedConnectRow(state, connectProviderSub, "old-refresh")
			before := *state.upstreamTokens[connectRowKey]
			if tc.setup != nil {
				tc.setup(state, idp2)
			}
			cookie := seedProviderLegPending(t, state)

			rec := serveProviderLeg(h, cookie, tc.query)

			requireConnectEnding(t, rec, false)
			assert.Empty(t, state.pendingAuths)
			assert.Equal(t, before, *state.upstreamTokens[connectRowKey], "the stored row is unchanged")
		})
	}
}

// A failed write to storage is a server-side failure: 500 on the fixed page, and
// the 303 with result=not_connected when a return URL is configured.
func TestConnectCallback_ProviderLeg_StorageFailure(t *testing.T) {
	t.Parallel()

	for _, returnURL := range []string{"", "https://app.example.com/done"} {
		t.Run("return URL "+returnURL, func(t *testing.T) {
			t.Parallel()
			h, state, idp2 := newProviderLegHandlerWithOptions(t,
				[]baseTestSetupOption{withStoreUpstreamTokensError(errors.New("secret-detail"))},
				WithConnectReturnURL(returnURL))
			setProviderTokens(idp2, "connect-refresh")
			seedConnectRow(state, connectProviderSub, "old-refresh")
			before := *state.upstreamTokens[connectRowKey]
			cookie := seedProviderLegPending(t, state)

			rec := serveProviderLeg(h, cookie, "code=provider-code&state=leg-state")

			if returnURL == "" {
				assert.Equal(t, http.StatusInternalServerError, rec.Code)
				assert.Contains(t, rec.Body.String(), "internal server error")
			} else {
				require.Equal(t, http.StatusSeeOther, rec.Code)
				assert.Equal(t, returnURL+"?result=not_connected", rec.Header().Get("Location"))
			}
			assert.NotContains(t, rec.Body.String(), "secret-detail")
			assert.Empty(t, state.pendingAuths)
			assert.Equal(t, before, *state.upstreamTokens[connectRowKey], "the stored row is unchanged")
		})
	}
}

// A connect that loses the compare-and-swap twice has not stored the provider's
// tokens: it ends not connected, as for a write of another account, and the
// second winner's row is untouched.
//
//nolint:paralleltest // Swaps the global slog default to capture log output.
func TestConnectCallback_ProviderLeg_SecondLostWrite(t *testing.T) {
	logs := captureLogs(t)
	h, state, idp2 := newProviderLegHandler(t)
	setProviderTokens(idp2, "")
	seedConnectRow(state, connectProviderSub, "old-refresh")
	rotateTo := func(refresh string) func() {
		return func() {
			state.upstreamTokens[connectRowKey] = &storage.UpstreamTokens{
				ProviderID: "provider-2", UserID: "linked-user", UpstreamSubject: connectProviderSub,
				RefreshToken: refresh, AccessToken: "refreshed-" + refresh,
			}
		}
	}
	// The first read is followed by one rotation, so the connect's swap loses;
	// the re-read is followed by another, so the merge loses too.
	state.afterGetUpstreamCalls = map[int]func(){1: rotateTo("rotated-1"), 2: rotateTo("rotated-2")}
	cookie := seedProviderLegPending(t, state)

	rec := serveProviderLeg(h, cookie, "code=provider-code&state=leg-state")

	requireConnectEnding(t, rec, false)
	row := state.upstreamTokens[connectRowKey]
	require.NotNil(t, row)
	assert.Equal(t, "rotated-2", row.RefreshToken)
	assert.Equal(t, "refreshed-rotated-2", row.AccessToken)
	assert.Equal(t, 2, state.casCalls)
	assert.Equal(t, 1, strings.Count(logs.String(), "connect lost a second concurrent write"))
	assert.NotContains(t, logs.String(), "level=ERROR")
}

// A synthetic subject cannot show that the winner is the same account, so a
// connect that loses the first swap, here to a refresh of the same row, ends
// not connected and leaves the winner's row. It logs the lost-write WARN only.
//
//nolint:paralleltest // Swaps the global slog default to capture log output.
func TestConnectCallback_ProviderLeg_SyntheticLostWrite(t *testing.T) {
	logs := captureLogs(t)
	h, state, idp2 := newProviderLegHandler(t)
	setProviderTokens(idp2, "")
	idp2.exchangeResult.Synthetic = true
	seedConnectRow(state, connectProviderSub, "old-refresh")
	state.afterGetUpstreamCalls = map[int]func(){1: func() {
		state.upstreamTokens[connectRowKey] = &storage.UpstreamTokens{
			ProviderID: "provider-2", UserID: "linked-user", UpstreamSubject: connectProviderSub,
			RefreshToken: "rotated", AccessToken: "refreshed",
		}
	}}
	cookie := seedProviderLegPending(t, state)

	rec := serveProviderLeg(h, cookie, "code=provider-code&state=leg-state")

	requireConnectEnding(t, rec, false)
	row := state.upstreamTokens[connectRowKey]
	require.NotNil(t, row)
	assert.Equal(t, "rotated", row.RefreshToken)
	assert.Equal(t, "refreshed", row.AccessToken)
	assert.Equal(t, 1, state.casCalls)
	assert.Equal(t, 1, strings.Count(logs.String(), "connect lost a concurrent write and kept the stored row"))
	assert.NotContains(t, logs.String(), "different account")
	assert.NotContains(t, logs.String(), "level=ERROR")
}

// When the first swap loses to a refresh of the same account and the merge
// wins, the connect keeps the winner's refresh token and logs the carry WARN
// once.
//
//nolint:paralleltest // Swaps the global slog default to capture log output.
func TestConnectCallback_ProviderLeg_MergeWarnsCarriedOnce(t *testing.T) {
	logs := captureLogs(t)
	h, state, idp2 := newProviderLegHandler(t)
	setProviderTokens(idp2, "")
	seedConnectRow(state, connectProviderSub, "old-refresh")
	state.afterGetUpstreamCalls = map[int]func(){1: func() {
		state.upstreamTokens[connectRowKey] = &storage.UpstreamTokens{
			ProviderID: "provider-2", UserID: "linked-user", UpstreamSubject: connectProviderSub,
			RefreshToken: "rotated", AccessToken: "refreshed",
		}
	}}
	cookie := seedProviderLegPending(t, state)

	rec := serveProviderLeg(h, cookie, "code=provider-code&state=leg-state")

	requireConnectEnding(t, rec, true)
	row := state.upstreamTokens[connectRowKey]
	require.NotNil(t, row)
	assert.Equal(t, "rotated", row.RefreshToken)
	assert.Equal(t, "connect-access", row.AccessToken)
	assert.Equal(t, 2, state.casCalls)
	assert.Equal(t, 1, strings.Count(logs.String(), "connect: provider returned no refresh token; kept the stored one"))
}

// The carried refresh token is the operator's cue to set prompt=consent when it
// is dead, so a carry logs one WARN naming the provider only, and a connect that
// stores a new refresh token or none logs none.
//
//nolint:paralleltest // Swaps the global slog default to capture log output.
func TestConnectCallback_ProviderLeg_CarryWarnsOnce(t *testing.T) {
	tests := []struct {
		name         string
		seed         func(*testStorageState)
		refreshToken string
		synthetic    bool
		wantWarn     bool
	}{
		{
			name:     "the same account's refresh token is kept",
			seed:     func(s *testStorageState) { seedConnectRow(s, connectProviderSub, "old-refresh") },
			wantWarn: true,
		},
		{
			name:         "a new refresh token replaces the row's",
			seed:         func(s *testStorageState) { seedConnectRow(s, connectProviderSub, "old-refresh") },
			refreshToken: "connect-refresh",
		},
		{name: "no row stores none"},
		{
			name:      "a synthetic subject keeps none",
			seed:      func(s *testStorageState) { seedConnectRow(s, connectProviderSub, "old-refresh") },
			synthetic: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogs(t)

			h, state, idp2 := newProviderLegHandler(t)
			setProviderTokens(idp2, tc.refreshToken)
			idp2.exchangeResult.Synthetic = tc.synthetic
			state.providerIdentities[connectProviderKey] = &storage.ProviderIdentity{
				UserID: "linked-user", ProviderID: "provider-2", ProviderSubject: connectProviderSub,
			}
			if tc.seed != nil {
				tc.seed(state)
			}
			cookie := seedProviderLegPending(t, state)

			rec := serveProviderLeg(h, cookie, "code=provider-code&state=leg-state")

			requireConnectEnding(t, rec, true)
			var warns []string
			for _, line := range strings.Split(logs.String(), "\n") {
				if strings.Contains(line, "level=WARN") {
					warns = append(warns, line)
				}
			}
			if !tc.wantWarn {
				assert.Empty(t, warns)
				return
			}
			require.Len(t, warns, 1)
			assert.Contains(t, warns[0], "upstream_provider=provider-2")
			assert.Contains(t, warns[0], "prompt=consent")
			for _, leak := range []string{"old-refresh", "connect-access", connectLeakedUserID, connectProviderSub} {
				assert.NotContains(t, warns[0], leak)
			}
		})
	}
}

// A failed code exchange is the operator's signal that the provider is
// misbehaving: one WARN names the provider and leaves the cause at DEBUG.
//
//nolint:paralleltest // Swaps the global slog default to capture log output.
func TestConnectCallback_ProviderLeg_ExchangeFailureWarnsOnce(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	h, state, idp2 := newProviderLegHandler(t)
	idp2.exchangeErr = errors.New("secret-exchange-detail")
	cookie := seedProviderLegPending(t, state)

	rec := serveProviderLeg(h, cookie, "code=provider-code&state=leg-state")

	requireConnectEnding(t, rec, false)
	var warns []string
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, "level=WARN") {
			warns = append(warns, line)
		}
	}
	require.Len(t, warns, 1)
	assert.Contains(t, warns[0], "upstream_provider=provider-2")
	assert.NotContains(t, warns[0], "secret-exchange-detail")
}

func TestConnectCallback_SingleLegRequiresConnectableProvider(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*storage.PendingAuthorization)
		// route is where the response arrives.
		route string
		// wantRefused means no upstream owns the route for the record's
		// upstream, so the callback answers 400 and keeps the record.
		wantRefused bool
	}{
		{name: "the leg is the identity provider", route: CallbackPath, mutate: func(p *storage.PendingAuthorization) {
			p.UpstreamProviderName = "provider-1"
			p.Connect.Provider = "provider-1"
		}},
		{
			name: "the provider is no longer configured", route: CallbackPath + "/provider-2", wantRefused: true,
			mutate: func(p *storage.PendingAuthorization) {
				p.UpstreamProviderName = "removed"
				p.Connect.Provider = "removed"
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, state, idp2 := newProviderLegHandler(t)
			idp1 := h.upstreams[0].Provider.(*mockIDPProvider)
			setProviderTokens(idp2, "connect-refresh")
			cookie := seedProviderLegPending(t, state)
			tc.mutate(state.pendingAuths["leg-state"])

			rec := httptest.NewRecorder()
			h.CallbackHandler(rec, newCallbackRequestAt(tc.route, "code=provider-code&state=leg-state", cookie))

			if tc.wantRefused {
				assert.Equal(t, http.StatusBadRequest, rec.Code)
				assert.Contains(t, state.pendingAuths, "leg-state")
			} else {
				requireConnectEnding(t, rec, false)
			}
			assert.Empty(t, idp1.capturedCode)
			assert.Empty(t, idp2.capturedCode, "no code is exchanged")
			assert.Empty(t, state.upstreamTokens)
		})
	}
}

// A connect record that outlives its handler's entry point (a rollout that
// turns it off, or a replica without it) is refused like one for an
// unconnectable provider: no code is exchanged and nothing is stored.
func TestConnectCallback_ProviderLegRefusedWithoutEntryPoint(t *testing.T) {
	t.Parallel()
	h, state, idp2 := newHandlerWithoutEntryPoint(t)
	setProviderTokens(idp2, "connect-refresh")
	cookie := seedProviderLegPending(t, state)

	rec := serveProviderLeg(h, cookie, "code=provider-code&state=leg-state")

	requireConnectEnding(t, rec, false)
	assert.Empty(t, idp2.capturedCode, "no code is exchanged")
	assert.Empty(t, state.upstreamTokens)
}
