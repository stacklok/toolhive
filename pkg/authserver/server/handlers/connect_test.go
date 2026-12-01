// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

func newConnectTestHandler(t *testing.T, userKeyed bool, opts ...Option) (*Handler, *testStorageState, *mockIDPProvider) {
	t.Helper()
	return newConnectTestHandlerWithStorage(t, userKeyed, nil, opts...)
}

// newConnectTestHandlerWithStorage is newConnectTestHandler with storage-behavior
// overrides (error injection) for the mocked storage.
func newConnectTestHandlerWithStorage(
	t *testing.T, userKeyed bool, storageOpts []baseTestSetupOption, opts ...Option,
) (*Handler, *testStorageState, *mockIDPProvider) {
	t.Helper()
	provider, oauth2Config, stor, state := baseTestSetup(t, storageOpts...)
	idp, _, upstreams := multiUpstreamProviders()
	h, err := NewHandler(provider, oauth2Config, stor, upstreams, append([]Option{WithConnectEntryPoint()}, opts...)...)
	require.NoError(t, err)
	h.userKeyedUpstreamStorage = userKeyed
	return h, state, idp
}

func serveConnect(h *Handler, rawQuery string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/oauth/connect?"+rawQuery, nil)
	rec := httptest.NewRecorder()
	h.Routes().ServeHTTP(rec, req)
	return rec
}

func TestConnectHandler_Start(t *testing.T) {
	t.Parallel()

	t.Run("404 without user-keyed storage", func(t *testing.T) {
		t.Parallel()
		h, state, _ := newConnectTestHandler(t, false)
		rec := serveConnect(h, "provider=provider-2")
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.False(t, h.Connectable("provider-2"))
		assert.Empty(t, state.pendingAuths)
	})

	t.Run("404 with user-keyed storage but without the entry point", func(t *testing.T) {
		t.Parallel()
		provider, oauth2Config, stor, state := baseTestSetup(t)
		_, _, upstreams := multiUpstreamProviders()
		h, err := NewHandler(provider, oauth2Config, stor, upstreams)
		require.NoError(t, err)
		h.userKeyedUpstreamStorage = true
		rec := serveConnect(h, "provider=provider-2")
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.False(t, h.Connectable("provider-2"))
		assert.Empty(t, state.pendingAuths)
	})

	for _, tc := range []struct {
		name  string
		query string
	}{
		{"missing provider", ""},
		{"empty provider", "provider="},
		{"unknown provider", "provider=nope"},
		{"identity provider", "provider=provider-1"},
	} {
		t.Run(tc.name+" ends not connected", func(t *testing.T) {
			t.Parallel()
			h, state, _ := newConnectTestHandler(t, true)
			rec := serveConnect(h, tc.query)
			assert.Equal(t, http.StatusOK, rec.Code)
			assert.Contains(t, rec.Body.String(), notConnectedMessage)
			assert.Empty(t, state.pendingAuths)
			assert.Empty(t, rec.Result().Cookies())
		})
	}

	t.Run("valid provider redirects to the identity provider", func(t *testing.T) {
		t.Parallel()
		h, state, idp := newConnectTestHandler(t, true)
		rec := serveConnect(h, "provider=provider-2&redirect_uri=https://evil.example.com&return=x")

		require.Equal(t, http.StatusSeeOther, rec.Code)
		loc, err := url.Parse(rec.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "idp1.example.com", loc.Host)
		assert.Equal(t, idp.capturedState, loc.Query().Get("state"))

		require.Len(t, state.pendingAuths, 1)
		pending := state.pendingAuths[idp.capturedState]
		require.NotNil(t, pending)
		require.NotNil(t, pending.Connect)
		assert.Equal(t, "provider-2", pending.Connect.Provider)
		assert.Equal(t, "provider-1", pending.UpstreamProviderName)
		assert.Empty(t, pending.ClientID)
		assert.Empty(t, pending.RedirectURI)
		assert.Empty(t, pending.ConsentStage)
		assert.NotEmpty(t, pending.SessionID)
		assert.NotEmpty(t, pending.BrowserBindingHash)
		assert.NotNil(t, bindingCookieFrom(t, rec, idp.capturedState))
	})

	t.Run("responses are not cacheable and send no referrer", func(t *testing.T) {
		t.Parallel()
		h, _, _ := newConnectTestHandler(t, true)
		rec := serveConnect(h, "provider=provider-2")
		assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		assert.Equal(t, "no-referrer", rec.Header().Get("Referrer-Policy"))
	})

	t.Run("rate limited", func(t *testing.T) {
		t.Parallel()
		h, state, _ := newConnectTestHandler(t, true)
		h.connectLimiter = rate.NewLimiter(rate.Every(1<<60), 1)
		assert.Equal(t, http.StatusOK, serveConnect(h, "provider=nope").Code, "an unknown provider spends no token")
		assert.Equal(t, http.StatusSeeOther, serveConnect(h, "provider=provider-2").Code)
		rec := serveConnect(h, "provider=provider-2")
		assert.Equal(t, http.StatusTooManyRequests, rec.Code)
		assert.Equal(t, "1", rec.Header().Get("Retry-After"))
		assert.Len(t, state.pendingAuths, 1)
		assert.Equal(t, float64(DefaultAuthorizeBurst), h.authorizeLimiter.Tokens(),
			"connect must not spend the /oauth/authorize limiter")
	})

	// A server-side failure answers 500 on the fixed page, and the 303 with
	// result=not_connected when a return URL is configured.
	for _, tc := range []struct {
		name        string
		storageOpts []baseTestSetupOption
		breakAuth   bool
	}{
		{name: "store failure", storageOpts: []baseTestSetupOption{withStorePendingError(assert.AnError)}},
		{name: "authorization URL failure", breakAuth: true},
	} {
		for _, returnURL := range []string{"", "https://app.example.com/done"} {
			t.Run(tc.name+" with return URL "+returnURL, func(t *testing.T) {
				t.Parallel()
				h, state, idp := newConnectTestHandlerWithStorage(
					t, true, tc.storageOpts, WithConnectReturnURL(returnURL))
				if tc.breakAuth {
					idp.authURLErr = assert.AnError
				}
				rec := serveConnect(h, "provider=provider-2")
				if returnURL == "" {
					assert.Equal(t, http.StatusInternalServerError, rec.Code)
					assert.Contains(t, rec.Body.String(), "internal server error")
					assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
				} else {
					require.Equal(t, http.StatusSeeOther, rec.Code)
					assert.Equal(t, returnURL+"?result=not_connected", rec.Header().Get("Location"))
				}
				assert.NotContains(t, rec.Body.String(), assert.AnError.Error())
				assert.Empty(t, state.pendingAuths)
				assert.Empty(t, rec.Result().Cookies())
			})
		}
	}
}

func TestConnectHandler_Endings(t *testing.T) {
	t.Parallel()

	t.Run("fixed pages without a return URL", func(t *testing.T) {
		t.Parallel()
		h, _, _ := newConnectTestHandler(t, true)
		for _, tc := range []struct {
			connected bool
			want      string
		}{
			{true, connectedMessage},
			{false, notConnectedMessage},
		} {
			rec := httptest.NewRecorder()
			h.endConnect(rec, httptest.NewRequest(http.MethodGet, "/", nil), tc.connected)
			assert.Equal(t, http.StatusOK, rec.Code)
			assert.Contains(t, rec.Header().Get("Content-Type"), "text/html")
			assert.Equal(t, "no-referrer", rec.Header().Get("Referrer-Policy"))
			assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
			assert.Contains(t, rec.Body.String(), tc.want)
			body := strings.ReplaceAll(strings.ToLower(rec.Body.String()), "toolhive", "")
			for _, word := range []string{"mcp", "agent", "tool"} {
				assert.NotContains(t, body, word, "the fixed page must stay generic: the auth server knows nothing about MCP")
			}
		}
	})

	t.Run("303 to the return URL carrying only the result", func(t *testing.T) {
		t.Parallel()
		h, _, _ := newConnectTestHandler(t, true, WithConnectReturnURL("https://app.example.com/done?keep=1"))
		for _, tc := range []struct {
			connected bool
			result    string
		}{
			{true, "connected"},
			{false, "not_connected"},
		} {
			rec := httptest.NewRecorder()
			h.endConnect(rec, httptest.NewRequest(http.MethodGet, "/", nil), tc.connected)
			require.Equal(t, http.StatusSeeOther, rec.Code)
			assert.Equal(t, "no-referrer", rec.Header().Get("Referrer-Policy"))
			loc, err := url.Parse(rec.Header().Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, "app.example.com", loc.Host)
			assert.Equal(t, url.Values{"keep": {"1"}, "result": {tc.result}}, loc.Query())
		}
	})
}
