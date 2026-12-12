// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"authelia.com/provider/oauth2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"

	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
)

// authorizeParams returns a valid authorization request for the test client
// that reaches the consent page and stores one pending authorization.
func authorizeParams() url.Values {
	return url.Values{
		"client_id":             {testAuthClientID},
		"redirect_uri":          {testAuthRedirectURI},
		"response_type":         {"code"},
		"state":                 {"client-state"},
		"code_challenge":        {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"},
		"code_challenge_method": {"S256"},
		"scope":                 {"openid profile"},
	}
}

func newAuthorizeRequest(params url.Values) *http.Request {
	return httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+params.Encode(), nil)
}

func TestNewHandler_AuthorizeRateLimit(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		opts      []Option
		wantRate  rate.Limit
		wantBurst int
		wantErr   bool
	}{
		{name: "default", wantRate: DefaultAuthorizeRate, wantBurst: DefaultAuthorizeBurst},
		{name: "configured", opts: []Option{WithAuthorizeRateLimit(0.5, 2)}, wantRate: 0.5, wantBurst: 2},
		{name: "zero rate rejected", opts: []Option{WithAuthorizeRateLimit(0, 5)}, wantErr: true},
		{name: "zero burst rejected", opts: []Option{WithAuthorizeRateLimit(1, 0)}, wantErr: true},
		{name: "NaN rate rejected", opts: []Option{WithAuthorizeRateLimit(rate.Limit(math.NaN()), 5)}, wantErr: true},
		{name: "Inf rate rejected", opts: []Option{WithAuthorizeRateLimit(rate.Inf, 5)}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stor := storage.NewMemoryStorage()
			t.Cleanup(func() { _ = stor.Close() })
			cfg := &server.AuthorizationServerConfig{Config: &oauth2.Config{Issuer: "https://test-authserver"}}

			h, err := NewHandler(nil, cfg, stor, nil, tc.opts...)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantRate, h.authorizeLimiter.Limit())
			assert.Equal(t, tc.wantBurst, h.authorizeLimiter.Burst())
		})
	}
}

// TestAuthorizeHandler_RateLimitsStoredAuthorizations checks that the limiter
// counts only requests that store a pending authorization, and that a request
// over the limit is redirected with temporarily_unavailable and stores nothing.
func TestAuthorizeHandler_RateLimitsStoredAuthorizations(t *testing.T) {
	t.Parallel()

	provider, cfg, stor, storState := baseTestSetup(t)
	upstreams := []NamedUpstream{{Name: "test-upstream", Provider: &mockIDPProvider{}}}
	h, err := NewHandler(provider, cfg, stor, upstreams, WithAuthorizeRateLimit(0.001, 2))
	require.NoError(t, err)

	// Requests that fail validation must not drain the bucket.
	unknownClient := authorizeParams()
	unknownClient.Set("client_id", "unknown-client")
	for i := range 5 {
		rec := httptest.NewRecorder()
		h.AuthorizeHandler(rec, newAuthorizeRequest(unknownClient))
		require.Equal(t, http.StatusUnauthorized, rec.Code, "invalid request %d", i)
	}
	for i := range 2 {
		rec := httptest.NewRecorder()
		h.AuthorizeHandler(rec, newAuthorizeRequest(authorizeParams()))
		require.Equal(t, http.StatusOK, rec.Code, "burst request %d", i)
	}

	rec := httptest.NewRecorder()
	h.AuthorizeHandler(rec, newAuthorizeRequest(authorizeParams()))

	require.Equal(t, http.StatusSeeOther, rec.Code)
	location, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, testAuthRedirectURI, location.Scheme+"://"+location.Host+location.Path)
	assert.Equal(t, "temporarily_unavailable", location.Query().Get("error"))
	assert.Equal(t, "client-state", location.Query().Get("state"))
	assert.Len(t, storState.pendingAuths, 2, "the rate-limited request must not store a pending authorization")
}

func TestAuthorizeHandler_QueryLengthLimit(t *testing.T) {
	t.Parallel()

	// stateFilling returns a state value that brings the encoded query to
	// exactly n bytes.
	stateFilling := func(n int) string {
		params := authorizeParams()
		params.Set("state", "")
		return strings.Repeat("s", n-len(params.Encode()))
	}

	tests := []struct {
		name      string
		queryLen  int
		wantStore bool
	}{
		{name: "at the limit", queryLen: MaxAuthorizeQueryLength, wantStore: true},
		{name: "one byte over the limit", queryLen: MaxAuthorizeQueryLength + 1},
		{name: "megabyte state", queryLen: 1 << 20},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			handler, storState, _ := handlerTestSetup(t)
			params := authorizeParams()
			params.Set("state", stateFilling(tt.queryLen))
			require.Len(t, params.Encode(), tt.queryLen)
			rec := httptest.NewRecorder()

			handler.AuthorizeHandler(rec, newAuthorizeRequest(params))

			if tt.wantStore {
				assert.Equal(t, http.StatusOK, rec.Code)
				assert.Len(t, storState.pendingAuths, 1)
				return
			}
			// Answered directly, like any request rejected before the client
			// and redirect_uri are validated, so the oversized state is never
			// echoed to a redirect target.
			assert.Equal(t, http.StatusBadRequest, rec.Code)
			assert.Empty(t, rec.Header().Get("Location"))
			assert.Contains(t, rec.Body.String(), "invalid_request")
			assert.Zero(t, storState.getClientCalls, "the client must not be looked up")
			assert.Empty(t, storState.pendingAuths)
		})
	}
}

func TestAuthorizeHandler_DeduplicatesRequestedScopes(t *testing.T) {
	t.Parallel()

	handler, storState, _ := handlerTestSetup(t)
	params := authorizeParams()
	params.Set("scope", "openid profile openid "+strings.Repeat("profile ", 500)+"email")
	rec := httptest.NewRecorder()

	handler.AuthorizeHandler(rec, newAuthorizeRequest(params))

	require.Equal(t, http.StatusOK, rec.Code)
	require.Len(t, storState.pendingAuths, 1)
	for _, pending := range storState.pendingAuths {
		assert.Equal(t, []string{"openid", "profile", "email"}, pending.Scopes)
	}
}
