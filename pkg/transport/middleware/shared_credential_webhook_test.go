// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// Request bodies for the shared-credential webhook tests.
const (
	subscribeBody = `{"jsonrpc":"2.0","id":"sub-1","method":"events/subscribe",` +
		`"params":{"name":"clock-tick","delivery":{"mode":"webhook","url":"https://hook.example","secret":"s"}}}`
	unsubscribeBody = `{"jsonrpc":"2.0","id":7,"method":"events/unsubscribe","params":{"name":"clock-tick"}}`
	streamBody      = `{"jsonrpc":"2.0","id":"s-1","method":"events/stream","params":{"name":"clock-tick"}}`
	toolsCallBody   = `{"jsonrpc":"2.0","id":"t-1","method":"tools/call","params":{"name":"echo"}}`
)

// authenticatedCaller is an identity admitted with a client bearer token.
func authenticatedCaller() *auth.Identity {
	return &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "alice"}, Token: "client-jwt", TokenType: "Bearer"}
}

// tokenlessCaller is shaped like the identity the anonymous and local
// authentication middlewares attach: a subject but no token.
func tokenlessCaller() *auth.Identity {
	return &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "anonymous"}, Token: "", TokenType: "Bearer"}
}

// countingTokenSource returns a fixed token and counts how often it was asked.
type countingTokenSource struct {
	calls int
}

func (s *countingTokenSource) Token() (*oauth2.Token, error) {
	s.calls++
	return &oauth2.Token{AccessToken: "toolhive-remote-token"}, nil
}

// serveBehindParser sends body as a POST through identity attachment (skipped
// when identity is nil), mcp.ParsingMiddleware and mw, in the order the proxy
// runs them, to a backend handler that answers 204. It returns the recorder
// and the request the backend received, or nil if it was not forwarded.
func serveBehindParser(
	t *testing.T, mw types.MiddlewareFunction, identity *auth.Identity, body string,
) (*httptest.ResponseRecorder, *http.Request) {
	t.Helper()
	var captured *http.Request
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = r
		w.WriteHeader(http.StatusNoContent)
	})
	chain := mcp.ParsingMiddleware(mw(backend))

	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer client-jwt")
	if identity != nil {
		req = req.WithContext(auth.WithIdentity(req.Context(), identity))
	}
	rec := httptest.NewRecorder()
	chain.ServeHTTP(rec, req)
	return rec, captured
}

// requireWebhookRefusal requires rec to hold the -32024 refusal carrying wantID.
func requireWebhookRefusal(t *testing.T, rec *httptest.ResponseRecorder, wantID string) {
	t.Helper()
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	var got struct {
		ID    json.RawMessage `json:"id"`
		Error *struct {
			Code int64 `json:"code"`
		} `json:"error"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got), "body: %s", rec.Body.String())
	assert.JSONEq(t, wantID, string(got.ID))
	require.NotNil(t, got.Error)
	assert.Equal(t, mcp.CodeEventsForbidden, got.Error.Code)
}

// TestHeaderForwardRefusesWebhookWithSharedAuthorization pins the MCP Events
// rule for header forwarding: when it replaces Authorization with one fixed
// value, every caller reaches the server as the same principal, so an
// authenticated caller's events/subscribe and events/unsubscribe are refused
// with Forbidden (-32024) and never forwarded. A caller with no token is
// already indistinguishable, a configuration without Authorization leaves the
// caller's own credential in place, and other methods are unaffected, so all
// of those are forwarded with the configured headers.
func TestHeaderForwardRefusesWebhookWithSharedAuthorization(t *testing.T) {
	t.Parallel()

	sharedAuth := map[string]string{"Authorization": "Bearer shared-secret", "X-Tenant": "acme"}

	tests := []struct {
		name        string
		headers     map[string]string
		identity    *auth.Identity
		body        string
		wantRefusal string // the refusal's id; empty when the request is forwarded
		wantAuth    string // the Authorization the backend sees when forwarded
	}{
		{
			name: "authenticated events/subscribe is refused", headers: sharedAuth,
			identity: authenticatedCaller(), body: subscribeBody, wantRefusal: `"sub-1"`,
		},
		{
			name: "authenticated events/unsubscribe is refused", headers: sharedAuth,
			identity: authenticatedCaller(), body: unsubscribeBody, wantRefusal: `7`,
		},
		{
			name:     "lower-case authorization is refused",
			headers:  map[string]string{"authorization": "Bearer shared-secret"},
			identity: authenticatedCaller(), body: subscribeBody, wantRefusal: `"sub-1"`,
		},
		{
			name: "anonymous or local caller is forwarded", headers: sharedAuth,
			identity: tokenlessCaller(), body: subscribeBody, wantAuth: "Bearer shared-secret",
		},
		{
			name: "caller with no identity is forwarded", headers: sharedAuth,
			body: subscribeBody, wantAuth: "Bearer shared-secret",
		},
		{
			name: "no forwarded Authorization keeps the caller's credential", headers: map[string]string{"X-Tenant": "acme"},
			identity: authenticatedCaller(), body: subscribeBody, wantAuth: "Bearer client-jwt",
		},
		{
			name: "events/stream is forwarded", headers: sharedAuth,
			identity: authenticatedCaller(), body: streamBody, wantAuth: "Bearer shared-secret",
		},
		{
			name: "tools/call is forwarded", headers: sharedAuth,
			identity: authenticatedCaller(), body: toolsCallBody, wantAuth: "Bearer shared-secret",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			mw, err := CreateHeaderForwardMiddleware(tt.headers)
			require.NoError(t, err)
			rec, forwarded := serveBehindParser(t, mw, tt.identity, tt.body)

			if tt.wantRefusal != "" {
				assert.Nil(t, forwarded, "a refused webhook request must never reach the backend")
				requireWebhookRefusal(t, rec, tt.wantRefusal)
				return
			}

			require.NotNil(t, forwarded, "the request must reach the backend")
			assert.Equal(t, http.StatusNoContent, rec.Code)
			assert.Equal(t, tt.wantAuth, forwarded.Header.Get("Authorization"))
			if _, ok := tt.headers["X-Tenant"]; ok {
				assert.Equal(t, "acme", forwarded.Header.Get("X-Tenant"), "configured headers must be set")
			}
		})
	}
}

// TestTokenInjectionRefusesWebhookWithSharedToken pins the same rule for the
// token injection of --remote-auth: ToolHive's own token is the same for every
// caller, so an authenticated caller's webhook request is refused before the
// token is fetched, while a caller with no token, a request with no identity,
// and every other method are forwarded with the injected token.
func TestTokenInjectionRefusesWebhookWithSharedToken(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		identity    *auth.Identity
		body        string
		wantRefusal string
	}{
		{name: "authenticated events/subscribe is refused", identity: authenticatedCaller(), body: subscribeBody, wantRefusal: `"sub-1"`},
		{name: "authenticated events/unsubscribe is refused", identity: authenticatedCaller(), body: unsubscribeBody, wantRefusal: `7`},
		{name: "anonymous or local caller is forwarded", identity: tokenlessCaller(), body: subscribeBody},
		{name: "caller with no identity is forwarded", body: unsubscribeBody},
		{name: "events/stream is forwarded", identity: authenticatedCaller(), body: streamBody},
		{name: "tools/call is forwarded", identity: authenticatedCaller(), body: toolsCallBody},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			source := &countingTokenSource{}
			rec, forwarded := serveBehindParser(t, CreateTokenInjectionMiddleware(source), tt.identity, tt.body)

			if tt.wantRefusal != "" {
				assert.Nil(t, forwarded, "a refused webhook request must never reach the backend")
				assert.Zero(t, source.calls, "the token must not be fetched for a refused request")
				requireWebhookRefusal(t, rec, tt.wantRefusal)
				return
			}

			require.NotNil(t, forwarded, "the request must reach the backend")
			assert.Equal(t, http.StatusNoContent, rec.Code)
			assert.Equal(t, 1, source.calls)
			assert.Equal(t, "Bearer toolhive-remote-token", forwarded.Header.Get("Authorization"))
		})
	}
}

// TestTokenInjectionWithoutTokenSourceForwardsWebhook pins that with no token
// source nothing replaces the caller's credential, so an authenticated
// caller's webhook request is forwarded unchanged.
func TestTokenInjectionWithoutTokenSourceForwardsWebhook(t *testing.T) {
	t.Parallel()

	rec, forwarded := serveBehindParser(t, CreateTokenInjectionMiddleware(nil), authenticatedCaller(), subscribeBody)

	require.NotNil(t, forwarded, "the request must reach the backend")
	assert.Equal(t, http.StatusNoContent, rec.Code)
	assert.Equal(t, "Bearer client-jwt", forwarded.Header.Get("Authorization"))
}
