// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package transparent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

const testBackendChallenge = `Bearer resource_metadata="https://backend.example/.well-known/oauth-protected-resource"`

// TestBackendChallengeWithClientAuth verifies that a proxy that authenticates
// clients (it has an auth info handler) does not pass the backend's
// WWW-Authenticate header on, and that a proxy without client authentication
// still does.
func TestBackendChallengeWithClientAuth(t *testing.T) {
	t.Parallel()

	authInfo := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tests := []struct {
		name          string
		transport     string
		method        string
		status        int
		authInfo      http.Handler
		wantChallenge bool
	}{
		{name: "streamable 401 with client auth", transport: "streamable-http", method: http.MethodPost,
			status: http.StatusUnauthorized, authInfo: authInfo},
		{name: "streamable 403 with client auth", transport: "streamable-http", method: http.MethodPost,
			status: http.StatusForbidden, authInfo: authInfo},
		{name: "streamable 200 with client auth", transport: "streamable-http", method: http.MethodPost,
			status: http.StatusOK, authInfo: authInfo},
		{name: "sse 401 with client auth", transport: "sse", method: http.MethodGet,
			status: http.StatusUnauthorized, authInfo: authInfo},
		{name: "sse 403 with client auth", transport: "sse", method: http.MethodGet,
			status: http.StatusForbidden, authInfo: authInfo},
		{name: "streamable 401 without client auth", transport: "streamable-http", method: http.MethodPost,
			status: http.StatusUnauthorized, wantChallenge: true},
		{name: "sse 401 without client auth", transport: "sse", method: http.MethodGet,
			status: http.StatusUnauthorized, wantChallenge: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("WWW-Authenticate", testBackendChallenge)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"1","result":{}}`))
			}))
			t.Cleanup(backend.Close)

			proxy := NewTransparentProxyWithOptions(
				"127.0.0.1", 0, backend.URL,
				nil, tt.authInfo, nil,
				false, false, tt.transport,
				nil, nil, nil,
				"", false,
				nil,
			)
			require.NoError(t, proxy.Start(context.Background()))
			t.Cleanup(func() { assert.NoError(t, proxy.Stop(context.Background())) })

			var body *strings.Reader
			if tt.method == http.MethodPost {
				body = strings.NewReader(`{"jsonrpc":"2.0","method":"initialize","id":"1","params":{}}`)
			} else {
				body = strings.NewReader("")
			}
			req, err := http.NewRequestWithContext(t.Context(), tt.method,
				fmt.Sprintf("http://%s/mcp", proxy.ListenerAddr()), body)
			require.NoError(t, err)
			if tt.method == http.MethodPost {
				req.Header.Set("Content-Type", "application/json")
			}

			resp, err := (&http.Client{Transport: newTestTransport(t), Timeout: 5 * time.Second}).Do(req)
			require.NoError(t, err)
			t.Cleanup(func() { _ = resp.Body.Close() })

			assert.Equal(t, tt.status, resp.StatusCode)
			if tt.wantChallenge {
				assert.Equal(t, testBackendChallenge, resp.Header.Get("WWW-Authenticate"))
			} else {
				assert.Empty(t, resp.Header.Values("WWW-Authenticate"))
			}
		})
	}
}

func TestDropBackendChallenge(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                      string
		header                    http.Header
		proxyAuthenticatesClients bool
		want                      []string
	}{
		{
			name:                      "several challenges removed",
			header:                    http.Header{"Www-Authenticate": {"Bearer", `Basic realm="x"`}},
			proxyAuthenticatesClients: true,
		},
		{
			name:                      "no challenge",
			header:                    http.Header{"Content-Type": {"application/json"}},
			proxyAuthenticatesClients: true,
		},
		{
			name:                      "kept without client authentication",
			header:                    http.Header{"Www-Authenticate": {"Bearer"}},
			proxyAuthenticatesClients: false,
			want:                      []string{"Bearer"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			resp := &http.Response{StatusCode: http.StatusUnauthorized, Header: tt.header}
			dropBackendChallenge(resp, tt.proxyAuthenticatesClients)
			assert.Equal(t, tt.want, resp.Header.Values("WWW-Authenticate"))
		})
	}

	t.Run("401 gets the challenge of the validator that admitted the request", func(t *testing.T) {
		t.Parallel()
		challenge := auth.BearerChallenge{Realm: "https://issuer.example", ResourceURL: "https://proxy.example/mcp"}
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req = req.WithContext(auth.WithBearerChallenge(req.Context(), challenge))
		resp := &http.Response{
			StatusCode: http.StatusUnauthorized,
			Header:     http.Header{"Www-Authenticate": {testBackendChallenge}},
			Trailer:    http.Header{"Www-Authenticate": {testBackendChallenge}},
			Request:    req,
		}
		dropBackendChallenge(resp, true)
		assert.Equal(t, []string{challenge.Header(auth.OAuthErrInvalidToken, backendRefusalDescription)},
			resp.Header.Values("WWW-Authenticate"))
		assert.Empty(t, resp.Trailer.Values("WWW-Authenticate"))
	})

	t.Run("403 gets no challenge", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req = req.WithContext(auth.WithBearerChallenge(req.Context(), auth.BearerChallenge{Realm: "r"}))
		resp := &http.Response{
			StatusCode: http.StatusForbidden,
			Header:     http.Header{"Www-Authenticate": {testBackendChallenge}},
			Request:    req,
		}
		dropBackendChallenge(resp, true)
		assert.Empty(t, resp.Header.Values("WWW-Authenticate"))
	})

	t.Run("trailer kept without client authentication", func(t *testing.T) {
		t.Parallel()
		resp := &http.Response{Header: http.Header{}, Trailer: http.Header{"Www-Authenticate": {"Bearer"}}}
		dropBackendChallenge(resp, false)
		assert.Equal(t, []string{"Bearer"}, resp.Trailer.Values("WWW-Authenticate"))
	})

	t.Run("nil response", func(t *testing.T) {
		t.Parallel()
		assert.NotPanics(t, func() { dropBackendChallenge(nil, true) })
	})
}

// TestBackendUnauthorizedGetsProxyChallenge runs the proxy behind the real
// OIDC middleware. A request the middleware refuses never reaches the backend
// and gets the validator's challenge; a request it admits that the backend
// answers with 401 gets the same challenge in place of the backend's.
func TestBackendUnauthorizedGetsProxyChallenge(t *testing.T) {
	t.Parallel()

	const (
		issuer      = "https://issuer.example"
		resourceURL = "https://proxy.example/mcp"
		// Both challenges name the proxy's issuer and protected resource metadata.
		wantPrefix = `Bearer realm="https://issuer.example", ` +
			`resource_metadata="https://proxy.example/.well-known/oauth-protected-resource/mcp", `
	)

	authMw, authInfo, err := auth.GetAuthenticationMiddleware(t.Context(), &auth.TokenValidatorConfig{
		Issuer:         issuer,
		Audience:       "test-audience",
		JWKSURL:        "https://127.0.0.1:1/jwks",
		ResourceURL:    resourceURL,
		AllowPrivateIP: true,
	})
	require.NoError(t, err)
	require.NotNil(t, authInfo)

	// admit stands in for the OIDC middleware admitting a valid token: it
	// stores the same challenge the validator stores on admission.
	admit := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := auth.WithBearerChallenge(r.Context(), auth.BearerChallenge{Realm: issuer, ResourceURL: resourceURL})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}

	tests := []struct {
		name            string
		middleware      types.MiddlewareFunction
		backendStatus   int
		wantStatus      int
		wantBackendHits int32
		wantChallenge   bool
	}{
		{name: "middleware refuses", middleware: authMw, backendStatus: http.StatusOK,
			wantStatus: http.StatusUnauthorized, wantChallenge: true},
		{name: "backend 401", middleware: admit, backendStatus: http.StatusUnauthorized,
			wantStatus: http.StatusUnauthorized, wantBackendHits: 1, wantChallenge: true},
		{name: "backend 403", middleware: admit, backendStatus: http.StatusForbidden,
			wantStatus: http.StatusForbidden, wantBackendHits: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var hits atomic.Int32
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.Header().Set("WWW-Authenticate", testBackendChallenge)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.backendStatus)
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"1","result":{}}`))
			}))
			t.Cleanup(backend.Close)

			proxy := NewTransparentProxyWithOptions(
				"127.0.0.1", 0, backend.URL,
				nil, authInfo, nil,
				false, false, "streamable-http",
				nil, nil, nil,
				"", false,
				[]types.NamedMiddleware{{Name: "auth", Function: tt.middleware}},
			)
			require.NoError(t, proxy.Start(context.Background()))
			t.Cleanup(func() { assert.NoError(t, proxy.Stop(context.Background())) })

			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
				fmt.Sprintf("http://%s/mcp", proxy.ListenerAddr()),
				strings.NewReader(`{"jsonrpc":"2.0","method":"initialize","id":"1","params":{}}`))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")

			resp, err := (&http.Client{Transport: newTestTransport(t), Timeout: 5 * time.Second}).Do(req)
			require.NoError(t, err)
			t.Cleanup(func() { _ = resp.Body.Close() })

			assert.Equal(t, tt.wantStatus, resp.StatusCode)
			assert.Equal(t, tt.wantBackendHits, hits.Load())
			challenges := resp.Header.Values("WWW-Authenticate")
			if !tt.wantChallenge {
				assert.Empty(t, challenges)
				return
			}
			require.Len(t, challenges, 1)
			assert.True(t, strings.HasPrefix(challenges[0], wantPrefix), challenges[0])
			assert.Contains(t, challenges[0], `error="invalid_`)
			assert.NotContains(t, challenges[0], "backend.example")
		})
	}
}
