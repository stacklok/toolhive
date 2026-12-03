// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package origin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/transport/types"
	typesmocks "github.com/stacklok/toolhive/pkg/transport/types/mocks"
)

// runMiddleware applies the middleware to a stub handler, issues a request
// with the given Origin header (skipped when empty), and returns the response.
func runMiddleware(
	t *testing.T,
	allowedOrigins []string,
	origin string,
) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	var nextCalled bool
	mw := NewHandler(allowedOrigins)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec, nextCalled
}

func TestOriginMiddleware_RequestPermitted(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name           string
		allowedOrigins []string
		origin         string
	}{
		{
			name:           "empty allowlist disables middleware",
			allowedOrigins: nil,
			origin:         "http://evil.example",
		},
		{
			name:           "missing Origin header passes",
			allowedOrigins: []string{"http://localhost:8080"},
			origin:         "",
		},
		{
			name:           "exact match passes",
			allowedOrigins: []string{"http://localhost:8080"},
			origin:         "http://localhost:8080",
		},
		{
			name:           "match against second entry",
			allowedOrigins: []string{"http://localhost:8080", "http://127.0.0.1:8080"},
			origin:         "http://127.0.0.1:8080",
		},
		{
			name:           "case-insensitive scheme match (RFC 6454)",
			allowedOrigins: []string{"http://app.example.com"},
			origin:         "HTTP://app.example.com",
		},
		{
			name:           "case-insensitive host match (RFC 6454)",
			allowedOrigins: []string{"https://App.Example.com"},
			origin:         "https://app.example.com",
		},
		{
			name:           "mixed-case allowlist entry matches lowercase Origin",
			allowedOrigins: []string{"HTTPS://App.Example.com:443"},
			origin:         "https://app.example.com:443",
		},
		{
			name:           "IPv6 bracket literal matches",
			allowedOrigins: []string{"http://[::1]:8080"},
			origin:         "http://[::1]:8080",
		},
		{
			name:           "IPv6 uppercase hex folds to match (RFC 6454 host case-insensitive)",
			allowedOrigins: []string{"http://[fe80::1]:8080"},
			origin:         "http://[FE80::1]:8080",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec, nextCalled := runMiddleware(t, tc.allowedOrigins, tc.origin)
			assert.True(t, nextCalled, "next handler must be invoked")
			assert.Equal(t, http.StatusOK, rec.Code)
		})
	}
}

func TestOriginMiddleware_RequestRejected(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name           string
		allowedOrigins []string
		origin         string
	}{
		{
			name:           "different host rejected",
			allowedOrigins: []string{"http://localhost:8080"},
			origin:         "http://evil.example",
		},
		{
			name:           "different port rejected (exact match required)",
			allowedOrigins: []string{"http://localhost:8080"},
			origin:         "http://localhost:9090",
		},
		{
			name:           "different scheme rejected",
			allowedOrigins: []string{"https://app.example.com"},
			origin:         "http://app.example.com",
		},
		{
			// RFC 6454 §6: a serialized origin carries no userinfo. An attacker
			// must not be able to smuggle a trusted host into the userinfo
			// component (https://localhost:8080@evil.example).
			name:           "Origin with userinfo rejected even if host looks allowed",
			allowedOrigins: []string{"http://localhost:8080"},
			origin:         "http://localhost:8080@evil.example",
		},
		{
			name:           "allowlist entry with userinfo never matches",
			allowedOrigins: []string{"http://user:pass@localhost:8080"},
			origin:         "http://localhost:8080",
		},
		{
			name:           "malformed Origin (control char) rejected",
			allowedOrigins: []string{"http://localhost:8080"},
			origin:         "http://local\x7fhost:8080",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec, nextCalled := runMiddleware(t, tc.allowedOrigins, tc.origin)
			assertForbiddenJSONRPC(t, rec, nextCalled)
		})
	}
}

func TestOriginMiddleware_MultipleOriginHeadersRejected(t *testing.T) {
	t.Parallel()

	var nextCalled bool
	mw := NewHandler([]string{"http://localhost:8080"})
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Add("Origin", "http://localhost:8080")
	req.Header.Add("Origin", "http://evil.example")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	assertForbiddenJSONRPC(t, rec, nextCalled)
}

// assertForbiddenJSONRPC validates that rec carries a 403 with a canonical
// JSON-RPC error body and that the inner handler was never invoked.
//
// The JSONEq below already catches an extra "id":null (it wouldn't match the
// expected body), so the explicit key-absence check that follows is
// belt-and-suspenders -- kept because it names the failure directly, whereas
// a JSONEq diff would just show an unexpected field.
func assertForbiddenJSONRPC(t *testing.T, rec *httptest.ResponseRecorder, nextCalled bool) {
	t.Helper()
	assert.False(t, nextCalled, "next handler must NOT be invoked")
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	assert.JSONEq(t, `{"jsonrpc":"2.0","error":{"code":-32600,"message":"Origin not allowed"}}`, rec.Body.String())

	var parsed map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &parsed))
	_, hasID := parsed["id"]
	assert.False(t, hasID, "forbidden body must omit \"id\" entirely, never send it as null")
}

// TestForbiddenBodyFallback verifies the hand-written fallback literal used
// when json.Marshal fails (unreachable in practice with static map types, so
// this is the only path that exercises it) has the same shape as the
// marshaled body: no "id" key, never "null".
func TestForbiddenBodyFallback(t *testing.T) {
	t.Parallel()
	assert.JSONEq(t, `{"jsonrpc":"2.0","error":{"code":-32600,"message":"Origin not allowed"}}`, forbiddenBodyFallback)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(forbiddenBodyFallback), &parsed))
	_, hasID := parsed["id"]
	assert.False(t, hasID, "fallback body must omit \"id\" entirely, never send it as null")
}

func TestNewHandler_RejectsDisallowedOrigin(t *testing.T) {
	t.Parallel()
	mw := NewHandler([]string{"http://localhost:8080"})
	require.NotNil(t, mw)

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Origin", "http://evil.example")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code)
}

// TestNewBrowserGuard covers the strict guard used by the management API and
// the LLM proxy. Unlike NewHandler, an empty allowlist rejects every Origin,
// and an Origin-less request is rejected when Sec-Fetch-Site says a browser
// sent it from another site (GHSA-5rmv-vp45-994h, GHSA-9x86-xxq3-6xmj).
// Non-browser clients send neither header and pass.
func TestNewBrowserGuard(t *testing.T) {
	t.Parallel()
	loopback := []string{"http://127.0.0.1:8080", "http://localhost:8080"}
	tests := []struct {
		name          string
		allowed       []string
		origins       []string
		secFetchSite  string
		wantPermitted bool
	}{
		{name: "non-browser client, no headers", allowed: loopback, wantPermitted: true},
		{name: "non-browser client, empty allowlist", wantPermitted: true},
		{name: "typed URL navigation", allowed: loopback, secFetchSite: "none", wantPermitted: true},
		{name: "same-origin GET without Origin", allowed: loopback, secFetchSite: "same-origin", wantPermitted: true},
		{name: "allowlisted Origin", allowed: loopback, origins: []string{"http://localhost:8080"},
			secFetchSite: "same-origin", wantPermitted: true},
		{name: "allowlisted cross-site UI", allowed: []string{"https://ui.example"},
			origins: []string{"https://ui.example"}, secFetchSite: "cross-site", wantPermitted: true},
		{name: "cross-site request without Origin", allowed: loopback, secFetchSite: "cross-site"},
		{name: "same-site request without Origin", allowed: loopback, secFetchSite: "same-site"},
		{name: "cross-site value is case-insensitive", allowed: loopback, secFetchSite: "Cross-Site"},
		{name: "cross-site without Origin, empty allowlist", secFetchSite: "cross-site"},
		{name: "foreign Origin", allowed: loopback, origins: []string{"https://evil.example"}},
		{name: "any Origin with empty allowlist", origins: []string{"http://127.0.0.1:8080"}},
		{name: "null Origin", allowed: loopback, origins: []string{"null"}},
		{name: "multiple Origin headers", allowed: loopback,
			origins: []string{"http://localhost:8080", "http://localhost:8080"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var nextCalled bool
			handler := NewBrowserGuard(tc.allowed)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				nextCalled = true
				w.WriteHeader(http.StatusOK)
			}))
			req := httptest.NewRequest(http.MethodGet, "/api/v1beta/workloads", nil)
			for _, o := range tc.origins {
				req.Header.Add("Origin", o)
			}
			if tc.secFetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tc.secFetchSite)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if tc.wantPermitted {
				assert.True(t, nextCalled, "next handler must be invoked")
				assert.Equal(t, http.StatusOK, rec.Code)
				return
			}
			assertForbiddenJSONRPC(t, rec, nextCalled)
		})
	}
}

func TestCreateMiddleware_Factory(t *testing.T) {
	t.Parallel()

	t.Run("valid parameters register middleware", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := typesmocks.NewMockMiddlewareRunner(ctrl)

		params := MiddlewareParams{AllowedOrigins: []string{"http://localhost:8080"}}
		cfg, err := types.NewMiddlewareConfig(MiddlewareType, params)
		require.NoError(t, err)

		runner.EXPECT().
			AddMiddleware(MiddlewareType, gomock.AssignableToTypeOf(&FactoryMiddleware{})).
			Times(1)

		require.NoError(t, CreateMiddleware(cfg, runner))
	})

	t.Run("invalid JSON returns error", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := typesmocks.NewMockMiddlewareRunner(ctrl)

		cfg := &types.MiddlewareConfig{
			Type:       MiddlewareType,
			Parameters: json.RawMessage(`{not json}`),
		}

		err := CreateMiddleware(cfg, runner)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to unmarshal origin middleware parameters")
	})

	t.Run("empty allowlist still registers pass-through", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		runner := typesmocks.NewMockMiddlewareRunner(ctrl)

		cfg, err := types.NewMiddlewareConfig(MiddlewareType, MiddlewareParams{AllowedOrigins: nil})
		require.NoError(t, err)

		runner.EXPECT().
			AddMiddleware(MiddlewareType, gomock.AssignableToTypeOf(&FactoryMiddleware{})).
			Times(1)

		require.NoError(t, CreateMiddleware(cfg, runner))
	})
}

func TestFactoryMiddleware_Lifecycle(t *testing.T) {
	t.Parallel()

	mw := &FactoryMiddleware{handler: NewHandler([]string{"http://localhost:8080"})}
	require.NotNil(t, mw.Handler())
	require.NoError(t, mw.Close())
}

func TestResolveAllowedOrigins(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		host     string
		port     int
		explicit []string
		want     []string
	}{
		{
			name:     "explicit list wins over loopback derivation",
			host:     "127.0.0.1",
			port:     8080,
			explicit: []string{"https://app.example.com"},
			want:     []string{"https://app.example.com"},
		},
		{
			name: "loopback IPv4 auto-derives localhost defaults",
			host: "127.0.0.1",
			port: 8080,
			want: []string{
				"http://localhost:8080",
				"http://127.0.0.1:8080",
				"http://[::1]:8080",
			},
		},
		{
			name: "non-standard loopback IPv4 auto-derives defaults",
			host: "127.0.0.2",
			port: 8080,
			want: []string{
				"http://localhost:8080",
				"http://127.0.0.1:8080",
				"http://[::1]:8080",
			},
		},
		{
			name: "localhost string auto-derives defaults",
			host: "localhost",
			port: 8080,
			want: []string{
				"http://localhost:8080",
				"http://127.0.0.1:8080",
				"http://[::1]:8080",
			},
		},
		{
			name: "IPv6 loopback ::1 auto-derives defaults",
			host: "::1",
			port: 9090,
			want: []string{
				"http://localhost:9090",
				"http://127.0.0.1:9090",
				"http://[::1]:9090",
			},
		},
		{
			name: "IPv6 loopback in bracket form auto-derives defaults",
			host: "[::1]",
			port: 9090,
			want: []string{
				"http://localhost:9090",
				"http://127.0.0.1:9090",
				"http://[::1]:9090",
			},
		},
		{
			name: "non-loopback host with empty explicit returns nil",
			host: "0.0.0.0",
			port: 8080,
			want: nil,
		},
		{
			name: "public host with empty explicit returns nil",
			host: "192.168.1.10",
			port: 8080,
			want: nil,
		},
		{
			name: "garbage host returns nil",
			host: "not-a-host",
			port: 8080,
			want: nil,
		},
		{
			name: "zero port disables derivation",
			host: "127.0.0.1",
			port: 0,
			want: nil,
		},
		{
			name: "negative port disables derivation",
			host: "127.0.0.1",
			port: -1,
			want: nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := ResolveAllowedOrigins(tc.host, tc.port, tc.explicit)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestValidateOrigin(t *testing.T) {
	t.Parallel()

	valid := []string{
		"https://toolhive.example.com",
		"http://localhost:8080",
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
		"HTTPS://Toolhive.Example.com",
		"https://toolhive.example.com/",
	}
	for _, o := range valid {
		assert.NoError(t, ValidateOrigin(o), o)
	}

	invalid := map[string]string{
		"":                                  "empty origin",
		"null":                              "not supported",
		"*":                                 "not supported",
		"toolhive.example.com":              "scheme must be http or https",
		"ftp://toolhive.example.com":        "scheme must be http or https",
		"https://":                          "missing host",
		"https://user@toolhive.example.com": "userinfo",
		"https://toolhive.example.com/ui":   "path, query or fragment",
		"https://toolhive.example.com?x=1":  "path, query or fragment",
		"https://toolhive.example.com#top":  "path, query or fragment",
		"http://localhost:port":             "not a URL",
	}
	for o, want := range invalid {
		err := ValidateOrigin(o)
		if assert.Error(t, err, o) {
			assert.Contains(t, err.Error(), want, o)
		}
	}
}
