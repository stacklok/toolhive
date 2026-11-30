// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package cors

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

const testOrigin = "http://localhost:6274"

// request builds a request with the given method and optional Origin /
// Access-Control-Request-Method headers (skipped when empty).
func request(method, origin, acrm string) *http.Request {
	req := httptest.NewRequest(method, "/mcp", nil)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if acrm != "" {
		req.Header.Set("Access-Control-Request-Method", acrm)
	}
	return req
}

// run applies the middleware to a stub next handler (which records whether it
// ran and writes 200 OK) and serves the given request.
func run(allowed []string, req *http.Request) (*httptest.ResponseRecorder, bool) {
	var nextCalled bool
	mw := NewHandler(allowed)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec, nextCalled
}

func TestEmptyAllowlistIsPassthrough(t *testing.T) {
	t.Parallel()
	rec, nextCalled := run(nil, request(http.MethodOptions, testOrigin, "POST"))
	assert.True(t, nextCalled, "next must run when the allowlist is empty")
	assert.Empty(t, rec.Header().Get("Access-Control-Allow-Origin"))
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestGenuinePreflightAllowedOrigin(t *testing.T) {
	t.Parallel()
	rec, nextCalled := run([]string{testOrigin}, request(http.MethodOptions, testOrigin, "POST"))

	assert.False(t, nextCalled, "a genuine preflight must be short-circuited, not passed through")
	assert.Equal(t, http.StatusNoContent, rec.Code)
	h := rec.Header()
	assert.Equal(t, testOrigin, h.Get("Access-Control-Allow-Origin"))
	assert.Equal(t, "GET, POST, DELETE, OPTIONS", h.Get("Access-Control-Allow-Methods"))
	assert.Equal(t, "true", h.Get("Access-Control-Allow-Credentials"))
	assert.Equal(t, "86400", h.Get("Access-Control-Max-Age"))
	assert.Contains(t, h.Get("Vary"), "Origin")

	// Modern MCP request + response headers must be advertised.
	assert.Contains(t, h.Get("Access-Control-Allow-Headers"), "Mcp-Session-Id")
	assert.Contains(t, h.Get("Access-Control-Allow-Headers"), "Mcp-Protocol-Version")
	assert.Contains(t, h.Get("Access-Control-Allow-Headers"), "Last-Event-ID")
	assert.Contains(t, h.Get("Access-Control-Expose-Headers"), "Mcp-Session-Id")
	assert.Contains(t, h.Get("Access-Control-Expose-Headers"), "Mcp-Protocol-Version")
	assert.Contains(t, h.Get("Access-Control-Expose-Headers"), "WWW-Authenticate")
}

func TestPreflightDisallowedOriginFallsThrough(t *testing.T) {
	t.Parallel()
	// A preflight from an untrusted origin must NOT be answered here; it falls
	// through so the downstream origin validator can reject it with 403.
	rec, nextCalled := run([]string{testOrigin}, request(http.MethodOptions, "http://evil.example", "POST"))
	assert.True(t, nextCalled, "preflight from a disallowed origin must pass through")
	assert.Empty(t, rec.Header().Get("Access-Control-Allow-Origin"))
}

func TestBareOptionsIsNotShortCircuited(t *testing.T) {
	t.Parallel()
	// OPTIONS without Access-Control-Request-Method is not a CORS preflight and
	// must pass through rather than be answered with 204.
	rec, nextCalled := run([]string{testOrigin}, request(http.MethodOptions, testOrigin, ""))
	assert.True(t, nextCalled, "a bare OPTIONS is not a preflight and must pass through")
	assert.Equal(t, http.StatusOK, rec.Code)
	// It is still an allowed origin, so the actual-response decoration applies.
	assert.Equal(t, testOrigin, rec.Header().Get("Access-Control-Allow-Origin"))
}

func TestActualRequestAllowedOriginDecorated(t *testing.T) {
	t.Parallel()
	rec, nextCalled := run([]string{testOrigin}, request(http.MethodPost, testOrigin, ""))
	assert.True(t, nextCalled)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, testOrigin, rec.Header().Get("Access-Control-Allow-Origin"))
	assert.Equal(t, "true", rec.Header().Get("Access-Control-Allow-Credentials"))
	assert.Contains(t, rec.Header().Get("Access-Control-Expose-Headers"), "WWW-Authenticate")
	assert.Contains(t, rec.Header().Get("Vary"), "Origin")
	// Preflight-only headers must NOT appear on an actual response.
	assert.Empty(t, rec.Header().Get("Access-Control-Allow-Methods"))
	assert.Empty(t, rec.Header().Get("Access-Control-Max-Age"))
}

func TestActualRequestDisallowedOriginUntouched(t *testing.T) {
	t.Parallel()
	rec, nextCalled := run([]string{testOrigin}, request(http.MethodPost, "http://evil.example", ""))
	assert.True(t, nextCalled)
	assert.Empty(t, rec.Header().Get("Access-Control-Allow-Origin"))
	assert.Empty(t, rec.Header().Get("Vary"))
}

func TestNoOriginHeaderIsPassthrough(t *testing.T) {
	t.Parallel()
	rec, nextCalled := run([]string{testOrigin}, request(http.MethodPost, "", ""))
	assert.True(t, nextCalled)
	assert.Empty(t, rec.Header().Get("Access-Control-Allow-Origin"))
}

func TestOriginMatchIsCaseInsensitiveOnSchemeAndHost(t *testing.T) {
	t.Parallel()
	// RFC 6454 §4: scheme and host are case-insensitive. The allowlist entry is
	// lower-case; a mixed-case request Origin must still match.
	rec, nextCalled := run([]string{"http://localhost:6274"}, request(http.MethodPost, "HTTP://LocalHost:6274", ""))
	assert.True(t, nextCalled)
	assert.Equal(t, "HTTP://LocalHost:6274", rec.Header().Get("Access-Control-Allow-Origin"),
		"the request's exact Origin value is reflected even when matched case-insensitively")
}

// TestReconcileDoesNotOverrideUpstreamCORS verifies that when a downstream
// handler (standing in for a reverse-proxied backend) already set CORS headers,
// this middleware leaves them intact instead of emitting a conflicting value.
func TestReconcileDoesNotOverrideUpstreamCORS(t *testing.T) {
	t.Parallel()
	mw := NewHandler([]string{testOrigin})
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "http://upstream.example")
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, request(http.MethodPost, testOrigin, ""))

	vals := rec.Header().Values("Access-Control-Allow-Origin")
	require.Len(t, vals, 1, "must not emit a second Access-Control-Allow-Origin")
	assert.Equal(t, "http://upstream.example", vals[0], "upstream CORS policy must be preserved")
}

// TestWrapperIsFlusher guards the SSE path: the streamable proxy type-asserts
// the ResponseWriter to http.Flusher, so the decorating wrapper must satisfy it.
func TestWrapperIsFlusher(t *testing.T) {
	t.Parallel()
	var sawFlusher bool
	mw := NewHandler([]string{testOrigin})
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, sawFlusher = w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder() // httptest.ResponseRecorder implements http.Flusher
	handler.ServeHTTP(rec, request(http.MethodPost, testOrigin, ""))
	assert.True(t, sawFlusher, "decorating wrapper must expose http.Flusher for SSE streaming")
}

func TestVaryOriginNotDuplicated(t *testing.T) {
	t.Parallel()
	mw := NewHandler([]string{testOrigin})
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Vary", "Origin") // upstream already varies on Origin
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, request(http.MethodPost, testOrigin, ""))
	assert.Equal(t, []string{"Origin"}, rec.Header().Values("Vary"), "Vary: Origin must not be duplicated")
}

func TestCreateMiddlewareRegistersHandler(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	runner := typesmocks.NewMockMiddlewareRunner(ctrl)
	runner.EXPECT().AddMiddleware(MiddlewareType, gomock.Any()).Times(1)

	params := MiddlewareParams{AllowedOrigins: []string{testOrigin}}
	raw, err := json.Marshal(params)
	require.NoError(t, err)

	err = CreateMiddleware(&types.MiddlewareConfig{Type: MiddlewareType, Parameters: raw}, runner)
	require.NoError(t, err)
}

func TestCreateMiddlewareRejectsBadParams(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	runner := typesmocks.NewMockMiddlewareRunner(ctrl)
	err := CreateMiddleware(&types.MiddlewareConfig{Type: MiddlewareType, Parameters: []byte("not json")}, runner)
	require.Error(t, err)
}
