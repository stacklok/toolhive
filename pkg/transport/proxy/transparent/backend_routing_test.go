// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package transparent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/transport/session"
)

// startProxy starts a streamable-HTTP TransparentProxy for routing and recovery tests.
func startProxy(t *testing.T, targetURL string, options ...Option) (proxy *TransparentProxy, addr string) {
	t.Helper()
	proxy = NewTransparentProxyWithOptions(
		"127.0.0.1", 0, targetURL,
		nil, nil, nil,
		false, false, "streamable-http",
		nil, nil, nil, "", false,
		nil,
		options...,
	)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(func() {
		cancel()
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = proxy.Stop(stopCtx)
	})
	require.NoError(t, proxy.Start(ctx))
	addr = proxy.listener.Addr().String()
	return proxy, addr
}

func TestConsentCookieOutbound(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		strip bool
		want  []string
	}{
		{"embedded auth server", true, []string{"backend", "__Host-thv_consentish", "second"}},
		{"ordinary proxy", false, []string{"backend", "__Host-thv_consent_a", "__Host-thv_consentish", "second", "__Host-thv_consent_nonhex", "__Host-thv_consent_a"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for _, cookie := range r.Cookies() {
					got = append(got, cookie.Name)
				}
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(backend.Close)

			var options []Option
			if tt.strip {
				options = append(options, WithStripConsentCookie())
			}
			proxy, _ := startProxy(t, backend.URL, options...)
			req := httptest.NewRequest(http.MethodPost, "http://proxy/mcp",
				strings.NewReader(`{"jsonrpc":"2.0","method":"tools/list"}`))
			req.Header["Cookie"] = []string{
				"backend=one; __Host-thv_consent_a=secret; __Host-thv_consentish=ok",
				"second=two; __Host-thv_consent_nonhex=another; __Host-thv_consent_a=duplicate",
			}
			original := req.Header.Clone()
			rec := httptest.NewRecorder()
			proxy.server.Handler.ServeHTTP(rec, req)
			require.Equal(t, http.StatusOK, rec.Code)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, original, req.Header, "inbound headers must remain unchanged")
		})
	}
}

func TestStripConsentCookieWhitespace(t *testing.T) {
	t.Parallel()
	header := http.Header{"Cookie": {"backend=one; __Host-thv_consent_a =secret; other=two"}, "cOoKiE": {"__Host-thv_consent_?=x; safe=y"}}
	stripConsentCookie(header)
	assert.ElementsMatch(t, []string{"backend=one; other=two", " safe=y"}, header["Cookie"])
}

func TestStripConsentCookieRemovesAllFamilyHeaders(t *testing.T) {
	t.Parallel()
	header := http.Header{
		"Cookie": {"__Host-thv_consent_a=one; __Host-thv_consent_nonhex =two", "__Host-thv_consent_a=duplicate"},
		"cOoKiE": {"__Host-thv_consent_?=three"},
	}
	stripConsentCookie(header)
	require.Empty(t, header)
}

func TestConsentCookieRedirectAndRecovery(t *testing.T) {
	t.Parallel()
	const backendCookie = "backend=one; __Host-thv_consentish=ok"
	assertCookies := func(t *testing.T, r *http.Request) {
		t.Helper()
		var names []string
		for _, cookie := range r.Cookies() {
			names = append(names, cookie.Name)
		}
		assert.Equal(t, []string{"backend", "__Host-thv_consentish"}, names)
	}

	t.Run("redirect", func(t *testing.T) {
		t.Parallel()
		var hits int
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assertCookies(t, r)
			hits++
			if r.URL.Path == "/mcp" {
				w.Header().Set("Location", "/final")
				w.WriteHeader(http.StatusTemporaryRedirect)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(backend.Close)
		proxy, _ := startProxy(t, backend.URL, WithStripConsentCookie())
		req := httptest.NewRequest(http.MethodPost, "http://proxy/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","method":"tools/list"}`))
		req.Header["Cookie"] = []string{backendCookie, "__Host-thv_consent_a=secret; __Host-thv_consent_z=other"}
		original := req.Header.Clone()
		rec := httptest.NewRecorder()
		proxy.server.Handler.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, 2, hits)
		assert.Equal(t, original, req.Header)
	})

	t.Run("reinitialize and replay", func(t *testing.T) {
		t.Parallel()
		var hits int
		stale := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assertCookies(t, r)
			w.WriteHeader(http.StatusNotFound)
		}))
		t.Cleanup(stale.Close)
		fresh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), `"initialize"`) {
				assert.Empty(t, r.Cookies(), "recovery initialize must not forward cookies")
				w.Header().Set("Mcp-Session-Id", uuid.NewString())
			} else {
				assertCookies(t, r)
			}
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(fresh.Close)
		proxy, _ := startProxy(t, fresh.URL, WithStripConsentCookie())
		sid := uuid.NewString()
		sess := session.NewProxySession(sid)
		sess.SetMetadata(sessionMetadataBackendURL, stale.URL)
		sess.SetMetadata(sessionMetadataInitBody, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
		sess.SetMetadata(session.MetadataKeyIdentityBinding, "unauthenticated")
		require.NoError(t, proxy.sessionManager.AddSession(sess))
		req := httptest.NewRequest(http.MethodPost, "http://proxy/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","method":"tools/list"}`))
		req.Header.Set("Mcp-Session-Id", sid)
		req.Header["Cookie"] = []string{backendCookie, "__Host-thv_consent_a=secret; __Host-thv_consent_z=other"}
		original := req.Header.Clone()
		rec := httptest.NewRecorder()
		proxy.server.Handler.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, 2, hits, "reinitialize and replay must both use sanitized headers")
		assert.Equal(t, original, req.Header)
	})
}

// TestRewriteRoutesViaBackendURL verifies that a request with a session whose
// metadata contains "backend_url" is forwarded to that URL, not the static targetURI.
func TestRewriteRoutesViaBackendURL(t *testing.T) {
	t.Parallel()

	var specificHit atomic.Bool
	var specificPath atomic.Value
	specificBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		specificHit.Store(true)
		specificPath.Store(r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	defer specificBackend.Close()

	var defaultHit atomic.Bool
	defaultBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		defaultHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer defaultBackend.Close()

	proxy, addr := startProxy(t, defaultBackend.URL)

	// Pre-populate a session with backend_url pointing to specificBackend
	sessionID := uuid.New().String()
	sess := session.NewProxySession(sessionID)
	sess.SetMetadata(sessionMetadataBackendURL, specificBackend.URL)
	sess.SetMetadata(session.MetadataKeyIdentityBinding, "unauthenticated") // Auth-disabled fixture.
	require.NoError(t, proxy.sessionManager.AddSession(sess))

	ctx := context.Background()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://"+addr+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","method":"tools/list"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", sessionID)

	resp, err := newTestClient(t).Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	require.True(t, specificHit.Load(), "request should have been forwarded to specificBackend")
	assert.False(t, defaultHit.Load(), "request should NOT have been forwarded to defaultBackend")
	assert.Equal(t, "/mcp", specificPath.Load(), "original request path should be preserved after backend_url rewrite")
}

// TestRewriteFallsBackToStaticTargetWhenNoBackendURL verifies that a request
// with a session that has no "backend_url" metadata is forwarded to the static targetURI.
func TestRewriteFallsBackToStaticTargetWhenNoBackendURL(t *testing.T) {
	t.Parallel()

	var defaultHit atomic.Bool
	defaultBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		defaultHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer defaultBackend.Close()

	proxy, addr := startProxy(t, defaultBackend.URL)

	// Session with no backend_url — should fall back to static target
	sessionID := uuid.New().String()
	sess := session.NewProxySession(sessionID)
	sess.SetMetadata(session.MetadataKeyIdentityBinding, "unauthenticated") // Auth-disabled fixture.
	require.NoError(t, proxy.sessionManager.AddSession(sess))

	ctx := context.Background()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://"+addr+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","method":"tools/list"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", sessionID)

	resp, err := newTestClient(t).Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	assert.True(t, defaultHit.Load(), "request should have been forwarded to the static defaultBackend")
}

// TestRewriteFallsBackToStaticTargetForNonAbsoluteBackendURL verifies that a
// session whose backend_url is a relative/schemeless URL (e.g. "mcp-server-0:8080")
// does NOT overwrite the outbound URL's scheme/host; the request falls back to
// the static targetURI instead of silently routing to an empty host.
func TestRewriteFallsBackToStaticTargetForNonAbsoluteBackendURL(t *testing.T) {
	t.Parallel()

	var defaultHit atomic.Bool
	defaultBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		defaultHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer defaultBackend.Close()

	proxy, addr := startProxy(t, defaultBackend.URL)

	// Session with a schemeless "host:port" backend_url — url.Parse succeeds
	// but returns empty Scheme and Host, which must not corrupt the outbound URL.
	sessionID := uuid.New().String()
	sess := session.NewProxySession(sessionID)
	sess.SetMetadata(sessionMetadataBackendURL, "mcp-server-0:8080")
	sess.SetMetadata(session.MetadataKeyIdentityBinding, "unauthenticated") // Auth-disabled fixture.
	require.NoError(t, proxy.sessionManager.AddSession(sess))

	ctx := context.Background()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://"+addr+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","method":"tools/list"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", sessionID)

	resp, err := newTestClient(t).Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	assert.True(t, defaultHit.Load(), "request should have fallen back to the static defaultBackend")
}

// TestRoundTripReturns404ForUnknownSession verifies that a non-initialize
// request with an unrecognized session ID is rejected with HTTP 404 and a
// JSON-RPC error body containing code -32001 for MCP session recovery.
func TestRoundTripReturns404ForUnknownSession(t *testing.T) {
	t.Parallel()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	tt := newTracingTransport(newTestTransport(t), NewTransparentProxyWithOptions(
		"localhost", 0, backend.URL,
		nil, nil, nil,
		false, false, "sse",
		nil, nil, nil, "", false,
		nil,
	))

	req, err := http.NewRequest(http.MethodPost, backend.URL+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","method":"tools/list"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", uuid.New().String()) // unknown

	resp, err := tt.RoundTrip(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Contains(t, string(body), `"code":-32001`)
}

// TestRoundTrip404EchoesRequestID pins #5945: the unknown-session 404 must echo
// the incoming JSON-RPC id so a client correlating responses by id can match the
// error to the request that caused it. Before the fix the transparent proxy
// hardcoded a null id here, while the sibling classification-error path on the
// same RoundTrip already echoed it.
//
// Note TestRoundTripReturns404ForUnknownSession above cannot catch this: its body
// carries no "id" key either way, so it can't tell a present-but-omitted id apart
// from this test's cases.
func TestRoundTrip404EchoesRequestID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		body      string
		wantIDKey bool
		wantID    string // only checked when wantIDKey
	}{
		{
			name:      "numeric id is echoed verbatim",
			body:      `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`,
			wantIDKey: true,
			wantID:    `"id":7`,
		},
		{
			name:      "string id is echoed verbatim",
			body:      `{"jsonrpc":"2.0","id":"abc-123","method":"tools/list"}`,
			wantIDKey: true,
			wantID:    `"id":"abc-123"`,
		},
		{
			// A notification has no id by definition. MCP encodes that by
			// omitting the "id" key entirely, not by emitting null.
			name:      "notification omits the id key",
			body:      `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			wantIDKey: false,
		},
		{
			// An explicit null ID is rejected before session routing.
			name:      "explicit null id is rejected without echoing it",
			body:      `{"jsonrpc":"2.0","id":null,"method":"tools/list"}`,
			wantIDKey: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				// Reaching the backend would mean the guard did not fire; the
				// assertions below would fail on the 200 that results.
				w.WriteHeader(http.StatusOK)
			}))
			defer backend.Close()

			tt2 := newTracingTransport(newTestTransport(t), NewTransparentProxyWithOptions(
				"localhost", 0, backend.URL,
				nil, nil, nil,
				false, false, "sse",
				nil, nil, nil, "", false,
				nil,
			))

			req, err := http.NewRequest(http.MethodPost, backend.URL+"/mcp", strings.NewReader(tt.body))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Mcp-Session-Id", uuid.New().String()) // unknown to the store

			resp, err := tt2.RoundTrip(req)
			require.NoError(t, err)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			_ = resp.Body.Close()

			if strings.Contains(tt.body, `"id":null`) {
				require.Equal(t, http.StatusBadRequest, resp.StatusCode)
				assert.Contains(t, string(body), `"code":-32600`)
			} else {
				require.Equal(t, http.StatusNotFound, resp.StatusCode)
				assert.Contains(t, string(body), `"code":-32001`)
			}

			// The body must remain a single valid JSON-RPC error object -- echoing
			// a raw id must not corrupt the envelope.
			var decoded map[string]any
			require.NoError(t, json.Unmarshal(body, &decoded))
			assert.Equal(t, "2.0", decoded["jsonrpc"])

			_, ok := decoded["id"]
			assert.Equal(t, tt.wantIDKey, ok, `"id" key presence`)
			if tt.wantIDKey {
				assert.Contains(t, string(body), tt.wantID)
			}
		})
	}
}

// TestRoundTripAllowsInitializeWithUnknownSession verifies that an initialize
// call is forwarded even when its Mcp-Session-Id is not yet in the session store.
func TestRoundTripAllowsInitializeWithUnknownSession(t *testing.T) {
	t.Parallel()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Mcp-Session-Id", uuid.New().String())
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	tt := newTracingTransport(newTestTransport(t), NewTransparentProxyWithOptions(
		"localhost", 0, backend.URL,
		nil, nil, nil,
		false, false, "streamable-http",
		nil, nil, nil, "", false,
		nil,
	))

	req, err := http.NewRequest(http.MethodPost, backend.URL+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", uuid.New().String()) // unknown but initialize

	resp, err := tt.RoundTrip(req)
	require.NoError(t, err)
	require.NotEqual(t, http.StatusBadRequest, resp.StatusCode)
	_ = resp.Body.Close()
}

// TestRoundTripRejectsBatch verifies that the transparent proxy rejects JSON-RPC
// batches with an HTTP 400 "Invalid Request" (-32600) instead of forwarding them
// to the backend. Batching was removed in MCP 2025-06-18; forwarding a batch
// would let its nested calls bypass authz/audit/tool-filtering (see #5745).
// Rejection is Content-Type-independent: a batch under a non-JSON content type
// must be rejected too, even without ParsingMiddleware. The
// backend fails the test if it is ever reached.
func TestRoundTripRejectsBatch(t *testing.T) {
	t.Parallel()

	backend := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Error("backend must not be reached: batch should be rejected at the proxy")
	}))
	t.Cleanup(backend.Close)

	tests := []struct {
		name        string
		body        string
		contentType string
	}{
		{
			name:        "batch containing initialize",
			body:        `[{"method":"initialize"},{"method":"tools/list"}]`,
			contentType: "application/json",
		},
		{
			name:        "batch of tool calls",
			body:        `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"danger"}}]`,
			contentType: "application/json",
		},
		{
			name:        "batch under non-json content type",
			body:        `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"danger"}}]`,
			contentType: "text/plain",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			transport := newTracingTransport(newTestTransport(t), NewTransparentProxyWithOptions(
				"localhost", 0, backend.URL,
				nil, nil, nil,
				false, false, "sse",
				nil, nil, nil, "", false,
				nil,
			))

			req, err := http.NewRequest(http.MethodPost, backend.URL+"/mcp", strings.NewReader(tt.body))
			require.NoError(t, err)
			req.Header.Set("Content-Type", tt.contentType)
			req.Header.Set("Mcp-Session-Id", uuid.New().String())

			resp, err := transport.RoundTrip(req)
			require.NoError(t, err)
			defer resp.Body.Close()

			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			assert.Contains(t, string(body), `"code":-32600`)

			// A batch has no single request id to echo. MCP encodes that by
			// omitting the "id" key entirely (schema/2025-11-25 types the
			// error response id as optional, not nullable), never as null --
			// a substring check for "id":null would miss the key being
			// present-but-null, so the key's absence is checked directly.
			var parsed map[string]any
			require.NoError(t, json.Unmarshal(body, &parsed))
			_, hasID := parsed["id"]
			assert.False(t, hasID, `"id" key must be omitted, not present as null`)
		})
	}
}

// TestRoundTripStoresBackendURLOnInitialize verifies that when an initialize
// response returns Mcp-Session-Id, the created session's backend_url = p.targetURI.
func TestRoundTripStoresBackendURLOnInitialize(t *testing.T) {
	t.Parallel()

	sessionID := uuid.New().String()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Mcp-Session-Id", sessionID)
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	proxy, addr := startProxy(t, backend.URL)

	ctx := context.Background()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://"+addr+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	resp, err := newTestClient(t).Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	sess, ok := proxy.sessionManager.Get(normalizeSessionID(sessionID))
	require.True(t, ok, "session should have been created by RoundTrip")
	backendURL, ok := sess.GetMetadataValue(sessionMetadataBackendURL)
	require.True(t, ok, "session should have backend_url metadata")
	assert.Equal(t, backend.URL, backendURL)
}

// TestRoundTripStoresInitBodyOnInitialize verifies that the raw JSON-RPC initialize
// request body is stored in session metadata so the proxy can transparently
// re-initialize the backend session if the pod is later replaced.
func TestRoundTripStoresInitBodyOnInitialize(t *testing.T) {
	t.Parallel()

	sessionID := uuid.New().String()
	const initBody = `{"jsonrpc":"2.0","id":1,"method":"initialize"}`
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Mcp-Session-Id", sessionID)
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	proxy, addr := startProxy(t, backend.URL)

	ctx := context.Background()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://"+addr+"/mcp",
		strings.NewReader(initBody))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	resp, err := newTestClient(t).Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	sess, ok := proxy.sessionManager.Get(normalizeSessionID(sessionID))
	require.True(t, ok, "session should have been created")
	stored, exists := sess.GetMetadataValue(sessionMetadataInitBody)
	require.True(t, exists, "init_body should be stored in session metadata")
	assert.Equal(t, initBody, stored)
}

// TestRoundTripReinitializesOnBackend404 verifies that when the backend pod returns
// 404 (session lost after restart on the same IP), the proxy transparently
// re-initializes the backend session and replays the original request — client sees 200.
func TestRoundTripReinitializesOnBackend404(t *testing.T) {
	t.Parallel()

	// staleBackend simulates a pod that has lost its in-memory session state.
	var staleHit atomic.Int32
	staleBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		staleHit.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer staleBackend.Close()

	// freshBackend simulates a healthy pod: returns a session ID on initialize
	// and 200 for all other requests.
	freshSessionID := uuid.New().String()
	var freshHit atomic.Int32
	freshBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		freshHit.Add(1)
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"initialize"`) {
			w.Header().Set("Mcp-Session-Id", freshSessionID)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer freshBackend.Close()

	// targetURI (ClusterIP) points to freshBackend; the session has staleBackend as backend_url.
	proxy, addr := startProxy(t, freshBackend.URL)

	clientSessionID := uuid.New().String()
	sess := session.NewProxySession(clientSessionID)
	sess.SetMetadata(sessionMetadataBackendURL, staleBackend.URL)
	sess.SetMetadata(sessionMetadataInitBody, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	sess.SetMetadata(session.MetadataKeyIdentityBinding, "unauthenticated") // Auth-disabled fixture.
	require.NoError(t, proxy.sessionManager.AddSession(sess))

	ctx := context.Background()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://"+addr+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","method":"tools/list"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", clientSessionID)

	resp, err := newTestClient(t).Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode, "client should see 200 after transparent re-init")
	assert.GreaterOrEqual(t, staleHit.Load(), int32(1), "stale backend should have been hit")
	assert.GreaterOrEqual(t, freshHit.Load(), int32(2), "fresh backend should receive initialize + replay")

	// Session should now have backend_sid mapping to the new backend session.
	updated, ok := proxy.sessionManager.Get(normalizeSessionID(clientSessionID))
	require.True(t, ok, "session should still exist after re-init")
	backendSID, exists := updated.GetMetadataValue(sessionMetadataBackendSID)
	require.True(t, exists, "backend_sid should be set after re-init")
	assert.Equal(t, freshSessionID, backendSID, "backend_sid must be the raw value the backend issued, not normalized")
}

// TestRoundTripReinitializesPreservesNonUUIDBackendSessionID verifies that when the
// backend issues a non-UUID Mcp-Session-Id on re-initialization, the proxy stores
// and forwards the raw value — not a UUID v5 hash of it — on all subsequent requests.
//
// The normalization bug only manifests on the request AFTER the replay: the replay
// sets Mcp-Session-Id directly from newBackendSID (bypassing Rewrite), but subsequent
// requests go through the Rewrite closure which reads backend_sid from session metadata.
// If backend_sid was stored as normalizeSessionID(newBackendSID), Rewrite would send
// the wrong (hashed) value and the backend would reject every subsequent request.
func TestRoundTripReinitializesPreservesNonUUIDBackendSessionID(t *testing.T) {
	t.Parallel()

	// Non-UUID opaque token, as some MCP servers issue.
	const nonUUIDSessionID = "opaque-session-token-abc123"

	staleBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer staleBackend.Close()

	// receivedSIDs tracks Mcp-Session-Id values arriving on non-initialize requests,
	// in order. Index 0 = replay (direct from reinitializeAndReplay), index 1 = second
	// client request (routed through Rewrite reading backend_sid from session metadata).
	var (
		receivedMu   sync.Mutex
		receivedSIDs []string
	)
	freshBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"initialize"`) {
			w.Header().Set("Mcp-Session-Id", nonUUIDSessionID)
			w.WriteHeader(http.StatusOK)
			return
		}
		receivedMu.Lock()
		receivedSIDs = append(receivedSIDs, r.Header.Get("Mcp-Session-Id"))
		receivedMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer freshBackend.Close()

	proxy, addr := startProxy(t, freshBackend.URL)

	clientSessionID := uuid.New().String()
	sess := session.NewProxySession(clientSessionID)
	sess.SetMetadata(sessionMetadataBackendURL, staleBackend.URL)
	sess.SetMetadata(sessionMetadataInitBody, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	sess.SetMetadata(session.MetadataKeyIdentityBinding, "unauthenticated") // Auth-disabled fixture.
	require.NoError(t, proxy.sessionManager.AddSession(sess))

	doRequest := func() *http.Response {
		ctx := context.Background()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			"http://"+addr+"/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","method":"tools/list"}`))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Mcp-Session-Id", clientSessionID)
		resp, err := newTestClient(t).Do(req)
		require.NoError(t, err)
		return resp
	}

	// First request: triggers re-init. The replay (inside reinitializeAndReplay) sets
	// Mcp-Session-Id directly, so receivedSIDs[0] is always the raw value regardless
	// of what is stored in session metadata.
	resp1 := doRequest()
	_ = resp1.Body.Close()
	require.Equal(t, http.StatusOK, resp1.StatusCode)

	// Second request: goes through the Rewrite closure, which reads backend_sid from
	// session metadata. This is where the normalization bug manifests — if backend_sid
	// was stored as normalizeSessionID(nonUUIDSessionID), Rewrite would forward the
	// wrong hashed value and receivedSIDs[1] would not equal nonUUIDSessionID.
	resp2 := doRequest()
	_ = resp2.Body.Close()
	require.Equal(t, http.StatusOK, resp2.StatusCode)

	receivedMu.Lock()
	defer receivedMu.Unlock()
	require.Len(t, receivedSIDs, 2, "fresh backend should have received replay + second request")
	assert.Equal(t, nonUUIDSessionID, receivedSIDs[0], "replay must forward raw non-UUID session ID")
	assert.Equal(t, nonUUIDSessionID, receivedSIDs[1], "subsequent request via Rewrite must forward raw non-UUID session ID")
}

// TestRoundTripReinitializesAfterPriorReinit verifies that re-initialization
// triggers correctly on a second failure when the session already has a
// backend_sid from a prior re-init. Without the clientSID capture fix,
// RoundTrip rewrites the header to backend_sid before calling reinitializeAndReplay,
// which then looks up the session by the (wrong) backend SID and finds nothing.
func TestRoundTripReinitializesAfterPriorReinit(t *testing.T) {
	t.Parallel()

	firstBackendSID := uuid.New().String()
	secondBackendSID := uuid.New().String()

	// staleBackend: returns 404 to trigger re-init.
	staleBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer staleBackend.Close()

	var freshHit atomic.Int32
	freshBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		freshHit.Add(1)
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"initialize"`) {
			w.Header().Set("Mcp-Session-Id", secondBackendSID)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer freshBackend.Close()

	proxy, addr := startProxy(t, freshBackend.URL)

	// Session pre-populated as if a prior re-init already happened:
	// backend_url points to staleBackend, backend_sid is set to firstBackendSID.
	clientSessionID := uuid.New().String()
	sess := session.NewProxySession(clientSessionID)
	sess.SetMetadata(sessionMetadataBackendURL, staleBackend.URL)
	sess.SetMetadata(sessionMetadataInitBody, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	sess.SetMetadata(sessionMetadataBackendSID, firstBackendSID)
	sess.SetMetadata(session.MetadataKeyIdentityBinding, "unauthenticated") // Auth-disabled fixture.
	require.NoError(t, proxy.sessionManager.AddSession(sess))

	ctx := context.Background()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://"+addr+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","method":"tools/list"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", clientSessionID)

	resp, err := newTestClient(t).Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode,
		"client should see 200: re-init must use client SID for session lookup, not backend SID")
	assert.GreaterOrEqual(t, freshHit.Load(), int32(2),
		"fresh backend should receive re-initialize + replay")
}

// TestRoundTripReinitializesOnDialError verifies that when the proxy cannot reach
// the stored pod IP (dial error — pod rescheduled to a new IP), it transparently
// re-initializes the backend session via the ClusterIP and replays the original
// request — the client sees a 200.
func TestRoundTripReinitializesOnDialError(t *testing.T) {
	t.Parallel()

	freshSessionID := uuid.New().String()
	var freshHit atomic.Int32
	freshBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		freshHit.Add(1)
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"initialize"`) {
			w.Header().Set("Mcp-Session-Id", freshSessionID)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer freshBackend.Close()

	proxy, addr := startProxy(t, freshBackend.URL)

	clientSessionID := uuid.New().String()
	sess := session.NewProxySession(clientSessionID)
	sess.SetMetadata(sessionMetadataBackendURL, unreachableURL)
	sess.SetMetadata(sessionMetadataInitBody, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	sess.SetMetadata(session.MetadataKeyIdentityBinding, "unauthenticated") // Auth-disabled fixture.
	require.NoError(t, proxy.sessionManager.AddSession(sess))

	ctx := context.Background()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://"+addr+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","method":"tools/list"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", clientSessionID)

	resp, err := newTestClient(t).Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode, "client should see 200 after transparent re-init on dial error")
	assert.GreaterOrEqual(t, freshHit.Load(), int32(2), "fresh backend should receive initialize + replay")
}

// TestRoundTripStripsSessionIDFromInitialize verifies that a client-initiated
// initialize reaches the backend with no Mcp-Session-Id header, whether or not
// the session it carries maps to a backend session ID recorded by a prior
// transparent re-initialization.
//
// MCP requires a re-initializing client to "start a new session by sending a
// new InitializeRequest without a session ID attached". Forwarding the client's
// session ID — or the backend SID mapped from it — hands an already-initialized
// backend session a second handshake, which go-sdk v1.7+ rejects with
// `duplicate "initialize" received`, turning a client-side handshake retry into
// a hard failure.
func TestRoundTripStripsSessionIDFromInitialize(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		priorBackend bool // session carries a backend_sid from an earlier re-init
	}{
		{name: "session mapped to a backend SID", priorBackend: true},
		{name: "session with no backend SID", priorBackend: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var mu sync.Mutex
			var receivedSIDs []string
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				receivedSIDs = append(receivedSIDs, r.Header.Get("Mcp-Session-Id"))
				mu.Unlock()
				w.Header().Set("Mcp-Session-Id", uuid.New().String())
				w.WriteHeader(http.StatusOK)
			}))
			defer backend.Close()

			proxy, addr := startProxy(t, backend.URL)

			clientSessionID := uuid.New().String()
			sess := session.NewProxySession(clientSessionID)
			if tt.priorBackend {
				sess.SetMetadata(sessionMetadataBackendSID, uuid.New().String())
			}
			sess.SetMetadata(session.MetadataKeyIdentityBinding, "unauthenticated") // Auth-disabled fixture.
			require.NoError(t, proxy.sessionManager.AddSession(sess))

			ctx := context.Background()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost,
				"http://"+addr+"/mcp",
				strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Mcp-Session-Id", clientSessionID)

			resp, err := newTestClient(t).Do(req)
			require.NoError(t, err)
			_ = resp.Body.Close()

			mu.Lock()
			defer mu.Unlock()
			require.Len(t, receivedSIDs, 1, "backend should receive exactly one request")
			assert.Empty(t, receivedSIDs[0], "initialize must reach the backend with no Mcp-Session-Id")
		})
	}
}

// TestInitializeDoesNotConsultSuppliedSession verifies that initialize ignores a
// stale supplied SID, routes to the service, and never unpins the owner's session.
func TestInitializeDoesNotConsultSuppliedSession(t *testing.T) {
	t.Parallel()

	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.Header().Set("Mcp-Session-Id", uuid.New().String())
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	proxy, addr := startProxy(t, target.URL)

	clientSessionID := uuid.New().String()
	sess := session.NewProxySession(clientSessionID)
	sess.SetMetadata(sessionMetadataBackendURL, unreachableURL)
	sess.SetMetadata(sessionMetadataInitBody, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	sess.SetMetadata(session.MetadataKeyIdentityBinding, "unauthenticated") // Auth-disabled fixture.
	require.NoError(t, proxy.sessionManager.AddSession(sess))

	ctx := context.Background()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://"+addr+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", clientSessionID)

	// A dedicated client, not http.DefaultClient: the shared transport pools
	// keep-alive connections across the package's parallel tests, and reusing
	// one whose proxy has since been closed surfaces here as a transport error.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, int32(1), targetHits.Load(),
		"initialize must route directly to the service without consulting the supplied session")

	updated, ok := proxy.sessionManager.Get(normalizeSessionID(clientSessionID))
	require.True(t, ok, "supplied session must remain untouched")
	backendURL, exists := updated.GetMetadataValue(sessionMetadataBackendURL)
	require.True(t, exists, "backend_url should still be set")
	assert.Equal(t, unreachableURL, backendURL,
		"initialize must not mutate the owner session even when its pin is stale")
}

// newTestTransport returns a transport of the test's own. httptest.Server.Close
// calls CloseIdleConnections on http.DefaultTransport, which breaks requests
// that other parallel tests in this package have in flight on that transport.
func newTestTransport(t *testing.T) *http.Transport {
	t.Helper()
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	return transport
}

// newTestClient returns a client that sends through newTestTransport.
func newTestClient(t *testing.T) *http.Client {
	t.Helper()
	return &http.Client{Transport: newTestTransport(t)}
}
