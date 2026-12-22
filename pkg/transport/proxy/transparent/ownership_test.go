// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package transparent

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/redisconn"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/sessionbinding"
	"github.com/stacklok/toolhive/pkg/transport/session"
	sessionredis "github.com/stacklok/toolhive/pkg/transport/session/redisstore"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

func TestSessionOwnershipHTTP(t *testing.T) {
	t.Parallel()
	for _, transport := range []string{"sse", "streamable-http"} {
		t.Run(transport, func(t *testing.T) {
			t.Parallel()
			const sid = "backend-opaque-session"
			var backendCalls atomic.Int32
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				backendCalls.Add(1)
				if r.URL.Path == "/sse" {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, "event: endpoint\ndata: /messages?sessionId="+sid+"\n\n")
					w.(http.Flusher).Flush()
					<-r.Context().Done()
					return
				}
				body, _ := io.ReadAll(r.Body)
				if strings.Contains(string(body), `"initialize"`) {
					w.Header().Set("Mcp-Session-Id", sid)
				}
				w.WriteHeader(200)
			}))
			t.Cleanup(backend.Close)
			authenticate := types.NamedMiddleware{Name: "test-auth", Function: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					token := r.Header.Get("Authorization")
					if token == "" {
						http.Error(w, "Unauthorized", http.StatusUnauthorized)
						return
					}
					iss, sub := "issuer", "owner"
					if token == "foreign" {
						sub = "foreign"
					}
					if token == "other-issuer" {
						iss = "other"
					}
					identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Claims: map[string]any{"iss": iss, "sub": sub}}, Token: token}
					r = r.WithContext(auth.WithIdentity(r.Context(), identity))
					// Outbound rewriting must never be used as the source of ownership.
					r.Header.Set("Authorization", "backend-credential")
					next.ServeHTTP(w, r)
				})
			}}
			proxy := NewTransparentProxy("127.0.0.1", 0, backend.URL, nil, nil, nil, false, false, transport, nil, nil, "", false, authenticate)
			require.NoError(t, proxy.Start(t.Context()))
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				require.NoError(t, proxy.Stop(ctx))
			})
			base := "http://" + proxy.listener.Addr().String()
			client := &http.Client{Transport: newTestTransport(t), Timeout: 5 * time.Second}
			send := func(method, path, token, header, body string) *http.Response {
				t.Helper()
				req, err := http.NewRequestWithContext(t.Context(), method, base+path, strings.NewReader(body))
				require.NoError(t, err)
				req.Header.Set("Authorization", token)
				req.Header.Set("Content-Type", "application/json")
				if header != "" {
					req.Header.Set("Mcp-Session-Id", header)
				}
				resp, err := client.Do(req)
				require.NoError(t, err)
				return resp
			}
			path, header := "/mcp", sid
			if transport == "sse" {
				resp := send(http.MethodGet, "/sse", "owner", "", "")
				require.Equal(t, 200, resp.StatusCode)
				t.Cleanup(func() { _ = resp.Body.Close() })
				scanner := bufio.NewScanner(resp.Body)
				require.True(t, scanner.Scan())
				require.Equal(t, "event: endpoint", scanner.Text())
				require.True(t, scanner.Scan())
				require.Equal(t, "data: /messages?sessionId="+sid, scanner.Text())
				path, header = "/messages?sessionId="+sid, ""
			} else {
				resp := send(http.MethodPost, "/mcp", "owner", "", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
				require.Equal(t, 200, resp.StatusCode)
				require.Equal(t, sid, resp.Header.Get("Mcp-Session-Id"))
				require.NoError(t, resp.Body.Close())
			}
			binding, err := proxy.sessionManager.LookupOwner(t.Context(), normalizeSessionID(sid))
			require.NoError(t, err)
			require.Equal(t, "issuer\x00owner", binding)
			before := backendCalls.Load()
			for _, token := range []string{"foreign", "other-issuer", ""} {
				for _, method := range []string{http.MethodGet, http.MethodDelete, http.MethodPost} {
					for _, body := range []string{`{"jsonrpc":"2.0","method":"notifications/initialized"}`, `{"jsonrpc":"2.0","id":1,"result":{}}`, modernToolsCallBody} {
						resp := send(method, path, token, header, body)
						data, err := io.ReadAll(resp.Body)
						require.NoError(t, err)
						require.NoError(t, resp.Body.Close())
						want := 404
						if token == "" {
							want = 401
						}
						if transport == "sse" && method == http.MethodDelete {
							// Legacy SSE has no DELETE, so the proxy refuses it
							// before authentication runs.
							want = http.StatusMethodNotAllowed
						}
						require.Equal(t, want, resp.StatusCode)
						require.NotContains(t, string(data), sid)
						require.NotContains(t, string(data), "issuer")
						require.Equal(t, before, backendCalls.Load(), "foreign request must never route, send, delete or recover")
					}
				}
			}
			// A conflicting backend SSE endpoint must never reach the second principal.
			if transport == "sse" {
				conflicting := send(http.MethodGet, "/sse", "foreign", "", "")
				data, _ := io.ReadAll(conflicting.Body) // The proxy deliberately terminates the stream.
				require.NoError(t, conflicting.Body.Close())
				require.NotContains(t, string(data), sid)
			}
			// Reusing a conflicting ID in a new backend response must not publish it.
			resp := send(http.MethodPost, "/mcp", "foreign", sid, `{"jsonrpc":"2.0","id":2,"method":"initialize"}`)
			require.Equal(t, 404, resp.StatusCode)
			require.Empty(t, resp.Header.Get("Mcp-Session-Id"))
			require.NoError(t, resp.Body.Close())
			stillOwner, err := proxy.sessionManager.LookupOwner(t.Context(), normalizeSessionID(sid))
			require.NoError(t, err)
			require.Equal(t, binding, stillOwner)
			resp = send(http.MethodPost, path, "refreshed", header, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
			require.Equal(t, 200, resp.StatusCode)
			require.NoError(t, resp.Body.Close())
			owner := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Claims: map[string]any{"iss": "issuer", "sub": "owner"}}, Token: "refreshed"}
			require.NoError(t, sessionbinding.Validate(stillOwner, owner))
		})
	}
}

func TestDelegatedSessionOwnershipThroughLoadIfOwner(t *testing.T) {
	t.Parallel()

	const sid = "delegated-backend-session"
	const backend = "http://backend.example.com"
	proxy := NewTransparentProxyWithOptions(
		"127.0.0.1", 0, backend, nil, nil, nil, false, false, "streamable-http", nil, nil, nil, "", false, nil,
	)
	t.Cleanup(func() { require.NoError(t, proxy.Stop(context.Background())) })
	var forwarded []string
	transport := newTracingTransport(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		forwarded = append(forwarded, req.Header.Get("Mcp-Session-Id"))
		resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}
		if len(forwarded) == 1 {
			resp.Header.Set("Mcp-Session-Id", sid)
		}
		return resp, nil
	}), proxy)

	send := func(clientID, sessionID, body string) *http.Response {
		t.Helper()
		identity := &auth.Identity{
			AdmissionRoute: auth.AdmissionRouteDelegated,
			Token:          "token-" + clientID,
			PrincipalInfo: auth.PrincipalInfo{Claims: map[string]any{
				"iss": "issuer", "sub": "owner", "client_id": clientID,
				"act": map[string]any{"iss": "actor-issuer", "sub": "actor-subject"},
			}},
		}
		ctx := auth.WithIdentity(t.Context(), identity)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, backend+"/mcp", strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		if sessionID != "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
		}
		resp, err := transport.RoundTrip(req)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, resp.Body.Close()) })
		return resp
	}

	init := send("client", "", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	require.Equal(t, http.StatusOK, init.StatusCode)
	require.Equal(t, sid, init.Header.Get("Mcp-Session-Id"))
	const list = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
	foreign := send("other-client", sid, list)
	require.Equal(t, http.StatusNotFound, foreign.StatusCode)
	body, err := io.ReadAll(foreign.Body)
	require.NoError(t, err)
	require.JSONEq(t, string(session.NotFoundBody(2)), string(body))
	require.Len(t, forwarded, 1, "the foreign request must not reach the backend")

	require.Equal(t, http.StatusOK, send("client", sid, list).StatusCode)
	require.Equal(t, []string{"", sid}, forwarded, "the owner must still reach the backend with the same session ID")
}

// TestSessionReplayAcrossWorkloadsSharingRedis checks that a session opened on
// one workload cannot be used on another workload that shares the same Redis.
// The same principal is allowed on both, so only the key prefix keeps them
// apart: with different prefixes B answers 404 without calling any backend,
// and with the same prefix (the control) B routes to A's backend.
func TestSessionReplayAcrossWorkloadsSharingRedis(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name             string
		prefixA, prefixB string
		wantStatus       int
		wantBackendA     int32
	}{
		{
			name:       "different prefixes",
			prefixA:    "thv:proxy:session:{workload::a}:",
			prefixB:    "thv:proxy:session:{workload::b}:",
			wantStatus: http.StatusNotFound,
		},
		{
			name:         "same prefix routes to the other workload's backend",
			prefixA:      "thv:proxy:session:",
			prefixB:      "thv:proxy:session:",
			wantStatus:   http.StatusOK,
			wantBackendA: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			mr := miniredis.RunT(t)
			authenticate := types.NamedMiddleware{Name: "test-auth", Function: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					identity := &auth.Identity{
						PrincipalInfo: auth.PrincipalInfo{Claims: map[string]any{"iss": "issuer", "sub": "owner"}},
						Token:         "token",
					}
					next.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), identity)))
				})
			}}
			startWorkload := func(prefix, sid string) (string, *atomic.Int32) {
				t.Helper()
				var calls atomic.Int32
				backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					body, _ := io.ReadAll(r.Body)
					if strings.Contains(string(body), `"initialize"`) {
						w.Header().Set("Mcp-Session-Id", sid)
					}
					w.WriteHeader(http.StatusOK)
				}))
				t.Cleanup(backend.Close)
				storage, err := sessionredis.NewRedisStorage(
					t.Context(), redisconn.Config{Addr: mr.Addr()}, prefix, time.Hour)
				require.NoError(t, err)
				proxy := NewTransparentProxyWithOptions("127.0.0.1", 0, backend.URL, nil, nil, nil, false, false,
					"streamable-http", nil, nil, nil, "", false, []types.NamedMiddleware{authenticate},
					WithSessionStorage(storage))
				require.NoError(t, proxy.Start(t.Context()))
				t.Cleanup(func() {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					require.NoError(t, proxy.Stop(ctx))
				})
				return "http://" + proxy.listener.Addr().String() + "/mcp", &calls
			}
			urlA, backendA := startWorkload(tt.prefixA, "backend-a-session")
			urlB, backendB := startWorkload(tt.prefixB, "backend-b-session")

			send := func(url, sid, body string) *http.Response {
				t.Helper()
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, strings.NewReader(body))
				require.NoError(t, err)
				req.Header.Set("Content-Type", "application/json")
				if sid != "" {
					req.Header.Set("Mcp-Session-Id", sid)
				}
				resp, err := (&http.Client{Transport: newTestTransport(t), Timeout: 5 * time.Second}).Do(req)
				require.NoError(t, err)
				t.Cleanup(func() { _ = resp.Body.Close() })
				return resp
			}
			init := send(urlA, "", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
			require.Equal(t, http.StatusOK, init.StatusCode)
			sid := init.Header.Get("Mcp-Session-Id")
			require.Equal(t, "backend-a-session", sid)
			backendA.Store(0)

			replay := send(urlB, sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

			require.Equal(t, tt.wantStatus, replay.StatusCode)
			require.Equal(t, tt.wantBackendA, backendA.Load(), "calls to A's backend")
			require.Zero(t, backendB.Load(), "B must never call its own backend with A's session")
		})
	}
}
