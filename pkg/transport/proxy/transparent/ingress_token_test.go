// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package transparent

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/container/runtime"
)

const testIngressToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// tokenRecorder is a backend that records the ingress token header of every
// request it receives.
type tokenRecorder struct {
	mu     sync.Mutex
	tokens []string
}

func (r *tokenRecorder) handler(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	r.tokens = append(r.tokens, req.Header.Get(runtime.IngressTokenHeader))
	r.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"1","result":{}}`))
}

func (r *tokenRecorder) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.tokens...)
}

// TestIngressTokenReachesTarget verifies that a proxy configured with an
// ingress token sends it on proxied requests, overwriting any value a client
// supplies, and that a proxy without one sends no such header.
func TestIngressTokenReachesTarget(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		opts      []Option
		wantToken string
	}{
		{name: "token configured", opts: []Option{WithIngressToken(testIngressToken)}, wantToken: testIngressToken},
		{name: "no token", wantToken: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			backend := &tokenRecorder{}
			server := httptest.NewServer(http.HandlerFunc(backend.handler))
			t.Cleanup(server.Close)

			proxy := NewTransparentProxyWithOptions(
				"127.0.0.1", 0, server.URL,
				nil, nil, nil,
				false, false, "streamable-http",
				nil, nil, nil,
				"", false,
				nil,
				tt.opts...,
			)
			require.NoError(t, proxy.Start(context.Background()))
			t.Cleanup(func() { assert.NoError(t, proxy.Stop(context.Background())) })

			body := `{"jsonrpc":"2.0","method":"initialize","id":"1","params":{}}`
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
				fmt.Sprintf("http://%s/mcp", proxy.ListenerAddr()), strings.NewReader(body))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")
			// A client cannot choose the token the backend sees.
			req.Header.Set(runtime.IngressTokenHeader, "client-supplied")

			resp, err := (&http.Client{Transport: newTestTransport(t), Timeout: 5 * time.Second}).Do(req)
			require.NoError(t, err)
			_ = resp.Body.Close()

			seen := backend.seen()
			require.NotEmpty(t, seen)
			for _, token := range seen {
				if tt.wantToken == "" {
					assert.Equal(t, "client-supplied", token, "without a token the proxy leaves the header alone")
				} else {
					assert.Equal(t, tt.wantToken, token)
				}
			}
		})
	}
}

// TestIngressTokenReachesTargetFromPingers verifies that the health check
// pingers, which use their own HTTP clients, send the ingress token too.
func TestIngressTokenReachesTargetFromPingers(t *testing.T) {
	t.Parallel()

	backend := &tokenRecorder{}
	server := httptest.NewServer(http.HandlerFunc(backend.handler))
	t.Cleanup(server.Close)

	proxy := &TransparentProxy{ingressToken: testIngressToken}
	_, err := newMCPPinger(server.URL, time.Second, proxy.upstreamTransport()).Ping(t.Context())
	require.NoError(t, err)
	_, err = newStatelessMCPPinger(server.URL, time.Second, proxy.upstreamTransport()).Ping(t.Context())
	require.NoError(t, err)

	assert.Equal(t, []string{testIngressToken, testIngressToken}, backend.seen())
	noTokenTransport := (&TransparentProxy{}).upstreamTransport()
	cloned, ok := noTokenTransport.(*http.Transport)
	require.True(t, ok, "without a token requests use a plain *http.Transport, not ingressTokenTransport")
	assert.NotSame(t, http.DefaultTransport, cloned,
		"each proxy must own a cloned transport isolated from http.DefaultTransport")
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	require.True(t, ok)
	assert.NotNil(t, cloned.Proxy, "without a token the cloned transport keeps HTTP_PROXY support")
	assert.Equal(t, defaultTransport.IdleConnTimeout, cloned.IdleConnTimeout)
}

// TestIngressTokenTransportIgnoresEnvironmentProxy verifies that requests
// carrying the ingress token never go through an HTTP proxy from the
// environment, which would see the token, while the default transport's other
// settings are kept.
func TestIngressTokenTransportIgnoresEnvironmentProxy(t *testing.T) {
	t.Parallel()

	tokenTransport, ok := (&TransparentProxy{ingressToken: testIngressToken}).upstreamTransport().(*ingressTokenTransport)
	require.True(t, ok)
	base, ok := tokenTransport.base.(*http.Transport)
	require.True(t, ok)
	assert.Nil(t, base.Proxy, "the token transport must not use HTTP_PROXY")
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	require.True(t, ok)
	assert.NotNil(t, defaultTransport.Proxy, "http.DefaultTransport must not be modified")
	assert.Equal(t, defaultTransport.IdleConnTimeout, base.IdleConnTimeout)
}

// TestIngressTokenTransportWithWrappedDefault verifies that an embedder that
// wraps http.DefaultTransport does not make the token transport panic, and that
// the token still never goes through an HTTP proxy from the environment. It is
// intentionally NOT parallel: it mutates the process-global
// http.DefaultTransport and restores it via t.Cleanup, which runs before any
// parallel test starts.
//
//nolint:paralleltest // Mutates the process-global http.DefaultTransport.
func TestIngressTokenTransportWithWrappedDefault(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	http.DefaultTransport = struct{ http.RoundTripper }{original}

	var transport http.RoundTripper
	require.NotPanics(t, func() {
		transport = (&TransparentProxy{ingressToken: testIngressToken}).upstreamTransport()
	})
	tokenTransport, ok := transport.(*ingressTokenTransport)
	require.True(t, ok)
	base, ok := tokenTransport.base.(*http.Transport)
	require.True(t, ok)
	assert.Nil(t, base.Proxy, "the token transport must not use HTTP_PROXY")

	assert.Equal(t, http.DefaultTransport, (&TransparentProxy{}).upstreamTransport(),
		"without a token a custom http.DefaultTransport wrapper is preserved unchanged")
}

// TestUpstreamTransportIsolatedFromDefaultTransport verifies that TransparentProxy
// owns an isolated upstream connection pool: calling CloseIdleConnections on the
// process-global http.DefaultTransport (as httptest.Server.Close does in parallel
// tests) does not close pooled upstream connections held by the proxy, while
// proxy.Stop() drains them.
func TestUpstreamTransportIsolatedFromDefaultTransport(t *testing.T) {
	t.Parallel()

	var (
		mu          sync.Mutex
		remoteAddrs []string
		closedCh    = make(chan struct{}, 4)
	)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	backend := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			remoteAddrs = append(remoteAddrs, r.RemoteAddr)
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		}),
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				select {
				case closedCh <- struct{}{}:
				default:
				}
			}
		},
	}
	go func() { _ = backend.Serve(ln) }()
	t.Cleanup(func() { _ = backend.Close() })

	proxy := NewTransparentProxy(
		"127.0.0.1", 0, "http://"+ln.Addr().String(),
		nil, nil, nil, false, false, "sse", nil, nil, "", false,
	)
	require.NoError(t, proxy.Start(t.Context()))
	t.Cleanup(func() { _ = proxy.Stop(context.Background()) })

	client := &http.Client{Transport: &http.Transport{}}
	t.Cleanup(client.CloseIdleConnections)

	postPing := func() {
		t.Helper()
		req, reqErr := http.NewRequestWithContext(t.Context(), http.MethodPost,
			"http://"+proxy.ListenerAddr()+"/messages",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}`))
		require.NoError(t, reqErr)
		req.Header.Set("Content-Type", "application/json")
		resp, doErr := client.Do(req)
		require.NoError(t, doErr)
		_, _ = io.Copy(io.Discard, resp.Body)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusAccepted, resp.StatusCode)
	}

	postPing()

	// Closing idle connections on http.DefaultTransport must not evict the
	// proxy's pooled upstream connection, so the next POST reuses it.
	if dt, ok := http.DefaultTransport.(interface{ CloseIdleConnections() }); ok {
		dt.CloseIdleConnections()
	}

	postPing()

	mu.Lock()
	addrs := append([]string(nil), remoteAddrs...)
	mu.Unlock()
	require.Len(t, addrs, 2)
	assert.Equal(t, addrs[0], addrs[1],
		"http.DefaultTransport.CloseIdleConnections must not close TransparentProxy's pooled upstream connection")

	// Stopping the proxy drains its own upstream transport's idle connections.
	require.NoError(t, proxy.Stop(context.Background()))
	select {
	case <-closedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for proxy.Stop to close idle upstream connection")
	}
}

// TestPingersFailOnIngressRefusal verifies that a pinger sending the ingress
// token fails when the ingress itself refuses the request, which it marks with
// runtime.IngressRefusedHeader, but still counts a 403 from the MCP server,
// even one behind its own Squid or Envoy, and any 403 without an ingress, as
// healthy.
func TestPingersFailOnIngressRefusal(t *testing.T) {
	t.Parallel()

	ingressRefusal := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(runtime.IngressRefusedHeader, "true")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("RBAC: access denied"))
	}
	backendForbidden := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"forbidden"}`))
	}
	backendSquidRefusal := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Squid-Error", "ERR_ACCESS_DENIED 0")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("Internal Error: Missing Template ERR_ACCESS_DENIED\n"))
	}
	backendEnvoyRefusal := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("RBAC: access denied"))
	}

	tests := []struct {
		name    string
		handler http.HandlerFunc
		token   string
		wantErr bool
	}{
		{name: "ingress refusal", handler: ingressRefusal, token: testIngressToken, wantErr: true},
		{name: "403 from the MCP server", handler: backendForbidden, token: testIngressToken},
		{name: "403 from the MCP server's own Squid", handler: backendSquidRefusal, token: testIngressToken},
		{name: "403 from the MCP server's own Envoy", handler: backendEnvoyRefusal, token: testIngressToken},
		{name: "no ingress token", handler: ingressRefusal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(tt.handler)
			t.Cleanup(server.Close)
			transport := (&TransparentProxy{ingressToken: tt.token}).upstreamTransport()

			pingers := map[string]interface {
				Ping(context.Context) (time.Duration, error)
			}{
				"GET":  newMCPPinger(server.URL, time.Second, transport),
				"POST": newStatelessMCPPinger(server.URL, time.Second, transport),
			}
			for method, pinger := range pingers {
				_, err := pinger.Ping(t.Context())
				if tt.wantErr {
					require.ErrorIs(t, err, errIngressRefused, method)
				} else {
					require.NoError(t, err, method)
				}
			}
		})
	}
}
