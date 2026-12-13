// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package transparent

import (
	"context"
	"fmt"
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

			resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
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
	assert.Same(t, http.DefaultTransport, (&TransparentProxy{}).upstreamTransport(),
		"without a token requests use the default transport unchanged")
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
