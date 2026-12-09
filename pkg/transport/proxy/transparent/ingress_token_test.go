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
