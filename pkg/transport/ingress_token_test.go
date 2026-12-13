// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/transport/proxy/transparent"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// TestFactoryIngressTokenReachesBackend verifies that the token in
// types.Config reaches every request the started proxy sends, through the
// factory and buildProxyOptions: the health check, which runs once at start,
// and a proxied client request, whose own value is overwritten. A missed
// wiring line would make every isolated workload's ingress answer 403.
//
// t.Setenv keeps health checks on for the remote URL the test proxies to.
func TestFactoryIngressTokenReachesBackend(t *testing.T) { //nolint:paralleltest
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	t.Setenv(remoteHealthChecksEnvVar, "true")

	for _, transportType := range []types.TransportType{types.TransportTypeSSE, types.TransportTypeStreamableHTTP} { //nolint:paralleltest
		t.Run(string(transportType), func(t *testing.T) {
			var (
				mu     sync.Mutex
				tokens []string
			)
			seen := func() []string {
				mu.Lock()
				defer mu.Unlock()
				return append([]string(nil), tokens...)
			}
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				tokens = append(tokens, r.Header.Get(runtime.IngressTokenHeader))
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"1","result":{}}`))
			}))
			t.Cleanup(backend.Close)

			tr, err := NewFactory().Create(types.Config{
				Type:         transportType,
				Host:         LocalhostIPv4,
				IngressToken: token,
			})
			require.NoError(t, err)
			httpTransport, ok := tr.(*HTTPTransport)
			require.True(t, ok, "factory should create an HTTPTransport")
			httpTransport.SetRemoteURL(backend.URL + "/mcp")
			require.NoError(t, httpTransport.Start(t.Context()))
			t.Cleanup(func() {
				stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				require.NoError(t, httpTransport.Stop(stopCtx))
			})

			// Before any client request, only the health check reaches the backend.
			require.Eventually(t, func() bool { return len(seen()) > 0 }, 5*time.Second, 20*time.Millisecond,
				"the health check did not run")

			proxy, ok := httpTransport.proxy.(*transparent.TransparentProxy)
			require.True(t, ok, "HTTPTransport should start a transparent proxy")
			requestCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			t.Cleanup(cancel)
			req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, "http://"+proxy.ListenerAddr()+"/mcp", nil)
			require.NoError(t, err)
			req.Header.Set(runtime.IngressTokenHeader, "client-supplied")
			before := len(seen())
			resp, err := http.DefaultClient.Do(req)
			require.NoError(t, err)
			_ = resp.Body.Close()

			got := seen()
			require.Greater(t, len(got), before, "the client request did not reach the backend")
			for _, value := range got {
				assert.Equal(t, token, value)
			}
		})
	}
}
