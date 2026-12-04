// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package httpsse

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/transport/ssecommon"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// instanceRecorder is a middleware factory that numbers each instance it
// builds and records which instance served each request path.
type instanceRecorder struct {
	mu        sync.Mutex
	instances int
	seen      map[string][]int
}

func (rec *instanceRecorder) middleware(next http.Handler) http.Handler {
	rec.mu.Lock()
	rec.instances++
	instance := rec.instances
	rec.mu.Unlock()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.seen[r.URL.Path] = append(rec.seen[r.URL.Path], instance)
		rec.mu.Unlock()
		next.ServeHTTP(w, r)
	})
}

func (rec *instanceRecorder) snapshot() (int, map[string][]int) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	seen := make(map[string][]int, len(rec.seen))
	for path, instances := range rec.seen {
		seen[path] = append([]int(nil), instances...)
	}
	return rec.instances, seen
}

// TestHTTPSSEProxy_OneMiddlewareInstanceServesBothEndpoints verifies that the
// event stream and the messages endpoint share one middleware chain, so a
// stateful middleware sees both through the same instance.
func TestHTTPSSEProxy_OneMiddlewareInstanceServesBothEndpoints(t *testing.T) {
	t.Parallel()

	rec := &instanceRecorder{seen: map[string][]int{}}
	proxy := NewHTTPSSEProxy("127.0.0.1", 0, false, nil, []types.NamedMiddleware{
		{Name: "instance-recorder", Function: rec.middleware},
	})
	require.NoError(t, proxy.Start(t.Context()))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = proxy.Stop(stopCtx)
	})
	base := "http://" + proxy.server.Addr
	client := &http.Client{Timeout: 5 * time.Second}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+ssecommon.HTTPSSEEndpoint, nil)
	require.NoError(t, err)
	stream, err := client.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = stream.Body.Close() })
	require.Equal(t, http.StatusOK, stream.StatusCode)

	scanner := bufio.NewScanner(stream.Body)
	var endpoint string
	for endpoint == "" && scanner.Scan() {
		if data, ok := strings.CutPrefix(scanner.Text(), "data:"); ok {
			endpoint = strings.TrimSpace(data)
		}
	}
	require.NotEmpty(t, endpoint, "the stream must advertise the messages endpoint")
	if strings.HasPrefix(endpoint, "/") {
		endpoint = base + endpoint
	}

	post, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint,
		strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	require.NoError(t, err)
	post.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(post)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusAccepted, resp.StatusCode)

	instances, seen := rec.snapshot()
	assert.Equal(t, 1, instances, "the middleware chain must be built once for both endpoints")
	assert.Equal(t, map[string][]int{
		ssecommon.HTTPSSEEndpoint:      {1},
		ssecommon.HTTPMessagesEndpoint: {1},
	}, seen, "the stream and the messages endpoint must be served by the same instance")
}
