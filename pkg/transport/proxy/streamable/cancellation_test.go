// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package streamable

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/exp/jsonrpc2"
)

// TestCancelledNotification_ForwardedWithBackendRequestID verifies a client's
// notifications/cancelled reaches the backend naming the id the backend was
// sent for that request (the proxy-minted composite key), not the client's own
// id, which the backend never saw. Two sessions use the same client id for
// their in-flight calls: only the cancelling session's call may be named. A
// cancellation for a request that is not in flight is not forwarded at all.
func TestCancelledNotification_ForwardedWithBackendRequestID(t *testing.T) {
	t.Parallel()

	port := pickFreePort(t)
	proxy, ctx := startProxyOnly(t, port)

	// The backend answers everything except tools/call, whose backend ids it
	// reports on calls and leaves in flight; notifications other than
	// notifications/initialized are reported on notifs.
	calls := make(chan string, 4)
	notifs := make(chan *jsonrpc2.Request, 4)
	go func() {
		for {
			select {
			case msg := <-proxy.GetMessageChannel():
				req, ok := msg.(*jsonrpc2.Request)
				switch {
				case !ok:
				case !req.ID.IsValid():
					if req.Method != "notifications/initialized" {
						notifs <- req
					}
				case req.Method == "tools/call":
					id, _ := req.ID.Raw().(string)
					calls <- id
				default:
					resp, _ := jsonrpc2.NewResponse(req.ID, map[string]any{}, nil)
					_ = proxy.ForwardResponseToClients(ctx, resp)
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	recv := func(ch <-chan string) string {
		t.Helper()
		select {
		case v := <-ch:
			return v
		case <-time.After(5 * time.Second):
			require.FailNow(t, "timed out waiting for the backend")
			return ""
		}
	}

	sessA := establishSession(t, port)
	sessB := establishSession(t, port)
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow"}}`
	respA, _ := postSSE(ctx, t, port, sessA, call)
	t.Cleanup(func() { _ = respA.Body.Close() })
	ckA := recv(calls)
	respB, _ := postSSE(ctx, t, port, sessB, call)
	t.Cleanup(func() { _ = respB.Body.Close() })
	ckB := recv(calls)
	require.NotEqual(t, ckA, ckB)

	resp, _ := postJSON(t, port, sessA,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":99,"reason":"not in flight"}}`)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	resp, _ = postJSON(t, port, sessA,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"reason":"user cancelled"}}`)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)

	// The first notification to reach the backend is A's cancellation of its
	// own call: the one for id 99 was dropped, and B's call is not named.
	select {
	case n := <-notifs:
		assert.Equal(t, methodCancelled, n.Method)
		var params map[string]any
		require.NoError(t, json.Unmarshal(n.Params, &params))
		assert.Equal(t, ckA, params["requestId"])
		assert.Equal(t, "user cancelled", params["reason"])
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the cancellation never reached the backend")
	}
	select {
	case n := <-notifs:
		assert.Failf(t, "unexpected notification at the backend", "%s %s", n.Method, n.Params)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestCancelledRequestID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		params string
		want   jsonrpc2.ID
		wantOK bool
	}{
		{name: "string id", params: `{"requestId":"abc"}`, want: jsonrpc2.StringID("abc"), wantOK: true},
		{name: "integer id", params: `{"requestId":7,"reason":"x"}`, want: jsonrpc2.Int64ID(7), wantOK: true},
		{name: "integer id above 2^53 stays exact", params: `{"requestId":9007199254740993}`,
			want: jsonrpc2.Int64ID(9007199254740993), wantOK: true},
		{name: "fractional id", params: `{"requestId":1.5}`},
		{name: "null id", params: `{"requestId":null}`},
		{name: "no requestId", params: `{"reason":"x"}`},
		{name: "positional params", params: `[1]`},
		{name: "no params", params: ``},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := cancelledRequestID(json.RawMessage(tc.params))
			assert.Equal(t, tc.wantOK, ok)
			if tc.wantOK {
				assert.Equal(t, tc.want, got)
			}
		})
	}
}
