// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package streamable

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/exp/jsonrpc2"

	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// TestWebhookSubscriptionRefusedOnStdio pins that a stdio workload refuses
// events/subscribe and events/unsubscribe with the Events extension's
// Forbidden error (-32024), carrying the request id, without sending anything
// to the backend, whichever response type the client accepts. events/poll is
// still forwarded: it is sent after the refused request, and the backend reads
// messages in order, so it must be the first and only message the backend sees.
func TestWebhookSubscriptionRefusedOnStdio(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		method string
		id     string
		wantID any
		accept string
	}{
		{name: "events/subscribe", method: "events/subscribe", id: `"sub-1"`, wantID: "sub-1", accept: "application/json"},
		{name: "events/unsubscribe", method: "events/unsubscribe", id: `7`, wantID: float64(7), accept: "application/json"},
		{name: "events/subscribe accepting SSE", method: "events/subscribe", id: `8`, wantID: float64(8),
			accept: "application/json, text/event-stream"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			received := make(chan string, 10)
			port := pickFreePort(t)
			_, _, cancel := startProxyWithBackend(t, port, func(msg jsonrpc2.Message) {
				if req, ok := msg.(*jsonrpc2.Request); ok {
					received <- req.Method
				}
			})
			t.Cleanup(cancel)
			url := fmt.Sprintf("http://127.0.0.1:%d%s", port, StreamableHTTPEndpoint)

			status, body := postJSONRPC(t, url, tt.accept, `{"jsonrpc":"2.0","id":`+tt.id+`,"method":"`+tt.method+`",`+
				`"params":{"name":"clock-tick","delivery":{"mode":"webhook","url":"https://hook.example","secret":"s"}}}`)

			assert.Equal(t, http.StatusOK, status)
			var response struct {
				JSONRPC string          `json:"jsonrpc"`
				ID      any             `json:"id"`
				Result  json.RawMessage `json:"result"`
				Error   *struct {
					Code    int64  `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			require.NoError(t, json.Unmarshal(body, &response), "body: %s", body)
			assert.Equal(t, "2.0", response.JSONRPC)
			assert.Equal(t, tt.wantID, response.ID)
			assert.Nil(t, response.Result)
			require.NotNil(t, response.Error)
			assert.Equal(t, int64(-32024), response.Error.Code)
			assert.Contains(t, response.Error.Message, "Forbidden")

			status, body = postJSONRPC(t, url, "application/json",
				`{"jsonrpc":"2.0","id":99,"method":"events/poll","params":{"name":"clock-tick"}}`)
			assert.Equal(t, http.StatusOK, status)
			assert.JSONEq(t, `{"jsonrpc":"2.0","id":99,"result":{"ok":true}}`, string(body))

			select {
			case method := <-received:
				assert.Equal(t, "events/poll", method, "the refused request must never reach the backend")
			case <-time.After(5 * time.Second):
				t.Fatal("events/poll was not forwarded to the backend")
			}
			assert.Empty(t, received)
		})
	}
}

// TestWebhookSubscriptionNotificationRefusedOnStdio pins that events/subscribe
// or events/unsubscribe sent as a notification (no id) on a live session is
// refused with HTTP 400 and the -32024 body rather than forwarded with no
// answer. events/poll sent afterwards must be the first and only events
// message the backend sees, which proves the notification never reached it.
func TestWebhookSubscriptionNotificationRefusedOnStdio(t *testing.T) {
	t.Parallel()

	for _, method := range []string{"events/subscribe", "events/unsubscribe"} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()

			received := make(chan string, 10)
			port := pickFreePort(t)
			_, _, cancel := startProxyWithBackend(t, port, func(msg jsonrpc2.Message) {
				if req, ok := msg.(*jsonrpc2.Request); ok && req.Method != "initialize" {
					received <- req.Method
				}
			})
			t.Cleanup(cancel)
			sessID := establishSession(t, port)

			resp, body := postJSON(t, port, sessID, `{"jsonrpc":"2.0","method":"`+method+`",`+
				`"params":{"name":"clock-tick","delivery":{"mode":"webhook","url":"https://hook.example","secret":"s"}}}`)

			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			var response struct {
				ID    json.RawMessage `json:"id"`
				Error *struct {
					Code    int64  `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			require.NoError(t, json.Unmarshal(body, &response), "body: %s", body)
			assert.Nil(t, response.ID, "a notification has no id to echo")
			require.NotNil(t, response.Error)
			assert.Equal(t, int64(-32024), response.Error.Code)
			assert.Contains(t, response.Error.Message, "Forbidden")

			resp, body = postJSON(t, port, sessID,
				`{"jsonrpc":"2.0","id":99,"method":"events/poll","params":{"name":"clock-tick"}}`)
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.JSONEq(t, `{"jsonrpc":"2.0","id":99,"result":{"ok":true}}`, string(body))

			select {
			case got := <-received:
				assert.Equal(t, "events/poll", got, "the refused notification must never reach the backend")
			case <-time.After(5 * time.Second):
				t.Fatal("events/poll was not forwarded to the backend")
			}
			assert.Empty(t, received)
		})
	}
}

// postJSONRPC posts body to url without a session and returns the status and body.
func postJSONRPC(t *testing.T, url, accept, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, bytes.NewReader([]byte(body)))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", accept)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, data
}

// TestWebhookRefusalKeepsSessionRules pins that the webhook refusal of a
// request (with an id) comes after its session resolved: a stale or foreign
// Mcp-Session-Id still gets the 404 any other request gets, so the client
// re-initializes, and only a request that passed session resolution gets the
// -32024 refusal. A client with no session header is a sessionless request.
func TestWebhookRefusalKeepsSessionRules(t *testing.T) {
	t.Parallel()

	port := pickFreePort(t)
	_, _, cancel := startProxyWithBackend(t, port)
	t.Cleanup(cancel)
	live := establishSession(t, port)
	body := `{"jsonrpc":"2.0","id":5,"method":"events/subscribe","params":{"name":"clock-tick",` +
		`"delivery":{"mode":"webhook","url":"https://hook.example","secret":"s"}}}`

	tests := []struct {
		name       string
		sessionID  string
		wantStatus int
		wantCode   int64
	}{
		{name: "stale session", sessionID: "no-such-session", wantStatus: http.StatusNotFound},
		{name: "live session", sessionID: live, wantStatus: http.StatusOK, wantCode: -32024},
		{name: "no session", wantStatus: http.StatusOK, wantCode: -32024},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			resp, data := postJSON(t, port, tt.sessionID, body)
			assert.Equal(t, tt.wantStatus, resp.StatusCode, "body: %s", data)
			if tt.wantCode == 0 {
				return
			}
			var got struct {
				Error *struct {
					Code int64 `json:"code"`
				} `json:"error"`
			}
			require.NoError(t, json.Unmarshal(data, &got), "body: %s", data)
			require.NotNil(t, got.Error)
			assert.Equal(t, tt.wantCode, got.Error.Code)
		})
	}
}

// TestWebhookRefusalIsMarkedDenied pins that the stdio proxy flags its webhook
// refusal on the AuthzDenialMarker, so audit records it as denied, and leaves
// any other message unmarked.
func TestWebhookRefusalIsMarkedDenied(t *testing.T) {
	t.Parallel()

	tests := []struct {
		method     string
		id         jsonrpc2.ID
		wantDenied bool
	}{
		{method: "events/subscribe", id: jsonrpc2.Int64ID(1), wantDenied: true},
		{method: "events/unsubscribe", id: jsonrpc2.Int64ID(2), wantDenied: true},
		{method: "events/subscribe", wantDenied: true}, // a notification
		{method: "events/poll", id: jsonrpc2.Int64ID(3)},
	}
	for _, tt := range tests {
		t.Run(tt.method, func(t *testing.T) {
			t.Parallel()
			marker := &mcp.AuthzDenialMarker{}
			ctx := mcp.WithAuthzDenialMarker(t.Context(), marker)

			refused := refuseEventsWebhook(ctx, httptest.NewRecorder(), &jsonrpc2.Request{ID: tt.id, Method: tt.method})

			assert.Equal(t, tt.wantDenied, refused)
			assert.Equal(t, tt.wantDenied, marker.Denied)
			if tt.wantDenied {
				assert.Equal(t, mcp.DenialReasonEventsWebhookRefused, marker.Reason)
			}
		})
	}
}

// TestWebhookRefusalBehindStripAuth pins that on a stdio workload that strips
// client credentials, the parser leaves the webhook refusal to this proxy:
// authorization still sees the request first, and a stale session still gets
// its 404 instead of a refusal.
func TestWebhookRefusalBehindStripAuth(t *testing.T) {
	t.Parallel()

	var authorized atomic.Int32
	withhold := types.NamedMiddleware{Name: "strip-auth", Function: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(mcp.WithCallerIdentityWithheld(r.Context())))
		})
	}}
	parser := types.NamedMiddleware{Name: "mcp-parser", Function: mcp.ParsingMiddleware}
	authz := types.NamedMiddleware{Name: "authz", Function: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if mcp.GetParsedMCPRequest(r.Context()) != nil {
				authorized.Add(1)
			}
			next.ServeHTTP(w, r)
		})
	}}
	port := pickFreePort(t)
	p := NewHTTPProxy("127.0.0.1", port, nil, []types.NamedMiddleware{withhold, parser, authz})
	require.NoError(t, p.Start(t.Context()))
	t.Cleanup(func() { _ = p.Stop(context.Background()) })
	waitForReady(t, fmt.Sprintf("127.0.0.1:%d", port))
	body := `{"jsonrpc":"2.0","id":5,"method":"events/subscribe","params":{"name":"clock-tick",` +
		`"delivery":{"mode":"webhook","url":"https://hook.example","secret":"s"}}}`

	resp, data := postJSON(t, port, "no-such-session", body)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode, "body: %s", data)

	resp, data = postJSON(t, port, "", body)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "body: %s", data)
	assert.Contains(t, string(data), `"code":-32024`)
	assert.Equal(t, int32(2), authorized.Load(), "authorization must decide on both requests first")
}
