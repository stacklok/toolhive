// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package streamable

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/exp/jsonrpc2"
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
