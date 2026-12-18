// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package httpsse

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/mcp"
)

// webhookParams is an events/subscribe payload asking for webhook delivery.
const webhookParams = `{"name":"clock-tick","delivery":{"mode":"webhook","url":"https://hook.example","secret":"s"}}`

// TestEventsWebhookRefusedOnSSEStream pins that the legacy SSE proxy, which
// only fronts stdio servers that never see the caller, refuses events/subscribe
// and events/unsubscribe: the POST is accepted (202) as any forwarded message
// would be, the -32024 refusal arrives on the session's own SSE stream with
// the client's original id (not the routed one), and nothing is sent to the
// backend. An events/poll posted afterwards must be the first and only message
// the backend sees, which proves the refusal was never queued ahead of it.
func TestEventsWebhookRefusedOnSSEStream(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		method string
		id     string
	}{
		{name: "events/subscribe string id", method: "events/subscribe", id: `"sub-1"`},
		{name: "events/subscribe numeric id", method: "events/subscribe", id: `42`},
		{name: "events/unsubscribe string id", method: "events/unsubscribe", id: `"unsub-1"`},
		{name: "events/unsubscribe numeric id", method: "events/unsubscribe", id: `7`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			client := h.connect("caller")
			other := h.connect("other")

			h.post(client, `{"jsonrpc":"2.0","id":`+tt.id+`,"method":"`+tt.method+`","params":`+webhookParams+`}`)

			msg := h.expectNext(client, `"code":-32024`)
			var got struct {
				JSONRPC string          `json:"jsonrpc"`
				ID      json.RawMessage `json:"id"`
				Result  json.RawMessage `json:"result"`
				Error   *struct {
					Code    int64  `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			require.NoError(t, json.Unmarshal([]byte(msg), &got), "event data: %s", msg)
			assert.Equal(t, "2.0", got.JSONRPC)
			assert.JSONEq(t, tt.id, string(got.ID), "the refusal must carry the client's original id")
			assert.Nil(t, got.Result)
			require.NotNil(t, got.Error)
			assert.Equal(t, mcp.CodeEventsForbidden, got.Error.Code)
			assert.Contains(t, got.Error.Message, "Forbidden")

			h.post(client, `{"jsonrpc":"2.0","id":99,"method":"events/poll","params":{"name":"clock-tick"}}`)
			req := h.backendRequest()
			assert.Equal(t, "events/poll", req.Method, "the refused request must never reach the backend")
			assert.Empty(t, h.proxy.messageCh, "only events/poll may be forwarded")

			h.expectOnlySentinel(other)
		})
	}
}

// TestEventsWebhookNotificationRefusedOnSSEProxy pins that events/subscribe or
// events/unsubscribe sent as a notification has no id to answer on the SSE
// stream, so the POST itself is refused with HTTP 400 and the -32024 body,
// nothing is sent to the backend, and nothing appears on the stream.
func TestEventsWebhookNotificationRefusedOnSSEProxy(t *testing.T) {
	t.Parallel()

	for _, method := range []string{"events/subscribe", "events/unsubscribe"} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			client := h.connect("caller")

			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, client.endpoint,
				strings.NewReader(`{"jsonrpc":"2.0","method":"`+method+`","params":`+webhookParams+`}`))
			require.NoError(t, err)
			req.Header.Set("Authorization", client.token)
			resp, err := h.http.Do(req)
			require.NoError(t, err)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())

			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			var got struct {
				ID    json.RawMessage `json:"id"`
				Error *struct {
					Code int64 `json:"code"`
				} `json:"error"`
			}
			require.NoError(t, json.Unmarshal(body, &got), "body: %s", body)
			assert.Nil(t, got.ID, "a notification has no id to echo")
			require.NotNil(t, got.Error)
			assert.Equal(t, mcp.CodeEventsForbidden, got.Error.Code)

			h.post(client, `{"jsonrpc":"2.0","id":99,"method":"events/poll","params":{"name":"clock-tick"}}`)
			forwarded := h.backendRequest()
			assert.Equal(t, "events/poll", forwarded.Method, "the refused notification must never reach the backend")
			assert.Empty(t, h.proxy.messageCh, "only events/poll may be forwarded")

			h.expectOnlySentinel(client)
		})
	}
}

// pushUnsupported is the decoded wire form of mcp.EventsPushUnsupported.
type pushUnsupported struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int64             `json:"code"`
		Message string            `json:"message"`
		Data    map[string]string `json:"data"`
	} `json:"error"`
}

// TestEventsStreamRefusedOnSSEStream pins that the legacy SSE proxy refuses
// events/stream instead of forwarding it: the shared stdio backend's
// notifications/events/* cannot be attributed to a session, so the stream
// would deliver nothing. The POST is accepted (202) as a forwarded message
// would be, the -32026 Unsupported error naming push delivery arrives on the
// session's own SSE stream with the client's original id, no other session
// sees it, and nothing reaches the backend: an events/poll posted afterwards
// is the first and only message the backend sees.
func TestEventsStreamRefusedOnSSEStream(t *testing.T) {
	t.Parallel()

	for _, id := range []string{`"stream-1"`, `42`, `0`} {
		t.Run("id "+id, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			client := h.connect("caller")
			other := h.connect("other")

			h.post(client, `{"jsonrpc":"2.0","id":`+id+`,"method":"events/stream","params":{"name":"clock-tick"}}`)

			msg := h.expectNext(client, `"code":-32026`)
			var got pushUnsupported
			require.NoError(t, json.Unmarshal([]byte(msg), &got), "event data: %s", msg)
			assert.Equal(t, "2.0", got.JSONRPC)
			assert.JSONEq(t, id, string(got.ID), "the refusal must carry the client's original id")
			assert.Nil(t, got.Result)
			require.NotNil(t, got.Error)
			assert.Equal(t, mcp.CodeEventsUnsupported, got.Error.Code)
			assert.Contains(t, got.Error.Message, "Unsupported")
			assert.Equal(t, map[string]string{"feature": "deliveryMode", "value": "push"}, got.Error.Data)

			h.post(client, `{"jsonrpc":"2.0","id":99,"method":"events/poll","params":{"name":"clock-tick"}}`)
			req := h.backendRequest()
			assert.Equal(t, "events/poll", req.Method, "events/stream must never reach the backend")
			assert.Empty(t, h.proxy.messageCh, "only events/poll may be forwarded")

			h.expectOnlySentinel(other)
		})
	}
}

// TestEventsStreamNotificationRefusedOnSSEProxy pins that events/stream sent
// as a notification, which has no id to answer on the SSE stream, is refused
// on the POST itself with HTTP 400 and the -32026 body, is not forwarded, and
// puts nothing on the stream.
func TestEventsStreamNotificationRefusedOnSSEProxy(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	client := h.connect("caller")

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, client.endpoint,
		strings.NewReader(`{"jsonrpc":"2.0","method":"events/stream","params":{"name":"clock-tick"}}`))
	require.NoError(t, err)
	req.Header.Set("Authorization", client.token)
	resp, err := h.http.Do(req)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	var got pushUnsupported
	require.NoError(t, json.Unmarshal(body, &got), "body: %s", body)
	assert.Nil(t, got.ID, "a notification has no id to echo")
	require.NotNil(t, got.Error)
	assert.Equal(t, mcp.CodeEventsUnsupported, got.Error.Code)
	assert.Equal(t, map[string]string{"feature": "deliveryMode", "value": "push"}, got.Error.Data)

	h.post(client, `{"jsonrpc":"2.0","id":99,"method":"events/poll","params":{"name":"clock-tick"}}`)
	forwarded := h.backendRequest()
	assert.Equal(t, "events/poll", forwarded.Method, "the refused notification must never reach the backend")
	assert.Empty(t, h.proxy.messageCh, "only events/poll may be forwarded")

	h.expectOnlySentinel(client)
}
