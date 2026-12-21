// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package httpsse

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/exp/jsonrpc2"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/transport/session"
	"github.com/stacklok/toolhive/pkg/transport/types"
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

// TestEventsWebhookRefusedOnStreamBehindParser pins that a refusal never goes
// out as the POST body when middleware that refuses these methods runs in
// front of the proxy: a credential-stripping workload marks the request and
// the MCP parser would refuse it with HTTP 200, which a legacy SSE client
// ignores while it waits on its stream. The proxy must answer on the stream
// with 202, and send nothing to the backend.
func TestEventsWebhookRefusedOnStreamBehindParser(t *testing.T) {
	t.Parallel()

	authenticate := types.NamedMiddleware{Name: "test-auth", Function: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := r.Header.Get("Authorization")
			caller := &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{Claims: map[string]any{"iss": "issuer", "sub": token}},
				Token:         token,
			}
			next.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), caller)))
		})
	}}
	withhold := types.NamedMiddleware{Name: "strip-auth", Function: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(mcp.WithCallerIdentityWithheld(r.Context())))
		})
	}}
	parser := types.NamedMiddleware{Name: "mcp-parser", Function: mcp.ParsingMiddleware}

	h := newHarnessWithMiddleware(t, []types.NamedMiddleware{authenticate, withhold, parser})
	client := h.connect("caller")

	status := h.postStatus(client, `{"jsonrpc":"2.0","id":5,"method":"events/subscribe","params":`+webhookParams+`}`)
	assert.Equal(t, http.StatusAccepted, status, "the refusal must not be the POST body")
	msg := h.expectNext(client, `"code":-32024`)
	assert.Contains(t, msg, `"id":5`)

	h.post(client, `{"jsonrpc":"2.0","id":99,"method":"events/poll","params":{"name":"clock-tick"}}`)
	assert.Equal(t, "events/poll", h.backendRequest().Method, "the refused request must never reach the backend")
}

// TestEventsRefusalNotQueuedIsAnError pins that the POST is accepted (202)
// only when the refusal was queued on the session's event stream. A legacy SSE
// client reads every answer from that stream, so a 202 for a refusal that was
// never queued would leave it waiting for an answer that never comes: a
// session that is gone, disconnected, or whose stream queue is full gets 503.
func TestEventsRefusalNotQueuedIsAnError(t *testing.T) {
	t.Parallel()

	req := &jsonrpc2.Request{ID: jsonrpc2.Int64ID(7), Method: "events/subscribe"}
	body := mcp.EncodeJSONRPCError(mcp.EventsWebhookRefusal(req.ID))

	tests := []struct {
		name       string
		prepare    func(p *HTTPSSEProxy)
		wantStatus int
		wantQueued bool
	}{
		{
			name: "queued",
			prepare: func(p *HTTPSSEProxy) {
				p.liveSSESessions.Store("sid", session.NewSSESession("sid"))
			},
			wantStatus: http.StatusAccepted,
			wantQueued: true,
		},
		{
			name:       "session not held by this instance",
			prepare:    func(*HTTPSSEProxy) {},
			wantStatus: http.StatusServiceUnavailable,
		},
		{
			name: "session disconnected",
			prepare: func(p *HTTPSSEProxy) {
				sess := session.NewSSESession("sid")
				sess.Disconnect()
				p.liveSSESessions.Store("sid", sess)
			},
			wantStatus: http.StatusServiceUnavailable,
		},
		{
			name: "stream queue full",
			prepare: func(p *HTTPSSEProxy) {
				sess := session.NewSSESession("sid")
				for range cap(sess.MessageCh) {
					require.NoError(t, sess.SendMessage("queued"))
				}
				p.liveSSESessions.Store("sid", sess)
			},
			wantStatus: http.StatusServiceUnavailable,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := NewHTTPSSEProxy("127.0.0.1", 0, false, nil, nil)
			t.Cleanup(func() { _ = p.Stop(context.Background()) }) // ends the session cleanup goroutine
			tt.prepare(p)

			rec := httptest.NewRecorder()
			p.refuseEventsRequest(t.Context(), rec, "sid", req, body)

			assert.Equal(t, tt.wantStatus, rec.Code)
			if tt.wantQueued {
				sess, _ := p.liveSession("sid")
				assert.Len(t, sess.MessageCh, 1, "the refusal must be on the session's stream")
			}
		})
	}
}

// TestEventsRefusalIsMarkedDenied pins that the legacy SSE proxy flags each
// refusal it answers on the stream on the AuthzDenialMarker, with the reason
// for its kind, so audit records it as denied (the POST itself is a 202).
func TestEventsRefusalIsMarkedDenied(t *testing.T) {
	t.Parallel()

	tests := []struct {
		method     string
		wantReason string
	}{
		{method: "events/subscribe", wantReason: mcp.DenialReasonEventsWebhookRefused},
		{method: "events/unsubscribe", wantReason: mcp.DenialReasonEventsWebhookRefused},
		{method: "events/stream", wantReason: mcp.DenialReasonEventsPushUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.method, func(t *testing.T) {
			t.Parallel()
			p := NewHTTPSSEProxy("127.0.0.1", 0, false, nil, nil)
			t.Cleanup(func() { _ = p.Stop(context.Background()) }) // ends the session cleanup goroutine
			p.liveSSESessions.Store("sid", session.NewSSESession("sid"))
			marker := &mcp.AuthzDenialMarker{}
			ctx := mcp.WithAuthzDenialMarker(t.Context(), marker)

			p.refuseEventsRequest(ctx, httptest.NewRecorder(), "sid",
				&jsonrpc2.Request{ID: jsonrpc2.Int64ID(1), Method: tt.method}, []byte(`{}`))

			assert.True(t, marker.Denied)
			assert.Equal(t, tt.wantReason, marker.Reason)
		})
	}
}
