// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/exp/jsonrpc2"
)

// eventsWebhookParams is a webhook subscription payload, as the Events
// extension defines it for events/subscribe.
const eventsWebhookParams = `{"name":"clock-tick","delivery":{"mode":"webhook","url":"https://hook.example","secret":"s"}}`

// refusalBody is the decoded wire form of an events webhook refusal.
type refusalBody struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int64  `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// serveParsing runs body through ParsingMiddleware with a ParsedRequestHolder,
// marking the request with WithCallerIdentityWithheld when withheld is true.
// It returns the recorder, whether next was called, and the holder.
func serveParsing(t *testing.T, body string, withheld bool) (*httptest.ResponseRecorder, bool, *ParsedRequestHolder) {
	t.Helper()
	holder := &ParsedRequestHolder{}
	ctx := WithParsedRequestHolder(context.Background(), holder)
	if withheld {
		ctx = WithCallerIdentityWithheld(ctx)
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusAccepted)
	})
	rec := httptest.NewRecorder()
	ParsingMiddleware(next).ServeHTTP(rec, req)
	return rec, called, holder
}

// TestParsingMiddlewareRefusesEventsWebhookWhenIdentityWithheld pins the MCP
// Events rule that events/subscribe and events/unsubscribe are refused with
// Forbidden (-32024) when the backend cannot see the caller: the refusal
// echoes the request id, the request never reaches the next handler, and the
// parse is still published to the ParsedRequestHolder so audit records it.
func TestParsingMiddlewareRefusesEventsWebhookWhenIdentityWithheld(t *testing.T) {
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
		{name: "events/subscribe zero id", method: "events/subscribe", id: `0`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			body := `{"jsonrpc":"2.0","id":` + tt.id + `,"method":"` + tt.method + `","params":` + eventsWebhookParams + `}`
			rec, called, holder := serveParsing(t, body, true)

			assert.False(t, called, "a refused events webhook request must not reach the next handler")
			assert.Equal(t, http.StatusOK, rec.Code)
			assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))

			var got refusalBody
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got), "body: %s", rec.Body.String())
			assert.Equal(t, "2.0", got.JSONRPC)
			assert.JSONEq(t, tt.id, string(got.ID), "the refusal must carry the request id")
			assert.Nil(t, got.Result)
			require.NotNil(t, got.Error)
			assert.Equal(t, CodeEventsForbidden, got.Error.Code)
			assert.Equal(t, int64(-32024), got.Error.Code)
			assert.Contains(t, got.Error.Message, "Forbidden")

			require.NotNil(t, holder.Parsed, "the parse must be published before the refusal so audit records it")
			assert.Equal(t, tt.method, holder.Parsed.Method)
			assert.True(t, holder.Parsed.IsRequest)
		})
	}
}

// TestParsingMiddlewareRefusesEventsWebhookNotificationWhenIdentityWithheld
// pins that the methods sent as notifications (no id) are refused with HTTP
// 400 rather than forwarded with nothing to answer.
func TestParsingMiddlewareRefusesEventsWebhookNotificationWhenIdentityWithheld(t *testing.T) {
	t.Parallel()

	for _, method := range []string{"events/subscribe", "events/unsubscribe"} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()

			body := `{"jsonrpc":"2.0","method":"` + method + `","params":` + eventsWebhookParams + `}`
			rec, called, holder := serveParsing(t, body, true)

			assert.False(t, called, "a refused events webhook notification must not reach the next handler")
			assert.Equal(t, http.StatusBadRequest, rec.Code)

			var got refusalBody
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got), "body: %s", rec.Body.String())
			assert.Nil(t, got.ID, "a notification has no id to echo")
			require.NotNil(t, got.Error)
			assert.Equal(t, CodeEventsForbidden, got.Error.Code)

			require.NotNil(t, holder.Parsed)
			assert.Equal(t, method, holder.Parsed.Method)
		})
	}
}

// TestParsingMiddlewarePassesOtherMethodsWhenIdentityWithheld pins that the
// refusal is limited to webhook subscriptions: polling and push streams end
// with the request that opened them, so they and every other method still
// reach the next handler on a workload that strips client credentials.
func TestParsingMiddlewarePassesOtherMethodsWhenIdentityWithheld(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
	}{
		{name: "events/poll", body: `{"jsonrpc":"2.0","id":1,"method":"events/poll","params":{"name":"clock-tick"}}`},
		{name: "events/stream", body: `{"jsonrpc":"2.0","id":2,"method":"events/stream","params":{"name":"clock-tick"}}`},
		{name: "events/list", body: `{"jsonrpc":"2.0","id":3,"method":"events/list","params":{}}`},
		{name: "tools/call", body: `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo"}}`},
		{name: "unrelated notification", body: `{"jsonrpc":"2.0","method":"notifications/initialized"}`},
		{name: "client response", body: `{"jsonrpc":"2.0","id":5,"result":{}}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rec, called, _ := serveParsing(t, tt.body, true)
			assert.True(t, called, "%s must reach the next handler", tt.name)
			assert.Equal(t, http.StatusAccepted, rec.Code)
		})
	}
}

// TestParsingMiddlewarePassesEventsWebhookWithoutMarker pins that the refusal
// depends on the marker: where the backend can see the caller, events/subscribe
// and events/unsubscribe are forwarded.
func TestParsingMiddlewarePassesEventsWebhookWithoutMarker(t *testing.T) {
	t.Parallel()

	for _, method := range []string{"events/subscribe", "events/unsubscribe"} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()

			body := `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":` + eventsWebhookParams + `}`
			rec, called, holder := serveParsing(t, body, false)
			assert.True(t, called, "without the marker %s must reach the next handler", method)
			assert.Equal(t, http.StatusAccepted, rec.Code)
			require.NotNil(t, holder.Parsed)
			assert.Equal(t, method, holder.Parsed.Method)
		})
	}
}

func TestIsEventsWebhookMethod(t *testing.T) {
	t.Parallel()

	tests := []struct {
		method string
		want   bool
	}{
		{method: "events/subscribe", want: true},
		{method: "events/unsubscribe", want: true},
		{method: "events/poll", want: false},
		{method: "events/stream", want: false},
		{method: "events/list", want: false},
		{method: "Events/Subscribe", want: false},
		{method: "resources/subscribe", want: false},
		{method: "", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.method, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, IsEventsWebhookMethod(tt.method))
		})
	}
}

func TestWithCallerIdentityWithheld(t *testing.T) {
	t.Parallel()

	assert.False(t, callerIdentityWithheld(context.Background()))
	assert.True(t, callerIdentityWithheld(WithCallerIdentityWithheld(context.Background())))
}

// TestWriteEventsWebhookRefusal pins the status selection: a request (valid
// id, including 0) is answered with HTTP 200 like any JSON-RPC error, and the
// notification form, which has no id to answer, with HTTP 400.
func TestWriteEventsWebhookRefusal(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		id         jsonrpc2.ID
		wantStatus int
		wantBody   string
	}{
		{name: "string id", id: jsonrpc2.StringID("abc"), wantStatus: http.StatusOK, wantBody: `"id":"abc"`},
		{name: "numeric id", id: jsonrpc2.Int64ID(9), wantStatus: http.StatusOK, wantBody: `"id":9`},
		{name: "zero id", id: jsonrpc2.Int64ID(0), wantStatus: http.StatusOK, wantBody: `"id":0`},
		{name: "no id", id: jsonrpc2.ID{}, wantStatus: http.StatusBadRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rec := httptest.NewRecorder()
			require.NoError(t, WriteEventsWebhookRefusal(rec, tt.id))
			assert.Equal(t, tt.wantStatus, rec.Code)
			assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
			assert.Contains(t, rec.Body.String(), `"code":-32024`)
			if tt.wantBody != "" {
				assert.Contains(t, rec.Body.String(), tt.wantBody)
			} else {
				assert.NotContains(t, rec.Body.String(), `"id"`)
			}
		})
	}
}
