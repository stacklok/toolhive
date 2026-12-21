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

// pushUnsupportedBody is the decoded wire form of EventsPushUnsupported.
type pushUnsupportedBody struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int64             `json:"code"`
		Message string            `json:"message"`
		Data    map[string]string `json:"data"`
	} `json:"error"`
}

// TestEventsPushUnsupported pins the body that refuses events/stream where
// push delivery cannot reach the client: a JSON-RPC error with the Events
// extension's Unsupported code (-32026) whose data names the push delivery
// mode, so a client knows to fall back to events/poll. A valid id (string,
// numeric, or zero) is echoed exactly; an invalid one is omitted.
func TestEventsPushUnsupported(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		id     jsonrpc2.ID
		wantID string
	}{
		{name: "string id", id: jsonrpc2.StringID("stream-1"), wantID: `"stream-1"`},
		{name: "numeric id", id: jsonrpc2.Int64ID(42), wantID: `42`},
		{name: "zero id", id: jsonrpc2.Int64ID(0), wantID: `0`},
		{name: "large numeric id", id: jsonrpc2.Int64ID(9007199254740993), wantID: `9007199254740993`},
		{name: "no id", id: jsonrpc2.ID{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			raw := EventsPushUnsupported(tt.id)

			var got pushUnsupportedBody
			require.NoError(t, json.Unmarshal(raw, &got), "body: %s", raw)
			assert.Equal(t, "2.0", got.JSONRPC)
			assert.Nil(t, got.Result)
			require.NotNil(t, got.Error)
			assert.Equal(t, CodeEventsUnsupported, got.Error.Code)
			assert.Equal(t, int64(-32026), got.Error.Code)
			assert.Contains(t, got.Error.Message, "Unsupported")
			assert.Equal(t, map[string]string{"feature": "deliveryMode", "value": "push"}, got.Error.Data)

			if tt.wantID == "" {
				assert.Nil(t, got.ID, "an invalid id must be omitted")
				assert.NotContains(t, string(raw), `"id"`)
				return
			}
			assert.Equal(t, tt.wantID, string(got.ID), "the id must be echoed exactly")

			// The body must be a JSON-RPC error response a client's decoder
			// accepts. (The id is compared on the wire bytes above: this
			// decoder rounds integers beyond 2^53 itself.)
			msg, err := jsonrpc2.DecodeMessage(raw)
			require.NoError(t, err)
			resp, ok := msg.(*jsonrpc2.Response)
			require.True(t, ok, "decoded %T", msg)
			require.Error(t, resp.Error)
		})
	}
}

// parsedRequest runs body through ParsingMiddleware, with no
// WithCallerIdentityWithheld mark so the parser itself refuses nothing, and
// returns the request the next handler received, carrying the parse.
func parsedRequest(t *testing.T, body string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")

	var seen *http.Request
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = r
	})
	ParsingMiddleware(next).ServeHTTP(httptest.NewRecorder(), req)
	require.NotNil(t, seen, "ParsingMiddleware must pass %s on", body)
	require.NotNil(t, GetParsedMCPRequest(seen.Context()), "the parse must be in the context")
	return seen
}

// TestRefuseParsedEventsWebhook pins that a middleware running after the
// parser refuses exactly the webhook methods: events/subscribe and
// events/unsubscribe get the -32024 refusal with the request id (HTTP 200),
// or HTTP 400 when sent as a notification, and every other message is left
// alone with nothing written, so the caller can forward it.
func TestRefuseParsedEventsWebhook(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		body        string
		wantRefused bool
		wantStatus  int
		wantID      string
	}{
		{
			name:        "events/subscribe string id",
			body:        `{"jsonrpc":"2.0","id":"sub-1","method":"events/subscribe","params":` + eventsWebhookParams + `}`,
			wantRefused: true, wantStatus: http.StatusOK, wantID: `"sub-1"`,
		},
		{
			name:        "events/unsubscribe numeric id",
			body:        `{"jsonrpc":"2.0","id":7,"method":"events/unsubscribe","params":{"name":"clock-tick"}}`,
			wantRefused: true, wantStatus: http.StatusOK, wantID: `7`,
		},
		{
			name:        "events/subscribe zero id",
			body:        `{"jsonrpc":"2.0","id":0,"method":"events/subscribe","params":` + eventsWebhookParams + `}`,
			wantRefused: true, wantStatus: http.StatusOK, wantID: `0`,
		},
		{
			name:        "events/subscribe notification",
			body:        `{"jsonrpc":"2.0","method":"events/subscribe","params":` + eventsWebhookParams + `}`,
			wantRefused: true, wantStatus: http.StatusBadRequest,
		},
		{
			name:        "events/unsubscribe notification",
			body:        `{"jsonrpc":"2.0","method":"events/unsubscribe","params":{"name":"clock-tick"}}`,
			wantRefused: true, wantStatus: http.StatusBadRequest,
		},
		{name: "events/stream", body: `{"jsonrpc":"2.0","id":1,"method":"events/stream","params":{"name":"clock-tick"}}`},
		{name: "events/poll", body: `{"jsonrpc":"2.0","id":2,"method":"events/poll","params":{"name":"clock-tick"}}`},
		{name: "tools/call", body: `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo"}}`},
		{name: "unrelated notification", body: `{"jsonrpc":"2.0","method":"notifications/initialized"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			req := parsedRequest(t, tt.body)
			rec := httptest.NewRecorder()
			refused := RefuseParsedEventsWebhook(rec, req)

			if !tt.wantRefused {
				assert.False(t, refused)
				assert.Empty(t, rec.Header(), "nothing may be written for a message that is not refused")
				assert.Zero(t, rec.Body.Len(), "nothing may be written for a message that is not refused")
				return
			}

			assert.True(t, refused)
			assert.Equal(t, tt.wantStatus, rec.Code)
			assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
			var got refusalBody
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got), "body: %s", rec.Body.String())
			assert.Equal(t, "2.0", got.JSONRPC)
			require.NotNil(t, got.Error)
			assert.Equal(t, CodeEventsForbidden, got.Error.Code)
			if tt.wantID == "" {
				assert.Nil(t, got.ID, "a notification has no id to echo")
			} else {
				assert.JSONEq(t, tt.wantID, string(got.ID), "the refusal must carry the request id")
			}
		})
	}
}

// TestRefuseParsedEventsWebhookWithoutParse pins that without a parse in the
// context (a request ParsingMiddleware did not see, such as a GET) nothing is
// refused or written, even if the body names a webhook method.
func TestRefuseParsedEventsWebhookWithoutParse(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodPost, "/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"events/subscribe","params":`+eventsWebhookParams+`}`))
	rec := httptest.NewRecorder()

	assert.False(t, RefuseParsedEventsWebhook(rec, req))
	assert.Empty(t, rec.Header())
	assert.Zero(t, rec.Body.Len())
}

// TestEventsWebhookRefusalByTransportLeavesRefusalToTransport pins that a request marked
// WithEventsWebhookRefusalByTransport is passed on, with nothing written, by the parser
// (even with the identity withheld) and by RefuseParsedEventsWebhook: the
// legacy SSE transport answers on the client's stream, so a refusal written as
// the POST body would leave that client waiting.
func TestEventsWebhookRefusalByTransportLeavesRefusalToTransport(t *testing.T) {
	t.Parallel()

	body := `{"jsonrpc":"2.0","id":1,"method":"events/subscribe","params":` + eventsWebhookParams + `}`

	t.Run("parser", func(t *testing.T) {
		t.Parallel()
		ctx := WithEventsWebhookRefusalByTransport(WithCallerIdentityWithheld(context.Background()))
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		called := false
		next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
		rec := httptest.NewRecorder()
		ParsingMiddleware(next).ServeHTTP(rec, req)
		assert.True(t, called, "the transport must receive the request")
		assert.Zero(t, rec.Body.Len())
	})

	t.Run("shared credential", func(t *testing.T) {
		t.Parallel()
		req := parsedRequest(t, body)
		req = req.WithContext(WithEventsWebhookRefusalByTransport(req.Context()))
		rec := httptest.NewRecorder()
		assert.False(t, RefuseParsedEventsWebhook(rec, req))
		assert.Zero(t, rec.Body.Len())
	})
}

// TestEventsWebhookRefusalIsMarkedDenied pins that a refusal written by the
// proxy itself is flagged on the AuthzDenialMarker before it is written, so
// audit records it as denied with a reason, not as the backend answering with
// an error. A message that is not refused leaves the marker alone.
func TestEventsWebhookRefusalIsMarkedDenied(t *testing.T) {
	t.Parallel()

	const subscribe = `{"jsonrpc":"2.0","id":1,"method":"events/subscribe","params":` + eventsWebhookParams + `}`
	const poll = `{"jsonrpc":"2.0","id":2,"method":"events/poll","params":{"name":"clock-tick"}}`

	t.Run("parser, identity withheld", func(t *testing.T) {
		t.Parallel()
		marker := &AuthzDenialMarker{}
		ctx := WithAuthzDenialMarker(WithCallerIdentityWithheld(context.Background()), marker)
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", strings.NewReader(subscribe))
		req.Header.Set("Content-Type", "application/json")
		ParsingMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("a refused request must not reach the next handler")
		})).ServeHTTP(httptest.NewRecorder(), req)

		assert.True(t, marker.Denied)
		assert.Equal(t, DenialReasonEventsWebhookRefused, marker.Reason)
	})

	tests := []struct {
		name       string
		body       string
		wantDenied bool
	}{
		{name: "RefuseParsedEventsWebhook, webhook method", body: subscribe, wantDenied: true},
		{name: "RefuseParsedEventsWebhook, other method", body: poll},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			marker := &AuthzDenialMarker{}
			req := parsedRequest(t, tt.body)
			req = req.WithContext(WithAuthzDenialMarker(req.Context(), marker))

			assert.Equal(t, tt.wantDenied, RefuseParsedEventsWebhook(httptest.NewRecorder(), req))
			assert.Equal(t, tt.wantDenied, marker.Denied)
			if tt.wantDenied {
				assert.Equal(t, DenialReasonEventsWebhookRefused, marker.Reason)
			}
		})
	}
}
