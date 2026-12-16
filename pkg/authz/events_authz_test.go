// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authz

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/exp/jsonrpc2"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/authz/authorizers"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
)

const (
	// clockTickPolicy permits receiving the clock-tick event type only.
	clockTickPolicy = `permit(principal, action == Action::"subscribe_event", resource == Event::"clock-tick");`
	// noEventPolicy names no event type.
	noEventPolicy = `permit(principal, action == Action::"call_tool", resource == Tool::"weather");`
)

// eventsRequestMethods are the MCP Events methods that name one event type.
var eventsRequestMethods = []string{"events/poll", "events/stream", "events/subscribe", "events/unsubscribe"}

// TestMiddlewareEventsRequests pins that every events method naming an event
// is decided by subscribe_event on that event: a policy permitting clock-tick
// lets clock-tick through and denies custom-event, and a policy set naming no
// event denies every one of them.
func TestMiddlewareEventsRequests(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		policy    string
		eventName string
		allowed   bool
	}{
		{name: "permitted event reaches the backend", policy: clockTickPolicy, eventName: "clock-tick", allowed: true},
		{name: "event the policy does not name is denied", policy: clockTickPolicy, eventName: "custom-event"},
		{name: "policy set naming no event denies", policy: noEventPolicy, eventName: "clock-tick"},
	}

	for _, method := range eventsRequestMethods {
		for _, tc := range cases {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				authorizer := mustSkillAuthorizer(t, tc.policy)

				handlerCalled := false
				next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					handlerCalled = true
					w.WriteHeader(http.StatusOK)
				})
				rr := httptest.NewRecorder()
				mcpparser.ParsingMiddleware(Middleware(authorizer, next, nil)).ServeHTTP(
					rr, skillRequest(t, method, `{"name":"`+tc.eventName+`"}`),
				)

				assert.Equal(t, tc.allowed, handlerCalled)
				if tc.allowed {
					assert.Equal(t, http.StatusOK, rr.Code)
				} else {
					assert.Equal(t, http.StatusForbidden, rr.Code)
					assert.JSONEq(t, `{"jsonrpc":"2.0","id":1,"error":{"code":403,"message":"Unauthorized"}}`, rr.Body.String())
				}
			})
		}
	}
}

// TestMiddlewareEventsRequestsPassNameAndArguments pins what the authorizer is
// asked for each events method: the event feature, the subscribe operation,
// params.name as the resource, and params.arguments as the arguments.
func TestMiddlewareEventsRequestsPassNameAndArguments(t *testing.T) {
	t.Parallel()

	for _, method := range eventsRequestMethods {
		t.Run(method, func(t *testing.T) {
			t.Parallel()

			var gotArgs map[string]interface{}
			authorizer := &stubAuthorizer{
				allowed:         true,
				recordArguments: func(args map[string]interface{}) { gotArgs = args },
			}
			handlerCalled := false
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { handlerCalled = true })
			rr := httptest.NewRecorder()
			mcpparser.ParsingMiddleware(Middleware(authorizer, next, nil)).ServeHTTP(
				rr, skillRequest(t, method, `{"name":"clock-tick","arguments":{"zone":"UTC"}}`),
			)

			require.True(t, handlerCalled)
			assert.Equal(t, 1, authorizer.calls)
			assert.Equal(t, authorizers.MCPFeatureEvent, authorizer.lastFeature)
			assert.Equal(t, authorizers.MCPOperationSubscribe, authorizer.lastOperation)
			assert.Equal(t, "clock-tick", authorizer.lastID)
			assert.Equal(t, map[string]interface{}{"zone": "UTC"}, gotArgs)
		})
	}
}

// TestMiddlewareEventsStreamIsNotBuffered pins that an events/stream push
// stream goes through the authorization middleware unbuffered: the backend's
// first frame and flush reach the client while the handler is still running.
// tools/list, whose response is buffered for filtering, is the contrast case
// that shows the harness detects buffering.
func TestMiddlewareEventsStreamIsNotBuffered(t *testing.T) {
	t.Parallel()

	const frame = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/event\"," +
		"\"params\":{\"name\":\"clock-tick\"}}\n\n"

	tests := []struct {
		name          string
		method        string
		params        string
		wantMidStream bool
	}{
		{name: "events/stream passes each flush through", method: "events/stream",
			params: `{"name":"clock-tick"}`, wantMidStream: true},
		{name: "tools/list is held for filtering", method: string(mcp.MethodToolsList),
			params: `{}`, wantMidStream: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// ServeHTTP runs the handler on this goroutine, so the outer recorder
			// can be read inside the handler, after its first write and flush.
			rr := httptest.NewRecorder()
			var (
				midStreamBody    string
				midStreamFlushed bool
			)
			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, frame)
				flusher, ok := w.(http.Flusher)
				require.True(t, ok, "the writer handed to the backend must support flushing")
				flusher.Flush()
				midStreamBody = rr.Body.String()
				midStreamFlushed = rr.Flushed
			})
			authorizer := &stubAuthorizer{allowed: true}
			mcpparser.ParsingMiddleware(Middleware(authorizer, next, nil)).ServeHTTP(
				rr, skillRequest(t, tt.method, tt.params),
			)

			if tt.wantMidStream {
				assert.True(t, midStreamFlushed, "the flush must reach the client before the handler returns")
				assert.Equal(t, frame, midStreamBody, "the first frame must reach the client before the handler returns")
				assert.Equal(t, frame, rr.Body.String(), "the stream must pass through unchanged")
				assert.Equal(t, "text/event-stream", rr.Header().Get("Content-Type"))
				assert.Empty(t, rr.Header().Get("Cache-Control"), "a push stream is not a filtered list")
			} else {
				assert.False(t, midStreamFlushed)
				assert.Empty(t, midStreamBody)
			}
		})
	}
}

// TestMiddlewareEventsListFilter drives events/list through the parsing and
// authorization middleware with a Cedar policy, for a JSON and an SSE body.
// Only the event types subscribe_event permits are listed, the other result
// members are preserved, and the result is marked private.
func TestMiddlewareEventsListFilter(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		policy     string
		result     string
		wantResult string
	}{
		{
			name:       "lists only the permitted event",
			policy:     clockTickPolicy,
			result:     `{"events":[{"name":"clock-tick","description":"Ticks"},{"name":"custom-event"}],"nextCursor":"c2"}`,
			wantResult: `{"events":[{"name":"clock-tick","description":"Ticks"}],"nextCursor":"c2"}`,
		},
		{
			name:       "policy set naming no event lists nothing",
			policy:     noEventPolicy,
			result:     `{"events":[{"name":"clock-tick"},{"name":"custom-event"}]}`,
			wantResult: `{"events":[]}`,
		},
		{
			// A permit that names no event would allow the empty name, so the
			// filter must drop the entry before the authorizer sees it.
			name:       "entry with an empty name is dropped even under a broad permit",
			policy:     `permit(principal, action == Action::"subscribe_event", resource);`,
			result:     `{"events":[{"name":"","description":"nameless"},{"name":"custom-event"}]}`,
			wantResult: `{"events":[{"name":"custom-event"}]}`,
		},
	}

	for _, tt := range tests {
		for _, contentType := range []string{"application/json", "text/event-stream"} {
			t.Run(tt.name+"/"+contentType, func(t *testing.T) {
				t.Parallel()

				payload := `{"jsonrpc":"2.0","id":1,"result":` + tt.result + `}`
				require.True(t, json.Valid([]byte(payload)), "test fixture must be valid JSON")
				next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", contentType)
					w.Header().Set("Cache-Control", "public, max-age=60")
					body := payload
					if contentType == "text/event-stream" {
						body = "event: message\ndata: " + payload + "\n\n"
					}
					_, err := io.WriteString(w, body)
					require.NoError(t, err)
				})
				rr := httptest.NewRecorder()
				mcpparser.ParsingMiddleware(Middleware(mustSkillAuthorizer(t, tt.policy), next, nil)).ServeHTTP(
					rr, skillRequest(t, "events/list", `{}`),
				)

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.Equal(t, "private, no-store", rr.Header().Get("Cache-Control"))

				filtered := rr.Body.Bytes()
				if contentType == "text/event-stream" {
					events := parseSSEStream(t, filtered)
					require.Len(t, events, 1)
					filtered = []byte(events[0].data)
				}
				message, err := jsonrpc2.DecodeMessage(filtered)
				require.NoError(t, err)
				response, ok := message.(*jsonrpc2.Response)
				require.True(t, ok)
				require.Nil(t, response.Error)
				assert.JSONEq(t, tt.wantResult, string(response.Result))
			})
		}
	}
}

// TestEventsListFilterFailsClosed pins that an events/list answer the filter
// cannot vouch for is replaced by an internal error, like the other lists: a
// response carrying both an error and a result, and an entry with no string
// name. An error alone, such as a backend's -32601, passes through unchanged.
func TestEventsListFilterFailsClosed(t *testing.T) {
	t.Parallel()

	const hidden = "hidden-event-sentinel"
	tests := []struct {
		name         string
		body         string
		wantInternal bool
	}{
		{
			name:         "error and result together",
			body:         `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"x"},"result":{"events":[{"name":"` + hidden + `"}]}}`,
			wantInternal: true,
		},
		{
			name:         "entry without a name member",
			body:         `{"jsonrpc":"2.0","id":1,"result":{"events":[{"description":"` + hidden + `"}]}}`,
			wantInternal: true,
		},
		{
			name:         "entry with a null name",
			body:         `{"jsonrpc":"2.0","id":1,"result":{"events":[{"name":null,"description":"` + hidden + `"}]}}`,
			wantInternal: true,
		},
		{
			name:         "entry with a non-string name",
			body:         `{"jsonrpc":"2.0","id":1,"result":{"events":[{"name":42,"description":"` + hidden + `"}]}}`,
			wantInternal: true,
		},
		{
			name:         "events is not an array",
			body:         `{"jsonrpc":"2.0","id":1,"result":{"events":{"name":"` + hidden + `"}}}`,
			wantInternal: true,
		},
		{
			name: "error alone passes through",
			body: `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}`,
		},
	}

	for _, tt := range tests {
		for _, contentType := range []string{"application/json", "text/event-stream"} {
			t.Run(tt.name+"/"+contentType, func(t *testing.T) {
				t.Parallel()

				body := tt.body
				if contentType == "text/event-stream" {
					body = "data: " + body + "\n\n"
				}
				authorizer := &stubAuthorizer{allowed: true}
				rr := httptest.NewRecorder()
				writer := newTestFilteringWriter(rr, authorizer, newUser1Request(t), "events/list", nil, nil)
				writer.ResponseWriter.Header().Set("Content-Type", contentType)
				_, err := writer.Write([]byte(body))
				require.NoError(t, err)
				require.NoError(t, writer.FlushAndFilter())

				out := rr.Body.Bytes()
				assert.NotContains(t, string(out), hidden)
				assert.Zero(t, authorizer.calls, "a list that fails validation must not be authorized entry by entry")
				if contentType == "text/event-stream" {
					events := parseSSEStream(t, out)
					require.Len(t, events, 1)
					out = []byte(events[0].data)
				}
				var decoded struct {
					Error *struct {
						Code int64 `json:"code"`
					} `json:"error"`
				}
				require.NoError(t, json.Unmarshal(out, &decoded))
				require.NotNil(t, decoded.Error)
				if tt.wantInternal {
					assert.Equal(t, mcpparser.CodeInternalError, decoded.Error.Code)
				} else {
					assert.Equal(t, int64(-32601), decoded.Error.Code, "the backend's own error must pass through")
				}
			})
		}
	}
}

// TestEventsListFilterSkipsAuthorizerErrors pins that an event the authorizer
// cannot decide is left out of the list, and that each entry is decided by
// subscribe_event on its name.
func TestEventsListFilterSkipsAuthorizerErrors(t *testing.T) {
	t.Parallel()

	var asked []string
	authorizer := &stubAuthorizer{authorize: func(feature authorizers.MCPFeature, operation authorizers.MCPOperation, id string) (bool, error) {
		asked = append(asked, string(feature)+"/"+string(operation)+"/"+id)
		if id == "broken-event" {
			return true, errors.New("authorizer unavailable")
		}
		return true, nil
	}}
	rr := httptest.NewRecorder()
	writer := newTestFilteringWriter(rr, authorizer, newUser1Request(t), "events/list", nil, nil)
	writer.ResponseWriter.Header().Set("Content-Type", "application/json")
	_, err := writer.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"events":[{"name":"clock-tick"},{"name":"broken-event"}]}}`))
	require.NoError(t, err)
	require.NoError(t, writer.FlushAndFilter())

	assert.Equal(t, []string{"event/subscribe/clock-tick", "event/subscribe/broken-event"}, asked)
	message, err := jsonrpc2.DecodeMessage(rr.Body.Bytes())
	require.NoError(t, err)
	response, ok := message.(*jsonrpc2.Response)
	require.True(t, ok)
	require.Nil(t, response.Error)
	assert.JSONEq(t, `{"events":[{"name":"clock-tick"}]}`, string(response.Result))
	assert.NotContains(t, rr.Body.String(), "broken-event")
}
