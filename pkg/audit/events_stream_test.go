// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/mcp"
)

const (
	eventsStreamBody = `{"jsonrpc":"2.0","id":1,"method":"events/stream","params":{"name":"clock-tick"}}`
	eventFrame       = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/event\"}\n\n"
)

// newMCPPost builds a POST carrying body, for a chain with the MCP parser
// inside the audit middleware, as in production.
func newMCPPost(body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	return req
}

// requireEventsStreamRecord checks event is the record of the clock-tick
// events/stream request with the given outcome.
func requireEventsStreamRecord(t *testing.T, event map[string]any, outcome string) {
	t.Helper()
	assert.Equal(t, EventTypeMCPEventSubscribe, event["type"])
	assert.Equal(t, outcome, event["outcome"])
	target, ok := event["target"].(map[string]any)
	require.True(t, ok, "the record must carry a target")
	assert.Equal(t, "clock-tick", target[TargetKeyName])
	assert.Equal(t, "events/stream", target[TargetKeyMethod])
}

// TestMiddlewareRecordsEventsStreamAtOpen pins that an events/stream push
// stream is recorded once, at the first Write carrying a data payload, while
// the handler is still running, and not again when the handler returns.
// Headers, flushes and empty writes before it record nothing: a proxy may
// commit the headers before the backend has seen the request.
func TestMiddlewareRecordsEventsStreamAtOpen(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// beforeBody runs before the first body bytes are written.
		beforeBody func(http.ResponseWriter)
	}{
		{name: "first Write", beforeBody: func(http.ResponseWriter) {}},
		{name: "WriteHeader before the first Write", beforeBody: func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusOK)
		}},
		{name: "Flush before the first Write", beforeBody: func(w http.ResponseWriter) { w.(http.Flusher).Flush() }},
		{name: "empty Write before the first Write", beforeBody: func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(nil)
			w.(http.Flusher).Flush()
		}},
		{name: "content type with parameters", beforeBody: func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "Text/Event-Stream; charset=utf-8")
			w.WriteHeader(http.StatusOK)
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			auditor, logBuf := newBufferAuditor(t)

			var beforeBody string
			var atOpen []map[string]any
			handler := mcp.ParsingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				tt.beforeBody(w)
				beforeBody = logBuf.String()
				_, _ = io.WriteString(w, eventFrame)
				// The handler runs on this goroutine, so the log can be read
				// while the stream is still open.
				atOpen = decodeAuditEvents(t, bytes.NewBufferString(logBuf.String()))
				for range 3 {
					_, _ = io.WriteString(w, eventFrame)
					w.(http.Flusher).Flush()
				}
			}))
			auditor.Middleware(handler).ServeHTTP(httptest.NewRecorder(), newMCPPost(eventsStreamBody))

			assert.Empty(t, beforeBody, "nothing is recorded before the first body bytes")
			require.Len(t, atOpen, 1, "the stream must be recorded at its first body bytes")
			requireEventsStreamRecord(t, atOpen[0], OutcomeSuccess)
			assert.Len(t, decodeAuditEvents(t, logBuf), 1, "the handler returning must not add a second record")
		})
	}
}

// TestMiddlewareEventsStreamFirstFrameOutcome pins when the record written at
// open happens and its outcome. It happens at the first write carrying a
// non-empty data: payload: a priming event (an id with an empty data line) or
// a comment before it records nothing. A first payload that is a JSON-RPC
// error is the backend refusing the stream, an application error carrying the
// error's code and message when error detection is on. Any other first
// payload, and an error with detection off, is a success. The record is not
// followed by a second one when the handler returns or the client aborts.
func TestMiddlewareEventsStreamFirstFrameOutcome(t *testing.T) {
	t.Parallel()

	const (
		errorFrame        = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32025,\"message\":\"x\"}}\n\n"
		notificationFrame = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/active\"," +
			"\"params\":{\"name\":\"clock-tick\"}}\n\n"
		primingEvent = "id: 1\ndata:\n\n"
		comment      = ": ping\n\n"
		// cutBeforeError and cutInError split errorFrame inside its data
		// line: before the error member starts, and inside it, after the code.
		cutBeforeError = len("event: message\ndata: {\"jsonrpc\":\"2.0\",\"i")
		cutInError     = len("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32025,\"mess")
	)

	tests := []struct {
		name   string
		chunks []string
		// recordAt is the index of the chunk whose write must record the
		// stream; the chunks before it must record nothing.
		recordAt         int
		disableDetection bool
		abort            bool
		wantOutcome      string
		// wantErrorCode, when non-zero, is the jsonrpc_error_code the record
		// must carry, with wantErrorMessage as jsonrpc_error_message.
		wantErrorCode    int
		wantErrorMessage string
	}{
		{
			name:             "JSON-RPC error, handler returns",
			chunks:           []string{errorFrame},
			wantOutcome:      OutcomeApplicationError,
			wantErrorCode:    -32025,
			wantErrorMessage: "x",
		},
		{
			name:             "JSON-RPC error, client aborts",
			chunks:           []string{errorFrame},
			abort:            true,
			wantOutcome:      OutcomeApplicationError,
			wantErrorCode:    -32025,
			wantErrorMessage: "x",
		},
		{
			name:        "null error",
			chunks:      []string{"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":null,\"result\":{}}\n\n"},
			wantOutcome: OutcomeSuccess,
		},
		{
			name:        "active notification",
			chunks:      []string{notificationFrame},
			wantOutcome: OutcomeSuccess,
		},
		{
			name:             "JSON-RPC error with detection disabled",
			chunks:           []string{errorFrame},
			disableDetection: true,
			wantOutcome:      OutcomeSuccess,
		},
		{
			name:             "JSON-RPC error split before the error member",
			chunks:           []string{errorFrame[:cutBeforeError], errorFrame[cutBeforeError:]},
			recordAt:         1,
			wantOutcome:      OutcomeApplicationError,
			wantErrorCode:    -32025,
			wantErrorMessage: "x",
		},
		{
			name:             "JSON-RPC error split inside the error member",
			chunks:           []string{errorFrame[:cutInError], errorFrame[cutInError:]},
			recordAt:         1,
			wantOutcome:      OutcomeApplicationError,
			wantErrorCode:    -32025,
			wantErrorMessage: "x",
		},
		{
			name:             "JSON-RPC error split after the data: prefix",
			chunks:           []string{"event: message\ndata:", errorFrame[len("event: message\ndata:"):]},
			recordAt:         1,
			wantOutcome:      OutcomeApplicationError,
			wantErrorCode:    -32025,
			wantErrorMessage: "x",
		},
		{
			name:             "priming event, JSON-RPC error split in two",
			chunks:           []string{primingEvent, errorFrame[:cutInError], errorFrame[cutInError:]},
			recordAt:         2,
			wantOutcome:      OutcomeApplicationError,
			wantErrorCode:    -32025,
			wantErrorMessage: "x",
		},
		{
			name:             "priming event, then JSON-RPC error",
			chunks:           []string{primingEvent, errorFrame},
			recordAt:         1,
			wantOutcome:      OutcomeApplicationError,
			wantErrorCode:    -32025,
			wantErrorMessage: "x",
		},
		{
			name:             "comment, then JSON-RPC error",
			chunks:           []string{comment, errorFrame},
			recordAt:         1,
			wantOutcome:      OutcomeApplicationError,
			wantErrorCode:    -32025,
			wantErrorMessage: "x",
		},
		{
			name:        "priming event and comment, then notification",
			chunks:      []string{primingEvent, comment, notificationFrame},
			recordAt:    2,
			wantOutcome: OutcomeSuccess,
		},
		{
			// An event still incomplete after errorDetectionBufferSize bytes is
			// recorded as it stands, not held for good.
			name:        "event larger than the detection buffer, still arriving",
			chunks:      []string{"data: " + strings.Repeat("a", errorDetectionBufferSize+1)},
			wantOutcome: OutcomeSuccess,
		},
		{
			// Read as it stands, the cut-off error is still detected.
			name: "JSON-RPC error larger than the detection buffer, still arriving",
			chunks: []string{"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32025,\"message\":\"" +
				strings.Repeat("x", errorDetectionBufferSize)},
			wantOutcome:   OutcomeApplicationError,
			wantErrorCode: -32025,
		},
		{
			// Comments are dropped as they end, so they never fill the buffer.
			name:             "keep-alive comments with no blank line, then JSON-RPC error",
			chunks:           []string{strings.Repeat(": keep-alive\n", errorDetectionBufferSize), errorFrame},
			recordAt:         1,
			wantOutcome:      OutcomeApplicationError,
			wantErrorCode:    -32025,
			wantErrorMessage: "x",
		},
		{
			// A line that is not a data field is dropped as it arrives, so even
			// a long one does not record the stream before its event's data.
			name:             "comment past the buffer split before its line end, then JSON-RPC error",
			chunks:           []string{": " + strings.Repeat("x", errorDetectionBufferSize), "\n" + errorFrame},
			recordAt:         1,
			wantOutcome:      OutcomeApplicationError,
			wantErrorCode:    -32025,
			wantErrorMessage: "x",
		},
		{
			name:             "priming event and JSON-RPC error in one chunk",
			chunks:           []string{primingEvent + errorFrame},
			wantOutcome:      OutcomeApplicationError,
			wantErrorCode:    -32025,
			wantErrorMessage: "x",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := &Config{Component: "test"}
			if tt.disableDetection {
				detect := false
				cfg.DetectApplicationErrors = &detect
			}
			auditor, logBuf := newBufferAuditorWithConfig(t, cfg)

			// recorded holds the number of records after each chunk is written.
			var recorded []int
			var atOpen []map[string]any
			handler := mcp.ParsingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				for _, chunk := range tt.chunks {
					_, _ = io.WriteString(w, chunk)
					w.(http.Flusher).Flush()
					recorded = append(recorded, len(decodeAuditEvents(t, bytes.NewBufferString(logBuf.String()))))
				}
				atOpen = decodeAuditEvents(t, bytes.NewBufferString(logBuf.String()))
				if tt.abort {
					panic(http.ErrAbortHandler)
				}
			}))
			serve := func() {
				auditor.Middleware(handler).ServeHTTP(httptest.NewRecorder(), newMCPPost(eventsStreamBody))
			}
			if tt.abort {
				assert.PanicsWithValue(t, http.ErrAbortHandler, serve)
			} else {
				serve()
			}

			wantRecorded := make([]int, len(tt.chunks))
			for i := tt.recordAt; i < len(wantRecorded); i++ {
				wantRecorded[i] = 1
			}
			assert.Equal(t, wantRecorded, recorded, "records after each chunk")
			require.Len(t, atOpen, 1, "the stream must be recorded at its first data payload")
			requireEventsStreamRecord(t, atOpen[0], tt.wantOutcome)
			extra := atOpen[0]["metadata"].(map[string]any)["extra"].(map[string]any)
			if tt.wantErrorCode != 0 {
				assert.EqualValues(t, tt.wantErrorCode, extra["jsonrpc_error_code"])
				assert.Equal(t, tt.wantErrorMessage, extra["jsonrpc_error_message"])
			} else {
				assert.NotContains(t, extra, "jsonrpc_error_code")
			}
			assert.Len(t, decodeAuditEvents(t, logBuf), 1, "the stream ending must not add a second record")
		})
	}
}

// TestMiddlewareEventsStreamAbortBeforeData pins that a push stream whose
// client aborts before any data payload, after the headers were flushed or
// after a priming event and a comment, is recorded once, when the handler
// unwinds, as a failure: it never opened.
func TestMiddlewareEventsStreamAbortBeforeData(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		chunks []string
	}{
		{name: "headers flushed"},
		{name: "priming event and comment written", chunks: []string{"id: 1\ndata:\n\n", ": ping\n\n"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			auditor, logBuf := newBufferAuditor(t)

			var beforeAbort string
			handler := mcp.ParsingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				for _, chunk := range tt.chunks {
					_, _ = io.WriteString(w, chunk)
				}
				w.(http.Flusher).Flush()
				beforeAbort = logBuf.String()
				panic(http.ErrAbortHandler)
			}))

			assert.PanicsWithValue(t, http.ErrAbortHandler, func() {
				auditor.Middleware(handler).ServeHTTP(httptest.NewRecorder(), newMCPPost(eventsStreamBody))
			})

			assert.Empty(t, beforeAbort, "nothing is recorded before the first data payload")
			events := decodeAuditEvents(t, logBuf)
			require.Len(t, events, 1)
			requireEventsStreamRecord(t, events[0], OutcomeFailure)
		})
	}
}

// TestSSEFirstEvent pins how an event stream prefix is read up to the event
// that opens the stream: the data of the first complete event that has any,
// trimmed, or, while it is still arriving, the data read so far, which error
// detection reads when the stream ends early. Comments and events with no data
// are not kept.
func TestSSEFirstEvent(t *testing.T) {
	t.Parallel()

	const (
		errorData        = `{"jsonrpc":"2.0","id":1,"error":{"code":-32025,"message":"x"}}`
		notificationData = `{"jsonrpc":"2.0","method":"notifications/events/active","params":{"name":"clock-tick"}}`
	)
	long := strings.Repeat("a", errorDetectionBufferSize+1)
	tests := []struct {
		name     string
		buf      string
		wantDone bool
		// wantData is the event's data when done, else the data read so far.
		wantData string
		// cut means a long event may be read as it stands: wantData's prefix.
		cut bool
	}{
		{name: "empty", buf: ""},
		{name: "no data line", buf: "event: message\nid: 1\n: keep-alive\n\n"},
		{name: "only empty data lines", buf: "id: 1\ndata:\n\ndata: \r\n\r\n"},
		{name: "data line after event and id lines", buf: "event: message\nid: 1\ndata: " + errorData + "\n\n", wantDone: true, wantData: errorData},
		{name: "data: without a space", buf: "event: message\ndata:" + errorData + "\n\n", wantDone: true, wantData: errorData},
		{name: "CRLF line endings", buf: "event: message\r\ndata: " + errorData + "\r\n\r\n", wantDone: true, wantData: errorData},
		{name: "event without its closing blank line", buf: "data: " + errorData + "\n", wantData: errorData},
		{name: "unterminated last line", buf: "data: " + errorData, wantData: errorData},
		{name: "data line cut off mid-JSON", buf: "data: " + errorData[:30], wantData: errorData[:30]},
		{name: "data: with the payload still to come", buf: "event: message\ndata:"},
		{name: "several data lines of one event are joined", buf: "data: {\"a\":\ndata: 1}\n\n", wantDone: true, wantData: "{\"a\":\n1}"},
		{name: "empty event skipped for a later one", buf: "id: 1\ndata:\n\nevent: message\ndata: " + errorData + "\n\n", wantDone: true, wantData: errorData},
		{name: "priming event dropped, the next one still arriving", buf: "id: 1\ndata:\n\nevent: message\ndata: " + errorData[:20], wantData: errorData[:20]},
		{name: "first event wins over a later error", buf: "data: " + notificationData + "\n\ndata: " + errorData + "\n\n", wantDone: true, wantData: notificationData},
		{name: "first event wins over a later notification", buf: "data: " + errorData + "\n\ndata: " + notificationData, wantDone: true, wantData: errorData},
		{name: "keep-alive comments with no blank line are not kept", buf: strings.Repeat(": keep-alive\n", 100)},
		{name: "a line past the buffer ends the wait", buf: "data: " + long, wantDone: true, wantData: long, cut: true},
		{name: "data past the buffer ends the wait", buf: "data: " + long + "\n", wantDone: true, wantData: long, cut: true},
		{name: "comment past the buffer, then JSON-RPC error", buf: ": " + long + "\ndata: " + errorData + "\n\n", wantDone: true, wantData: errorData},
		{name: "comment past the buffer, still arriving", buf: "id: 1\n: " + long},
		{name: "event and id fields past the buffer are not data", buf: "event: " + long + "\nid: " + long + "\n", wantData: ""},
		{name: "whitespace-only data line past the buffer ends the wait", buf: "data:" + strings.Repeat(" ", errorDetectionBufferSize+1), wantDone: true},
		{name: "data lines share one budget", buf: "data: " + long[:300] + "\ndata: " + long[:300], wantDone: true, wantData: long[:300] + "\n" + long[:300], cut: true},
		{name: "standalone CR line endings", buf: "event: message\r: keep-alive\rdata: " + errorData + "\r\r", wantDone: true, wantData: errorData},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var first sseFirstEvent
			// Byte by byte too: an event may arrive across any number of writes.
			for _, chunks := range [][]string{{tt.buf}, strings.Split(tt.buf, "")} {
				first = sseFirstEvent{}
				var data []byte
				done := false
				for _, chunk := range chunks {
					if data, done = first.feed([]byte(chunk)); done {
						break
					}
				}
				assert.Equal(t, tt.wantDone, done)
				if got := string(data); tt.cut {
					assert.True(t, strings.HasPrefix(tt.wantData, got) && len(got) >= errorDetectionBufferSize, "got %q", got)
				} else {
					assert.Equal(t, tt.wantData, got)
				}
				assert.NotContains(t, string(first.line), "\n", "only the unfinished line is kept")
				if first.skip {
					assert.Empty(t, first.line, "a line that is not a data field is not kept")
				}
			}
		})
	}
}

// TestMiddlewareEventsStreamEndsBeforeEventCompletes pins that a stream whose
// backend ends it before the closing blank line of its first event is still
// read by error detection on that event's data, not on the SSE framing.
func TestMiddlewareEventsStreamEndsBeforeEventCompletes(t *testing.T) {
	t.Parallel()
	auditor, logBuf := newBufferAuditorWithConfig(t, &Config{Component: "test"})
	handler := mcp.ParsingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32025,\"message\":\"x\"}}\n")
	}))
	auditor.Middleware(handler).ServeHTTP(httptest.NewRecorder(), newMCPPost(eventsStreamBody))

	events := decodeAuditEvents(t, logBuf)
	require.Len(t, events, 1)
	requireEventsStreamRecord(t, events[0], OutcomeApplicationError)
	extra := events[0]["metadata"].(map[string]any)["extra"].(map[string]any)
	assert.EqualValues(t, -32025, extra["jsonrpc_error_code"])
}

// TestMiddlewareRecordsOtherAnswersOnCompletion pins that only an
// events/stream request answered with an event stream is recorded at open.
// A JSON answer to events/stream, including the authorization middleware's
// 403, and an event stream answering another method are each recorded once,
// when the handler returns. The decision is made on the parsed method, not the
// Mcp-Method header.
func TestMiddlewareRecordsOtherAnswersOnCompletion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		body        string
		header      http.Header
		respond     func(http.ResponseWriter, *http.Request)
		wantType    string
		wantOutcome string
		wantReason  string
	}{
		{
			name: "events/stream denied by policy with a JSON 403",
			body: eventsStreamBody,
			respond: func(w http.ResponseWriter, r *http.Request) {
				// Mirror the authorization middleware's denial: mark, then answer.
				mcp.MarkDenied(r.Context(), mcp.DenialReasonPolicyDenied)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":403,"message":"Unauthorized"}}`)
			},
			wantType:    EventTypeMCPEventSubscribe,
			wantOutcome: OutcomeDenied,
			wantReason:  mcp.DenialReasonPolicyDenied,
		},
		{
			name: "events/stream answered with a JSON-RPC result",
			body: eventsStreamBody,
			respond: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
			},
			wantType:    EventTypeMCPEventSubscribe,
			wantOutcome: OutcomeSuccess,
		},
		{
			name:   "event stream answering tools/call with an events/stream Mcp-Method header",
			body:   `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"clock-tick","arguments":{}}}`,
			header: http.Header{"Mcp-Method": {"events/stream"}},
			respond: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, eventFrame)
				w.(http.Flusher).Flush()
			},
			wantType:    EventTypeMCPToolCall,
			wantOutcome: OutcomeSuccess,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			auditor, logBuf := newBufferAuditor(t)

			var whileRunning string
			handler := mcp.ParsingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tt.respond(w, r)
				whileRunning = logBuf.String()
			}))
			req := newMCPPost(tt.body)
			for name, values := range tt.header {
				req.Header[name] = values
			}
			auditor.Middleware(handler).ServeHTTP(httptest.NewRecorder(), req)

			assert.Empty(t, whileRunning, "the answer must be recorded when it completes, not when it starts")
			events := decodeAuditEvents(t, logBuf)
			require.Len(t, events, 1)
			assert.Equal(t, tt.wantType, events[0]["type"])
			assert.Equal(t, tt.wantOutcome, events[0]["outcome"])
			target, ok := events[0]["target"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, "clock-tick", target[TargetKeyName])
			extra := events[0]["metadata"].(map[string]any)["extra"].(map[string]any)
			if tt.wantReason != "" {
				assert.Equal(t, tt.wantReason, extra[MetadataExtraKeyDenialReason])
			} else {
				assert.NotContains(t, extra, MetadataExtraKeyDenialReason)
			}
		})
	}
}

// TestMiddlewareEventsStreamAbortAfterOpen pins that the http.ErrAbortHandler
// panic a client closing its push stream causes adds no record after the one
// written at open, which stays a success, and is re-raised for net/http.
func TestMiddlewareEventsStreamAbortAfterOpen(t *testing.T) {
	t.Parallel()
	auditor, logBuf := newBufferAuditor(t)

	handler := mcp.ParsingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, eventFrame)
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}))

	assert.PanicsWithValue(t, http.ErrAbortHandler, func() {
		auditor.Middleware(handler).ServeHTTP(httptest.NewRecorder(), newMCPPost(eventsStreamBody))
	})

	events := decodeAuditEvents(t, logBuf)
	require.Len(t, events, 1, "closing the stream must not add a record")
	requireEventsStreamRecord(t, events[0], OutcomeSuccess)
}

// TestMiddlewareEventsStreamServerPanicAfterOpen pins that a panic other than
// http.ErrAbortHandler after the stream opened is a server fault: it is
// recorded a second time as an error, and re-raised.
func TestMiddlewareEventsStreamServerPanicAfterOpen(t *testing.T) {
	t.Parallel()
	auditor, logBuf := newBufferAuditor(t)

	handler := mcp.ParsingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, eventFrame)
		w.(http.Flusher).Flush()
		panic("boom")
	}))

	assert.PanicsWithValue(t, "boom", func() {
		auditor.Middleware(handler).ServeHTTP(httptest.NewRecorder(), newMCPPost(eventsStreamBody))
	})

	events := decodeAuditEvents(t, logBuf)
	require.Len(t, events, 2, "a server panic after open must add an error record")
	requireEventsStreamRecord(t, events[0], OutcomeSuccess)
	requireEventsStreamRecord(t, events[1], OutcomeError)
}

// TestMiddlewareEventsStreamClientCloseThroughReverseProxy drives a push
// stream through the audit middleware and a reverse proxy, as in production:
// the record is written while the stream is open, and the client closing it
// adds no failure record.
func TestMiddlewareEventsStreamClientCloseThroughReverseProxy(t *testing.T) {
	t.Parallel()

	auditor, err := NewAuditorWithTransport(&Config{Component: "test"}, "streamable-http")
	require.NoError(t, err)
	logBuf := &syncBuffer{}
	auditor.auditLogger = NewAuditLogger(logBuf)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			if _, err := io.WriteString(w, eventFrame); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
			}
		}
	}))
	t.Cleanup(upstream.Close)

	upstreamURL, err := url.Parse(upstream.URL)
	require.NoError(t, err)
	proxy := httputil.NewSingleHostReverseProxy(upstreamURL)
	proxy.FlushInterval = -1

	// served closes when the audit middleware has returned or panicked, so the
	// log can be checked for a second record after the stream ends.
	served := make(chan struct{})
	chain := auditor.Middleware(mcp.ParsingMiddleware(proxy))
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(served)
		chain.ServeHTTP(w, r)
	}))
	t.Cleanup(proxyServer.Close)

	httpClient := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, proxyServer.URL+"/mcp",
		strings.NewReader(eventsStreamBody))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	// Registered after proxyServer.Close, so it runs first: a failed assertion
	// below must still end the stream, or Close waits for it forever.
	t.Cleanup(func() { _ = resp.Body.Close() })

	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, "event: message\n", line)
	require.Eventually(t, func() bool {
		return strings.TrimSpace(logBuf.String()) != ""
	}, 5*time.Second, 10*time.Millisecond, "the stream must be recorded while it is open")

	require.NoError(t, resp.Body.Close())
	httpClient.CloseIdleConnections()
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for the proxied stream to end")
	}

	events := decodeAuditEvents(t, bytes.NewBufferString(logBuf.String()))
	require.Len(t, events, 1, "the client closing the stream must not add a record")
	requireEventsStreamRecord(t, events[0], OutcomeSuccess)
}
