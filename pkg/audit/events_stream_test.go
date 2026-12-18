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
			// A known limitation: only the first chunk is inspected.
			name:        "JSON-RPC error cut off by the first chunk before the error member",
			chunks:      []string{errorFrame[:cutBeforeError], errorFrame[cutBeforeError:]},
			wantOutcome: OutcomeSuccess,
		},
		{
			name:          "JSON-RPC error cut off by the first chunk inside the error member",
			chunks:        []string{errorFrame[:cutInError], errorFrame[cutInError:]},
			wantOutcome:   OutcomeApplicationError,
			wantErrorCode: -32025,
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

// TestFirstSSEData pins which payload of an event stream chunk opens the
// stream and is read by error detection: the first non-empty data: line's,
// trimmed, and nil when the chunk has none.
func TestFirstSSEData(t *testing.T) {
	t.Parallel()

	const (
		errorData        = `{"jsonrpc":"2.0","id":1,"error":{"code":-32025,"message":"x"}}`
		notificationData = `{"jsonrpc":"2.0","method":"notifications/events/active","params":{"name":"clock-tick"}}`
	)
	tests := []struct {
		name  string
		chunk string
		// want is the expected payload; "" means nil.
		want string
	}{
		{name: "empty chunk", chunk: ""},
		{name: "no data line", chunk: "event: message\nid: 1\n: keep-alive\n\n"},
		{name: "only empty data lines", chunk: "id: 1\ndata:\n\ndata: \r\n\r\n"},
		{name: "data line after event and id lines", chunk: "event: message\nid: 1\ndata: " + errorData + "\n\n", want: errorData},
		{name: "data: without a space", chunk: "event: message\ndata:" + errorData + "\n\n", want: errorData},
		{name: "CRLF line endings", chunk: "event: message\r\ndata: " + errorData + "\r\n\r\n", want: errorData},
		{name: "unterminated last line", chunk: "data: " + errorData, want: errorData},
		{name: "data line cut off mid-JSON", chunk: "data: " + errorData[:30], want: errorData[:30]},
		{
			name:  "empty data line skipped for a later non-empty one",
			chunk: "id: 1\ndata:\n\nevent: message\ndata: " + errorData + "\n\n",
			want:  errorData,
		},
		{
			name:  "first data line wins over a later error",
			chunk: "data: " + notificationData + "\n\ndata: " + errorData + "\n\n",
			want:  notificationData,
		},
		{
			name:  "first data line wins over a later notification",
			chunk: "data: " + errorData + "\n\ndata: " + notificationData + "\n\n",
			want:  errorData,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := firstSSEData([]byte(tt.chunk))
			if tt.want == "" {
				assert.Nil(t, got)
				return
			}
			assert.Equal(t, tt.want, string(got))
		})
	}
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
