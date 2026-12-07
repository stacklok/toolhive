// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreaudit "github.com/stacklok/toolhive-core/audit"
)

// withForwardedHeaders sets the connection address and the client-settable
// forwarding headers the Auditor must ignore.
func withForwardedHeaders(req *http.Request) *http.Request {
	req.RemoteAddr = "192.0.2.7:4431"
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	req.Header.Set("X-Real-IP", "203.0.113.10")
	return req
}

// newStreamOpenRequest returns a GET that opens an MCP event stream.
func newStreamOpenRequest() *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Accept", "text/event-stream")
	return req
}

// statusHandler answers every request with status.
func statusHandler(status int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
	})
}

// requireOneEvent returns the only event in events.
func requireOneEvent(t *testing.T, events []map[string]any) map[string]any {
	t.Helper()
	require.Len(t, events, 1)
	return events[0]
}

// sourceValue returns source.value of a decoded event.
func sourceValue(t *testing.T, event map[string]any) any {
	t.Helper()
	source, ok := event["source"].(map[string]any)
	require.True(t, ok, "event has no source object")
	return source["value"]
}

// sourceExtra returns source.extra of a decoded event.
func sourceExtra(t *testing.T, event map[string]any) map[string]any {
	t.Helper()
	source, ok := event["source"].(map[string]any)
	require.True(t, ok, "event has no source object")
	extra, _ := source["extra"].(map[string]any)
	return extra
}

// metadataRequestID returns metadata.extra.request_id of a decoded event, and
// whether it is present.
func metadataRequestID(event map[string]any) (any, bool) {
	metadata, _ := event["metadata"].(map[string]any)
	extra, _ := metadata["extra"].(map[string]any)
	id, ok := extra[MetadataExtraKeyRequestID]
	return id, ok
}

func TestAuditor_SourceIgnoresForwardedHeaders(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		req      func() *http.Request
		wantType string
	}{
		{name: "request", req: newToolsCallRequest, wantType: EventTypeHTTPRequest},
		{name: "stream open", req: newStreamOpenRequest, wantType: EventTypeSSEConnection},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			auditor, logBuf := newBufferAuditor(t)
			auditor.Middleware(statusHandler(http.StatusOK)).
				ServeHTTP(httptest.NewRecorder(), withForwardedHeaders(tt.req()))

			event := requireOneEvent(t, decodeAuditEvents(t, logBuf))
			assert.Equal(t, tt.wantType, event["type"])
			assert.Equal(t, "192.0.2.7", sourceValue(t, event))
		})
	}
}

func TestAuditor_SourceReadOnEntry(t *testing.T) {
	t.Parallel()

	for name, newReq := range map[string]func() *http.Request{
		"request":     newToolsCallRequest,
		"stream open": newStreamOpenRequest,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			auditor, logBuf := newBufferAuditor(t)
			// An inner middleware that rewrites headers, as header
			// forwarding does, does not change what the event records.
			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.Header.Set("X-Request-ID", "rewritten")
				r.Header.Set("X-Forwarded-For", "198.51.100.1")
				r.Header.Set("User-Agent", "rewritten")
				w.WriteHeader(http.StatusOK)
			})
			req := newReq()
			req.Header.Set("X-Request-ID", "from-ingress")
			req.Header.Set("X-Forwarded-For", "203.0.113.9")
			req.Header.Set("User-Agent", "client/1.0")
			auditor.Middleware(inner).ServeHTTP(httptest.NewRecorder(), req)

			extra := sourceExtra(t, requireOneEvent(t, decodeAuditEvents(t, logBuf)))
			assert.Equal(t, "from-ingress", extra[SourceExtraKeyRequestID])
			assert.Equal(t, "203.0.113.9", extra[SourceExtraKeyForwardedFor])
			assert.Equal(t, "client/1.0", extra[SourceExtraKeyUserAgent])
		})
	}
}

func TestForwardedForClaim(t *testing.T) {
	t.Parallel()

	// entries returns n distinct "10.0.x.y" entries joined with ", ".
	entries := func(n int) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = fmt.Sprintf("10.0.%d.%d", i/256, i%256)
		}
		return strings.Join(parts, ", ")
	}
	long := entries(100) // well over maxForwardedForLength
	longTail := long[len(long)-maxForwardedForLength:]

	tests := []struct {
		name   string
		values []string
		want   string
	}{
		{name: "absent", values: nil, want: ""},
		{name: "one header", values: []string{"203.0.113.9, 192.0.2.1"}, want: "203.0.113.9, 192.0.2.1"},
		{name: "header lines are joined", values: []string{"203.0.113.9", "192.0.2.1"}, want: "203.0.113.9, 192.0.2.1"},
		{
			name:   "long value keeps whole entries from the right end",
			values: []string{long},
			want:   strings.TrimLeft(longTail[strings.IndexByte(longTail, ',')+1:], " "),
		},
		{
			name:   "long value with no separator keeps its last bytes",
			values: []string{strings.Repeat("a", maxForwardedForLength+10)},
			want:   strings.Repeat("a", maxForwardedForLength),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			h := http.Header{}
			for _, v := range tt.values {
				h.Add("X-Forwarded-For", v)
			}
			got := forwardedForClaim(h)
			assert.Equal(t, tt.want, got)
			assert.LessOrEqual(t, len(got), maxForwardedForLength)
			if tt.name == "long value keeps whole entries from the right end" {
				assert.True(t, strings.HasSuffix(got, ", 10.0.0.99"), "the last entry is kept")
				assert.True(t, strings.HasPrefix(got, "10.0."), "the first kept entry is whole")
			}
		})
	}
}

func TestAuditor_RequestIDFromOuterMiddleware(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		req         func() *http.Request
		status      int
		wantOutcome string
	}{
		{name: "normal request", req: newToolsCallRequest, status: http.StatusOK, wantOutcome: OutcomeSuccess},
		{name: "401 written inside the Auditor", req: newToolsCallRequest, status: http.StatusUnauthorized, wantOutcome: OutcomeDenied},
		{name: "stream open", req: newStreamOpenRequest, status: http.StatusOK, wantOutcome: OutcomeSuccess},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			auditor, logBuf := newBufferAuditor(t)
			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// An id set inside the Auditor is never seen by it.
				r = r.WithContext(coreaudit.ContextWithRequestID(r.Context(), "inner-id"))
				statusHandler(tt.status).ServeHTTP(w, r)
			})
			outer := func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					next.ServeHTTP(w, r.WithContext(coreaudit.ContextWithRequestID(r.Context(), "r-1")))
				})
			}
			outer(auditor.Middleware(inner)).ServeHTTP(httptest.NewRecorder(), tt.req())

			event := requireOneEvent(t, decodeAuditEvents(t, logBuf))
			assert.Equal(t, tt.wantOutcome, event["outcome"])
			id, ok := metadataRequestID(event)
			require.True(t, ok, "metadata.extra.request_id must be set")
			assert.Equal(t, "r-1", id)
		})
	}
}

// TestAuditor_ClientRequestIDHeaderStaysInSource pins that a client-sent
// X-Request-ID is recorded only as the client's claim in source.extra, and
// never as the server-side metadata.extra.request_id.
func TestAuditor_ClientRequestIDHeaderStaysInSource(t *testing.T) {
	t.Parallel()

	for name, newReq := range map[string]func() *http.Request{
		"request":     newToolsCallRequest,
		"stream open": newStreamOpenRequest,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			auditor, logBuf := newBufferAuditor(t)
			req := newReq()
			req.Header.Set("X-Request-ID", "client-chosen")
			auditor.Middleware(statusHandler(http.StatusOK)).ServeHTTP(httptest.NewRecorder(), req)

			event := requireOneEvent(t, decodeAuditEvents(t, logBuf))
			assert.Equal(t, "client-chosen", sourceExtra(t, event)[SourceExtraKeyRequestID])
			_, ok := metadataRequestID(event)
			assert.False(t, ok, "a client-sent id is never metadata.extra.request_id")
		})
	}
}

func TestWorkflowAuditor_RequestIDFromContext(t *testing.T) {
	t.Parallel()

	logger, buf := newCallerLogger()
	auditor, err := NewWorkflowAuditor(&Config{}, WithLogger(logger))
	require.NoError(t, err)

	// Every Log* method, including those that set their own metadata.
	ctx := coreaudit.ContextWithRequestID(context.Background(), "r-1")
	logEveryWorkflowEvent(ctx, auditor)

	// An event logged with a context that carries no id has none.
	auditor.LogStepStarted(context.Background(), "wf-2", "step-1", "tool", "tool-a")

	events := decodeAuditEvents(t, buf)
	require.Len(t, events, 9)
	for _, event := range events[:8] {
		id, ok := metadataRequestID(event)
		require.True(t, ok, "%v event must carry the request id", event["type"])
		assert.Equal(t, "r-1", id)
	}
	_, ok := metadataRequestID(events[8])
	assert.False(t, ok)
}
