// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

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

	auditor, logBuf := newBufferAuditor(t)
	auditor.Middleware(statusHandler(http.StatusOK)).
		ServeHTTP(httptest.NewRecorder(), withForwardedHeaders(newToolsCallRequest()))

	assert.Equal(t, "192.0.2.7", sourceValue(t, requireOneEvent(t, decodeAuditEvents(t, logBuf))))
}

func TestAuditor_StreamOpenSourceIgnoresForwardedHeaders(t *testing.T) {
	t.Parallel()

	auditor, logBuf := newBufferAuditor(t)
	auditor.Middleware(statusHandler(http.StatusOK)).
		ServeHTTP(httptest.NewRecorder(), withForwardedHeaders(newStreamOpenRequest()))

	event := requireOneEvent(t, decodeAuditEvents(t, logBuf))
	assert.Equal(t, EventTypeSSEConnection, event["type"])
	assert.Equal(t, "192.0.2.7", sourceValue(t, event))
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

func TestAuditor_IgnoresClientRequestIDHeader(t *testing.T) {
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

			requireOneEvent(t, decodeAuditEvents(t, logBuf))
			line := logBuf.String()
			assert.NotContains(t, line, "request_id", "no request_id key anywhere in the event")
			assert.NotContains(t, line, "client-chosen")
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
	auditor.LogWorkflowStarted(ctx, "wf-1", "workflow", nil, time.Minute)
	auditor.LogStepStarted(ctx, "wf-1", "step-1", "tool", "tool-a")
	auditor.LogStepCompleted(ctx, "wf-1", "step-1", time.Second, 0)
	auditor.LogStepFailed(ctx, "wf-1", "step-2", time.Second, 1, errors.New("boom"))
	auditor.LogStepSkipped(ctx, "wf-1", "step-3", "false")
	auditor.LogWorkflowCompleted(ctx, "wf-1", "workflow", time.Second, 3, nil)
	auditor.LogWorkflowFailed(ctx, "wf-1", "workflow", time.Second, 3, errors.New("boom"))
	auditor.LogWorkflowTimedOut(ctx, "wf-1", "workflow", time.Second, 3)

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
