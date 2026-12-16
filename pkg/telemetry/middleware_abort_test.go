// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
)

// telemetryHarness is an HTTPMiddleware wired to an in-memory span recorder
// and a manual metric reader.
type telemetryHarness struct {
	middleware func(http.Handler) http.Handler
	spans      *tracetest.SpanRecorder
	metrics    *sdkmetric.ManualReader
}

func newTelemetryHarness(t *testing.T) *telemetryHarness {
	t.Helper()
	spans := tracetest.NewSpanRecorder()
	tracerProvider := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(spans),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
	)
	t.Cleanup(func() { require.NoError(t, tracerProvider.Shutdown(context.Background())) })

	reader := sdkmetric.NewManualReader()
	meterProvider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { require.NoError(t, meterProvider.Shutdown(context.Background())) })

	return &telemetryHarness{
		middleware: NewHTTPMiddleware(
			Config{ServiceName: "test-service", ServiceVersion: "1.0.0"},
			tracerProvider, meterProvider, "github", "streamable-http",
		),
		spans:   spans,
		metrics: reader,
	}
}

// serve sends an MCP request for method and target through handler and
// returns the value it panicked with, if any.
func (h *telemetryHarness) serve(ctx context.Context, method, target string, handler http.HandlerFunc) (rec any) {
	parsed := &mcpparser.ParsedMCPRequest{Method: method, ResourceID: target, ID: "1", IsRequest: true}
	req := httptest.NewRequestWithContext(
		context.WithValue(ctx, mcpparser.MCPRequestContextKey, parsed), http.MethodPost, "/mcp", nil)
	defer func() { rec = recover() }()
	h.middleware(handler).ServeHTTP(httptest.NewRecorder(), req)
	return nil
}

// collect reads the current metrics.
func (h *telemetryHarness) collect(t *testing.T) []metricdata.Metrics {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, h.metrics.Collect(context.Background(), &rm))
	var out []metricdata.Metrics
	for _, sm := range rm.ScopeMetrics {
		out = append(out, sm.Metrics...)
	}
	return out
}

// point returns the attributes of the first data point of the named metric
// whose attribute key equals value, or nil when there is none.
func (h *telemetryHarness) point(t *testing.T, metricName, key, value string) map[string]any {
	t.Helper()
	for _, m := range h.collect(t) {
		if m.Name != metricName {
			continue
		}
		for _, attrs := range dataPointAttributes(m) {
			if attrs[key] == value {
				return attrs
			}
		}
	}
	return nil
}

// hasPoint reports whether the named metric has a data point whose attribute
// key equals value.
func (h *telemetryHarness) hasPoint(t *testing.T, metricName, key, value string) bool {
	t.Helper()
	return h.point(t, metricName, key, value) != nil
}

// activeConnections sums toolhive_mcp_active_connections over its data points.
func (h *telemetryHarness) activeConnections(t *testing.T) int64 {
	t.Helper()
	var total int64
	for _, m := range h.collect(t) {
		if m.Name != "toolhive_mcp_active_connections" {
			continue
		}
		sum, ok := m.Data.(metricdata.Sum[int64])
		require.True(t, ok)
		for _, dp := range sum.DataPoints {
			total += dp.Value
		}
	}
	return total
}

// TestHTTPMiddleware_FinalizesEveryExitPath checks that a request is named,
// attributed and counted however the handler ends, that a panic is re-raised,
// and that only a request the client abandoned before its response started is
// marked as such.
func TestHTTPMiddleware_FinalizesEveryExitPath(t *testing.T) {
	t.Parallel()

	errBoom := errors.New("boom")
	writeOK := func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"1","result":{}}`))
	}
	tests := []struct {
		name           string
		method         string
		target         string
		handler        func(cancel context.CancelFunc) http.HandlerFunc
		wantPanic      any
		wantStatus     codes.Code
		wantStatusCode int
		wantAborted    bool
		wantAttribute  map[string]any
	}{
		{
			name:   "completed request",
			method: "tools/call",
			target: "fetch",
			handler: func(context.CancelFunc) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) { writeOK(w) }
			},
			wantStatus:     codes.Ok,
			wantStatusCode: http.StatusOK,
			wantAttribute:  map[string]any{"gen_ai.tool.name": "fetch"},
		},
		{
			name:   "push stream closed by the client",
			method: "events/stream",
			target: "clock-tick",
			handler: func(context.CancelFunc) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
					panic(http.ErrAbortHandler)
				}
			},
			wantPanic:      http.ErrAbortHandler,
			wantStatus:     codes.Ok,
			wantStatusCode: http.StatusOK,
			wantAborted:    true,
		},
		{
			// The transparent proxy answers 502 once the client is gone and
			// the upstream round trip fails with the canceled context.
			name:   "tool call abandoned before the upstream answered",
			method: "tools/call",
			target: "fetch",
			handler: func(cancel context.CancelFunc) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					cancel()
					w.WriteHeader(http.StatusBadGateway)
				}
			},
			wantStatus:     codes.Unset,
			wantStatusCode: http.StatusBadGateway,
			wantAborted:    true,
			wantAttribute:  map[string]any{"gen_ai.tool.name": "fetch"},
		},
		{
			name:   "client gone before anything was written",
			method: "tools/call",
			target: "fetch",
			handler: func(cancel context.CancelFunc) http.HandlerFunc {
				return func(http.ResponseWriter, *http.Request) { cancel() }
			},
			wantStatus:     codes.Ok,
			wantStatusCode: http.StatusOK,
			wantAborted:    true,
		},
		{
			name:   "client gone after the result was written",
			method: "tools/call",
			target: "fetch",
			handler: func(cancel context.CancelFunc) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					writeOK(w)
					cancel()
				}
			},
			wantStatus:     codes.Ok,
			wantStatusCode: http.StatusOK,
		},
		{
			name:   "other panic after the status was written",
			method: "tools/call",
			target: "fetch",
			handler: func(context.CancelFunc) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
					panic(errBoom)
				}
			},
			wantPanic:      errBoom,
			wantStatus:     codes.Error,
			wantStatusCode: http.StatusInternalServerError,
			wantAttribute:  map[string]any{"error.type": "500"},
		},
		{
			name:   "other panic before anything was written",
			method: "tools/call",
			target: "fetch",
			handler: func(context.CancelFunc) http.HandlerFunc {
				return func(http.ResponseWriter, *http.Request) { panic(errBoom) }
			},
			wantPanic:      errBoom,
			wantStatus:     codes.Error,
			wantStatusCode: http.StatusInternalServerError,
			wantAttribute:  map[string]any{"error.type": "500"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newTelemetryHarness(t)
			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			rec := h.serve(ctx, tt.method, tt.target, tt.handler(cancel))
			assert.Equal(t, tt.wantPanic, rec, "the panic must be re-raised unchanged")

			spans := h.spans.Ended()
			require.Len(t, spans, 1)
			span := spans[0]
			assert.Equal(t, tt.method+" "+tt.target, span.Name())
			assert.Equal(t, tt.wantStatus, span.Status().Code)

			attrs := make(map[string]any, len(span.Attributes()))
			for _, kv := range span.Attributes() {
				attrs[string(kv.Key)] = kv.Value.AsInterface()
			}
			assert.Equal(t, tt.method, attrs["mcp.method.name"])
			assert.Equal(t, int64(tt.wantStatusCode), attrs["http.response.status_code"])
			if tt.wantAborted {
				assert.Equal(t, true, attrs["mcp.request.client_aborted"])
				assert.NotContains(t, attrs, "error.type", "an abandoned request is not a server error")
			} else {
				assert.NotContains(t, attrs, "mcp.request.client_aborted")
			}
			for key, want := range tt.wantAttribute {
				assert.Equal(t, want, attrs[key], "span attribute %q", key)
			}

			counted := h.point(t, "toolhive_mcp_requests", "mcp_method", tt.method)
			require.NotNil(t, counted, "the request counter must record the request")
			assert.Equal(t, strconv.Itoa(tt.wantStatusCode), counted["status_code"])
			wantCounterStatus := "success"
			if tt.wantStatusCode >= 400 {
				wantCounterStatus = "error"
			}
			assert.Equal(t, wantCounterStatus, counted["status"])
			assert.Zero(t, h.activeConnections(t), "the active connection must be released")
		})
	}
}

// TestHTTPMiddleware_PushStreamsSkipDurationHistograms checks that push
// streams are counted but kept out of every request-duration histogram, while
// other methods, including other events methods, are recorded in both.
func TestHTTPMiddleware_PushStreamsSkipDurationHistograms(t *testing.T) {
	t.Parallel()

	tests := []struct {
		method       string
		wantDuration bool
	}{
		{method: "events/stream", wantDuration: false},
		{method: "subscriptions/listen", wantDuration: false},
		{method: "events/poll", wantDuration: true},
		{method: "tools/call", wantDuration: true},
	}

	for _, tt := range tests {
		t.Run(tt.method, func(t *testing.T) {
			t.Parallel()
			h := newTelemetryHarness(t)
			rec := h.serve(t.Context(), tt.method, "target", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
			require.Nil(t, rec)

			assert.True(t, h.hasPoint(t, "toolhive_mcp_requests", "mcp_method", tt.method),
				"the request counter must record every method")
			assert.Equal(t, tt.wantDuration, h.hasPoint(t, "toolhive_mcp_request_duration", "mcp_method", tt.method),
				"toolhive_mcp_request_duration")
			assert.Equal(t, tt.wantDuration, h.hasPoint(t, "mcp.server.operation.duration", "mcp.method.name", tt.method),
				"mcp.server.operation.duration")
		})
	}
}
