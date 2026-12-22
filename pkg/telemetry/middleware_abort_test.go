// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"testing"
	"time"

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
			handler: func(cancel context.CancelFunc) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
					cancel() // net/http cancels the context once the client is gone
					panic(http.ErrAbortHandler)
				}
			},
			wantPanic:      http.ErrAbortHandler,
			wantStatus:     codes.Ok,
			wantStatusCode: http.StatusOK,
			wantAborted:    true,
		},
		{
			// httputil.ReverseProxy raises http.ErrAbortHandler when the
			// upstream body fails mid-copy too, with the client still there:
			// that is the server's fault, not an abandoned request.
			name:   "upstream body failed with the client still connected",
			method: "tools/call",
			target: "fetch",
			handler: func(context.CancelFunc) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
					panic(http.ErrAbortHandler)
				}
			},
			wantPanic:      http.ErrAbortHandler,
			wantStatus:     codes.Error,
			wantStatusCode: http.StatusInternalServerError,
			wantAttribute:  map[string]any{"error.type": "500"},
		},
		{
			// A flush before any header commits a 200 in net/http, so the
			// stream had started when the client left.
			name:   "client gone after the headers were flushed",
			method: "events/stream",
			target: "clock-tick",
			handler: func(cancel context.CancelFunc) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "text/event-stream")
					w.(http.Flusher).Flush()
					cancel()
				}
			},
			wantStatus:     codes.Ok,
			wantStatusCode: http.StatusOK,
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
			wantStatus:     codes.Unset, // nothing was answered: no claim of success
			wantStatusCode: http.StatusOK,
			wantAborted:    true,
		},
		{
			// An intercepted answer, such as the stdio proxy's own
			// resources/subscribe error, can be written after the client left.
			name:   "200 written after the client left",
			method: "resources/subscribe",
			target: "file:///a",
			handler: func(cancel context.CancelFunc) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					cancel()
					writeOK(w)
				}
			},
			wantStatus:     codes.Unset, // nobody got the 200: no claim of success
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
			// The SDK records a panic unwinding through span.End as an exception
			// event: a server fault keeps it, a client abort must not get one.
			assert.Equal(t, tt.wantPanic != nil && !tt.wantAborted, hasExceptionEvent(span))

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

// failingWriter is a ResponseWriter whose writes to the client fail, as when
// the connection is gone.
// errWithheld stands for a wrapping middleware's own write error, such as the
// instructions middleware withholding an invalid response.
var errWithheld = errors.New("response withheld")

type failingWriter struct{ *httptest.ResponseRecorder }

func (failingWriter) Write([]byte) (int, error) { return 0, errWithheld }

// TestHTTPMiddleware_AbortAfterFailedWrite checks that an http.ErrAbortHandler
// after a failed write counts as a client abort only when the request context
// is canceled, which net/http does when the client goes away. A write error
// with the client still connected came from a wrapping writer, a server fault.
func TestHTTPMiddleware_AbortAfterFailedWrite(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		clientGone  bool
		wantStatus  codes.Code
		wantCode    int64
		wantAborted bool
	}{
		{name: "client gone", clientGone: true, wantStatus: codes.Ok, wantCode: http.StatusOK, wantAborted: true},
		{name: "middleware write error, client connected", wantStatus: codes.Error, wantCode: http.StatusInternalServerError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newTelemetryHarness(t)
			parsed := &mcpparser.ParsedMCPRequest{Method: "events/stream", ResourceID: "clock-tick", ID: "1", IsRequest: true}
			ctx, cancel := context.WithCancel(context.WithValue(t.Context(), mcpparser.MCPRequestContextKey, parsed))
			t.Cleanup(cancel)
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", nil)

			assert.PanicsWithValue(t, http.ErrAbortHandler, func() {
				h.middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
					if _, err := w.Write([]byte("data: x\n\n")); err != nil && tt.clientGone {
						cancel() // net/http cancels the context in the failed write
					}
					panic(http.ErrAbortHandler)
				})).ServeHTTP(failingWriter{httptest.NewRecorder()}, req)
			})

			spans := h.spans.Ended()
			require.Len(t, spans, 1)
			assert.Equal(t, tt.wantStatus, spans[0].Status().Code)
			attrs := make(map[string]any)
			for _, kv := range spans[0].Attributes() {
				attrs[string(kv.Key)] = kv.Value.AsInterface()
			}
			assert.Equal(t, tt.wantCode, attrs["http.response.status_code"])
			if tt.wantAborted {
				assert.Equal(t, true, attrs["mcp.request.client_aborted"])
			} else {
				assert.NotContains(t, attrs, "mcp.request.client_aborted")
			}
		})
	}
}

// TestHTTPMiddleware_StandaloneEventStreamSkipsDurationHistogram checks that a
// GET that opens a standalone SSE stream, which can last hours, is counted but
// kept out of toolhive_mcp_request_duration, while another GET is recorded.
func TestHTTPMiddleware_StandaloneEventStreamSkipsDurationHistogram(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		contentType  string
		wantDuration bool
	}{
		{name: "SSE stream", contentType: "text/event-stream"},
		{name: "SSE stream with a charset", contentType: "text/event-stream; charset=utf-8"},
		{name: "SSE stream in mixed case", contentType: "Text/Event-Stream; charset=utf-8"},
		{name: "lookalike media type", contentType: "text/event-stream-extra", wantDuration: true},
		{name: "JSON answer", contentType: "application/json", wantDuration: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newTelemetryHarness(t)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/mcp", nil)
			h.middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tt.contentType)
				w.WriteHeader(http.StatusOK)
			})).ServeHTTP(httptest.NewRecorder(), req)

			assert.True(t, h.hasPoint(t, "toolhive_mcp_requests", "method", http.MethodGet))
			assert.Equal(t, tt.wantDuration, h.hasPoint(t, "toolhive_mcp_request_duration", "method", http.MethodGet))
		})
	}
}

// TestHTTPMiddleware_ReverseProxyAbortAttribution drives a real
// httputil.ReverseProxy, which raises http.ErrAbortHandler both when the
// client leaves mid-stream and when the upstream body fails mid-copy, and
// checks that only the first is recorded as a client abort.
func TestHTTPMiddleware_ReverseProxyAbortAttribution(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// upstream writes the response; release is closed when the test ends.
		upstream    func(w http.ResponseWriter, release <-chan struct{})
		clientLeave bool
		wantAborted bool
		wantStatus  codes.Code
	}{
		{
			name: "client closes a stream",
			upstream: func(w http.ResponseWriter, release <-chan struct{}) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte("data: first\n\n"))
				w.(http.Flusher).Flush()
				<-release
			},
			clientLeave: true,
			wantAborted: true,
			wantStatus:  codes.Ok,
		},
		{
			name: "upstream body fails with the client connected",
			upstream: func(w http.ResponseWriter, _ <-chan struct{}) {
				w.Header().Set("Content-Length", "100")
				_, _ = w.Write([]byte("short"))
				w.(http.Flusher).Flush()
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					_ = conn.Close()
				}
			},
			wantStatus: codes.Error,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			release := make(chan struct{})
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				tt.upstream(w, release)
			}))
			t.Cleanup(upstream.Close)
			target, err := url.Parse(upstream.URL)
			require.NoError(t, err)

			h := newTelemetryHarness(t)
			parsed := &mcpparser.ParsedMCPRequest{Method: "events/stream", ResourceID: "clock-tick", ID: "1", IsRequest: true}
			withParse := func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), mcpparser.MCPRequestContextKey, parsed)))
				})
			}
			proxy := httptest.NewServer(withParse(h.middleware(httputil.NewSingleHostReverseProxy(target))))
			t.Cleanup(proxy.Close)
			// Registered last, so it runs first: each Close waits for its handlers,
			// and the proxy's waits for the upstream's, which waits for release.
			t.Cleanup(func() { close(release) })

			resp, err := http.Get(proxy.URL) //nolint:gosec,noctx // G107: the URL is the test's own server
			if tt.clientLeave {
				require.NoError(t, err)
				_, _ = resp.Body.Read(make([]byte, 8))
				require.NoError(t, resp.Body.Close())
			} else if err == nil {
				// Still connected until the proxy ends the response; it may close
				// the connection before any header was flushed, which is an error.
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}

			require.Eventually(t, func() bool { return len(h.spans.Ended()) == 1 }, 5*time.Second, 10*time.Millisecond)
			span := h.spans.Ended()[0]
			attrs := make(map[string]any)
			for _, kv := range span.Attributes() {
				attrs[string(kv.Key)] = kv.Value.AsInterface()
			}
			assert.Equal(t, tt.wantStatus, span.Status().Code)
			assert.Equal(t, !tt.wantAborted, hasExceptionEvent(span), "only a server fault is an exception")
			if tt.wantAborted {
				assert.Equal(t, true, attrs["mcp.request.client_aborted"])
			} else {
				assert.NotContains(t, attrs, "mcp.request.client_aborted")
				assert.Equal(t, int64(500), attrs["http.response.status_code"])
			}
		})
	}
}

// hasExceptionEvent reports whether span carries an OTel exception event.
func hasExceptionEvent(span sdktrace.ReadOnlySpan) bool {
	return slices.ContainsFunc(span.Events(), func(e sdktrace.Event) bool { return e.Name == "exception" })
}
