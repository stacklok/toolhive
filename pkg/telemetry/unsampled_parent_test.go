// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
)

const (
	sampledParent   = "00-11111111111111111111111111111111-1111111111111111-01"
	unsampledParent = "00-22222222222222222222222222222222-2222222222222222-00"
)

// TestProviderMiddleware_UnsampledRemoteParent sends MCP requests carrying
// different incoming trace contexts through the provider's HTTP middleware and
// counts the spans the provider records for each.
func TestProviderMiddleware_UnsampledRemoteParent(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                   string
		samplingRate           string
		sampleUnsampledParents bool
		header                 string
		metaParent             string
		wantSpans              int
	}{
		{
			name:         "request without trace context is sampled at the rate",
			samplingRate: "1.0",
			wantSpans:    1,
		},
		{
			name:         "sampled header parent is followed",
			samplingRate: "1.0",
			header:       sampledParent,
			wantSpans:    1,
		},
		{
			name:         "unsampled header parent drops the span by default",
			samplingRate: "1.0",
			header:       unsampledParent,
			wantSpans:    0,
		},
		{
			name:         "unsampled _meta parent drops the span by default",
			samplingRate: "1.0",
			metaParent:   unsampledParent,
			wantSpans:    0,
		},
		{
			name:                   "unsampled header parent is sampled at the rate when enabled",
			samplingRate:           "1.0",
			sampleUnsampledParents: true,
			header:                 unsampledParent,
			wantSpans:              1,
		},
		{
			name:                   "unsampled _meta parent is sampled at the rate when enabled",
			samplingRate:           "1.0",
			sampleUnsampledParents: true,
			metaParent:             unsampledParent,
			wantSpans:              1,
		},
		{
			name:                   "unsampled parent at rate zero records no span when enabled",
			samplingRate:           "0",
			sampleUnsampledParents: true,
			header:                 unsampledParent,
			wantSpans:              0,
		},
		{
			name:                   "sampled parent at rate zero is still followed when enabled",
			samplingRate:           "0",
			sampleUnsampledParents: true,
			header:                 sampledParent,
			wantSpans:              1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			provider, exporter := newRecordingProvider(t, tt.samplingRate, tt.sampleUnsampledParents)
			var handlerSampled bool
			ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				handlerSampled = trace.SpanContextFromContext(r.Context()).IsSampled()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`))
			})
			handler := mcpparser.ParsingMiddleware(provider.Middleware("test-server", "streamable-http")(ok))

			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(toolsCallBody(tt.metaParent)))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			if tt.header != "" {
				req.Header.Set("traceparent", tt.header)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			require.Equal(t, http.StatusOK, rec.Code)

			spans := exporter.GetSpans()
			require.Len(t, spans, tt.wantSpans)
			assert.Equal(t, tt.wantSpans == 1, handlerSampled,
				"the trace context passed on to the backend should carry the span's sampling decision")

			parent := tt.metaParent
			if parent == "" {
				parent = tt.header
			}
			if tt.wantSpans == 1 && parent != "" {
				fields := strings.Split(parent, "-")
				assert.Equal(t, fields[1], spans[0].SpanContext.TraceID().String(),
					"the span should stay in the incoming trace")
				assert.Equal(t, fields[2], spans[0].Parent.SpanID().String(),
					"the span should keep the incoming parent")
			}
		})
	}
}

// newRecordingProvider builds a provider through NewProvider that exports to a
// local OTLP endpoint and also hands every recorded span to the returned
// in-memory exporter.
func newRecordingProvider(
	t *testing.T, samplingRate string, sampleUnsampledParents bool,
) (*Provider, *tracetest.InMemoryExporter) {
	t.Helper()

	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(collector.Close)

	exporter := tracetest.NewInMemoryExporter()
	provider, err := NewProvider(context.Background(), Config{
		Endpoint:               strings.TrimPrefix(collector.URL, "http://"),
		ServiceName:            "test-service",
		ServiceVersion:         "1.0.0",
		TracingEnabled:         true,
		SamplingRate:           samplingRate,
		SampleUnsampledParents: sampleUnsampledParents,
		Insecure:               true,
	}, sdktrace.NewSimpleSpanProcessor(exporter))
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, provider.Shutdown(context.Background()))
	})
	return provider, exporter
}

func toolsCallBody(metaParent string) string {
	meta := ""
	if metaParent != "" {
		meta = fmt.Sprintf(`,"_meta":{"traceparent":%q}`, metaParent)
	}
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}%s}}`, meta)
}
