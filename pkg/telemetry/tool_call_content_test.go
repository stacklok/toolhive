// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
)

// TestHTTPMiddleware_OmitToolCallContent pins that a tools/call span carries the
// call's arguments, under the current and the legacy attribute name, unless
// OmitToolCallContent is set, and that the setting leaves the tool name in place.
func TestHTTPMiddleware_OmitToolCallContent(t *testing.T) {
	t.Parallel()

	// One argument, so the recorded string does not depend on map iteration order.
	const wantArgs = "text=meet me at 7"

	tests := []struct {
		name     string
		config   Config
		wantArgs bool
	}{
		{name: "unset records arguments", config: Config{UseLegacyAttributes: true}, wantArgs: true},
		{
			name:   "set leaves arguments out",
			config: Config{UseLegacyAttributes: true, OmitToolCallContent: true},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			attrs := serveToolCall(t, tc.config, map[string]any{"text": "meet me at 7"})

			assert.Equal(t, "send_message", attrs["gen_ai.tool.name"])
			assert.Equal(t, "send_message", attrs["mcp.tool.name"])
			for _, key := range []string{"gen_ai.tool.call.arguments", "mcp.tool.arguments"} {
				got, ok := attrs[key]
				if tc.wantArgs {
					assert.Equal(t, wantArgs, got, key)
					continue
				}
				assert.False(t, ok, "%s must not be set, got %v", key, got)
			}
		})
	}
}

// serveToolCall sends one tools/call request through the middleware built from
// config and returns the attributes of the span it ends.
func serveToolCall(t *testing.T, config Config, arguments map[string]any) map[string]any {
	t.Helper()

	recorder := tracetest.NewSpanRecorder()
	tracerProvider := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(recorder),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
	)
	t.Cleanup(func() { require.NoError(t, tracerProvider.Shutdown(context.Background())) })
	meterProvider := sdkmetric.NewMeterProvider()
	t.Cleanup(func() { require.NoError(t, meterProvider.Shutdown(context.Background())) })

	middleware := NewHTTPMiddleware(config, tracerProvider, meterProvider, "messenger", "streamable-http")
	wrapped := middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	mcpRequest := &mcpparser.ParsedMCPRequest{
		Method:     "tools/call",
		ID:         "1",
		ResourceID: "send_message",
		Arguments:  arguments,
		IsRequest:  true,
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req = req.WithContext(context.WithValue(req.Context(), mcpparser.MCPRequestContextKey, mcpRequest))
	wrapped.ServeHTTP(httptest.NewRecorder(), req)

	spans := recorder.Ended()
	require.Len(t, spans, 1)
	attrs := make(map[string]any, len(spans[0].Attributes()))
	for _, attr := range spans[0].Attributes() {
		attrs[string(attr.Key)] = attr.Value.AsInterface()
	}
	return attrs
}
