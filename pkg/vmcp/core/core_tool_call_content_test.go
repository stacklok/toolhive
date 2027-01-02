// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/codes"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/telemetry"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	"github.com/stacklok/toolhive/pkg/vmcp/composer"
)

// TestNew_PassesOmitToolCallContentToBackendTelemetry pins that New hands the
// telemetry provider's OmitToolCallContent setting to the backend telemetry
// decorator: the client span of a failed backend call carries the error
// message and an exception event unless the setting is on, in which case it
// carries the fixed description "backend call failed" and no event.
func TestNew_PassesOmitToolCallContentToBackendTelemetry(t *testing.T) {
	t.Parallel()

	const errText = `backend rejected message "meet me at 7"`

	tests := []struct {
		name            string
		omit            bool
		wantDescription string
		wantEvents      int
	}{
		{name: "unset records the error message", wantDescription: errText, wantEvents: 1},
		{name: "set records the fixed description", omit: true, wantDescription: "backend call failed"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			recorder := tracetest.NewSpanRecorder()
			tracerProvider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
			t.Cleanup(func() { require.NoError(t, tracerProvider.Shutdown(context.Background())) })

			cfg, m := baseConfig(t)
			cfg.TelemetryProvider = telemetry.NewProviderFromOTel(
				telemetry.Config{OmitToolCallContent: tc.omit}, tracerProvider, metricnoop.NewMeterProvider())

			// New lists the backends once for the telemetry decorator, before
			// the listing that aggregation makes.
			m.reg.EXPECT().List(gomock.Any()).Return(nil)
			expectAggregation(m, &aggregator.AggregatedCapabilities{
				Tools:        []vmcp.Tool{backendTool("tool_a")},
				RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{"tool_a": backendTarget()}},
			})
			m.client.EXPECT().
				CallTool(gomock.Any(), gomock.Any(), "tool_a", gomock.Any(), gomock.Any(), gomock.Any()).
				Return(nil, errors.New(errText))

			c, err := New(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = c.Close() })

			_, err = c.CallTool(context.Background(), nil, "tool_a", map[string]any{"a": 1}, nil)
			require.Error(t, err)

			var clientSpans []sdktrace.ReadOnlySpan
			for _, span := range recorder.Ended() {
				if span.SpanKind() == trace.SpanKindClient {
					clientSpans = append(clientSpans, span)
				}
			}
			require.Len(t, clientSpans, 1)
			assert.Equal(t, codes.Error, clientSpans[0].Status().Code)
			assert.Equal(t, tc.wantDescription, clientSpans[0].Status().Description)
			assert.Len(t, clientSpans[0].Events(), tc.wantEvents)
		})
	}
}

// TestTelemetryComposer_OmitToolCallContent pins that the workflow span reads
// the telemetry provider's OmitToolCallContent setting: a failed workflow
// records the error message and an exception event unless the setting is on,
// in which case it records the fixed description "workflow execution failed"
// and no event. The status code is Error either way.
func TestTelemetryComposer_OmitToolCallContent(t *testing.T) {
	t.Parallel()

	const errText = `step "send" failed: tool returned "meet me at 7"`

	tests := []struct {
		name            string
		omit            bool
		wantDescription string
		wantEvents      int
	}{
		{name: "unset records the error message", wantDescription: errText, wantEvents: 1},
		{name: "set records the fixed description", omit: true, wantDescription: "workflow execution failed"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			recorder := tracetest.NewSpanRecorder()
			tracerProvider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
			t.Cleanup(func() { require.NoError(t, tracerProvider.Shutdown(context.Background())) })

			instruments, err := newWorkflowInstruments(telemetry.NewProviderFromOTel(
				telemetry.Config{OmitToolCallContent: tc.omit}, tracerProvider, metricnoop.NewMeterProvider()))
			require.NoError(t, err)

			wrapped := &telemetryComposer{base: stubComposer{err: errors.New(errText)}, instruments: instruments}
			_, err = wrapped.ExecuteWorkflow(context.Background(), &composer.WorkflowDefinition{Name: "notify"}, nil)
			require.Error(t, err)

			spans := recorder.Ended()
			require.Len(t, spans, 1)
			assert.Equal(t, "core.ExecuteWorkflow", spans[0].Name())
			assert.Equal(t, codes.Error, spans[0].Status().Code)
			assert.Equal(t, tc.wantDescription, spans[0].Status().Description)
			assert.Len(t, spans[0].Events(), tc.wantEvents)
		})
	}
}
