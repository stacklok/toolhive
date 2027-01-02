// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package backendtelemetry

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
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/mocks"
)

// TestTelemetryBackendClient_OmitErrorText pins that a failed backend call
// records the error's text on its span, as the status description and as an
// exception event, unless the decorator was built to omit tool-call content, in
// which case the span keeps the Error status with a fixed description that
// carries neither the error's text nor its Go type, and records no event.
func TestTelemetryBackendClient_OmitErrorText(t *testing.T) {
	t.Parallel()

	const errText = `backend rejected message "meet me at 7"`
	target := &vmcp.BackendTarget{
		WorkloadID:    "messenger-backend",
		WorkloadName:  "messenger",
		BaseURL:       "http://messenger.example:8080/mcp",
		TransportType: "streamable-http",
	}

	tests := []struct {
		name            string
		omitErrorText   bool
		wantDescription string
		wantEvents      int
	}{
		{name: "error text recorded by default", wantDescription: errText, wantEvents: 1},
		{name: "error text omitted", omitErrorText: true, wantDescription: failedCallStatus},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			backend := mocks.NewMockBackendClient(gomock.NewController(t))
			backend.EXPECT().
				CallTool(gomock.Any(), target, "send_message", gomock.Any(), gomock.Any(), gomock.Any()).
				Return(nil, errors.New(errText))

			recorder := tracetest.NewSpanRecorder()
			tracerProvider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
			t.Cleanup(func() { require.NoError(t, tracerProvider.Shutdown(context.Background())) })

			client, err := MonitorBackends(context.Background(),
				metricnoop.NewMeterProvider(), tracerProvider, nil, backend, tc.omitErrorText)
			require.NoError(t, err)

			_, callErr := client.CallTool(context.Background(), target, "send_message", nil, nil, nil)
			require.EqualError(t, callErr, errText, "the error reaches the caller unchanged")

			spans := recorder.Ended()
			require.Len(t, spans, 1)
			assert.Equal(t, codes.Error, spans[0].Status().Code)
			assert.Equal(t, tc.wantDescription, spans[0].Status().Description)
			assert.Len(t, spans[0].Events(), tc.wantEvents)
		})
	}
}
