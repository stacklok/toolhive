// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package sessionmanager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	mcpserver "github.com/stacklok/toolhive-core/mcpcompat/server"
	"github.com/stacklok/toolhive/pkg/telemetry"
	"github.com/stacklok/toolhive/pkg/vmcp/optimizer"
	"github.com/stacklok/toolhive/pkg/vmcp/server/internal/wireerr"
)

// urlElicitationRequired is the -32042 an inner Legacy tool handler returns,
// wrapped as the optimizer's dispatch may wrap it.
func urlElicitationRequired() error {
	return fmt.Errorf("dispatch: %w", wireerr.URLElicitationRequired(json.RawMessage(`{"elicitations":[]}`)))
}

// fakeOptimizer implements optimizer.Optimizer for testing.
type fakeOptimizer struct {
	findToolFn func(ctx context.Context, input optimizer.FindToolInput) (*optimizer.FindToolOutput, error)
	callToolFn func(ctx context.Context, input optimizer.CallToolInput) (*mcp.CallToolResult, error)
}

func (f *fakeOptimizer) FindTool(ctx context.Context, input optimizer.FindToolInput) (*optimizer.FindToolOutput, error) {
	return f.findToolFn(ctx, input)
}

func (f *fakeOptimizer) CallTool(ctx context.Context, input optimizer.CallToolInput) (*mcp.CallToolResult, error) {
	return f.callToolFn(ctx, input)
}

// findMetric returns the first metric matching the given name from the collected resource metrics.
func findMetric(rm metricdata.ResourceMetrics, name string) *metricdata.Metrics {
	for _, sm := range rm.ScopeMetrics {
		for i := range sm.Metrics {
			if sm.Metrics[i].Name == name {
				return &sm.Metrics[i]
			}
		}
	}
	return nil
}

// counterValue returns the sum of all data points for an Int64 counter metric.
// Returns 0 if m is nil (metric not reported because it was never incremented).
func counterValue(m *metricdata.Metrics) int64 {
	if m == nil {
		return 0
	}
	sum, ok := m.Data.(metricdata.Sum[int64])
	if !ok {
		return 0
	}
	var total int64
	for _, dp := range sum.DataPoints {
		total += dp.Value
	}
	return total
}

// histogramCount returns the total count across all data points for a Float64 histogram metric.
// Returns 0 if m is nil (metric not reported because it was never recorded).
func histogramCount(m *metricdata.Metrics) uint64 {
	if m == nil {
		return 0
	}
	hist, ok := m.Data.(metricdata.Histogram[float64])
	if !ok {
		return 0
	}
	var total uint64
	for _, dp := range hist.DataPoints {
		total += dp.Count
	}
	return total
}

func TestTelemetryOptimizer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		setup      func() *fakeOptimizer
		action     func(t *testing.T, opt optimizer.Optimizer)
		assertFunc func(t *testing.T, rm metricdata.ResourceMetrics)
	}{
		{
			name: "FindTool success records requests counter, duration, results, and savings",
			setup: func() *fakeOptimizer {
				return &fakeOptimizer{
					findToolFn: func(_ context.Context, _ optimizer.FindToolInput) (*optimizer.FindToolOutput, error) {
						return &optimizer.FindToolOutput{
							Tools: []mcp.Tool{
								{Name: "tool_a", Description: "Tool A"},
								{Name: "tool_b", Description: "Tool B"},
							},
							TokenMetrics: optimizer.TokenMetrics{
								BaselineTokens: 1000,
								ReturnedTokens: 200,
								SavingsPercent: 80.0,
							},
						}, nil
					},
				}
			},
			action: func(t *testing.T, opt optimizer.Optimizer) {
				t.Helper()
				result, err := opt.FindTool(context.Background(), optimizer.FindToolInput{
					ToolDescription: "search tools",
				})
				require.NoError(t, err)
				require.Len(t, result.Tools, 2)
			},
			assertFunc: func(t *testing.T, rm metricdata.ResourceMetrics) {
				t.Helper()
				m := findMetric(rm, "toolhive_vmcp_optimizer_find_tool_requests")
				require.NotNil(t, m, "find_tool_requests metric should exist")
				assert.Equal(t, int64(1), counterValue(m))

				assert.Equal(t, int64(0), counterValue(findMetric(rm, "toolhive_vmcp_optimizer_find_tool_errors")))

				m = findMetric(rm, "toolhive_vmcp_optimizer_find_tool_duration")
				require.NotNil(t, m, "find_tool_duration metric should exist")
				assert.Equal(t, uint64(1), histogramCount(m))

				m = findMetric(rm, "toolhive_vmcp_optimizer_find_tool_results")
				require.NotNil(t, m, "find_tool_results metric should exist")
				assert.Equal(t, uint64(1), histogramCount(m))

				m = findMetric(rm, "toolhive_vmcp_optimizer_token_savings_percent")
				require.NotNil(t, m, "token_savings_percent metric should exist")
				assert.Equal(t, uint64(1), histogramCount(m))
			},
		},
		{
			name: "FindTool error increments error counter",
			setup: func() *fakeOptimizer {
				return &fakeOptimizer{
					findToolFn: func(_ context.Context, _ optimizer.FindToolInput) (*optimizer.FindToolOutput, error) {
						return nil, fmt.Errorf("search failed")
					},
				}
			},
			action: func(t *testing.T, opt optimizer.Optimizer) {
				t.Helper()
				_, err := opt.FindTool(context.Background(), optimizer.FindToolInput{
					ToolDescription: "search tools",
				})
				require.Error(t, err)
			},
			assertFunc: func(t *testing.T, rm metricdata.ResourceMetrics) {
				t.Helper()
				m := findMetric(rm, "toolhive_vmcp_optimizer_find_tool_requests")
				require.NotNil(t, m)
				assert.Equal(t, int64(1), counterValue(m))

				m = findMetric(rm, "toolhive_vmcp_optimizer_find_tool_errors")
				require.NotNil(t, m)
				assert.Equal(t, int64(1), counterValue(m))

				m = findMetric(rm, "toolhive_vmcp_optimizer_find_tool_duration")
				require.NotNil(t, m)
				assert.Equal(t, uint64(1), histogramCount(m))

				assert.Equal(t, uint64(0), histogramCount(findMetric(rm, "toolhive_vmcp_optimizer_find_tool_results")))
			},
		},
		{
			name: "CallTool success records requests counter and duration with tool_name attribute",
			setup: func() *fakeOptimizer {
				return &fakeOptimizer{
					callToolFn: func(_ context.Context, _ optimizer.CallToolInput) (*mcp.CallToolResult, error) {
						return &mcp.CallToolResult{
							Content: []mcp.Content{mcp.NewTextContent("result")},
						}, nil
					},
				}
			},
			action: func(t *testing.T, opt optimizer.Optimizer) {
				t.Helper()
				result, err := opt.CallTool(context.Background(), optimizer.CallToolInput{
					ToolName: "my_tool",
				})
				require.NoError(t, err)
				require.False(t, result.IsError)
			},
			assertFunc: func(t *testing.T, rm metricdata.ResourceMetrics) {
				t.Helper()
				m := findMetric(rm, "toolhive_vmcp_optimizer_call_tool_requests")
				require.NotNil(t, m, "call_tool_requests metric should exist")
				assert.Equal(t, int64(1), counterValue(m))

				assert.Equal(t, int64(0), counterValue(findMetric(rm, "toolhive_vmcp_optimizer_call_tool_errors")))
				assert.Equal(t, int64(0), counterValue(findMetric(rm, "toolhive_vmcp_optimizer_call_tool_not_found")))

				m = findMetric(rm, "toolhive_vmcp_optimizer_call_tool_duration")
				require.NotNil(t, m)
				assert.Equal(t, uint64(1), histogramCount(m))
			},
		},
		{
			name: "CallTool not found increments call_tool_not_found counter when IsError is true",
			setup: func() *fakeOptimizer {
				return &fakeOptimizer{
					callToolFn: func(_ context.Context, _ optimizer.CallToolInput) (*mcp.CallToolResult, error) {
						return mcp.NewToolResultError("tool not found: missing_tool"), nil
					},
				}
			},
			action: func(t *testing.T, opt optimizer.Optimizer) {
				t.Helper()
				result, err := opt.CallTool(context.Background(), optimizer.CallToolInput{
					ToolName: "missing_tool",
				})
				require.NoError(t, err)
				require.True(t, result.IsError)
			},
			assertFunc: func(t *testing.T, rm metricdata.ResourceMetrics) {
				t.Helper()
				m := findMetric(rm, "toolhive_vmcp_optimizer_call_tool_requests")
				require.NotNil(t, m)
				assert.Equal(t, int64(1), counterValue(m))

				assert.Equal(t, int64(0), counterValue(findMetric(rm, "toolhive_vmcp_optimizer_call_tool_errors")))

				m = findMetric(rm, "toolhive_vmcp_optimizer_call_tool_not_found")
				require.NotNil(t, m, "not_found counter should exist")
				assert.Equal(t, int64(1), counterValue(m))

				m = findMetric(rm, "toolhive_vmcp_optimizer_call_tool_duration")
				require.NotNil(t, m)
				assert.Equal(t, uint64(1), histogramCount(m))
			},
		},
		{
			name: "CallTool Go error increments error counter",
			setup: func() *fakeOptimizer {
				return &fakeOptimizer{
					callToolFn: func(_ context.Context, _ optimizer.CallToolInput) (*mcp.CallToolResult, error) {
						return nil, fmt.Errorf("handler panic")
					},
				}
			},
			action: func(t *testing.T, opt optimizer.Optimizer) {
				t.Helper()
				_, err := opt.CallTool(context.Background(), optimizer.CallToolInput{
					ToolName: "broken_tool",
				})
				require.Error(t, err)
			},
			assertFunc: func(t *testing.T, rm metricdata.ResourceMetrics) {
				t.Helper()
				m := findMetric(rm, "toolhive_vmcp_optimizer_call_tool_requests")
				require.NotNil(t, m)
				assert.Equal(t, int64(1), counterValue(m))

				m = findMetric(rm, "toolhive_vmcp_optimizer_call_tool_errors")
				require.NotNil(t, m)
				assert.Equal(t, int64(1), counterValue(m))

				assert.Equal(t, int64(0), counterValue(findMetric(rm, "toolhive_vmcp_optimizer_call_tool_not_found")))
			},
		},
		{
			name: "CallTool -32042 URL elicitation answer counts as neither an error nor not found",
			setup: func() *fakeOptimizer {
				return &fakeOptimizer{
					callToolFn: func(_ context.Context, _ optimizer.CallToolInput) (*mcp.CallToolResult, error) {
						return nil, urlElicitationRequired()
					},
				}
			},
			action: func(t *testing.T, opt optimizer.Optimizer) {
				t.Helper()
				_, err := opt.CallTool(context.Background(), optimizer.CallToolInput{
					ToolName: "github_tool",
				})
				require.Error(t, err)
				assert.NotNil(t, wireerr.FindURLElicitationRequired(err), "the -32042 must pass through")
			},
			assertFunc: func(t *testing.T, rm metricdata.ResourceMetrics) {
				t.Helper()
				m := findMetric(rm, "toolhive_vmcp_optimizer_call_tool_requests")
				require.NotNil(t, m)
				assert.Equal(t, int64(1), counterValue(m))

				assert.Equal(t, int64(0), counterValue(findMetric(rm, "toolhive_vmcp_optimizer_call_tool_errors")))
				assert.Equal(t, int64(0), counterValue(findMetric(rm, "toolhive_vmcp_optimizer_call_tool_not_found")))

				m = findMetric(rm, "toolhive_vmcp_optimizer_call_tool_duration")
				require.NotNil(t, m)
				assert.Equal(t, uint64(1), histogramCount(m))
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			reader := sdkmetric.NewManualReader()
			meterProvider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			tracerProvider := tracenoop.NewTracerProvider()

			fake := tt.setup()

			factory := func(_ context.Context, _ []mcpserver.ServerTool) (optimizer.Optimizer, error) {
				return fake, nil
			}

			wrappedFactory, err := monitorOptimizer(meterProvider, tracerProvider, factory, false)
			require.NoError(t, err)

			opt, err := wrappedFactory(context.Background(), nil)
			require.NoError(t, err)

			tt.action(t, opt)

			var rm metricdata.ResourceMetrics
			err = reader.Collect(context.Background(), &rm)
			require.NoError(t, err)

			tt.assertFunc(t, rm)
		})
	}
}

// TestTelemetryOptimizer_CallToolSpan pins the optimizer.CallTool span: a
// -32042 URL elicitation answer leaves the status unset and records its
// outcome, while any other Go error fails the span.
func TestTelemetryOptimizer_CallToolSpan(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		err         error
		wantStatus  codes.Code
		wantOutcome bool
	}{
		{name: "-32042 URL elicitation answer", err: urlElicitationRequired(), wantStatus: codes.Unset, wantOutcome: true},
		{name: "other Go error", err: fmt.Errorf("handler panic"), wantStatus: codes.Error},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			recorder := tracetest.NewSpanRecorder()
			tracerProvider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
			fake := &fakeOptimizer{
				callToolFn: func(_ context.Context, _ optimizer.CallToolInput) (*mcp.CallToolResult, error) {
					return nil, tc.err
				},
			}
			wrappedFactory, err := monitorOptimizer(sdkmetric.NewMeterProvider(), tracerProvider,
				func(_ context.Context, _ []mcpserver.ServerTool) (optimizer.Optimizer, error) { return fake, nil }, false)
			require.NoError(t, err)
			opt, err := wrappedFactory(context.Background(), nil)
			require.NoError(t, err)

			_, err = opt.CallTool(context.Background(), optimizer.CallToolInput{ToolName: "github_tool"})
			require.Error(t, err)

			spans := recorder.Ended()
			require.Len(t, spans, 1)
			assert.Equal(t, tc.wantStatus, spans[0].Status().Code)
			outcome := attribute.String("outcome", callToolOutcomeURLElicitationRequired)
			if tc.wantOutcome {
				assert.Contains(t, spans[0].Attributes(), outcome)
			} else {
				assert.NotContains(t, spans[0].Attributes(), outcome)
			}
		})
	}
}

// TestTelemetryOptimizer_OmitToolCallContent pins that the optimizer spans read
// the telemetry provider's OmitToolCallContent setting: unless it is on,
// optimizer.FindTool carries the tool_description it was called with, and a
// failed FindTool or CallTool records the error message and an exception
// event; with it on, FindTool carries no tool_description, and a failed call
// records the fixed description "optimizer call failed" and no event. The
// status code is Error either way.
func TestTelemetryOptimizer_OmitToolCallContent(t *testing.T) {
	t.Parallel()

	const (
		description = "send a message to my wife"
		errText     = `backend rejected message "meet me at 7"`
	)

	findTool := func(opt optimizer.Optimizer) error {
		_, err := opt.FindTool(context.Background(), optimizer.FindToolInput{ToolDescription: description})
		return err
	}
	callTool := func(opt optimizer.Optimizer) error {
		_, err := opt.CallTool(context.Background(), optimizer.CallToolInput{ToolName: "send_message"})
		return err
	}

	tests := []struct {
		name            string
		omit            bool
		call            func(optimizer.Optimizer) error
		wantDescription string
		wantEvents      int
		wantToolDesc    bool
	}{
		{name: "FindTool unset", call: findTool, wantDescription: errText, wantEvents: 1, wantToolDesc: true},
		{name: "FindTool set", omit: true, call: findTool, wantDescription: "optimizer call failed"},
		{name: "CallTool unset", call: callTool, wantDescription: errText, wantEvents: 1},
		{name: "CallTool set", omit: true, call: callTool, wantDescription: "optimizer call failed"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			recorder := tracetest.NewSpanRecorder()
			tracerProvider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
			t.Cleanup(func() { require.NoError(t, tracerProvider.Shutdown(context.Background())) })

			fake := &fakeOptimizer{
				findToolFn: func(_ context.Context, _ optimizer.FindToolInput) (*optimizer.FindToolOutput, error) {
					return nil, errors.New(errText)
				},
				callToolFn: func(_ context.Context, _ optimizer.CallToolInput) (*mcp.CallToolResult, error) {
					return nil, errors.New(errText)
				},
			}
			factory, _, err := resolveOptimizer(&FactoryConfig{
				OptimizerFactory: func(_ context.Context, _ []mcpserver.ServerTool) (optimizer.Optimizer, error) {
					return fake, nil
				},
				TelemetryProvider: telemetry.NewProviderFromOTel(
					telemetry.Config{OmitToolCallContent: tc.omit}, tracerProvider, metricnoop.NewMeterProvider()),
			})
			require.NoError(t, err)
			opt, err := factory(context.Background(), nil)
			require.NoError(t, err)

			require.Error(t, tc.call(opt))

			spans := recorder.Ended()
			require.Len(t, spans, 1)
			assert.Equal(t, codes.Error, spans[0].Status().Code)
			assert.Equal(t, tc.wantDescription, spans[0].Status().Description)
			assert.Len(t, spans[0].Events(), tc.wantEvents)
			toolDesc := attribute.String("tool_description", description)
			if tc.wantToolDesc {
				assert.Contains(t, spans[0].Attributes(), toolDesc)
			} else {
				assert.NotContains(t, spans[0].Attributes(), toolDesc)
			}
		})
	}
}
