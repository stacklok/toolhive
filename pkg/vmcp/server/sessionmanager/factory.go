// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package sessionmanager

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	mcpserver "github.com/stacklok/toolhive-core/mcpcompat/server"
	"github.com/stacklok/toolhive/pkg/telemetry"
	"github.com/stacklok/toolhive/pkg/vmcp/health"
	"github.com/stacklok/toolhive/pkg/vmcp/optimizer"
	"github.com/stacklok/toolhive/pkg/vmcp/server/internal/wireerr"
	vmcpsession "github.com/stacklok/toolhive/pkg/vmcp/session"
)

const instrumentationName = "github.com/stacklok/toolhive/pkg/vmcp"

// failedOptimizerCallStatus is the span status description of a failed
// optimizer.FindTool or optimizer.CallTool when tool-call content is omitted.
// The error message can quote the tool description or the called tool's
// arguments.
const failedOptimizerCallStatus = "optimizer call failed"

// defaultCacheCapacity is the fallback used when FactoryConfig.CacheCapacity is
// zero (the Go zero value). This ensures the cache is always bounded; omitting
// CacheCapacity from a config does not silently enable unbounded growth.
const defaultCacheCapacity = 1000

// FactoryConfig holds the session manager construction parameters. It is
// separate from server.Config to avoid a circular import between the server and
// sessionmanager packages.
type FactoryConfig struct {
	// Base is the underlying session factory. Required.
	Base vmcpsession.MultiSessionFactory

	// OptimizerConfig is optional optimizer configuration.
	// When non-nil and OptimizerFactory is nil, New() creates the optimizer
	// factory from this config and returns a cleanup function.
	OptimizerConfig *optimizer.Config

	// OptimizerOptions are passed to optimizer.NewOptimizerFactory when the
	// factory is built from OptimizerConfig. New rejects them with
	// OptimizerFactory or without OptimizerConfig, where nothing would use them.
	OptimizerOptions []optimizer.FactoryOption

	// OptimizerFactory is an optional pre-built optimizer factory.
	// If set, takes precedence over OptimizerConfig.
	// If nil and OptimizerConfig is also nil, the optimizer is disabled.
	OptimizerFactory func(context.Context, []mcpserver.ServerTool) (optimizer.Optimizer, error)

	// TelemetryProvider is the optional telemetry provider.
	// If non-nil, the optimizer factory (whether derived from OptimizerConfig or
	// supplied via OptimizerFactory) and workflow executors are wrapped with telemetry.
	TelemetryProvider *telemetry.Provider

	// CacheCapacity is the maximum number of live MultiSession entries held in
	// the node-local ValidatingCache. When the cache is full the least-recently-used
	// session is evicted (its backend connections are closed via onEvict). A value of
	// 0 uses defaultCacheCapacity (1000). Negative values are rejected by
	// sessionmanager.New.
	CacheCapacity int

	// AdvertiseFromCore signals that the advertised capability set is sourced from
	// the core (the Serve path), not from this factory's per-session aggregation.
	//
	// It is required whenever an optimizer is configured:
	//   - true:  New exposes the resolved factory via Manager.OptimizerFactory so
	//            the Serve layer builds a per-session optimizer over the core's
	//            tools — the single writer of the shared FTS5 store (the AC6
	//            no-double-index guarantee).
	//   - false: fine without an optimizer; with one, New rejects the config at
	//            construction, because the Serve layer is the only supported
	//            place to build an optimizer over the core-advertised tool set;
	//            building one here would index a store that no request path uses.
	// New resolves the optimizer factory and owns its store/cleanup. server.New
	// sets this unconditionally (server.go), so every in-tree composition
	// advertises from the core; the flag exists for direct-Serve embedders. The
	// legacy decorator branch the false case used to select has been removed;
	// optimizers are now built only by the Serve layer.
	AdvertiseFromCore bool

	// BackendHealth gates which backends a NEW session attempts to connect to.
	// Restored sessions are never filtered (see Manager.listAllBackends).
	//
	// Optional: nil disables health gating and every backend is attempted, which
	// is both the pre-#5861 behaviour and the correct fallback when health
	// monitoring is switched off. See health.ShouldOpenSession for which statuses
	// are skipped.
	//
	// Because nil is indistinguishable from "monitoring disabled", an embedder that
	// calls Serve with a hand-built FactoryConfig and omits this field gets no
	// health gating and no warning. server.New always populates it from the core's
	// monitor, so in-tree compositions are covered; direct-Serve callers that want
	// the #5861 fix must pass it explicitly.
	BackendHealth health.StatusProvider

	// SweepInterval is the period between proactive sweeps of the node-local
	// session cache. Each sweep checks cached sessions against storage (without
	// refreshing their TTL) and evicts any whose storage record is gone, closing
	// their backend connections. This reclaims sessions terminated on another
	// replica or expired after their client abandoned them, whose entry would
	// otherwise sit in the cache until LRU eviction because no further access
	// triggers the lazy checkSession (#6932).
	//
	// A value of 0 uses defaultSweepInterval. A negative value disables the
	// sweep entirely (the pre-#6932 behaviour).
	SweepInterval time.Duration
}

// checkOptimizerOptions rejects FactoryConfig.OptimizerOptions that nothing
// would use: they reach only an optimizer built from OptimizerConfig.
func checkOptimizerOptions(cfg *FactoryConfig) error {
	if len(cfg.OptimizerOptions) > 0 && (cfg.OptimizerFactory != nil || cfg.OptimizerConfig == nil) {
		return fmt.Errorf("sessionmanager.New: FactoryConfig.OptimizerOptions apply only to " +
			"an optimizer built from OptimizerConfig, so they need OptimizerConfig and no OptimizerFactory")
	}
	return nil
}

// resolveOptimizer wires the optimizer factory from cfg, applying telemetry
// wrapping when a provider is configured. Returns the factory (may be nil if
// optimizer is disabled) and a cleanup function.
func resolveOptimizer(cfg *FactoryConfig) (
	factory func(context.Context, []mcpserver.ServerTool) (optimizer.Optimizer, error),
	cleanup func(context.Context) error,
	err error,
) {
	noopCleanup := func(context.Context) error { return nil }

	switch {
	case cfg.OptimizerFactory != nil:
		factory = cfg.OptimizerFactory
		if cfg.TelemetryProvider != nil {
			factory, err = monitorOptimizer(
				cfg.TelemetryProvider.MeterProvider(),
				cfg.TelemetryProvider.TracerProvider(),
				factory,
				cfg.TelemetryProvider.OmitToolCallContent(),
			)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to monitor optimizer: %w", err)
			}
		}
		return factory, noopCleanup, nil
	case cfg.OptimizerConfig != nil:
		var rawCleanup func(context.Context) error
		factory, rawCleanup, err = optimizer.NewOptimizerFactory(cfg.OptimizerConfig, cfg.OptimizerOptions...)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to create optimizer factory: %w", err)
		}
		cleanup = rawCleanup

		if cfg.TelemetryProvider != nil {
			factory, err = monitorOptimizer(
				cfg.TelemetryProvider.MeterProvider(),
				cfg.TelemetryProvider.TracerProvider(),
				factory,
				cfg.TelemetryProvider.OmitToolCallContent(),
			)
			if err != nil {
				if cleanupErr := rawCleanup(context.Background()); cleanupErr != nil {
					slog.Warn("failed to clean up optimizer after telemetry setup error", "error", cleanupErr)
				}
				return nil, nil, fmt.Errorf("failed to monitor optimizer: %w", err)
			}
		}
		return factory, cleanup, nil
	default:
		return nil, noopCleanup, nil
	}
}

// monitorOptimizer wraps an optimizer factory so that every Optimizer instance
// produced by it is decorated with telemetry (metrics + traces).
// When omitToolCallContent is true, the optimizer.FindTool span carries no
// tool_description attribute, and a failed call's span records a fixed text as
// its status description instead of the error message, and no exception event;
// see telemetry.Config.OmitToolCallContent.
func monitorOptimizer(
	meterProvider metric.MeterProvider,
	tracerProvider trace.TracerProvider,
	factory func(context.Context, []mcpserver.ServerTool) (optimizer.Optimizer, error),
	omitToolCallContent bool,
) (func(context.Context, []mcpserver.ServerTool) (optimizer.Optimizer, error), error) {
	meter := meterProvider.Meter(instrumentationName)

	findToolRequests, err := meter.Int64Counter(
		"toolhive_vmcp_optimizer_find_tool_requests",
		metric.WithDescription("Total number of FindTool calls"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create find_tool requests counter: %w", err)
	}

	findToolErrors, err := meter.Int64Counter(
		"toolhive_vmcp_optimizer_find_tool_errors",
		metric.WithDescription("Total number of FindTool errors"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create find_tool errors counter: %w", err)
	}

	findToolDuration, err := meter.Float64Histogram(
		"toolhive_vmcp_optimizer_find_tool_duration",
		metric.WithDescription("Duration of FindTool calls in seconds"),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(telemetry.MCPHistogramBuckets...),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create find_tool duration histogram: %w", err)
	}

	findToolResults, err := meter.Float64Histogram(
		"toolhive_vmcp_optimizer_find_tool_results",
		metric.WithDescription("Number of tools returned per FindTool call"),
		metric.WithUnit("{tools}"),
		metric.WithExplicitBucketBoundaries(0, 1, 2, 3, 5, 10, 20, 50),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create find_tool results histogram: %w", err)
	}

	tokenSavingsPercent, err := meter.Float64Histogram(
		"toolhive_vmcp_optimizer_token_savings_percent",
		metric.WithDescription("Token savings percentage per FindTool call"),
		metric.WithUnit("%"),
		metric.WithExplicitBucketBoundaries(0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 95, 99, 100),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create token savings histogram: %w", err)
	}

	callToolRequests, err := meter.Int64Counter(
		"toolhive_vmcp_optimizer_call_tool_requests",
		metric.WithDescription("Total number of CallTool calls"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create call_tool requests counter: %w", err)
	}

	callToolErrors, err := meter.Int64Counter(
		"toolhive_vmcp_optimizer_call_tool_errors",
		metric.WithDescription("Total number of CallTool Go errors, excluding -32042 URL elicitation answers"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create call_tool errors counter: %w", err)
	}

	callToolNotFound, err := meter.Int64Counter(
		"toolhive_vmcp_optimizer_call_tool_not_found",
		metric.WithDescription("Total number of CallTool calls where result.IsError is true"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create call_tool not_found counter: %w", err)
	}

	callToolDuration, err := meter.Float64Histogram(
		"toolhive_vmcp_optimizer_call_tool_duration",
		metric.WithDescription("Duration of CallTool calls in seconds"),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(telemetry.MCPHistogramBuckets...),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create call_tool duration histogram: %w", err)
	}

	tracer := tracerProvider.Tracer(instrumentationName)

	wrapped := func(ctx context.Context, tools []mcpserver.ServerTool) (optimizer.Optimizer, error) {
		opt, err := factory(ctx, tools)
		if err != nil {
			return nil, err
		}
		return &telemetryOptimizer{
			optimizer:           opt,
			tracer:              tracer,
			findToolRequests:    findToolRequests,
			findToolErrors:      findToolErrors,
			findToolDuration:    findToolDuration,
			findToolResults:     findToolResults,
			tokenSavingsPercent: tokenSavingsPercent,
			callToolRequests:    callToolRequests,
			callToolErrors:      callToolErrors,
			callToolNotFound:    callToolNotFound,
			callToolDuration:    callToolDuration,
			omitToolCallContent: omitToolCallContent,
		}, nil
	}

	return wrapped, nil
}

type telemetryOptimizer struct {
	optimizer optimizer.Optimizer
	tracer    trace.Tracer

	findToolRequests    metric.Int64Counter
	findToolErrors      metric.Int64Counter
	findToolDuration    metric.Float64Histogram
	findToolResults     metric.Float64Histogram
	tokenSavingsPercent metric.Float64Histogram

	callToolRequests metric.Int64Counter
	callToolErrors   metric.Int64Counter
	callToolNotFound metric.Int64Counter
	callToolDuration metric.Float64Histogram

	// omitToolCallContent keeps the tool description and error messages off
	// spans; see monitorOptimizer.
	omitToolCallContent bool
}

var _ optimizer.Optimizer = (*telemetryOptimizer)(nil)

// callToolOutcomeURLElicitationRequired is the optimizer.CallTool span's
// "outcome" attribute when the inner tool answered with -32042.
const callToolOutcomeURLElicitationRequired = "url_elicitation_required"

func (t *telemetryOptimizer) FindTool(ctx context.Context, input optimizer.FindToolInput) (*optimizer.FindToolOutput, error) {
	var spanOpts []trace.SpanStartOption
	if !t.omitToolCallContent {
		spanOpts = append(spanOpts, trace.WithAttributes(attribute.String("tool_description", input.ToolDescription)))
	}
	ctx, span := t.tracer.Start(ctx, "optimizer.FindTool", spanOpts...)
	defer span.End()

	start := time.Now()
	t.findToolRequests.Add(ctx, 1)

	result, err := t.optimizer.FindTool(ctx, input)

	duration := time.Since(start)
	t.findToolDuration.Record(ctx, duration.Seconds())

	if err != nil {
		t.findToolErrors.Add(ctx, 1)
		t.failSpan(span, err)
		return nil, err
	}

	t.findToolResults.Record(ctx, float64(len(result.Tools)))
	t.tokenSavingsPercent.Record(ctx, result.TokenMetrics.SavingsPercent)

	return result, nil
}

func (t *telemetryOptimizer) CallTool(ctx context.Context, input optimizer.CallToolInput) (*mcp.CallToolResult, error) {
	toolAttr := attribute.String("tool_name", input.ToolName)

	ctx, span := t.tracer.Start(ctx, "optimizer.CallTool",
		trace.WithAttributes(toolAttr),
	)
	defer span.End()

	metricAttrs := metric.WithAttributes(toolAttr)
	start := time.Now()
	t.callToolRequests.Add(ctx, 1, metricAttrs)

	result, err := t.optimizer.CallTool(ctx, input)

	duration := time.Since(start)
	t.callToolDuration.Record(ctx, duration.Seconds(), metricAttrs)

	if err != nil {
		// A -32042 answers the call by asking the user to visit a URL; it is
		// not a failure, so it neither counts as an error nor fails the span.
		if wireerr.FindURLElicitationRequired(err) != nil {
			span.SetAttributes(attribute.String("outcome", callToolOutcomeURLElicitationRequired))
			return nil, err
		}
		t.callToolErrors.Add(ctx, 1, metricAttrs)
		t.failSpan(span, err)
		return nil, err
	}

	if result != nil && result.IsError {
		t.callToolNotFound.Add(ctx, 1, metricAttrs)
	}

	return result, nil
}

// failSpan marks span as failed with err. With tool-call content omitted, the
// status description is failedOptimizerCallStatus and no exception event is
// recorded.
func (t *telemetryOptimizer) failSpan(span trace.Span, err error) {
	if t.omitToolCallContent {
		span.SetStatus(codes.Error, failedOptimizerCallStatus)
		return
	}
	span.RecordError(err)
	span.SetStatus(codes.Error, err.Error())
}
