// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package recovery adapts toolhive-core's panic recovery middleware to
// ToolHive's middleware factory, wiring in ToolHive's observability:
// OTel span error recording and Sentry issue reporting.
package recovery

import (
	"context"
	"log/slog"
	"net/http"

	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	corerecovery "github.com/stacklok/toolhive-core/recovery"
	sentrypkg "github.com/stacklok/toolhive/pkg/sentry"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// MiddlewareType is the type constant for recovery middleware
const MiddlewareType = "recovery"

// panicHandler wires core's recovery hooks to ToolHive's OTel spans and
// Sentry reporting.
type panicHandler struct{}

// RecordError records a sanitized error on the request's span. The generic
// message is deliberate: panic values may embed credentials or internal
// state that must not reach external telemetry backends. Full details are
// in the log and in Sentry.
func (panicHandler) RecordError(r *http.Request, err error) {
	span := trace.SpanFromContext(r.Context())
	span.RecordError(err)
	span.SetStatus(codes.Error, "panic recovered")
}

// ReportPanic reports the raw panic value to Sentry. The Sentry span
// processor only creates transactions; reporting explicitly makes panics
// also appear as Issues in the Sentry Issues tab.
func (panicHandler) ReportPanic(r *http.Request, v any) {
	sentrypkg.RecoverPanic(r, v)
}

// Middleware is an HTTP middleware that recovers from panics.
// When a panic occurs, it logs one ERROR line with the panic value, request
// method, path and stack trace, records the panic on the request's span,
// reports it to Sentry when Sentry is configured, and returns a 500 Internal
// Server Error response to the client.
//
// The line goes to the slog default logger in effect when the panic is
// recovered, not when Middleware was called, so a default installed after the
// middleware was built still receives it. A panic of http.ErrAbortHandler is
// re-panicked and not logged.
func Middleware(next http.Handler) http.Handler {
	return corerecovery.Middleware(next,
		corerecovery.WithLogger(defaultLogger),
		corerecovery.WithPanicHandler(panicHandler{}),
	)
}

// FactoryMiddleware wraps recovery middleware functionality for the factory pattern.
type FactoryMiddleware struct{}

// Handler returns the middleware function used by the proxy.
func (FactoryMiddleware) Handler() types.MiddlewareFunction {
	return Middleware
}

// Close cleans up any resources used by the middleware.
func (FactoryMiddleware) Close() error {
	// Recovery middleware doesn't need cleanup
	return nil
}

// CreateMiddleware is the factory function for recovery middleware.
// It creates and registers the recovery middleware with the runner.
func CreateMiddleware(_ *types.MiddlewareConfig, runner types.MiddlewareRunner) error {
	recoveryMw := &FactoryMiddleware{}
	runner.AddMiddleware(MiddlewareType, recoveryMw)
	return nil
}

// defaultLogger logs through whatever slog default is current at each call.
var defaultLogger = slog.New(currentDefaultHandler{})

// currentDefaultHandler is a slog.Handler that forwards every call to the
// handler of slog.Default() at the time of the call. wrap replays the
// WithAttrs and WithGroup calls made on it, in order, on top of that handler.
type currentDefaultHandler struct {
	wrap func(slog.Handler) slog.Handler
}

func (h currentDefaultHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.current().Enabled(ctx, level)
}

func (h currentDefaultHandler) Handle(ctx context.Context, r slog.Record) error {
	return h.current().Handle(ctx, r)
}

func (h currentDefaultHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return h.with(func(next slog.Handler) slog.Handler { return next.WithAttrs(attrs) })
}

func (h currentDefaultHandler) WithGroup(name string) slog.Handler {
	return h.with(func(next slog.Handler) slog.Handler { return next.WithGroup(name) })
}

func (h currentDefaultHandler) current() slog.Handler {
	base := slog.Default().Handler()
	if h.wrap == nil {
		return base
	}
	return h.wrap(base)
}

func (h currentDefaultHandler) with(step func(slog.Handler) slog.Handler) slog.Handler {
	prev := h.wrap
	return currentDefaultHandler{wrap: func(base slog.Handler) slog.Handler {
		if prev != nil {
			base = prev(base)
		}
		return step(base)
	}}
}
