// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"io"
	"log/slog"
	"os"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"

	coreaudit "github.com/stacklok/toolhive-core/audit"
)

// NewAuditLogger creates a new structured audit logger that writes to the specified writer.
// Failed writes are reported separately and do not propagate to the audited operation.
func NewAuditLogger(w io.Writer) *slog.Logger {
	if w == nil {
		w = os.Stdout
	}
	// Match the core sink's instrument, including scope and unit, so deployments
	// using both paths can monitor loss with the same counter.
	failures, _ := otel.Meter("github.com/stacklok/toolhive-core/audit").Int64Counter(
		coreaudit.WriteFailuresMetricName,
		metric.WithDescription("Number of audit records whose write to the audit writer failed or was short."),
		metric.WithUnit("{record}"),
	)
	return coreaudit.NewAuditLogger(&auditWriteReporter{
		sink: w,
		// Use a separate handler rather than re-entering the application's
		// logger, which an embedder may have routed to the failing audit sink.
		operational: slog.New(slog.NewJSONHandler(os.Stderr, nil)),
		failures:    failures,
	})
}

type auditWriteReporter struct {
	sink        io.Writer
	operational *slog.Logger
	failures    metric.Int64Counter
}

func (w *auditWriteReporter) Write(p []byte) (int, error) {
	n, err := w.sink.Write(p)
	if err == nil && n < len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		if w.failures != nil {
			w.failures.Add(context.Background(), 1)
		}
		w.operational.Error("failed to write audit event")
	}
	return n, err
}
