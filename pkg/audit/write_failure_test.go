// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	coreaudit "github.com/stacklok/toolhive-core/audit"
)

type auditTestWriter struct {
	bytes.Buffer
	err    error
	short  bool
	writes int
}

func (w *auditTestWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.err != nil {
		return 0, w.err
	}
	if w.short {
		return len(p) - 1, nil
	}
	return w.Buffer.Write(p)
}

func TestAuditWriteFailureIsObservable(t *testing.T) {
	t.Parallel()
	// Global stderr and OpenTelemetry setup must not escape this test.
	const child = "TOOLHIVE_AUDIT_WRITE_FAILURE_TEST_CHILD"
	if os.Getenv(child) == "" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestAuditWriteFailureIsObservable$") // #nosec G204 -- re-exec the test binary
		cmd.Env = append(os.Environ(), child+"=1")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		return
	}
	logPath := filepath.Join(t.TempDir(), "stderr.log")
	operational, err := os.Create(logPath)
	require.NoError(t, err)
	previousStderr := os.Stderr
	os.Stderr = operational
	t.Cleanup(func() {
		os.Stderr = previousStderr
		require.NoError(t, operational.Close())
	})

	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	otel.SetMeterProvider(provider)
	t.Cleanup(func() { require.NoError(t, provider.Shutdown(context.Background())) })

	sink := &auditTestWriter{err: errors.New("synthetic private writer detail")}
	cfg := &Config{Enabled: true, IncludeRequestData: true, MaxDataSize: 1024}
	auditor, err := NewAuditorWithTransport(cfg, "streamable-http")
	require.NoError(t, err)
	auditor.auditLogger = NewAuditLogger(sink)
	workflow, err := NewWorkflowAuditor(cfg)
	require.NoError(t, err)
	workflow.auditLogger = NewAuditLogger(sink)

	const marker = "synthetic private payload"
	handler := auditor.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("unchanged response"))
	}))
	dispatch := func() {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"demo","arguments":{"marker":"`+marker+`"}}}`,
		))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		require.Equal(t, http.StatusAccepted, w.Code)
		require.Equal(t, "unchanged response", w.Body.String())

		workflow.LogWorkflowStarted(t.Context(), "fixture-id", "fixture", map[string]any{"marker": marker}, 0)
	}

	assertFailures := func(want int) {
		logBytes, err := os.ReadFile(logPath)
		require.NoError(t, err)
		logs := string(logBytes)
		require.Equal(t, want, strings.Count(logs, "failed to write audit event"))
		require.NotContains(t, logs, marker)
		require.NotContains(t, logs, "synthetic private writer detail")

		var metrics metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(t.Context(), &metrics))
		var failedWrites int64
		for _, scope := range metrics.ScopeMetrics {
			for _, m := range scope.Metrics {
				if m.Name != coreaudit.WriteFailuresMetricName {
					continue
				}
				sum, ok := m.Data.(metricdata.Sum[int64])
				require.True(t, ok)
				for _, point := range sum.DataPoints {
					require.Zero(t, point.Attributes.Len(), "no event-specific metric labels")
					failedWrites += point.Value
				}
			}
		}
		require.EqualValues(t, want, failedWrites)
	}

	dispatch()
	require.Equal(t, 2, sink.writes, "every event is attempted once, without retries")
	require.Empty(t, sink.String())
	assertFailures(2)

	sink.err = nil
	sink.short = true
	dispatch()
	require.Equal(t, 4, sink.writes)
	require.Empty(t, sink.String())
	assertFailures(4)

	sink.short = false
	dispatch()
	require.Equal(t, 6, sink.writes)
	auditLines := strings.Split(strings.TrimSpace(sink.String()), "\n")
	require.Len(t, auditLines, 2)
	for _, line := range auditLines {
		require.True(t, json.Valid([]byte(line)), "successful audit JSON format remains valid")
		require.Contains(t, line, `"level":"AUDIT"`)
		require.Contains(t, line, marker)
	}

	assertFailures(4)
}
