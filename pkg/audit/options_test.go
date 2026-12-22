// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newCallerLogger returns a logger standing in for an embedder's audit
// logger, and the buffer it writes to.
func newCallerLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: LevelAudit})), &buf
}

// logEveryWorkflowEvent logs one event through each Log* method of auditor,
// in the order of the workflow event types.
func logEveryWorkflowEvent(ctx context.Context, auditor *WorkflowAuditor) {
	auditor.LogWorkflowStarted(ctx, "wf-1", "workflow", nil, time.Minute)
	auditor.LogStepStarted(ctx, "wf-1", "step-1", "tool", "tool-a")
	auditor.LogStepCompleted(ctx, "wf-1", "step-1", time.Second, 0)
	auditor.LogStepFailed(ctx, "wf-1", "step-2", time.Second, 1, errors.New("boom"))
	auditor.LogStepSkipped(ctx, "wf-1", "step-3", "false")
	auditor.LogWorkflowCompleted(ctx, "wf-1", "workflow", time.Second, 3, nil)
	auditor.LogWorkflowFailed(ctx, "wf-1", "workflow", time.Second, 3, errors.New("boom"))
	auditor.LogWorkflowTimedOut(ctx, "wf-1", "workflow", time.Second, 3)
}

// eventTypes returns the type of each decoded audit event, in order.
func eventTypes(events []map[string]any) []any {
	types := make([]any, 0, len(events))
	for _, e := range events {
		types = append(types, e["type"])
	}
	return types
}

func TestAuditor_WithLoggerWritesThroughCallerLogger(t *testing.T) {
	t.Parallel()

	logger, buf := newCallerLogger()
	auditor, err := NewAuditorWithTransport(&Config{Component: "test"}, "streamable-http", WithLogger(logger))
	require.NoError(t, err)

	// The caller's logger is the auditor's only output: it owns no writer, so
	// nothing reaches stdout and Close has nothing to release.
	assert.Same(t, logger, auditor.auditLogger)
	assert.Nil(t, auditor.logWriter)

	handler := auditor.Middleware(statusHandler(http.StatusOK))
	handler.ServeHTTP(httptest.NewRecorder(), newToolsCallRequest())
	handler.ServeHTTP(httptest.NewRecorder(), newStreamOpenRequest())

	events := decodeAuditEvents(t, buf)
	assert.Equal(t, []any{EventTypeHTTPRequest, EventTypeSSEConnection}, eventTypes(events))
	for _, e := range events {
		assert.Equal(t, LevelAudit.String(), e["level"], "events are logged at LevelAudit")
	}
	assert.NoError(t, auditor.Close())
}

func TestWorkflowAuditor_WithLoggerWritesThroughCallerLogger(t *testing.T) {
	t.Parallel()

	logger, buf := newCallerLogger()
	auditor, err := NewWorkflowAuditor(&Config{}, WithLogger(logger))
	require.NoError(t, err)
	assert.Same(t, logger, auditor.auditLogger)
	assert.Nil(t, auditor.logWriter)

	logEveryWorkflowEvent(context.Background(), auditor)

	assert.Equal(t, []any{
		EventTypeWorkflowStarted,
		EventTypeWorkflowStepStarted,
		EventTypeWorkflowStepCompleted,
		EventTypeWorkflowStepFailed,
		EventTypeWorkflowStepSkipped,
		EventTypeWorkflowCompleted,
		EventTypeWorkflowFailed,
		EventTypeWorkflowTimedOut,
	}, eventTypes(decodeAuditEvents(t, buf)))
	assert.NoError(t, auditor.Close())
}

func TestAuditor_DefaultLoggerStampsAuditMarker(t *testing.T) {
	t.Parallel()

	assertMarked := func(t *testing.T, events []map[string]any) {
		t.Helper()
		require.NotEmpty(t, events)
		for _, e := range events {
			assert.Equal(t, "AUDIT", e["level"])
			assert.Equal(t, "audit", e["logger"])
		}
	}

	t.Run("log file: request auditor", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "audit.log")
		auditor, err := NewAuditorWithTransport(&Config{Component: "test", LogFile: path}, "streamable-http")
		require.NoError(t, err)
		t.Cleanup(func() { _ = auditor.Close() })

		auditor.Middleware(statusHandler(http.StatusOK)).ServeHTTP(httptest.NewRecorder(), newToolsCallRequest())

		data, err := os.ReadFile(path)
		require.NoError(t, err)
		assertMarked(t, decodeAuditEvents(t, bytes.NewBuffer(data)))
	})

	t.Run("log file: workflow auditor", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "audit.log")
		auditor, err := NewWorkflowAuditor(&Config{LogFile: path})
		require.NoError(t, err)
		t.Cleanup(func() { _ = auditor.Close() })

		auditor.LogWorkflowStarted(context.Background(), "wf-1", "workflow", nil, time.Minute)

		data, err := os.ReadFile(path)
		require.NoError(t, err)
		assertMarked(t, decodeAuditEvents(t, bytes.NewBuffer(data)))
	})

	t.Run("stdout: both auditors write to stdout through the marking handler", func(t *testing.T) {
		t.Parallel()
		auditor, err := NewAuditorWithTransport(&Config{Component: "test"}, "streamable-http")
		require.NoError(t, err)
		workflowAuditor, err := NewWorkflowAuditor(nil)
		require.NoError(t, err)

		// Stdout cannot be captured here, so check each auditor's own logger
		// is built on the handler the log-file subtests show marking lines,
		// not on NewAuditLogger's plain JSON handler.
		markingHandler := reflect.TypeOf(newHandlerAuditLogger(io.Discard).Handler())
		require.NotEqual(t, reflect.TypeOf(NewAuditLogger(io.Discard).Handler()), markingHandler)
		for _, got := range []struct {
			logger *slog.Logger
			writer io.Writer
		}{
			{auditor.auditLogger, auditor.logWriter},
			{workflowAuditor.auditLogger, workflowAuditor.logWriter},
		} {
			assert.Same(t, os.Stdout, got.writer)
			assert.Equal(t, markingHandler, reflect.TypeOf(got.logger.Handler()))
		}
	})
}

func TestAuditor_WithLoggerAndLogFileRejected(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		new  func(cfg *Config, opts ...Option) error
	}{
		{
			name: "request auditor",
			new: func(cfg *Config, opts ...Option) error {
				_, err := NewAuditorWithTransport(cfg, "streamable-http", opts...)
				return err
			},
		},
		{
			name: "workflow auditor",
			new: func(cfg *Config, opts ...Option) error {
				_, err := NewWorkflowAuditor(cfg, opts...)
				return err
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "audit.log")
			logger, _ := newCallerLogger()

			err := tt.new(&Config{LogFile: path}, WithLogger(logger))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "logFile")
			assert.Contains(t, err.Error(), "WithLogger")

			_, statErr := os.Stat(path)
			assert.ErrorIs(t, statErr, fs.ErrNotExist, "no log file is opened")
		})
	}
}

func TestWithLogger_NilInputs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		config *Config
		// opts builds the options from the test's caller logger.
		opts       func(logger *slog.Logger) []Option
		wantCaller bool // false: the default logger on stdout
	}{
		{
			name:   "nil logger falls back to the default logger",
			config: &Config{Component: "test"},
			opts:   func(*slog.Logger) []Option { return []Option{WithLogger(nil)} },
		},
		{
			name:   "a later nil logger keeps the earlier one",
			config: &Config{Component: "test"},
			opts: func(logger *slog.Logger) []Option {
				return []Option{WithLogger(logger), WithLogger(nil)}
			},
			wantCaller: true,
		},
		{
			name:       "nil config with a logger uses the logger and the default config",
			config:     nil,
			opts:       func(logger *slog.Logger) []Option { return []Option{WithLogger(logger)} },
			wantCaller: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			logger, buf := newCallerLogger()
			auditor, err := NewAuditorWithTransport(tt.config, "streamable-http", tt.opts(logger)...)
			require.NoError(t, err)
			workflowAuditor, err := NewWorkflowAuditor(tt.config, tt.opts(logger)...)
			require.NoError(t, err)

			for _, got := range []struct {
				logger *slog.Logger
				writer io.Writer
			}{
				{auditor.auditLogger, auditor.logWriter},
				{workflowAuditor.auditLogger, workflowAuditor.logWriter},
			} {
				if tt.wantCaller {
					assert.Same(t, logger, got.logger)
					assert.Nil(t, got.writer)
				} else {
					assert.NotNil(t, got.logger)
					assert.Same(t, os.Stdout, got.writer)
				}
			}
			if !tt.wantCaller {
				return
			}

			// The auditor serves requests: a request and a stream open each
			// log an event, and a workflow event is logged too.
			handler := auditor.Middleware(statusHandler(http.StatusOK))
			handler.ServeHTTP(httptest.NewRecorder(), newToolsCallRequest())
			handler.ServeHTTP(httptest.NewRecorder(), newStreamOpenRequest())
			workflowAuditor.LogWorkflowStarted(context.Background(), "wf-1", "workflow", nil, time.Minute)
			assert.Equal(t,
				[]any{EventTypeHTTPRequest, EventTypeSSEConnection, EventTypeWorkflowStarted},
				eventTypes(decodeAuditEvents(t, buf)))
		})
	}
}
