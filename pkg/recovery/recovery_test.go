// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingHandler is a slog.Handler that keeps every record it handles.
type recordingHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (*recordingHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *recordingHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r.Clone())
	return nil
}

func (h *recordingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *recordingHandler) WithGroup(string) slog.Handler      { return h }

// errorRecords returns the ERROR records handled so far, each as a map of its
// attributes keyed by name.
func (h *recordingHandler) errorRecords() []map[string]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []map[string]string
	for _, r := range h.records {
		if r.Level != slog.LevelError {
			continue
		}
		attrs := map[string]string{"msg": r.Message}
		r.Attrs(func(a slog.Attr) bool {
			attrs[a.Key] = a.Value.String()
			return true
		})
		out = append(out, attrs)
	}
	return out
}

// swapDefaultLogger installs a recordingHandler as the slog default for the
// rest of the test. Callers must not run in parallel.
func swapDefaultLogger(t *testing.T) *recordingHandler {
	t.Helper()
	rec := &recordingHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(rec))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return rec
}

func TestRecoveryMiddleware_NoPanic(t *testing.T) {
	t.Parallel()

	// Create a test handler that does not panic
	testHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("success"))
	})

	// Wrap with recovery middleware
	wrappedHandler := Middleware(testHandler)

	// Create test request
	req := httptest.NewRequest("GET", "/test", nil)
	rec := httptest.NewRecorder()

	// Execute request
	wrappedHandler.ServeHTTP(rec, req)

	// Verify response
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "success", rec.Body.String())
}

func TestRecoveryMiddleware_RecoverFromPanic(t *testing.T) {
	t.Parallel()

	// Create a test handler that panics
	testHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		panic("test panic")
	})

	// Wrap with recovery middleware
	wrappedHandler := Middleware(testHandler)

	// Create test request
	req := httptest.NewRequest("GET", "/test", nil)
	rec := httptest.NewRecorder()

	// Execute request - should not panic
	wrappedHandler.ServeHTTP(rec, req)

	// Verify 500 Internal Server Error response
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, rec.Body.String(), "Internal Server Error")
}

// TestRecoveryMiddleware_LogsPanic pins that a recovered panic is logged once
// at ERROR, through the slog default in effect when the panic happens: the
// default is installed only after the middleware has been built.
//
//nolint:paralleltest // swaps the process-global slog default handler
func TestRecoveryMiddleware_LogsPanic(t *testing.T) {
	// Not parallel: swaps the process-global slog default handler.
	handler := Middleware(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		panic("sentinel panic value")
	}))
	logs := swapDefaultLogger(t)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/some/path", nil))

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	errs := logs.errorRecords()
	require.Len(t, errs, 1, "a recovered panic must be logged exactly once at ERROR")
	assert.Equal(t, "panic recovered", errs[0]["msg"])
	assert.Equal(t, "sentinel panic value", errs[0]["panic"])
	assert.Equal(t, http.MethodPost, errs[0]["method"])
	assert.Equal(t, "/some/path", errs[0]["path"])
	assert.Contains(t, errs[0]["stack"], "TestRecoveryMiddleware_LogsPanic")
}

// TestDefaultLogger_ReplaysDerivationsInOrder pins that a logger derived from
// defaultLogger with With and WithGroup applies those derivations, in call
// order, on top of the slog default installed after the derivation.
//
//nolint:paralleltest // swaps the process-global slog default handler
func TestDefaultLogger_ReplaysDerivationsInOrder(t *testing.T) {
	// Not parallel: swaps the process-global slog default handler.
	derived := defaultLogger.With("a", "1").WithGroup("g").With("b", "2")

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	derived.Info("derived line", "c", "3")

	var got map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &got), "exactly one JSON line expected, got %q", buf.String())
	assert.Equal(t, "derived line", got["msg"])
	assert.Equal(t, "1", got["a"], "an attribute added before the group stays at the top level")
	assert.Equal(t, map[string]any{"b": "2", "c": "3"}, got["g"],
		"attributes added after the group, and the call's own, land inside it")
}

//nolint:paralleltest // swaps the process-global slog default handler
func TestRecoveryMiddleware_RePanicsErrAbortHandler(t *testing.T) {
	// Not parallel: swaps the process-global slog default handler.
	tests := []struct {
		name       string
		panicValue any
	}{
		{
			name:       "exact pointer",
			panicValue: http.ErrAbortHandler,
		},
		{
			name:       "wrapped error",
			panicValue: fmt.Errorf("upstream: %w", http.ErrAbortHandler),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := swapDefaultLogger(t)
			handler := Middleware(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
				panic(tt.panicValue)
			}))
			req := httptest.NewRequest("GET", "/test", nil)
			rec := httptest.NewRecorder()

			// The middleware must re-panic http.ErrAbortHandler so Go's HTTP
			// server can handle it (silently close the connection).
			assert.PanicsWithValue(t, http.ErrAbortHandler, func() {
				handler.ServeHTTP(rec, req)
			})
			assert.Empty(t, logs.errorRecords(), "an abort-handler panic must not be logged by recovery")
		})
	}
}

func TestRecoveryMiddleware_PreservesRequestContext(t *testing.T) {
	t.Parallel()

	type contextKey string
	const key contextKey = "test-key"
	const value = "test-value"

	var receivedValue string

	// Create a test handler that reads from context
	testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v := r.Context().Value(key); v != nil {
			receivedValue = v.(string)
		}
		w.WriteHeader(http.StatusOK)
	})

	// Wrap with recovery middleware
	wrappedHandler := Middleware(testHandler)

	// Create test request with context value
	req := httptest.NewRequest("GET", "/test", nil)
	ctx := context.WithValue(req.Context(), key, value)
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()

	// Execute request
	wrappedHandler.ServeHTTP(rec, req)

	// Verify context was preserved
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, value, receivedValue)
}
