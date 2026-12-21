// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/session/binding"
	internalbk "github.com/stacklok/toolhive/pkg/vmcp/session/internal/backend"
	sessiontypes "github.com/stacklok/toolhive/pkg/vmcp/session/types"
)

// These tests avoid sleeping to simulate slow backends: a stalled backend
// blocks on its ctx until a deadline ends it, so a cut-off is decided by the
// deadline alone. Elapsed-time assertions use a lower bound only where a timer
// guarantees it (timers never fire early) and an upper bound with a margin of
// several times the budget.
const (
	// sessionInitBudget is the session-init deadline used by most tests here.
	sessionInitBudget = 200 * time.Millisecond
	// allStartBudget is used where every backend must reach the connector
	// before the deadline. It leaves room for goroutine scheduling on a
	// loaded -race runner, which a 200ms budget could lose to.
	allStartBudget = time.Second
	// allStartUpperBound bounds a call capped by allStartBudget: ten times the
	// budget, yet still well below the 30s default backendInit, so a test that
	// exceeds it shows the deadline did not apply.
	allStartUpperBound = 10 * allStartBudget
	// makeSessionFailFast stops a regressed test from hanging until the global
	// go test timeout when the deadline does not take effect.
	makeSessionFailFast = 15 * time.Second
)

// sessionInitBackends builds plain backends with the given IDs.
func sessionInitBackends(ids ...string) []*vmcp.Backend {
	backends := make([]*vmcp.Backend, len(ids))
	for i, id := range ids {
		backends[i] = &vmcp.Backend{ID: id, Name: id, BaseURL: "http://" + id + ":9", TransportType: "streamable-http"}
	}
	return backends
}

// numberedBackendIDs returns n IDs of the form prefix-00, prefix-01, ...
func numberedBackendIDs(prefix string, n int) []string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("%s-%02d", prefix, i)
	}
	return ids
}

// connectedBackend returns the connection and capabilities of a backend that
// initialised successfully: one tool named after the backend.
func connectedBackend(target *vmcp.BackendTarget) (internalbk.Session, *vmcp.CapabilityList) {
	return &mockConnectedBackend{sessID: "sess-" + target.WorkloadID}, &vmcp.CapabilityList{
		Tools: []vmcp.Tool{{Name: "tool-" + target.WorkloadID, BackendID: target.WorkloadID}},
	}
}

// stallingConnector answers at once for the backends in fast and blocks every
// other backend until its ctx ends, modelling a backend that stalls the
// handshake but honours cancellation. calls counts how many backends reached
// the connector.
func stallingConnector(calls *atomic.Int32, fast ...string) backendConnector {
	return func(
		ctx context.Context, target *vmcp.BackendTarget, _ *auth.Identity, _ string, _ internalbk.ListChangedSink,
	) (internalbk.Session, *vmcp.CapabilityList, error) {
		calls.Add(1)
		if slices.Contains(fast, target.WorkloadID) {
			conn, caps := connectedBackend(target)
			return conn, caps, nil
		}
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
}

// timedCall runs fn, failing the test if it does not return within
// makeSessionFailFast, and returns its result together with the elapsed time.
func timedCall(t *testing.T, fn func() (MultiSession, error)) (MultiSession, time.Duration, error) {
	t.Helper()
	type result struct {
		sess MultiSession
		err  error
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		sess, err := fn()
		done <- result{sess, err}
	}()
	select {
	case r := <-done:
		elapsed := time.Since(start)
		if r.sess != nil {
			t.Cleanup(func() { _ = r.sess.Close() })
		}
		return r.sess, elapsed, r.err
	case <-time.After(makeSessionFailFast):
		t.Fatalf("session init did not return within %s", makeSessionFailFast)
		return nil, 0, nil
	}
}

// timedMakeSession creates a session over backends and reports how long it took.
func timedMakeSession(
	ctx context.Context, t *testing.T, f *defaultMultiSessionFactory, backends []*vmcp.Backend,
) (MultiSession, time.Duration) {
	t.Helper()
	sess, elapsed, err := timedCall(t, func() (MultiSession, error) {
		return f.MakeSessionWithID(ctx, uuid.New().String(), nil, backends, nil)
	})
	require.NoError(t, err, "a session-init cut-off is a partial result, not an error")
	require.NotNil(t, sess)
	return sess, elapsed
}

// heldBackendIDs returns the sorted IDs of the backends the session holds a
// connection to.
func heldBackendIDs(sess MultiSession) []string {
	return slices.Sorted(maps.Keys(sess.BackendSessions()))
}

// toolNames returns the sorted names of the session's tools.
func toolNames(sess MultiSession) []string {
	names := make([]string, 0, len(sess.Tools()))
	for _, tool := range sess.Tools() {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	return names
}

func TestWithSessionInitTimeout_ClampsNonPositiveToDisabled(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   time.Duration
		want time.Duration
	}{
		{name: "positive is kept", in: time.Second, want: time.Second},
		{name: "zero disables", in: 0, want: 0},
		{name: "negative disables", in: -time.Second, want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newSessionFactoryWithConnector(nilBackendConnector(), WithSessionInitTimeout(tt.in))
			assert.Equal(t, tt.want, f.sessionInitTimeout)
		})
	}
}

// TestMakeSession_SessionInitTimeout_KeepsFastBackendsAndOmitsStalledOnes is
// the headline scenario: with a session-init deadline and the default 30s
// per-backend allowance, the session returns at the deadline holding the fast
// backends, without the stalled ones and without an error.
func TestMakeSession_SessionInitTimeout_KeepsFastBackendsAndOmitsStalledOnes(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	fast := []string{"fast-a", "fast-b", "fast-c"}
	factory := newSessionFactoryWithConnector(
		stallingConnector(&calls, fast...),
		WithSessionInitTimeout(allStartBudget),
	)

	sess, elapsed := timedMakeSession(t.Context(), t, factory,
		sessionInitBackends("fast-a", "stalled-a", "fast-b", "stalled-b", "fast-c"))

	assert.GreaterOrEqual(t, elapsed, allStartBudget, "the stalled backends hold the session until the deadline")
	assert.Less(t, elapsed, allStartUpperBound, "the deadline, not the 30s per-backend allowance, must end init")
	assert.Equal(t, int32(5), calls.Load(), "all five fit in one concurrency wave, so all reach the connector")

	assert.Equal(t, fast, heldBackendIDs(sess))
	assert.Equal(t, []string{"tool-fast-a", "tool-fast-b", "tool-fast-c"}, toolNames(sess))
	assert.Equal(t, "fast-a,fast-b,fast-c", sess.GetMetadata()[MetadataKeyBackendIDs],
		"stored backend IDs must list only the backends that finished in time")
}

// TestMakeSession_SessionInitTimeout_BoundsQueuedWavesAndNeverStartsQueuedBackends
// covers more stalling backends than the concurrency semaphore admits at once.
// Without an overall cap they would run in waves, each up to backendInit long;
// with the deadline the call returns near the budget and the backends still
// queued for a slot never reach the connector.
func TestMakeSession_SessionInitTimeout_BoundsQueuedWavesAndNeverStartsQueuedBackends(t *testing.T) {
	t.Parallel()

	const numBackends = 5 * defaultMaxBackendInitConcurrency // five waves
	var calls atomic.Int32
	factory := newSessionFactoryWithConnector(
		stallingConnector(&calls),
		// Equal values are the tightest pairing the validator accepts. Without
		// the overall cap, five waves would take at least 5 x sessionInitBudget.
		WithBackendInitTimeout(sessionInitBudget),
		WithSessionInitTimeout(sessionInitBudget),
	)

	sess, elapsed := timedMakeSession(t.Context(), t, factory,
		sessionInitBackends(numberedBackendIDs("stalled", numBackends)...))

	wavesTotal := time.Duration(numBackends/defaultMaxBackendInitConcurrency) * sessionInitBudget
	assert.GreaterOrEqual(t, elapsed, sessionInitBudget)
	assert.Less(t, elapsed, wavesTotal,
		"the call must return near the session budget, not after every wave has run out its backendInit")

	// The first wave holds every slot until the deadline, so no queued backend
	// can acquire one before it; once the deadline passes, a queued backend
	// that wins a slot is turned away before the connector.
	got := calls.Load()
	assert.Positive(t, got, "the first wave must reach the connector")
	assert.LessOrEqual(t, got, int32(defaultMaxBackendInitConcurrency),
		"backends queued behind the first wave must never reach the connector after the deadline")

	assert.Empty(t, heldBackendIDs(sess))
	assert.Empty(t, sess.GetMetadata()[MetadataKeyBackendIDs])
}

// TestMakeSession_SessionInitTimeout_DisabledRunsEveryWave pins that a zero or
// negative value applies no overall deadline, matching the behaviour before
// the option existed: every queued backend still reaches the connector, and
// the waves run back to back for their full per-backend allowance.
func TestMakeSession_SessionInitTimeout_DisabledRunsEveryWave(t *testing.T) {
	t.Parallel()

	const (
		numBackends = 2*defaultMaxBackendInitConcurrency + 5 // three waves
		backendInit = 50 * time.Millisecond
	)

	tests := []struct {
		name        string
		sessionInit time.Duration
	}{
		{name: "zero", sessionInit: 0},
		{name: "negative", sessionInit: -time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var calls atomic.Int32
			factory := newSessionFactoryWithConnector(
				stallingConnector(&calls),
				WithBackendInitTimeout(backendInit),
				WithSessionInitTimeout(tt.sessionInit),
			)

			_, elapsed := timedMakeSession(t.Context(), t, factory,
				sessionInitBackends(numberedBackendIDs("stalled", numBackends)...))

			assert.Equal(t, int32(numBackends), calls.Load(), "with no overall cap every queued backend must run")
			assert.GreaterOrEqual(t, elapsed, 3*backendInit,
				"three waves, each held for the full backendInit, must run back to back")
		})
	}
}

// TestMakeSession_SessionInitTimeout_InteractsWithBackendInitAndRequestTimeout
// pins how the session deadline combines with the per-backend allowance,
// including a per-workload request timeout that is longer than both: each
// backend's effective deadline is the earlier of sessionInit and its own
// backendInit, and with sessionInit unset nothing changes from before.
//
// The connector records the deadline it sees, which is decided by the
// factory's context derivation alone and so asserts the effective bound
// without relying on wall-clock timing.
func TestMakeSession_SessionInitTimeout_InteractsWithBackendInitAndRequestTimeout(t *testing.T) {
	t.Parallel()

	const (
		short         = 150 * time.Millisecond
		long          = 5 * time.Second
		slowBackend   = 200 * time.Millisecond
		longerRequest = 60 * time.Second // longer than every init allowance below
	)

	tests := []struct {
		name string
		opts []MultiSessionFactoryOption
		// stall: the backend blocks until its ctx ends; otherwise it answers
		// after slowBackend.
		stall         bool
		wantConnected bool
		// The deadline the connector sees is at most wantMaxRemaining away and,
		// when non-zero, at least wantMinRemaining away.
		wantMaxRemaining time.Duration
		wantMinRemaining time.Duration
	}{
		{
			name: "sessionInit caps the default backendInit even when the request timeout extends it",
			opts: []MultiSessionFactoryOption{
				WithSessionInitTimeout(short),
			},
			stall:            true,
			wantConnected:    false,
			wantMaxRemaining: short,
		},
		{
			name: "explicit backendInit shorter than sessionInit is the effective bound",
			opts: []MultiSessionFactoryOption{
				WithBackendInitTimeout(short),
				WithSessionInitTimeout(long),
			},
			stall:            true,
			wantConnected:    false,
			wantMaxRemaining: short,
		},
		{
			name: "sessionInit shorter than explicit backendInit is the effective bound",
			opts: []MultiSessionFactoryOption{
				WithBackendInitTimeout(long),
				WithSessionInitTimeout(short),
			},
			stall:            true,
			wantConnected:    false,
			wantMaxRemaining: short,
		},
		{
			name: "sessionInit longer than a slow backend lets it connect",
			opts: []MultiSessionFactoryOption{
				WithBackendInitTimeout(long),
				WithSessionInitTimeout(long),
			},
			wantConnected:    true,
			wantMaxRemaining: long,
			wantMinRemaining: slowBackend,
		},
		{
			name: "sessionInit unset keeps the request-timeout extension and imposes no overall cap",
			// No WithBackendInitTimeout: the 30s default is extended to the
			// 60s request timeout, exactly as before sessionInit existed.
			opts:             nil,
			wantConnected:    true,
			wantMaxRemaining: longerRequest,
			wantMinRemaining: defaultBackendInitTimeout,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var (
				remaining time.Duration
				hasDL     bool
			)
			connector := func(
				ctx context.Context, target *vmcp.BackendTarget, _ *auth.Identity, _ string, _ internalbk.ListChangedSink,
			) (internalbk.Session, *vmcp.CapabilityList, error) {
				// Written by the single backend goroutine and read after
				// MakeSessionWithID returns, which waits for that goroutine.
				var dl time.Time
				dl, hasDL = ctx.Deadline()
				remaining = time.Until(dl)
				if !tt.stall {
					timer := time.NewTimer(slowBackend)
					defer timer.Stop()
					select {
					case <-timer.C:
						conn, caps := connectedBackend(target)
						return conn, caps, nil
					case <-ctx.Done():
						return nil, nil, ctx.Err()
					}
				}
				<-ctx.Done()
				return nil, nil, ctx.Err()
			}

			opts := append([]MultiSessionFactoryOption{
				WithRequestTimeoutResolver(func(string) time.Duration { return longerRequest }),
			}, tt.opts...)
			factory := newSessionFactoryWithConnector(connector, opts...)

			sess, elapsed := timedMakeSession(t.Context(), t, factory, sessionInitBackends("backend"))

			require.True(t, hasDL, "the connector must always run under a deadline")
			assert.LessOrEqual(t, remaining, tt.wantMaxRemaining)
			if tt.wantMinRemaining > 0 {
				assert.Greater(t, remaining, tt.wantMinRemaining)
			}
			if tt.wantConnected {
				assert.Equal(t, []string{"backend"}, heldBackendIDs(sess))
			} else {
				assert.Empty(t, heldBackendIDs(sess))
				assert.Less(t, elapsed, long/2, "the shorter bound, not the longer one, must end init")
			}
		})
	}
}

// TestRestoreSession_SessionInitTimeout_OmitsStalledBackendFromRestoredBackendIDs
// covers the restore path, which shares makeBaseSession with creation: a
// backend that stalls past the deadline is left out of the restored session,
// including its recomputed backend-ID metadata, so it is dropped for that
// session for good.
func TestRestoreSession_SessionInitTimeout_OmitsStalledBackendFromRestoredBackendIDs(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	factory := newSessionFactoryWithConnector(
		stallingConnector(&calls, "fast"),
		WithSessionInitTimeout(allStartBudget),
	)
	storedMeta := map[string]string{
		MetadataKeyBackendIDs:                       "fast,stalled",
		MetadataKeyBackendSessionPrefix + "fast":    "stored-fast",
		MetadataKeyBackendSessionPrefix + "stalled": "stored-stalled",
		sessiontypes.MetadataKeyIdentityBinding:     binding.UnauthenticatedSentinel,
	}

	restored, elapsed, err := timedCall(t, func() (MultiSession, error) {
		return factory.RestoreSession(t.Context(), uuid.New().String(), storedMeta, sessionInitBackends("fast", "stalled"))
	})
	require.NoError(t, err, "a cut-off during restore is a partial result, not an error")
	require.NotNil(t, restored)

	assert.GreaterOrEqual(t, elapsed, allStartBudget)
	assert.Less(t, elapsed, allStartUpperBound, "the deadline, not the 30s per-backend allowance, must end restore")
	assert.Equal(t, int32(2), calls.Load())

	assert.Equal(t, []string{"fast"}, heldBackendIDs(restored))
	assert.Equal(t, []string{"tool-fast"}, toolNames(restored))
	assert.Equal(t, "fast", restored.GetMetadata()[MetadataKeyBackendIDs],
		"the stalled backend must not survive into the restored session's backend IDs")
	assert.NotContains(t, restored.GetMetadata(), MetadataKeyBackendSessionPrefix+"stalled")
}

// Log substrings for the session-init cut-off paths. Stable prefixes rather
// than whole lines, for the same reason as allBackendsFailedMsg.
const (
	sessionInitDeadlineMsg  = "Session initialisation deadline reached"
	sessionInitCancelledMsg = "Session initialisation cancelled"
	callerDeadlineMsg       = "Caller's deadline reached during session initialisation"
	backendCutOffMsg        = "Backend initialisation cut off by the session context"
	backendFailedMsg        = "Failed to initialise backend for session"
)

// TestMakeSession_SessionInitCutOff_Logging verifies that backends cut off by
// the session's context are not reported as failures: they produce no
// per-backend failure WARN and suppress the "No backend held a session"
// WARN, and the single summary line is a WARN for the deadline but only DEBUG
// for caller cancellation. A known-Modern backend that never started is not
// listed as cut off.
//
//nolint:paralleltest // setupLogRecorder swaps the global slog default logger; see its doc comment.
func TestMakeSession_SessionInitCutOff_Logging(t *testing.T) {
	tests := []struct {
		name        string
		backends    []string
		sessionInit time.Duration
		// cancelInConnector cancels the caller's ctx from inside the
		// connector, after the backend has started.
		cancelInConnector bool
		// preCancelled passes an already-cancelled ctx.
		preCancelled bool
		// callerDeadline gives the caller's ctx its own deadline.
		callerDeadline  time.Duration
		lookup          func(string) (mcpparser.Revision, bool)
		wantCalls       int32
		wantContains    []string
		wantNotContains []string
	}{
		{
			name:        "deadline: one WARN names the cut-off backend instead of failure WARNs",
			backends:    []string{"stalled"},
			sessionInit: 100 * time.Millisecond,
			wantCalls:   1,
			wantContains: []string{
				"level=WARN msg=\"" + sessionInitDeadlineMsg,
				"skippedBackendIDs=[stalled]",
				"sessionInitTimeout=100ms",
				"level=DEBUG msg=\"" + backendCutOffMsg,
			},
			wantNotContains: []string{backendFailedMsg, allBackendsFailedMsg, sessionInitCancelledMsg},
		},
		{
			name:        "deadline alongside a genuine failure: the failure WARNs, the no-session WARN does not",
			backends:    []string{"failing", "stalled"},
			sessionInit: 100 * time.Millisecond,
			wantCalls:   2,
			wantContains: []string{
				"level=WARN msg=\"" + backendFailedMsg,
				"level=WARN msg=\"" + sessionInitDeadlineMsg,
				"skippedBackendIDs=[stalled]",
			},
			wantNotContains: []string{allBackendsFailedMsg},
		},
		{
			name:              "caller cancellation mid-init: DEBUG only, no failure or deadline WARN",
			backends:          []string{"stalled"},
			cancelInConnector: true,
			wantCalls:         1,
			wantContains: []string{
				"level=DEBUG msg=\"" + sessionInitCancelledMsg,
				"skippedBackendIDs=[stalled]",
				"level=DEBUG msg=\"" + backendCutOffMsg,
			},
			wantNotContains: []string{backendFailedMsg, allBackendsFailedMsg, sessionInitDeadlineMsg},
		},
		{
			name:           "caller's own deadline with sessionInit unset: WARN without claiming sessionInit",
			backends:       []string{"stalled"},
			callerDeadline: 100 * time.Millisecond,
			wantCalls:      1,
			wantContains: []string{
				"level=WARN msg=\"" + callerDeadlineMsg,
				"skippedBackendIDs=[stalled]",
			},
			wantNotContains: []string{backendFailedMsg, allBackendsFailedMsg, sessionInitDeadlineMsg, "sessionInitTimeout="},
		},
		{
			name:           "caller's deadline fires before a longer sessionInit: not attributed to sessionInit",
			backends:       []string{"stalled"},
			sessionInit:    10 * time.Second,
			callerDeadline: 100 * time.Millisecond,
			wantCalls:      1,
			wantContains: []string{
				"level=WARN msg=\"" + callerDeadlineMsg,
			},
			wantNotContains: []string{sessionInitDeadlineMsg, "sessionInitTimeout="},
		},
		{
			name:         "already-cancelled ctx: no backend reaches the connector and a Modern one is not listed",
			backends:     []string{"legacy", "modern"},
			preCancelled: true,
			lookup: func(workloadID string) (mcpparser.Revision, bool) {
				if workloadID == "modern" {
					return mcpparser.RevisionModern, true
				}
				return mcpparser.RevisionLegacy, true
			},
			wantCalls: 0,
			wantContains: []string{
				"level=DEBUG msg=\"" + sessionInitCancelledMsg,
				"skippedBackendIDs=[legacy]",
			},
			wantNotContains: []string{backendFailedMsg, allBackendsFailedMsg, sessionInitDeadlineMsg},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := setupLogRecorder(t)

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			if tt.callerDeadline > 0 {
				var cancelDeadline context.CancelFunc
				ctx, cancelDeadline = context.WithTimeout(ctx, tt.callerDeadline)
				t.Cleanup(cancelDeadline)
			}
			if tt.preCancelled {
				cancel()
			}

			var calls atomic.Int32
			connector := func(
				ctx context.Context, target *vmcp.BackendTarget, _ *auth.Identity, _ string, _ internalbk.ListChangedSink,
			) (internalbk.Session, *vmcp.CapabilityList, error) {
				calls.Add(1)
				if target.WorkloadID == "failing" {
					return nil, nil, errors.New("connection refused")
				}
				if tt.cancelInConnector {
					cancel()
				}
				<-ctx.Done()
				return nil, nil, ctx.Err()
			}

			opts := []MultiSessionFactoryOption{WithSessionInitTimeout(tt.sessionInit)}
			if tt.lookup != nil {
				opts = append(opts, WithRevisionLookup(tt.lookup))
			}
			factory := newSessionFactoryWithConnector(connector, opts...)

			sess, _ := timedMakeSession(ctx, t, factory, sessionInitBackends(tt.backends...))
			assert.Empty(t, heldBackendIDs(sess))
			assert.Equal(t, tt.wantCalls, calls.Load())

			logs := buf.String()
			for _, want := range tt.wantContains {
				assert.Contains(t, logs, want)
			}
			for _, notWant := range tt.wantNotContains {
				assert.NotContains(t, logs, notWant)
			}
		})
	}
}
