// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/updates"
)

// checkRecorder counts the update checks a scheduler starts, per component.
type checkRecorder struct {
	mu     sync.Mutex
	counts map[string]int
	done   chan struct{}
}

func newCheckRecorder() *checkRecorder {
	return &checkRecorder{counts: make(map[string]int), done: make(chan struct{}, 1000)}
}

func (c *checkRecorder) check(component, _ string, _ bool) {
	c.mu.Lock()
	c.counts[component]++
	c.mu.Unlock()
	c.done <- struct{}{}
}

// waitFor waits until n checks have run in total.
func (c *checkRecorder) waitFor(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-c.done:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out after %d of %d update checks", i, n)
		}
	}
}

func (c *checkRecorder) count(component string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.counts[component]
}

// fakeClock is a clock the test moves by hand, safe to read from the
// goroutines that run the update checks.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// waitIdle waits until no update check is running, which is also when the
// scheduler has started counting the interval for each of them.
func waitIdle(t *testing.T, s *updateCheckScheduler) {
	t.Helper()
	require.Eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.inFlight) == 0
	}, 5*time.Second, time.Millisecond, "update checks did not finish")
}

// sendConcurrently sends n requests through handler at once, half of them
// from ToolHive Studio.
func sendConcurrently(t *testing.T, handler http.Handler, n int) {
	t.Helper()
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(studio bool) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/api/v1beta/version", nil)
			if studio {
				req.Header.Set("X-Client-Type", studioClientType)
				req.Header.Set("X-Client-Version", "1.2.3")
			}
			handler.ServeHTTP(httptest.NewRecorder(), req)
		}(i%2 == 0)
	}
	finished := make(chan struct{})
	go func() {
		wg.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out sending requests")
	}
}

func TestUpdateCheckMiddleware_ThrottlesPerComponent(t *testing.T) {
	t.Parallel()

	recorder := newCheckRecorder()
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	scheduler := newUpdateCheckScheduler(recorder.check, func() bool { return false }, clock.Now)

	handler := updateCheckMiddleware(scheduler)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Concurrent first requests start one check per component, whether or
	// not the update file can be written.
	sendConcurrently(t, handler, 100)
	recorder.waitFor(t, 2)
	assert.Equal(t, 1, recorder.count("API"))
	assert.Equal(t, 1, recorder.count("UI"))
	waitIdle(t, scheduler)

	// Within the interval, no request starts another check.
	clock.Add(updates.CheckInterval - time.Second)
	sendConcurrently(t, handler, 100)

	// Once the interval has passed, the next request for each component
	// starts one more.
	clock.Add(time.Second)
	sendConcurrently(t, handler, 100)
	recorder.waitFor(t, 2)
	assert.Equal(t, 2, recorder.count("API"))
	assert.Equal(t, 2, recorder.count("UI"))
	select {
	case <-recorder.done:
		t.Fatal("more update checks than one per component per interval")
	default:
	}
}

func TestUpdateCheckMiddleware_CountsIntervalFromCheckEnd(t *testing.T) {
	t.Parallel()

	started := make(chan string, 10)
	release := make(chan struct{})
	check := func(component, _ string, _ bool) {
		started <- component
		<-release
	}
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	scheduler := newUpdateCheckScheduler(check, func() bool { return false }, clock.Now)
	handler := updateCheckMiddleware(scheduler)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	send := func() {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/v1beta/version", nil))
	}
	expectNoStart := func(msg string) {
		t.Helper()
		select {
		case <-started:
			t.Fatal(msg)
		case <-time.After(100 * time.Millisecond):
		}
	}

	send()
	require.Equal(t, "API", <-started)

	// A request that arrives after the interval, while the check still runs,
	// starts nothing.
	clock.Add(updates.CheckInterval + time.Minute)
	send()
	expectNoStart("a second check started while the first was running")

	// The interval counts from the end of the check, not from its start.
	close(release)
	waitIdle(t, scheduler)
	clock.Add(updates.CheckInterval - time.Second)
	send()
	expectNoStart("a check started before the interval since the last one ended")

	clock.Add(time.Second)
	send()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("no check started once the interval since the last one ended had passed")
	}
	waitIdle(t, scheduler)
}

func TestUpdateCheckMiddleware_SkipStartsNoCheck(t *testing.T) {
	t.Parallel()

	recorder := newCheckRecorder()
	scheduler := newUpdateCheckScheduler(recorder.check, func() bool { return true }, time.Now)

	handler := updateCheckMiddleware(scheduler)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1beta/version", nil))

	require.Equal(t, http.StatusOK, rec.Code)
	scheduler.mu.Lock()
	defer scheduler.mu.Unlock()
	assert.Empty(t, scheduler.lastAttempt, "a skipped check must not claim the interval")
	assert.Empty(t, scheduler.inFlight, "a skipped check must not be marked as running")
}
