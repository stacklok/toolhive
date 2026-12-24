// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package foreach provides bounded concurrent iteration. A fixed pool of
// worker goroutines processes tasks, so the goroutine count matches the
// concurrency limit rather than the task count.
package foreach

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
)

// ErrTaskPanicked is matched (with errors.Is) by the error of a task whose fn
// panicked. The panic value and stack are logged, not returned, so a caller
// that shows the error to a client does not leak them.
var ErrTaskPanicked = errors.New("task panicked")

// Concurrent executes fn for each index in [0, n) using at most maxWorkers
// concurrent goroutines. If maxWorkers is <= 0, it defaults to n (all tasks
// run concurrently). The context is checked before dispatching each task;
// cancelled contexts cause remaining tasks to return ctx.Err().
//
// Results and errors are collected by index. The first error encountered
// does not cancel other tasks — all tasks run to completion or until the
// context is cancelled. The returned error is from the lowest-indexed
// failing task.
func Concurrent[T any](ctx context.Context, n int, maxWorkers int, fn func(ctx context.Context, i int) (T, error)) ([]T, error) {
	if n == 0 {
		return nil, nil
	}

	if maxWorkers <= 0 || maxWorkers > n {
		maxWorkers = n
	}

	results := make([]T, n)
	errs := make([]error, n)

	tasks := make(chan int, n)
	// dispatched counts the tasks the dispatcher handed to the pool. It is
	// written before tasks is closed and read after wg.Wait, so the channel
	// close and the WaitGroup establish the happens-before edge.
	dispatched := 0
	go func() {
		defer close(tasks)
		for i := range n {
			select {
			case tasks <- i:
				dispatched = i + 1
			case <-ctx.Done():
				return
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(maxWorkers)
	for range maxWorkers {
		go func() {
			defer wg.Done()
			for idx := range tasks {
				// A task dispatched into the buffered channel before
				// cancellation may only reach a worker after it, so check
				// again here: a task that never started must report
				// ctx.Err() rather than run (or silently succeed).
				if err := ctx.Err(); err != nil {
					errs[idx] = err
					continue
				}
				results[idx], errs[idx] = runTask(ctx, idx, fn)
			}
		}()
	}
	wg.Wait()

	// Tasks the dispatcher never sent (it stops at cancellation) have no
	// worker to record an error for them; report ctx.Err() so a cancelled
	// run cannot look like a successful one with zero-value results.
	if err := ctx.Err(); err != nil {
		for i := dispatched; i < n; i++ {
			errs[i] = err
		}
	}

	for i, err := range errs {
		if err != nil {
			return results, fmt.Errorf("task %d failed: %w", i, err)
		}
	}

	return results, nil
}

// runTask runs fn for task i and turns a panic into the task's error.
func runTask[T any](ctx context.Context, i int, fn func(ctx context.Context, i int) (T, error)) (result T, err error) {
	defer func() {
		if r := recover(); r != nil {
			slog.ErrorContext(ctx, "foreach: task panicked", "task", i, "panic", r, "stack", string(debug.Stack()))
			err = ErrTaskPanicked
		}
	}()
	return fn(ctx, i)
}
