// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"sync/atomic"
)

// Stats counts what one execution did. It is safe for concurrent use, because
// parallel() children add to it from their own goroutines. A nil *Stats
// ignores every update.
type Stats struct {
	steps         atomic.Uint64
	parallelCalls atomic.Int64
	parallelTasks atomic.Int64
}

// AddSteps adds n Starlark execution steps.
func (s *Stats) AddSteps(n uint64) {
	if s != nil {
		s.steps.Add(n)
	}
}

// AddParallelCall records one parallel() call.
func (s *Stats) AddParallelCall() {
	if s != nil {
		s.parallelCalls.Add(1)
	}
}

// AddParallelTask records one parallel() callable that started. Callables
// a cancelled parallel() never dispatched do not start, so they are not
// counted: ParallelTasks is the number of callables that actually ran.
func (s *Stats) AddParallelTask() {
	if s != nil {
		s.parallelTasks.Add(1)
	}
}

// Steps is the number of Starlark execution steps, summed over the script
// thread and every parallel() child thread.
func (s *Stats) Steps() uint64 {
	if s == nil {
		return 0
	}
	return s.steps.Load()
}

// ParallelCalls is the number of parallel() calls.
func (s *Stats) ParallelCalls() int {
	if s == nil {
		return 0
	}
	return int(s.parallelCalls.Load())
}

// ParallelTasks is the number of callables started by parallel() calls.
func (s *Stats) ParallelTasks() int {
	if s == nil {
		return 0
	}
	return int(s.parallelTasks.Load())
}
