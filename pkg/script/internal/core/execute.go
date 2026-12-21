// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package core provides the Starlark script execution engine.
package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"
)

// ErrStepLimitExceeded marks an execution that stopped because a thread ran
// out of its step budget. The returned error matches it with errors.Is; its
// message is unchanged from the interpreter's own.
var ErrStepLimitExceeded = errors.New("step limit exceeded")

// causeError keeps the interpreter's message while also matching cause with
// errors.Is.
type causeError struct{ err, cause error }

func (e *causeError) Error() string   { return e.err.Error() }
func (e *causeError) Unwrap() []error { return []error{e.err, e.cause} }

// FileOptions returns the dialect scripts are compiled with. It leaves the
// set builtin disabled, so a script can only reach a predeclared global
// named set.
func FileOptions() *syntax.FileOptions {
	return &syntax.FileOptions{}
}

// ExecuteResult holds the raw Starlark result of a script execution.
type ExecuteResult struct {
	// Value is the Starlark value returned by the script's top-level return.
	Value starlark.Value
	// Logs collects print() output from the script.
	Logs []string
}

// ExecuteWithStats runs a Starlark script with the given predeclared globals
// and step limit, and counts, on stats, the execution steps and parallel()
// fan-out of the run. stats may be nil. It is filled in whether or not the
// script succeeds.
//
// The step limit covers the whole execution: steps run by parallel()
// children count against it too. When ctx is done, every thread of the
// execution stops at its next step and the returned error matches ctx.Err().
//
// The script is wrapped in a function body so that top-level return statements
// work naturally. A step limit of 0 disables the execution step cap (not
// recommended for untrusted scripts).
func ExecuteWithStats(
	ctx context.Context, script string, globals starlark.StringDict, stepLimit uint64, stats *Stats,
) (*ExecuteResult, error) {
	wrapped := wrapScript(script)

	predeclared := make(starlark.StringDict, len(globals))
	for k, v := range globals {
		predeclared[k] = v
	}
	e := &execution{ctx: ctx, stepLimit: stepLimit, stats: stats, shared: predeclared}

	var logs []string
	thread, stop := e.newThread("script-exec", func(_ *starlark.Thread, msg string) {
		logs = append(logs, msg)
	}, stepLimit)
	defer stop()
	thread.Load = func(_ *starlark.Thread, module string) (starlark.StringDict, error) {
		return nil, fmt.Errorf("load(%q) is not permitted in scripts", module)
	}

	resultGlobals, err := starlark.ExecFileOptions(
		FileOptions(),
		thread,
		"script.star",
		wrapped,
		predeclared,
	)
	// Child threads add their own steps in parallel(); this thread's count
	// covers only the script body.
	stats.AddSteps(thread.ExecutionSteps())
	if err != nil {
		err = fmt.Errorf("script execution failed: %w", err)
		switch {
		case e.stepLimitHit.Load():
			err = &causeError{err: err, cause: ErrStepLimitExceeded}
		case ctx.Err() != nil:
			err = &causeError{err: err, cause: ctx.Err()}
		}
		return nil, err
	}

	result, ok := resultGlobals["__result__"]
	if !ok {
		result = starlark.None
	}

	return &ExecuteResult{
		Value: result,
		Logs:  logs,
	}, nil
}

// wrapScript wraps a user script in a function body so top-level return works.
// The script becomes the body of __main__(), and its return value is captured
// in __result__.
//
// The Starlark scanner ends a line at "\r\n", "\r" or "\n", so the script's
// line endings are normalized to "\n" before it is split and indented.
// Otherwise a line ending the split missed would leave the text after it
// unindented, outside __main__().
//
// Known limitation: the 4-space indentation changes the content of multi-line
// string literals (triple-quoted strings), as does the line-ending
// normalization. This is acceptable for tool orchestration scripts where
// triple-quoted strings are uncommon.
func wrapScript(script string) string {
	script = strings.ReplaceAll(script, "\r\n", "\n")
	script = strings.ReplaceAll(script, "\r", "\n")

	var b strings.Builder
	b.WriteString("def __main__():\n")
	for _, line := range strings.Split(script, "\n") {
		b.WriteString("    ")
		b.WriteString(line)
		b.WriteString("\n")
	}
	b.WriteString("__result__ = __main__()\n")
	return b.String()
}

// execKey is the thread-local key under which every thread of an execution
// stores its *execution.
const execKey = "toolhive.script.execution"

// execution is the state one ExecuteWithStats call shares between the script
// thread and every thread parallel() starts.
type execution struct {
	ctx context.Context
	// stepLimit is the step budget of the whole execution; zero is unbounded.
	stepLimit    uint64
	stepLimitHit atomic.Bool
	// childSteps is the number of steps parallel() children have run.
	childSteps atomic.Uint64
	stats      *Stats
	// shared holds the predeclared values: the builtins, tools and data
	// arguments every thread can reach.
	shared starlark.StringDict
}

// newThread returns a thread of e that stops after maxSteps steps (zero means
// no limit) and is cancelled when e's context is done. Call stop once the
// thread has finished, to release the cancellation hook.
func (e *execution) newThread(
	name string, onPrint func(*starlark.Thread, string), maxSteps uint64,
) (thread *starlark.Thread, stop func() bool) {
	thread = &starlark.Thread{
		Name:  name,
		Print: onPrint,
		// Do what the interpreter does by default (cancel with "too many
		// steps") and also record that the step limit was the cause.
		OnMaxSteps: func(t *starlark.Thread) {
			e.stepLimitHit.Store(true)
			t.Cancel("too many steps")
		},
	}
	thread.SetLocal(execKey, e)
	if maxSteps > 0 {
		thread.SetMaxExecutionSteps(maxSteps)
	}
	// Cancel is safe to call from any goroutine; the interpreter sees it at
	// the thread's next step, including one running a parallel() child.
	stop = context.AfterFunc(e.ctx, func() { thread.Cancel(e.ctx.Err().Error()) })
	return thread, stop
}

// remainingSteps is how many steps the execution has left, counting the
// steps thread (the script thread) and every finished parallel() child ran.
func (e *execution) remainingSteps(thread *starlark.Thread) uint64 {
	used := thread.ExecutionSteps() + e.childSteps.Load()
	return e.stepLimit - min(e.stepLimit, used)
}

// executionFrom returns the execution thread belongs to, or nil.
func executionFrom(thread *starlark.Thread) *execution {
	e, _ := thread.Local(execKey).(*execution)
	return e
}
