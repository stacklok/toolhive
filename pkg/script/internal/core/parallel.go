// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"errors"
	"fmt"

	"go.starlark.net/starlark"
)

// childKey marks a thread that a parallel() call started.
const childKey = "toolhive.script.parallel-child"

// errNestedParallel rejects parallel() on a thread parallel() started. A child
// thread starts with an empty call stack, so the interpreter's recursion check
// cannot see the caller's frames; allowing nesting would let a script recurse
// through parallel() and multiply its goroutines with every level.
var errNestedParallel = errors.New("parallel() cannot be called from a parallel() callable")

// Parallel runs the callables of one parallel() call on child threads of the
// thread that called it. Create it with NewParallel on the calling thread,
// call Run once per callable from any goroutine, then call Finish on the
// calling thread once every Run has returned.
type Parallel struct {
	exec      *execution
	parent    *starlark.Thread
	callables []starlark.Callable
	// childSteps is each child's step budget; zero means unbounded.
	childSteps uint64
}

// NewParallel prepares the children of a parallel() call made on parent.
//
// The children share the execution's step budget: each gets an even share of
// the steps the execution has left. Every value the callables can reach
// (including the globals of the module a Starlark function was defined in),
// and every value the script was given as data, is frozen first: the
// children run on separate goroutines, and Starlark values are only safe to
// share across goroutines once frozen. Those values stay read-only for the
// rest of the script.
func NewParallel(parent *starlark.Thread, callables []starlark.Callable) (*Parallel, error) {
	e := executionFrom(parent)
	if e == nil {
		return nil, errors.New("parallel() is only available while a script executes")
	}
	if parent.Local(childKey) != nil {
		return nil, errNestedParallel
	}

	e.shared.Freeze()
	for _, c := range callables {
		c.Freeze()
		// Freezing a function covers its defaults and the variables it
		// closes over, but not the globals of the module that defines it,
		// which it can also reach.
		if fn, ok := c.(*starlark.Function); ok {
			fn.Globals().Freeze()
		}
	}
	e.stats.AddParallelCall()

	p := &Parallel{exec: e, parent: parent, callables: callables}
	if e.stepLimit > 0 && len(callables) > 0 {
		// Floor at 1: a zero limit would leave a child unbounded, and a child
		// with nothing left to spend trips the limit on its first step.
		p.childSteps = max(1, e.remainingSteps(parent)/uint64(len(callables)))
	}
	return p, nil
}

// Run calls the idx'th callable on a new child thread whose print output goes
// to onPrint, and returns its result. It is safe to call from any goroutine.
func (p *Parallel) Run(idx int, onPrint func(*starlark.Thread, string)) (starlark.Value, error) {
	// Counted here, at the start, not in NewParallel: a callable a
	// cancelled parallel() never dispatched never reaches Run, and
	// ParallelTasks counts callables that actually started.
	p.exec.stats.AddParallelTask()
	name := fmt.Sprintf("%s/parallel-%d", p.parent.Name, idx)
	child, stop := p.exec.newThread(name, onPrint, p.childSteps)
	defer stop()
	child.SetLocal(childKey, true)
	// Deferred so a callable that panics is still charged for its steps.
	defer func() {
		p.exec.childSteps.Add(child.ExecutionSteps())
		p.exec.stats.AddSteps(child.ExecutionSteps())
	}()

	return starlark.Call(child, p.callables[idx], nil, nil)
}

// Finish charges the steps the children ran to the calling thread, so the
// script cannot spend them a second time.
func (p *Parallel) Finish() {
	if p.exec.stepLimit > 0 {
		p.parent.SetMaxExecutionSteps(max(1, p.exec.stepLimit-min(p.exec.stepLimit, p.exec.childSteps.Load())))
	}
}
