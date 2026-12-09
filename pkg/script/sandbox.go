// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package script

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/script/internal/sandbox"
)

const (
	// DefaultSandboxMemoryLimit is the memory limit for one sandboxed script.
	DefaultSandboxMemoryLimit uint64 = 128 << 20
	// DefaultSandboxMaxConcurrent is how many sandboxed scripts may run at once.
	DefaultSandboxMaxConcurrent = 2
)

// MemoryLimitEnforced reports whether the OS enforces a Sandbox's memory limit
// on this platform. It is true on Linux only, and false in race-detector
// builds there; elsewhere a sandboxed script
// still runs in its own process, so a crash does not take the server down,
// but its memory is not limited.
const MemoryLimitEnforced = sandbox.MemoryLimitEnforced

// ErrMemoryLimitExceeded is matched (with errors.Is) by the error Execute
// returns when the OS stopped a sandboxed script for using more memory than
// its Sandbox allows.
var ErrMemoryLimitExceeded = sandbox.ErrMemoryLimitExceeded

// ErrSandboxCrashed is matched (with errors.Is) by the error Execute returns
// when a sandboxed script's process exited without a result for a reason
// other than ErrMemoryLimitExceeded. The Go runtime does not always report a
// refused memory request as running out of memory, so a script over its
// memory limit can end this way too.
var ErrSandboxCrashed = sandbox.ErrCrashed

// Sandbox runs scripts in child processes, each with its own memory limit,
// and can bound how many run at once, so that scripts together use at most
// memoryLimit × maxConcurrent bytes besides the server's own memory.
//
// Starlark checks its step limit only between steps, and one expression can
// allocate a gigabyte in a single step, so an in-process limit cannot bound a
// script's memory (GHSA-jfhm-5xjh-87wv). A sandboxed script runs in a child
// started from the same executable, which limits its own memory before it
// reads the script. The script's tool calls come back to this process and run
// here, through each Tool's Call, so the caller's identity, credentials and
// authorization never leave it. The child also gets an empty environment.
//
// The memory limit is enforced only where MemoryLimitEnforced is true.
// Starting a child costs some milliseconds per script, more for a large
// executable. A Sandbox is safe for concurrent use; share one across the
// executors of a server so its concurrency bound holds for the whole process.
type Sandbox struct {
	memoryLimit uint64
	slots       chan struct{}
}

// NewSandbox returns a Sandbox that limits each script to memoryLimit bytes
// and runs at most maxConcurrent scripts at once; a script waits for a free
// slot until its context is done. A maxConcurrent of zero means no cap, as
// Config.ParallelMax does: the total memory of concurrent scripts is then
// unbounded, so a caller that takes the value from configuration should
// default an unset value to a positive one.
func NewSandbox(memoryLimit uint64, maxConcurrent int) (*Sandbox, error) {
	if memoryLimit < sandbox.MinMemoryLimit {
		return nil, fmt.Errorf("sandbox memory limit must be at least %d MiB", sandbox.MinMemoryLimit>>20)
	}
	if maxConcurrent < 0 {
		return nil, errors.New("sandbox concurrency must not be negative")
	}
	s := &Sandbox{memoryLimit: memoryLimit}
	if maxConcurrent > 0 {
		s.slots = make(chan struct{}, maxConcurrent)
	}
	return s, nil
}

// execute runs a script in a child process. It reports the child's stats on
// stats, which stay zero if the child failed before it finished.
func (s *Sandbox) execute(
	ctx context.Context, tools []Tool, cfg Config, script string, data map[string]any, stats *Stats,
) (*mcp.CallToolResult, error) {
	if s.slots != nil {
		select {
		case s.slots <- struct{}{}:
		case <-ctx.Done():
			return nil, fmt.Errorf("script execution failed: waiting for a sandbox slot: %w", ctx.Err())
		}
		defer func() { <-s.slots }()
	}

	start := &sandbox.Start{Script: script, StepLimit: cfg.StepLimit, ParallelMax: cfg.ParallelMax}
	if data != nil {
		encoded, err := sandbox.EncodeData(data)
		if err != nil {
			return nil, fmt.Errorf("data arguments: %w", err)
		}
		start.Data = encoded
	}
	byName := make(map[string]Tool, len(tools))
	for _, t := range tools {
		byName[t.Name] = t
		start.Tools = append(start.Tools, sandbox.ToolInfo{Name: t.Name, Description: t.Description})
	}

	done, err := sandbox.Run(ctx, s.memoryLimit, start, func(
		ctx context.Context, name string, args map[string]any,
	) (json.RawMessage, error) {
		res, err := byName[name].Call(ctx, args)
		if err != nil {
			return nil, err
		}
		return json.Marshal(res)
	})
	if err != nil {
		return nil, fmt.Errorf("script execution failed: %w", err)
	}

	*stats = Stats{
		Steps:         done.Stats.Steps,
		ParallelCalls: done.Stats.ParallelCalls,
		ParallelTasks: done.Stats.ParallelTasks,
	}
	if done.Error != "" {
		if done.StepLimit {
			return nil, &causeError{msg: done.Error, cause: ErrStepLimitExceeded}
		}
		if ctx.Err() != nil {
			return nil, &causeError{msg: done.Error, cause: ctx.Err()}
		}
		return nil, errors.New(done.Error)
	}
	var result mcp.CallToolResult
	if err := json.Unmarshal(done.Result, &result); err != nil {
		return nil, fmt.Errorf("script execution failed: decode sandbox result: %w", err)
	}
	return &result, nil
}

// causeError carries an error message from the sandbox while matching cause
// with errors.Is, as the engine's own error does in this process.
type causeError struct {
	msg   string
	cause error
}

func (e *causeError) Error() string { return e.msg }
func (e *causeError) Unwrap() error { return e.cause }
