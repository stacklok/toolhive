// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package script provides a Starlark-based script execution engine for
// orchestrating MCP tool calls. It allows agents to send scripts that call
// multiple tools and return aggregated results in a single round-trip.
package script

import (
	"context"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/script/internal/core"
)

// DefaultStepLimit is the default maximum number of Starlark execution steps.
const DefaultStepLimit uint64 = 100_000

// ErrStepLimitExceeded is matched (with errors.Is) by the error Execute returns
// when the script used up its step budget, which callables run under
// parallel() draw from too. The error message itself is the interpreter's.
var ErrStepLimitExceeded = core.ErrStepLimitExceeded

// Stats describes what one Execute call did. It carries no script content.
type Stats struct {
	// Steps is the number of Starlark execution steps, summed over the
	// script and every callable it ran under parallel().
	Steps uint64
	// ParallelCalls is the number of parallel() calls the script made.
	ParallelCalls int
	// ParallelTasks is the number of callables those parallel() calls
	// started, summed over all of them.
	ParallelTasks int
}

// Executor runs Starlark scripts and describes the virtual tool.
//
// Scripts can call any tool bound at construction time, use loops and
// conditionals, fan out with parallel(), and return aggregated results.
// The returned CallToolResult is ready for direct serialization into a
// JSON-RPC response by the middleware layer.
type Executor interface {
	// Execute runs a Starlark script with optional named data arguments
	// injected as top-level variables. Tools are already bound from
	// construction and available as callable functions within the script.
	// When ctx is done, the script stops at its next execution step, also
	// under parallel(), and the error matches ctx.Err() with errors.Is.
	Execute(ctx context.Context, script string, data map[string]interface{}) (*mcp.CallToolResult, error)

	// ToolDescription returns the dynamic description for the
	// execute_tool_script virtual tool definition, listing all available
	// tools and their calling conventions.
	ToolDescription() string
}

// Tool bundles an MCP tool's metadata with a callback for invoking it.
//
// The middleware layer constructs these with Call closures that route
// invocations through the middleware chain, ensuring authz and other
// policies are enforced on inner tool calls.
type Tool struct {
	// Name is the MCP tool name (e.g., "github-fetch-prs").
	Name string

	// Description is the human-readable tool description.
	Description string

	// Call invokes the tool with the given arguments and returns the MCP result.
	// Arguments are always a string-keyed map. When scripts use positional
	// arguments, they are converted to "arg0", "arg1", etc.
	//
	// The caller is responsible for enforcing per-call timeouts (e.g., by
	// wrapping ctx with context.WithTimeout in the closure). The engine
	// passes the context through but does not apply additional deadlines.
	Call func(ctx context.Context, arguments map[string]interface{}) (*mcp.CallToolResult, error)
}

// Config holds script execution parameters. A nil Config passed to New
// uses sensible defaults for all fields.
type Config struct {
	// StepLimit is the maximum number of Starlark execution steps per script,
	// summed over the script and every callable it runs under parallel().
	// Prevents infinite loops and runaway computation.
	// Zero uses DefaultStepLimit (100,000).
	StepLimit uint64

	// ParallelMax is the maximum number of concurrent goroutines that
	// parallel() can spawn. Zero means unlimited.
	ParallelMax int

	// OnStats, when non-nil, is called once per Execute with what the
	// execution did, whether it succeeded or failed. It runs on the Execute
	// goroutine just before Execute returns, so it must be cheap.
	OnStats func(Stats)

	// Sandbox, when non-nil, runs each script in a child process under its
	// memory limit; see [Sandbox]. Nil runs scripts in this process, where
	// nothing bounds the memory a script allocates.
	Sandbox *Sandbox
}

// New creates an Executor bound to the given tools and configuration.
// A nil cfg uses defaults (DefaultStepLimit, unlimited parallelism, no timeout).
func New(tools []Tool, cfg *Config) Executor {
	c := resolveConfig(cfg)
	return &executor{
		tools:  tools,
		config: c,
	}
}

func resolveConfig(cfg *Config) Config {
	if cfg == nil {
		return Config{StepLimit: DefaultStepLimit}
	}
	c := *cfg
	if c.StepLimit == 0 {
		c.StepLimit = DefaultStepLimit
	}
	if c.ParallelMax < 0 {
		c.ParallelMax = 0
	}
	return c
}
