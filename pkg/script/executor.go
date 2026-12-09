// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package script

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"go.starlark.net/starlark"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/script/internal/builtins"
	"github.com/stacklok/toolhive/pkg/script/internal/conversions"
	"github.com/stacklok/toolhive/pkg/script/internal/core"
)

// executor is the unexported implementation of Executor.
type executor struct {
	tools  []Tool
	config Config
}

// Execute runs a Starlark script against the bound tools.
func (e *executor) Execute(ctx context.Context, script string, data map[string]interface{}) (*mcp.CallToolResult, error) {
	if e.config.Sandbox != nil {
		var stats Stats
		if e.config.OnStats != nil {
			defer func() { e.config.OnStats(stats) }()
		}
		return e.config.Sandbox.execute(ctx, e.tools, e.config, script, data, &stats)
	}

	var stats *core.Stats
	if e.config.OnStats != nil {
		stats = &core.Stats{}
		defer func() {
			e.config.OnStats(Stats{
				Steps:         stats.Steps(),
				ParallelCalls: stats.ParallelCalls(),
				ParallelTasks: stats.ParallelTasks(),
			})
		}()
	}

	globals := e.buildGlobals(ctx)

	// Inject data arguments, rejecting any that shadow builtins or tools
	for k, v := range data {
		if _, exists := globals[k]; exists {
			return nil, fmt.Errorf("data argument %q conflicts with a builtin or tool name", k)
		}
		sv, err := conversions.GoToStarlark(v)
		if err != nil {
			return nil, fmt.Errorf("data argument %q: %w", k, err)
		}
		globals[k] = sv
	}

	result, err := core.ExecuteWithStats(ctx, script, globals, e.config.StepLimit, stats)
	if err != nil {
		return nil, err
	}

	return buildResult(result)
}

// ToolDescription returns the dynamic description for the virtual tool.
func (e *executor) ToolDescription() string {
	return GenerateToolDescription(e.tools)
}

// buildGlobals creates the Starlark global environment from the bound tools.
func (e *executor) buildGlobals(ctx context.Context) starlark.StringDict {
	defs := make([]builtins.ToolDef, len(e.tools))
	for i, t := range e.tools {
		defs[i] = builtins.ToolDef{
			Name:        t.Name,
			Description: t.Description,
			Call:        t.Call,
		}
	}

	return builtins.Build(ctx, defs, e.config.ParallelMax)
}

// buildResult converts a core.ExecuteResult into an mcp.CallToolResult.
func buildResult(execResult *core.ExecuteResult) (*mcp.CallToolResult, error) {
	goVal, err := conversions.StarlarkResultToGo(execResult.Value)
	if errors.Is(err, conversions.ErrResultTooLarge) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("script result: %w", err)
	}

	resultJSON, err := json.Marshal(goVal)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize script result: %w", err)
	}

	result := mcp.NewToolResultText(string(resultJSON))

	if len(execResult.Logs) > 0 {
		result.Content = append(result.Content, mcp.NewTextContent(
			"Script logs:\n"+strings.Join(execResult.Logs, "\n"),
		))
	}

	return result, nil
}
