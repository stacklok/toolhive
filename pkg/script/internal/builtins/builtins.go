// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package builtins provides Starlark builtin functions for the script engine.
package builtins

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.starlark.net/starlark"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/script/internal/conversions"
	"github.com/stacklok/toolhive/pkg/script/internal/core"
)

// ToolDef defines a tool for the script environment.
type ToolDef struct {
	Name        string
	Description string
	Call        func(ctx context.Context, arguments map[string]interface{}) (*mcp.CallToolResult, error)
}

// Build creates all Starlark globals for the script environment.
//
// The returned globals include:
//   - Tool callables by sanitized name (e.g., github_fetch_prs)
//   - call_tool("name", ...) for name-based dispatch to every tool
//   - parallel([fn1, fn2, ...]) for concurrent fan-out
//
// Tool names are chosen by backends, so a sanitized name is bound to a tool
// only when exactly one tool claims it and binding it replaces nothing (see
// Bindings). A builtin name keeps its builtin meaning. A name two tools
// sanitize to (create-issue and create_issue) is bound to a function that
// fails and names the tools to call through call_tool, since no rule tells
// which one a script means and any rule lets one backend take calls meant for
// another. Every tool stays callable through call_tool by its exact name.
//
// The caller can check for key existence in the returned globals to
// prevent data arguments from shadowing builtins or tools.
func Build(
	ctx context.Context, tools []ToolDef, parallelMax int,
) starlark.StringDict {
	byName := make(map[string]callFunc, len(tools))
	names := make([]string, len(tools))
	for i, t := range tools {
		byName[t.Name] = t.Call
		names[i] = t.Name
	}

	globals := make(starlark.StringDict, len(tools)+2)

	// Register each tool as a callable by its sanitized name
	for _, b := range Bindings(names) {
		switch {
		case b.Builtin():
		case len(b.Tools) > 1:
			globals[b.Identifier] = makeAmbiguous(b)
		default:
			globals[b.Identifier] = makeToolCallable(ctx, b.Identifier, byName[b.Tools[0]])
		}
	}

	// Register call_tool() for name-based dispatch
	globals["call_tool"] = newCallTool(ctx, byName)

	// Register parallel() for concurrent fan-out
	globals["parallel"] = newParallel(ctx, parallelMax)

	return globals
}

// Binding groups the tools whose names sanitize to one identifier.
type Binding struct {
	// Identifier is the sanitized name.
	Identifier string
	// Tools are the exact tool names, in the order given to Bindings.
	Tools []string
}

// Builtin reports whether Identifier is a builtin a script can use: a member
// of starlark.Universe (len, print, True, None, ...) or the engine's call_tool
// or parallel. Binding a tool there would change that builtin's meaning in
// every script, so the builtin keeps it and no tool gets the identifier.
// set counts only when the script dialect enables sets; otherwise a script
// cannot use the builtin, and a tool named set keeps its function.
func (b Binding) Builtin() bool {
	switch b.Identifier {
	case "call_tool", "parallel":
		return true
	case "set":
		return core.FileOptions().Set
	}
	_, isUniverse := starlark.Universe[b.Identifier]
	return isUniverse
}

// Bound reports whether Build binds Identifier to the tool of that name: it
// is no builtin and exactly one tool claims it.
func (b Binding) Bound() bool {
	return !b.Builtin() && len(b.Tools) == 1
}

// Bindings groups names by sanitized identifier, sorted by identifier.
func Bindings(names []string) []Binding {
	index := make(map[string]int, len(names))
	var out []Binding
	for _, name := range names {
		id := conversions.SanitizeName(name)
		i, ok := index[id]
		if !ok {
			i = len(out)
			index[id] = i
			out = append(out, Binding{Identifier: id})
		}
		out[i].Tools = append(out[i].Tools, name)
	}
	slices.SortFunc(out, func(a, b Binding) int { return strings.Compare(a.Identifier, b.Identifier) })
	return out
}

// makeAmbiguous returns the function bound to an identifier several tools
// claim: calling it fails with the call_tool calls that reach each of them.
func makeAmbiguous(b Binding) *starlark.Builtin {
	calls := make([]string, len(b.Tools))
	for i, name := range b.Tools {
		calls[i] = fmt.Sprintf("call_tool(%q)", name)
	}
	msg := fmt.Sprintf("ambiguous: %s matches %d tools; use %s",
		b.Identifier, len(b.Tools), strings.Join(calls, " or "))
	return starlark.NewBuiltin(b.Identifier, func(
		*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple,
	) (starlark.Value, error) {
		return nil, errors.New(msg)
	})
}
