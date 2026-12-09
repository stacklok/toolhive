// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package script

import (
	"fmt"
	"strings"

	"github.com/stacklok/toolhive/pkg/script/internal/builtins"
)

// ExecuteToolScriptName is the name of the virtual tool exposed by the
// script middleware.
const ExecuteToolScriptName = "execute_tool_script"

// UnboundTool is a group of tools a script cannot call as a function of
// their own, because of the identifier their names sanitize to. They stay
// callable through call_tool by their exact names.
type UnboundTool struct {
	// Identifier is the sanitized name.
	Identifier string
	// Tools are the exact names of the tools that sanitize to Identifier.
	Tools []string
	// Builtin is true when Identifier is a builtin (len, print, type, True,
	// call_tool, parallel, ...), which keeps its builtin meaning. Otherwise
	// several tools claim Identifier, and calling it fails as ambiguous.
	Builtin bool
}

// UnboundTools returns the tools among names that a script cannot call as a
// function of their own, sorted by identifier.
func UnboundTools(names []string) []UnboundTool {
	var out []UnboundTool
	for _, b := range builtins.Bindings(names) {
		if !b.Bound() {
			out = append(out, UnboundTool{Identifier: b.Identifier, Tools: b.Tools, Builtin: b.Builtin()})
		}
	}
	return out
}

// GenerateToolDescription creates a dynamic description for the
// execute_tool_script tool, listing all available tools and their
// calling conventions. A tool with no function of its own (see UnboundTools)
// is marked as callable only through call_tool.
func GenerateToolDescription(tools []Tool) string {
	names := make([]string, len(tools))
	for i, t := range tools {
		names[i] = t.Name
	}
	callToolOnly := make(map[string]struct{})
	for _, u := range UnboundTools(names) {
		for _, name := range u.Tools {
			callToolOnly[name] = struct{}{}
		}
	}

	var b strings.Builder
	b.WriteString("Execute a Starlark script that orchestrates multiple tool calls ")
	b.WriteString("and returns an aggregated result. Use 'return' to produce output.\n\n")
	b.WriteString("Available tools (callable as functions with keyword or positional arguments")
	if len(callToolOnly) > 0 {
		b.WriteString(", except those marked call_tool only")
	}
	b.WriteString("):\n")
	for _, t := range tools {
		desc := t.Description
		runes := []rune(desc)
		if len(runes) > 80 {
			desc = string(runes[:77]) + "..."
		}
		if _, ok := callToolOnly[t.Name]; ok {
			fmt.Fprintf(&b, "  - %s [call_tool only: call_tool(%q, ...)]: %s\n", t.Name, t.Name, desc)
			continue
		}
		fmt.Fprintf(&b, "  - %s: %s\n", t.Name, desc)
	}
	b.WriteString("\nUse call_tool(\"name\", ...) to call any tool by its original name.\n\n")
	b.WriteString("Built-in: parallel([fn1, fn2, ...]) executes zero-arg callables concurrently ")
	b.WriteString("and returns results in order. Use with lambda to fan out tool calls. ")
	b.WriteString("If a callable errors, the whole script fails, but sibling callables still ")
	b.WriteString("run to completion first (no early cancellation). ")
	b.WriteString("The callables share the script's step limit and cannot call parallel() themselves. ")
	b.WriteString("Values they can reach, and the data arguments, become read-only once parallel() starts.\n\n")
	b.WriteString("Named data arguments passed in the 'data' parameter are available as top-level variables.")
	return b.String()
}
