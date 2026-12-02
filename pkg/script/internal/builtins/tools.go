// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package builtins

import (
	"context"
	"fmt"

	"go.starlark.net/starlark"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/script/internal/conversions"
)

// callFunc is the signature for invoking an MCP tool.
type callFunc func(ctx context.Context, arguments map[string]interface{}) (*mcp.CallToolResult, error)

// makeToolCallable creates a Starlark builtin that invokes an MCP tool.
// It supports both positional and keyword arguments:
//   - my_tool(key=val) → {"key": val}
//   - my_tool(val1, val2) → {"arg0": val1, "arg1": val2}
//   - my_tool(val1, key=val2) → {"arg0": val1, "key": val2}
func makeToolCallable(ctx context.Context, displayName string, fn callFunc) *starlark.Builtin {
	return starlark.NewBuiltin(displayName, func(
		_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple,
	) (starlark.Value, error) {
		arguments, err := argsToGoMap(args, kwargs)
		if err != nil {
			return nil, err
		}
		return callToolAndConvert(ctx, fn, arguments)
	})
}

// callToolAndConvert invokes a tool and converts the result to a Starlark value.
func callToolAndConvert(ctx context.Context, fn callFunc, arguments map[string]interface{}) (starlark.Value, error) {
	result, err := fn(ctx, arguments)
	if err != nil {
		return nil, err
	}

	goVal, err := conversions.ParseToolResult(result)
	if err != nil {
		return nil, err
	}

	sv, err := conversions.GoToStarlark(goVal)
	if err != nil {
		return nil, fmt.Errorf("result conversion failed: %w", err)
	}
	return sv, nil
}

// argsToGoMap converts positional and keyword Starlark arguments into a
// Go map. Positional args are keyed as "arg0", "arg1", etc. It fails when an
// argument cannot be converted, such as a list that contains itself. One
// converter covers all the arguments, so their sizes count against one budget.
func argsToGoMap(args starlark.Tuple, kwargs []starlark.Tuple) (map[string]interface{}, error) {
	var conv conversions.StarlarkConverter
	m := make(map[string]interface{}, len(args)+len(kwargs))
	for i, arg := range args {
		key := fmt.Sprintf("arg%d", i)
		v, err := conv.Convert(arg)
		if err != nil {
			return nil, fmt.Errorf("argument %s: %w", key, err)
		}
		m[key] = v
	}
	for _, kv := range kwargs {
		key := string(kv[0].(starlark.String))
		v, err := conv.Convert(kv[1])
		if err != nil {
			return nil, fmt.Errorf("argument %s: %w", key, err)
		}
		m[key] = v
	}
	return m, nil
}
