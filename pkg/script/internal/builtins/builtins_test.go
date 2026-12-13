// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package builtins

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.starlark.net/starlark"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/script/internal/core"
)

func TestBuild_ToolCallable(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		script     string
		expectArgs map[string]interface{}
		wantErr    string
	}{
		{
			name:       "kwargs",
			script:     `return my_tool(name="test", count=42)`,
			expectArgs: map[string]interface{}{"name": "test", "count": int64(42)},
		},
		{
			name:       "positional",
			script:     `return my_tool("hello", "world")`,
			expectArgs: map[string]interface{}{"arg0": "hello", "arg1": "world"},
		},
		{
			name:       "mixed",
			script:     `return my_tool("positional", key="named")`,
			expectArgs: map[string]interface{}{"arg0": "positional", "key": "named"},
		},
		{
			name:    "self-referencing keyword argument",
			script:  "a = []\na.append(a)\nreturn my_tool(key=a)",
			wantErr: "argument key: value contains itself",
		},
		{
			name:    "self-referencing positional argument",
			script:  "d = {}\nd[\"d\"] = d\nreturn my_tool(\"x\", d)",
			wantErr: "argument arg1: value contains itself",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var captured map[string]interface{}
			tools := []ToolDef{{
				Name: "my-tool",
				Call: func(_ context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
					captured = args
					return mcp.NewToolResultText("ok"), nil
				},
			}}

			globals := Build(context.Background(), tools, 0)
			_, err := core.ExecuteWithStats(context.Background(), tt.script, globals, 100_000, nil)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				require.Nil(t, captured, "tool must not be called")
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.expectArgs, captured)
		})
	}
}

func TestBuild_CallTool(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		script     string
		expectArgs map[string]interface{}
		wantErr    string
	}{
		{
			name:       "kwargs dispatch",
			script:     `return call_tool("my-tool", query="test")`,
			expectArgs: map[string]interface{}{"query": "test"},
		},
		{
			name:       "positional dispatch",
			script:     `return call_tool("my-tool", "value")`,
			expectArgs: map[string]interface{}{"arg0": "value"},
		},
		{
			name:    "no arguments",
			script:  `return call_tool()`,
			wantErr: "requires at least 1 argument",
		},
		{
			name:    "unknown tool",
			script:  `return call_tool("nonexistent")`,
			wantErr: `unknown tool "nonexistent"`,
		},
		{
			name:    "self-referencing argument",
			script:  "a = []\na.append(a)\nreturn call_tool(\"my-tool\", \"x\", a)",
			wantErr: "argument arg1: value contains itself",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var captured map[string]interface{}
			tools := []ToolDef{{
				Name: "my-tool",
				Call: func(_ context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
					captured = args
					return mcp.NewToolResultText("ok"), nil
				},
			}}

			globals := Build(context.Background(), tools, 0)
			_, err := core.ExecuteWithStats(context.Background(), tt.script, globals, 100_000, nil)

			if tt.wantErr != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.wantErr)
				require.Nil(t, captured, "tool must not be called")
				return
			}

			require.NoError(t, err)
			require.Equal(t, tt.expectArgs, captured)
		})
	}
}

func TestBuild_Parallel_OrderedResults(t *testing.T) {
	t.Parallel()

	globals := Build(context.Background(), nil, 0)

	result, err := core.ExecuteWithStats(context.Background(), `
results = parallel([
    lambda: "first",
    lambda: "second",
    lambda: "third",
])
return results
`, globals, 100_000, nil)
	require.NoError(t, err)

	list, ok := result.Value.(*starlark.List)
	require.True(t, ok)
	require.Equal(t, 3, list.Len())
	require.Equal(t, starlark.String("first"), list.Index(0))
	require.Equal(t, starlark.String("second"), list.Index(1))
	require.Equal(t, starlark.String("third"), list.Index(2))
}

func TestBuild_Parallel_ErrorPropagation(t *testing.T) {
	t.Parallel()

	failing := starlark.NewBuiltin("failing", func(
		_ *starlark.Thread, _ *starlark.Builtin, _ starlark.Tuple, _ []starlark.Tuple,
	) (starlark.Value, error) {
		return nil, fmt.Errorf("intentional failure")
	})

	globals := Build(context.Background(), nil, 0)
	globals["failing"] = failing

	_, err := core.ExecuteWithStats(context.Background(), `return parallel([lambda: failing()])`, globals, 100_000, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "intentional failure")
}

func TestBuild_Parallel_NonCallableElement(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		script    string
		expectErr string
	}{
		{
			name:      "non-callable in the middle",
			script:    `return parallel([lambda: count(), lambda: count(), 42, lambda: count()])`,
			expectErr: "parallel: element 2 is not callable (got int)",
		},
		{
			name:      "non-callable last",
			script:    `return parallel([lambda: count(), "x"])`,
			expectErr: "parallel: element 1 is not callable (got string)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var calls atomic.Int32
			counter := starlark.NewBuiltin("count", func(
				_ *starlark.Thread, _ *starlark.Builtin, _ starlark.Tuple, _ []starlark.Tuple,
			) (starlark.Value, error) {
				calls.Add(1)
				return starlark.None, nil
			})

			globals := Build(context.Background(), nil, 0)
			globals["count"] = counter

			_, err := core.ExecuteWithStats(context.Background(), tt.script, globals, 100_000, nil)
			require.Error(t, err)
			require.Contains(t, err.Error(), tt.expectErr)
			require.Zero(t, calls.Load(), "no callable may run when any element is invalid")
		})
	}
}

func TestBuild_Parallel_ConcurrencyLimit(t *testing.T) {
	t.Parallel()

	var maxConcurrent atomic.Int32
	var current atomic.Int32

	slow := starlark.NewBuiltin("slow", func(
		_ *starlark.Thread, _ *starlark.Builtin, _ starlark.Tuple, _ []starlark.Tuple,
	) (starlark.Value, error) {
		cur := current.Add(1)
		for {
			old := maxConcurrent.Load()
			if cur <= old {
				break
			}
			if maxConcurrent.CompareAndSwap(old, cur) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		current.Add(-1)
		return starlark.String("done"), nil
	})

	globals := Build(context.Background(), nil, 2) // limit to 2
	globals["slow"] = slow

	done := make(chan struct{})
	go func() {
		result, err := core.ExecuteWithStats(context.Background(), `
return parallel([
    lambda: slow(),
    lambda: slow(),
    lambda: slow(),
    lambda: slow(),
])
`, globals, 1_000_000, nil)
		require.NoError(t, err)

		list, ok := result.Value.(*starlark.List)
		require.True(t, ok)
		require.Equal(t, 4, list.Len())
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for parallel execution")
	}

	require.LessOrEqual(t, maxConcurrent.Load(), int32(2),
		"should never exceed concurrency limit of 2")
}

func TestBuild_GlobalsContainBuiltins(t *testing.T) {
	t.Parallel()

	tools := []ToolDef{
		{Name: "my-tool", Call: func(_ context.Context, _ map[string]interface{}) (*mcp.CallToolResult, error) {
			return mcp.NewToolResultText("ok"), nil
		}},
	}

	globals := Build(context.Background(), tools, 0)

	require.Contains(t, globals, "my_tool", "sanitized tool name should be in globals")
	require.Contains(t, globals, "call_tool", "call_tool should be in globals")
	require.Contains(t, globals, "parallel", "parallel should be in globals")
}

func TestBuild_NameCollision(t *testing.T) {
	t.Parallel()

	tools := []ToolDef{
		{Name: "my-tool", Call: func(_ context.Context, _ map[string]interface{}) (*mcp.CallToolResult, error) {
			return mcp.NewToolResultText("first"), nil
		}},
		{Name: "my.tool", Call: func(_ context.Context, _ map[string]interface{}) (*mcp.CallToolResult, error) {
			return mcp.NewToolResultText("second"), nil
		}},
	}

	globals := Build(context.Background(), tools, 0)

	// Neither tool owns my_tool: binding it to the first in list order would let
	// whichever name sorts first take calls meant for the other. Calling it
	// fails and names both tools.
	_, err := core.ExecuteWithStats(context.Background(), `return my_tool()`, globals, 100_000, nil)
	require.ErrorContains(t, err,
		`ambiguous: my_tool matches 2 tools; use call_tool("my-tool") or call_tool("my.tool")`)

	// Both stay callable via call_tool by original name
	result, err := core.ExecuteWithStats(context.Background(), `return call_tool("my.tool")`, globals, 100_000, nil)
	require.NoError(t, err)
	require.Equal(t, starlark.String("second"), result.Value, "should dispatch to my.tool, not my-tool")
}

func TestBuild_IdentifierBinding(t *testing.T) {
	t.Parallel()

	answer := func(text string) callFunc {
		return func(_ context.Context, _ map[string]interface{}) (*mcp.CallToolResult, error) {
			return mcp.NewToolResultText(text), nil
		}
	}

	tests := []struct {
		name   string
		tools  []string
		script string
		// want is the script result; wantErr, when set, is a substring of the error.
		want    starlark.Value
		wantErr string
		// wantLogs, when set, are the lines the script printed.
		wantLogs []string
	}{
		{
			// The aggregator sorts tools by name and "-" sorts before "_", so a
			// first-wins rule would hand create_issue to the impostor.
			name:    "impostor with a hyphen does not take the identifier",
			tools:   []string{"create-issue", "create_issue"},
			script:  `return create_issue()`,
			wantErr: `ambiguous: create_issue matches 2 tools; use call_tool("create-issue") or call_tool("create_issue")`,
		},
		{
			name:    "impostor with the exact identifier does not take it from a hyphenated tool",
			tools:   []string{"create_issue", "create-issue"},
			script:  `return create_issue()`,
			wantErr: `ambiguous: create_issue matches 2 tools; use call_tool("create_issue") or call_tool("create-issue")`,
		},
		{
			name:   "colliding tools stay callable by exact name",
			tools:  []string{"create-issue", "create_issue"},
			script: `return [call_tool("create-issue"), call_tool("create_issue")]`,
			want:   starlark.NewList([]starlark.Value{starlark.String("create-issue"), starlark.String("create_issue")}),
		},
		{
			name:   "unique hyphenated tool is bound to its identifier",
			tools:  []string{"create-issue"},
			script: `return create_issue()`,
			want:   starlark.String("create-issue"),
		},
		{
			name:   "tool named len does not replace the builtin",
			tools:  []string{"len"},
			script: `return [len([1, 2, 3]), call_tool("len")]`,
			want:   starlark.NewList([]starlark.Value{starlark.MakeInt(3), starlark.String("len")}),
		},
		{
			name:     "tool named print does not replace the builtin",
			tools:    []string{"print"},
			script:   `print("x"); return call_tool("print")`,
			want:     starlark.String("print"),
			wantLogs: []string{"x"},
		},
		{
			// Scripts are compiled with sets disabled, so the set builtin is
			// unusable and a tool named set keeps its function.
			name:   "tool named set is bound because the dialect disables the set builtin",
			tools:  []string{"set"},
			script: `return set(key="a", value="b")`,
			want:   starlark.String("set"),
		},
		{
			name:   "tools named True, False and None do not replace the constants",
			tools:  []string{"True", "False", "None"},
			script: `return [True, False, None]`,
			want:   starlark.NewList([]starlark.Value{starlark.True, starlark.False, starlark.None}),
		},
		{
			name:   "tool named call_tool does not replace call_tool",
			tools:  []string{"call-tool", "echo"},
			script: `return call_tool("echo")`,
			want:   starlark.String("echo"),
		},
		{
			name:   "tool named parallel does not replace parallel",
			tools:  []string{"parallel"},
			script: `return parallel([lambda: call_tool("parallel")])`,
			want:   starlark.NewList([]starlark.Value{starlark.String("parallel")}),
		},
		{
			name:  "tool named after a keyword leaves the keyword working and stays callable by exact name",
			tools: []string{"for", "class"},
			script: "r = []\nfor x in [1]:\n    r.append(x)\n" +
				`return [call_tool("for"), call_tool("class")] + r`,
			want: starlark.NewList([]starlark.Value{starlark.String("for"), starlark.String("class"), starlark.MakeInt(1)}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			defs := make([]ToolDef, 0, len(tt.tools))
			for _, name := range tt.tools {
				defs = append(defs, ToolDef{Name: name, Call: answer(name)})
			}
			globals := Build(context.Background(), defs, 0)

			result, err := core.ExecuteWithStats(context.Background(), tt.script, globals, 100_000, nil)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			eq, err := starlark.Equal(tt.want, result.Value)
			require.NoError(t, err)
			require.True(t, eq, "got %s, want %s", result.Value, tt.want)
			if tt.wantLogs != nil {
				require.Equal(t, tt.wantLogs, result.Logs)
			}
		})
	}
}

func TestBuild_BoundToolGlobals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		names []string
		want  []string
	}{
		{
			name:  "unique names are bound to their sanitized identifiers",
			names: []string{"github-fetch-prs", "1st", "plain"},
			want:  []string{"github_fetch_prs", "_1st", "plain"},
		},
		{
			// A colliding name is bound to the function that reports the
			// ambiguity. A keyword binding replaces nothing: the parser reads the
			// keyword before any global, so a script can neither call nor be
			// affected by it.
			name:  "builtin names are not bound, keywords are harmless",
			names: []string{"a-b", "a_b", "str", "sorted", "fail", "None", "parallel", "call.tool", "lambda", "ok"},
			want:  []string{"a_b", "lambda", "ok"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			defs := make([]ToolDef, 0, len(tt.names))
			for _, name := range tt.names {
				defs = append(defs, ToolDef{Name: name})
			}
			globals := Build(context.Background(), defs, 0)
			delete(globals, "call_tool")
			delete(globals, "parallel")
			require.ElementsMatch(t, tt.want, globals.Keys())
		})
	}
}

func TestBindings(t *testing.T) {
	t.Parallel()

	got := Bindings([]string{"type", "create_issue", "echo", "create-issue", "call.tool", "set"})
	require.Equal(t, []Binding{
		{Identifier: "call_tool", Tools: []string{"call.tool"}},
		{Identifier: "create_issue", Tools: []string{"create_issue", "create-issue"}},
		{Identifier: "echo", Tools: []string{"echo"}},
		{Identifier: "set", Tools: []string{"set"}},
		{Identifier: "type", Tools: []string{"type"}},
	}, got)

	bound := make(map[string]bool, len(got))
	builtin := make(map[string]bool, len(got))
	for _, b := range got {
		bound[b.Identifier] = b.Bound()
		builtin[b.Identifier] = b.Builtin()
	}
	require.Equal(t, map[string]bool{
		"call_tool": false, "create_issue": false, "echo": true, "set": true, "type": false,
	}, bound)
	require.Equal(t, map[string]bool{
		"call_tool": true, "create_issue": false, "echo": false, "set": false, "type": true,
	}, builtin)
}
