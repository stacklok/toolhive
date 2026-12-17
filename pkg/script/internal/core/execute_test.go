// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"go.starlark.net/starlark"
	"go.starlark.net/syntax"
)

func TestExecuteWithStats(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		script    string
		globals   starlark.StringDict
		stepLimit uint64
		check     func(t *testing.T, result *ExecuteResult)
		wantErr   string
	}{
		{
			name:      "returns integer",
			script:    `return 42`,
			stepLimit: 100_000,
			check: func(t *testing.T, result *ExecuteResult) {
				t.Helper()
				intVal, ok := result.Value.(starlark.Int)
				require.True(t, ok, "expected Int, got %T", result.Value)
				got, _ := intVal.Int64()
				require.Equal(t, int64(42), got)
			},
		},
		{
			name:      "returns string",
			script:    `return "hello"`,
			stepLimit: 100_000,
			check: func(t *testing.T, result *ExecuteResult) {
				t.Helper()
				strVal, ok := result.Value.(starlark.String)
				require.True(t, ok, "expected String, got %T", result.Value)
				require.Equal(t, "hello", string(strVal))
			},
		},
		{
			name:      "no return yields None",
			script:    `x = 1 + 1`,
			stepLimit: 100_000,
			check: func(t *testing.T, result *ExecuteResult) {
				t.Helper()
				require.Equal(t, starlark.None, result.Value)
			},
		},
		{
			name:      "uses predeclared globals",
			script:    `return x + 5`,
			globals:   starlark.StringDict{"x": starlark.MakeInt(10)},
			stepLimit: 100_000,
			check: func(t *testing.T, result *ExecuteResult) {
				t.Helper()
				intVal, ok := result.Value.(starlark.Int)
				require.True(t, ok)
				got, _ := intVal.Int64()
				require.Equal(t, int64(15), got)
			},
		},
		{
			name: "captures print output",
			script: `
print("line1")
print("line2")
return "done"
`,
			stepLimit: 100_000,
			check: func(t *testing.T, result *ExecuteResult) {
				t.Helper()
				require.Equal(t, []string{"line1", "line2"}, result.Logs)
			},
		},
		{
			name: "step limit exceeded",
			script: `
x = 0
for i in range(10000):
    x = x + 1
return x
`,
			stepLimit: 100,
			wantErr:   "too many steps",
		},
		{
			name:      "syntax error",
			script:    `return ][`,
			stepLimit: 100_000,
			wantErr:   "script execution failed",
		},
		{
			name:      "load statement rejected",
			script:    `load("module.star", "func")`,
			stepLimit: 100_000,
			wantErr:   "load statement within a function",
		},
		{
			name: "loops and conditionals",
			script: `
items = [1, 2, 3, 4, 5]
total = 0
for item in items:
    if item % 2 == 0:
        total = total + item
return total
`,
			stepLimit: 100_000,
			check: func(t *testing.T, result *ExecuteResult) {
				t.Helper()
				intVal, ok := result.Value.(starlark.Int)
				require.True(t, ok)
				got, _ := intVal.Int64()
				require.Equal(t, int64(6), got)
			},
		},
		{
			name: "returns dict",
			script: `
d = {"key": "value", "count": 42}
return d
`,
			stepLimit: 100_000,
			check: func(t *testing.T, result *ExecuteResult) {
				t.Helper()
				dictVal, ok := result.Value.(*starlark.Dict)
				require.True(t, ok, "expected Dict, got %T", result.Value)
				require.Equal(t, 2, dictVal.Len())
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result, err := ExecuteWithStats(context.Background(), tt.script, tt.globals, tt.stepLimit, nil)

			if tt.wantErr != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.wantErr)
				return
			}

			require.NoError(t, err)
			tt.check(t, result)
		})
	}
}

func TestWrapScriptLineEndings(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		script string
		want   int64
	}{
		{name: "LF", script: "x = 1\nreturn x", want: 1},
		{name: "CRLF", script: "x = 1\r\nreturn x", want: 1},
		{name: "lone CR", script: "x = 1\rreturn x", want: 1},
		{name: "lone CR before a definition", script: "return 2\rdef f():\r    return 3", want: 2},
		{name: "mixed line endings", script: "x = 1\r\ny = 2\rz = 3\nreturn x + y + z", want: 6},
		{name: "consecutive CRs", script: "x = 4\r\r\rreturn x", want: 4},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Every line of the script must stay in the body of __main__():
			// the wrapped file has exactly the wrapper's two top-level
			// statements.
			f, err := FileOptions().Parse("script.star", wrapScript(tt.script), 0)
			require.NoError(t, err)
			require.Len(t, f.Stmts, 2)
			def, ok := f.Stmts[0].(*syntax.DefStmt)
			require.True(t, ok, "first statement is %T, want *syntax.DefStmt", f.Stmts[0])
			require.Equal(t, "__main__", def.Name.Name)
			_, ok = f.Stmts[1].(*syntax.AssignStmt)
			require.True(t, ok, "second statement is %T, want *syntax.AssignStmt", f.Stmts[1])

			result, err := ExecuteWithStats(context.Background(), tt.script, nil, 100_000, nil)
			require.NoError(t, err)
			got, ok := result.Value.(starlark.Int)
			require.True(t, ok, "expected Int, got %T", result.Value)
			gotInt, _ := got.Int64()
			require.Equal(t, tt.want, gotInt)
		})
	}
}
