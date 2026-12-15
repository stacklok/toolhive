// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package codemode

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/script"
	"github.com/stacklok/toolhive/pkg/vmcp"
)

// TestCallTool_NormalizesToolArguments pins that the inner core, which
// authorizes a call and forwards its arguments to the backend, receives a
// script's arguments as a JSON tools/call request would carry them, and never
// receives arguments the HTTP path rejects. Every case runs with and without
// the sandbox, which carries the arguments across a process boundary first.
func TestCallTool_NormalizesToolArguments(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		script string
		data   map[string]any
		// want is what the inner core receives; nil when the call is rejected.
		want map[string]any
		// wantErr is part of the script error when the call is rejected.
		wantErr string
		// sandboxWant, when set, replaces want and wantErr in sandbox mode,
		// where the call succeeds with these arguments.
		sandboxWant map[string]any
	}{
		{
			name:   "integer becomes a JSON number",
			script: `return echo(value="x", amount=100)`,
			want:   map[string]any{"value": "x", "amount": float64(100)},
		},
		{
			name:   "float stays a JSON number",
			script: `return echo(value="x", amount=2.5)`,
			want:   map[string]any{"value": "x", "amount": 2.5},
		},
		{
			name:   "nested integers become JSON numbers",
			script: `return echo(value="x", opts={"n": [1, {"m": 2}], "t": (3,)})`,
			want: map[string]any{"value": "x", "opts": map[string]any{
				"n": []any{float64(1), map[string]any{"m": float64(2)}},
				"t": []any{float64(3)},
			}},
		},
		{
			name:   "positional argument through call_tool",
			script: `return call_tool("echo", 100, value="x")`,
			want:   map[string]any{"arg0": float64(100), "value": "x"},
		},
		{
			name:   "data variable passed on",
			script: `return echo(value="x", opts=opts)`,
			data:   map[string]any{"opts": map[string]any{"n": float64(1)}},
			want:   map[string]any{"value": "x", "opts": map[string]any{"n": float64(1)}},
		},
		{
			name:   "integer above 2^53 rounds to the nearest float64",
			script: `return echo(value="x", id=9007199254740993)`,
			want:   map[string]any{"value": "x", "id": float64(1 << 53)},
		},
		{
			name:   "integer beyond the int64 range becomes a string",
			script: `return echo(value="x", id=9223372036854775808)`,
			want:   map[string]any{"value": "x", "id": "9223372036854775808"},
		},
		{
			// Indexing a Starlark string yields a byte, so "é"[0] is invalid UTF-8.
			name:   "invalid UTF-8 in a string becomes U+FFFD",
			script: `return echo(value="x", name="é"[0])`,
			want:   map[string]any{"value": "x", "name": "\uFFFD"},
		},
		{
			// Both names encode as "\uFFFD". In process the encoded object holds
			// that name twice and is rejected; the sandbox sends that encoding
			// to the parent, whose decoding keeps the member written last, and
			// JSON encoding writes map keys in byte order, so "\xc3" wins.
			name:        "invalid UTF-8 names that encode alike",
			script:      `return echo(value="x", opts={"é"[0]: "a", "é"[1]: "b"})`,
			wantErr:     errAmbiguousArgumentNames.Error(),
			sandboxWant: map[string]any{"value": "x", "opts": map[string]any{"\uFFFD": "a"}},
		},
		{
			name:    "case-duplicate top-level names",
			script:  `return echo(value="x", Value="y")`,
			wantErr: errAmbiguousArgumentNames.Error(),
		},
		{
			name:    "case-duplicate top-level names through call_tool",
			script:  `return call_tool("echo", value="x", VALUE="y")`,
			wantErr: errAmbiguousArgumentNames.Error(),
		},
		{
			name:    "case-duplicate nested names",
			script:  `return echo(value="x", opts={"Path": "/a", "path": "/b"})`,
			wantErr: errAmbiguousArgumentNames.Error(),
		},
		{
			name:    "case-duplicate names in an object inside a list",
			script:  `return echo(value="x", items=[{"k": 1}, {"id": 1, "ID": 2}])`,
			wantErr: errAmbiguousArgumentNames.Error(),
		},
		{
			name:    "case-duplicate names from a data variable",
			script:  `return echo(value="x", opts=opts)`,
			data:    map[string]any{"opts": map[string]any{"Path": "/a", "path": "/b"}},
			wantErr: errAmbiguousArgumentNames.Error(),
		},
		{
			name:    "member name with a NUL",
			script:  `return echo(value="x", opts={"path\x00": "/b"})`,
			wantErr: errAmbiguousArgumentNames.Error(),
		},
		{
			name:    "number with no JSON form",
			script:  `return echo(value="x", amount=float("nan"))`,
			wantErr: "NaN",
		},
	}
	for _, mode := range []struct {
		name string
		cfg  *Config
	}{
		{name: "sandbox", cfg: nil},
		{name: "in process", cfg: &Config{DisableSandbox: true}},
	} {
		for _, tc := range tests {
			t.Run(mode.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				var (
					mu    sync.Mutex
					calls []map[string]any
				)
				inner := echoBackend()
				inner.callTool = func(_ context.Context, _ *auth.Identity, _ string,
					args, _ map[string]any) (*vmcp.ToolCallResult, error) {
					mu.Lock()
					defer mu.Unlock()
					calls = append(calls, args)
					return textResult(`{}`), nil
				}
				d := NewDecorator(inner, mode.cfg)

				args := map[string]any{"script": tc.script}
				if tc.data != nil {
					args["data"] = tc.data
				}
				res, err := d.CallTool(context.Background(), nil, script.ExecuteToolScriptName, args, nil)
				require.NoError(t, err)

				want, wantErr := tc.want, tc.wantErr
				if mode.cfg == nil && tc.sandboxWant != nil {
					want, wantErr = tc.sandboxWant, ""
				}
				mu.Lock()
				defer mu.Unlock()
				if wantErr != "" {
					require.True(t, res.IsError, "the call must fail the script")
					assert.Contains(t, resultText(t, res), wantErr)
					assert.Empty(t, calls, "a rejected call must not reach authorization or a backend")
					return
				}
				require.False(t, res.IsError, resultText(t, res))
				require.Len(t, calls, 1)
				assert.Equal(t, want, calls[0])
			})
		}
	}
}

func TestNormalizeArguments_LeavesInputUnchanged(t *testing.T) {
	t.Parallel()

	got, err := normalizeArguments(nil)
	require.NoError(t, err)
	assert.Nil(t, got)

	nested := map[string]any{"n": int64(1)}
	args := map[string]any{"amount": int64(100), "opts": nested}
	got, err = normalizeArguments(args)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"amount": float64(100), "opts": map[string]any{"n": float64(1)}}, got)
	assert.Equal(t, map[string]any{"amount": int64(100), "opts": map[string]any{"n": int64(1)}}, args)
	assert.Equal(t, int64(1), nested["n"])
}
