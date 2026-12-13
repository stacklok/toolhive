// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package script

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/script/internal/conversions"
)

// These tests run every sandboxed script in a child process: this test
// binary, started again with the sandbox argument, which the package's init
// hands to the child entry point before any test runs.

func newTestSandbox(t *testing.T, maxConcurrent int) *Sandbox {
	t.Helper()
	s, err := NewSandbox(DefaultSandboxMemoryLimit, maxConcurrent)
	require.NoError(t, err)
	return s
}

// recordingTools returns tools that record the arguments they were called
// with, keyed by a "key" argument, so two runs can be compared.
func recordingTools(rec *sync.Map) []Tool {
	return []Tool{
		{
			Name:        "echo-args",
			Description: "Returns its arguments",
			Call: func(_ context.Context, args map[string]any) (*mcp.CallToolResult, error) {
				rec.Store(fmt.Sprint(args["key"]), args)
				b, err := json.Marshal(args)
				if err != nil {
					return nil, err
				}
				return mcp.NewToolResultText(string(b)), nil
			},
		},
		{
			Name: "structured",
			Call: func(context.Context, map[string]any) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{
					Content:           []mcp.Content{mcp.NewTextContent("ignored")},
					StructuredContent: map[string]any{"result": map[string]any{"result": 2.5, "n": 3.0}},
				}, nil
			},
		},
		{
			Name: "fails",
			Call: func(context.Context, map[string]any) (*mcp.CallToolResult, error) {
				return nil, errors.New("backend unavailable")
			},
		},
		{
			Name: "is-error",
			Call: func(context.Context, map[string]any) (*mcp.CallToolResult, error) {
				return mcp.NewToolResultError("bad input"), nil
			},
		},
	}
}

// TestSandbox_MatchesInProcess pins that a script sees and returns the same
// values, and its tools receive the same argument types, whether it runs in
// the sandbox or in this process.
func TestSandbox_MatchesInProcess(t *testing.T) {
	t.Parallel()
	sandbox := newTestSandbox(t, 4)

	tests := []struct {
		name   string
		script string
		data   map[string]any
	}{
		{name: "plain value", script: `return {"a": [1, 2.0, "x", None, True]}`},
		{name: "tool by name", script: `return echo_args(key="k", n=1, f=1.0, s="s", l=[1, 1.5], d={"x": None})`},
		{name: "positional arguments", script: `return echo_args("p", 2)`},
		{name: "call_tool", script: `return call_tool("echo-args", key="ct", big=12345678901234567890)`},
		{name: "structured result unwraps one level", script: `return structured()`},
		{name: "tool error", script: `return fails()`},
		{name: "tool error result", script: `return is_error()`},
		{
			name:   "parallel",
			script: `return parallel([lambda i=i: echo_args(key="par%d" % i, i=i) for i in range(6)])`,
		},
		{
			name:   "data arguments",
			script: `return echo_args(key="data", v=v, w=w, nested=nested)`,
			data: map[string]any{
				"v": 3.0, "w": json.Number("7"),
				"nested": map[string]any{"list": []any{1.5, "a", nil, false, 4}},
			},
		},
		{
			// A client's JSON literal 2.0 stays a float in the script, as in
			// this process, where the engine converts json.Number directly.
			name:   "data numbers decoded as json.Number",
			script: `return [type(x) for x in nums]`,
			data: map[string]any{"nums": []any{
				json.Number("2.0"), json.Number("1e3"), json.Number("5"), 2.0, 2.5, 1e16, -1e300,
			}},
		},
		{name: "data shadowing a tool", script: `return 1`, data: map[string]any{"fails": 1}},
		{
			name:   "whole float data above 2^53 reaches a tool as a float",
			script: `return echo_args(key="bigfloat", f=f)`,
			data:   map[string]any{"f": 1e16},
		},
		{name: "print output", script: "print('hello')\nparallel([lambda: print('child')])\nreturn 1"},
		{name: "runtime error", script: `return 1 // 0`},
		{name: "syntax error", script: `return (`},
		{name: "load is refused", script: `load("x.star", "y")`},
		{name: "self-referencing result", script: "a = []\na.append(a)\nreturn a"},
		{name: "self-referencing tool argument", script: "d = {}\nd[\"d\"] = d\nreturn echo_args(key=\"k\", d=d)"},
		{
			// The deepest value that converts must also fit in the protocol
			// message that carries it to the parent.
			name:   "tool argument nested to the depth limit",
			script: nestScript(conversions.MaxNestingDepth) + "return len(echo_args(key=\"deep\", x=x))",
		},
		{
			name:   "tool argument nested past the depth limit",
			script: nestScript(conversions.MaxNestingDepth+1) + "return echo_args(key=\"deeper\", x=x)",
		},
		{
			name:   "shared tool argument that expands past the element limit",
			script: "a = [1]\nfor _ in range(40):\n    a = [a, a]\nreturn echo_args(key=\"big\", a=a)",
		},
		{
			// key, the list and its elements: MaxNodes values in one call.
			name:   "tool argument at the element limit",
			script: fmt.Sprintf("return len(echo_args(key=\"wide\", a=[None] * %d))", conversions.MaxNodes-2),
		},
		{
			name:   "repeated long string tool argument past the byte limit",
			script: "s = \"x\" * (1 << 20)\nreturn echo_args(key=\"long\", a=[s] * 4000)",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var inRec, sbRec sync.Map
			inProc := New(recordingTools(&inRec), nil)
			sandboxed := New(recordingTools(&sbRec), &Config{Sandbox: sandbox})

			want, wantErr := inProc.Execute(context.Background(), tc.script, tc.data)
			got, gotErr := sandboxed.Execute(context.Background(), tc.script, tc.data)

			if wantErr != nil {
				require.Error(t, gotErr)
				assert.Equal(t, wantErr.Error(), gotErr.Error())
			} else {
				require.NoError(t, gotErr)
				assert.Equal(t, want, got)
			}
			inRec.Range(func(k, v any) bool {
				sv, ok := sbRec.Load(k)
				assert.True(t, ok, "sandboxed run did not call the tool with key %v", k)
				assert.Equal(t, v, sv, "arguments for key %v", k)
				return true
			})
		})
	}
}

func TestSandbox_Limits(t *testing.T) {
	t.Parallel()
	sandbox := newTestSandbox(t, 4)

	t.Run("step limit", func(t *testing.T) {
		t.Parallel()
		ex := New(nil, &Config{Sandbox: sandbox, StepLimit: 1000})
		_, err := ex.Execute(context.Background(), "for _ in range(100000):\n    pass\nreturn 1", nil)
		require.ErrorIs(t, err, ErrStepLimitExceeded)
	})

	t.Run("deadline stops a script waiting on a tool", func(t *testing.T) {
		t.Parallel()
		blocked := Tool{Name: "wait", Call: func(ctx context.Context, _ map[string]any) (*mcp.CallToolResult, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}}
		ex := New([]Tool{blocked}, &Config{Sandbox: sandbox})
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		t.Cleanup(cancel)
		start := time.Now()
		_, err := ex.Execute(ctx, "return wait()", nil)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Less(t, time.Since(start), 5*time.Second)
	})

	t.Run("stats come from the child", func(t *testing.T) {
		t.Parallel()
		var stats Stats
		ex := New(nil, &Config{Sandbox: sandbox, OnStats: func(s Stats) { stats = s }})
		_, err := ex.Execute(context.Background(), "return parallel([lambda: 1, lambda: 2])", nil)
		require.NoError(t, err)
		assert.Positive(t, stats.Steps)
		assert.Equal(t, 1, stats.ParallelCalls)
		assert.Equal(t, 2, stats.ParallelTasks)
	})

	t.Run("result over the message limit", func(t *testing.T) {
		t.Parallel()
		ex := New(nil, &Config{Sandbox: sandbox})
		// 2 MiB passes the raw size check, but each NUL byte encodes as
		// \u0000 and then as \\u0000, so the result outgrows the message.
		_, err := ex.Execute(context.Background(), `return "\x00" * (2 << 20)`, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "script result is larger than")
	})
}

// TestSandbox_MemoryLimit is the GHSA-jfhm-5xjh-87wv regression test: one
// expression can ask for a gigabyte in a few steps, which only an OS limit on
// a separate process can refuse. When the OS refuses it memory, the Go
// runtime of the sandbox either reports running out of memory or faults, so
// either error means the limit held.
func TestSandbox_MemoryLimit(t *testing.T) {
	t.Parallel()
	if !MemoryLimitEnforced {
		t.Skip("the sandbox memory limit is enforced on Linux only")
	}
	sandbox := newTestSandbox(t, 4)
	// Just under the message limit once JSON-encoded as a result.
	bigResult := Tool{Name: "big", Call: func(context.Context, map[string]any) (*mcp.CallToolResult, error) {
		return mcp.NewToolResultText(`"` + strings.Repeat("a", 7<<20) + `"`), nil
	}}

	tests := []struct {
		name      string
		script    string
		wantLimit bool
	}{
		{name: "string repeat", script: `return len("a" * ((1 << 30) - 1))`, wantLimit: true},
		{name: "concatenation", script: "s = \"a\" * (1 << 25)\nt = s + s + s + s\nreturn len(t)", wantLimit: true},
		{name: "list repeat", script: `return len([None] * (1 << 27))`, wantLimit: true},
		{
			name:      "parallel",
			script:    `return parallel([lambda: len("a" * (1 << 27)) for _ in range(4)])`,
			wantLimit: true,
		},
		{name: "within the limit", script: `return len("a" * (8 << 20))`},
		{
			// Live data plus garbage that fits only if the garbage collector
			// works to the soft limit: left to its default pacing it lets the
			// heap reach twice the live data, which the hard limit refuses.
			name:   "live data near the limit with garbage",
			script: "keep = \"a\" * (72 << 20)\nn = 0\nfor i in range(40):\n    n += len(\"b\" * (4 << 20))\nreturn len(keep) + n",
		},
		{name: "a large tool result within the message limit", script: `return len(big())`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := New([]Tool{bigResult}, &Config{Sandbox: sandbox}).Execute(context.Background(), tc.script, nil)
			if !tc.wantLimit {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrMemoryLimitExceeded) || errors.Is(err, ErrSandboxCrashed),
				"want the memory limit to stop the script, got: %v", err)
		})
	}
}

// TestSandbox_ConcurrencyCap pins that at most maxConcurrent scripts run at
// once, and that a script waiting for a slot gives up at its deadline.
func TestSandbox_ConcurrencyCap(t *testing.T) {
	t.Parallel()
	sandbox := newTestSandbox(t, 1)

	release := make(chan struct{})
	started := make(chan struct{}, 1)
	var calls atomic.Int32
	hold := Tool{Name: "hold", Call: func(ctx context.Context, _ map[string]any) (*mcp.CallToolResult, error) {
		calls.Add(1)
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return mcp.NewToolResultText("1"), nil
	}}

	first := make(chan error, 1)
	go func() {
		_, err := New([]Tool{hold}, &Config{Sandbox: sandbox}).Execute(context.Background(), "return hold()", nil)
		first <- err
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("first script did not start")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	t.Cleanup(cancel)
	_, err := New([]Tool{hold}, &Config{Sandbox: sandbox}).Execute(ctx, "return hold()", nil)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, int32(1), calls.Load(), "the second script ran while the first held the only slot")

	close(release)
	select {
	case err := <-first:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("first script did not finish")
	}
}

// TestSandbox_NoConcurrencyCap pins that a Sandbox built with a zero cap runs
// scripts at the same time: each one blocks in a tool call until all have
// started.
func TestSandbox_NoConcurrencyCap(t *testing.T) {
	t.Parallel()
	sandbox := newTestSandbox(t, 0)
	const scripts = 3

	release := make(chan struct{})
	started := make(chan struct{}, scripts)
	hold := Tool{Name: "hold", Call: func(ctx context.Context, _ map[string]any) (*mcp.CallToolResult, error) {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return mcp.NewToolResultText("1"), nil
	}}

	done := make(chan error, scripts)
	for range scripts {
		go func() {
			_, err := New([]Tool{hold}, &Config{Sandbox: sandbox}).Execute(context.Background(), "return hold()", nil)
			done <- err
		}()
	}
	for i := range scripts {
		select {
		case <-started:
		case <-time.After(10 * time.Second):
			t.Fatalf("only %d of %d scripts started", i, scripts)
		}
	}
	close(release)
	for range scripts {
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Fatal("script did not finish")
		}
	}
}

func TestNewSandbox_Validation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		memoryLimit   uint64
		maxConcurrent int
	}{
		{name: "zero memory limit", memoryLimit: 0, maxConcurrent: 1},
		{name: "memory limit below the runtime's floor", memoryLimit: 1 << 20, maxConcurrent: 1},
		{name: "negative concurrency", memoryLimit: DefaultSandboxMemoryLimit, maxConcurrent: -1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewSandbox(tc.memoryLimit, tc.maxConcurrent)
			require.Error(t, err)
		})
	}
}
