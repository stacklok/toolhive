// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package builtins

import (
	"context"
	"fmt"

	"go.starlark.net/starlark"

	"github.com/stacklok/toolhive/pkg/foreach"
	"github.com/stacklok/toolhive/pkg/script/internal/core"
)

// newParallel creates a parallel() Starlark builtin that executes a list
// of zero-arg callables concurrently and returns results in order.
//
// The list is snapshotted at call time, so later changes to it (including
// by the callables themselves) do not affect which callables run. The
// callables run under the limits core.NewParallel sets: they share the
// script's step budget, cannot call parallel() themselves, and see the values
// they reach frozen.
//
// Uses a bounded worker pool (via foreach.Concurrent) so the goroutine
// count matches maxConcurrency, not the task count.
func newParallel(ctx context.Context, maxConcurrency int) *starlark.Builtin {
	return starlark.NewBuiltin("parallel", func(
		thread *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple,
	) (starlark.Value, error) {
		var fns *starlark.List
		if err := starlark.UnpackPositionalArgs("parallel", args, kwargs, 1, &fns); err != nil {
			return nil, err
		}

		callables := make([]starlark.Callable, fns.Len())
		for i := range callables {
			v := fns.Index(i)
			c, ok := v.(starlark.Callable)
			if !ok {
				return nil, fmt.Errorf("parallel: element %d is not callable (got %s)", i, v.Type())
			}
			callables[i] = c
		}

		// Return before NewParallel: with nothing to run there is nothing to
		// count, and no reason to freeze the script's values.
		n := len(callables)
		if n == 0 {
			return starlark.NewList(nil), nil
		}
		group, err := core.NewParallel(thread, callables)
		if err != nil {
			return nil, fmt.Errorf("parallel: %w", err)
		}

		childLogs := make([][]string, n)
		results, err := foreach.Concurrent(ctx, n, maxConcurrency,
			func(_ context.Context, idx int) (starlark.Value, error) {
				// Each child gets its own log buffer to avoid data races
				var logs []string
				result, callErr := group.Run(idx, func(_ *starlark.Thread, msg string) {
					logs = append(logs, msg)
				})
				childLogs[idx] = logs
				return result, callErr
			},
		)
		group.Finish()
		if err != nil {
			return nil, fmt.Errorf("parallel: %w", err)
		}

		// Merge child logs into parent thread in order
		for _, logs := range childLogs {
			for _, msg := range logs {
				thread.Print(thread, msg)
			}
		}

		return starlark.NewList(results), nil
	})
}
