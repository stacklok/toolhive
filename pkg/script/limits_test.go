// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package script

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestExecute_ParallelIsolation pins the limits parallel() places on its
// callables: they draw from the script's one step budget, cannot start
// parallel() again, and cannot mutate a value another goroutine can reach.
func TestExecute_ParallelIsolation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		script    string
		data      map[string]interface{}
		wantErrIs error
		wantErr   string
	}{
		{
			// Each child stays under StepLimit/2, so only a budget shared by
			// every thread of the script stops the loop.
			name: "children share the script's step budget",
			script: `
def spin():
    for _ in range(300):
        pass
for _ in range(20):
    parallel([spin, spin])
return 1`,
			wantErrIs: ErrStepLimitExceeded,
		},
		{
			name: "parallel() inside a parallel() callable is rejected",
			script: `
def inner():
    return parallel([lambda: 1])
return parallel([inner])`,
			wantErr: "parallel() cannot be called from a parallel() callable",
		},
		{
			name: "captured dict is read-only in callables",
			script: `
shared = {}
def w():
    for i in range(50):
        shared[i] = i
return parallel([w, w])`,
			wantErr: "frozen",
		},
		{
			name: "captured list is read-only through a bound method",
			script: `
items = []
return parallel([lambda: items.append(1)])`,
			wantErr: "frozen",
		},
		{
			name: "data argument is read-only in callables",
			script: `
def w():
    shared["k"] = 1
return parallel([w])`,
			data:    map[string]interface{}{"shared": map[string]interface{}{}},
			wantErr: "frozen",
		},
		{
			name: "captured values stay readable in callables",
			script: `
shared = {"a": 1}
return parallel([lambda: shared["a"], lambda: len(shared)])`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			exec := New(nil, &Config{StepLimit: 10_000, ParallelMax: 4})
			_, err := exec.Execute(context.Background(), tt.script, tt.data)
			switch {
			case tt.wantErrIs != nil:
				require.ErrorIs(t, err, tt.wantErrIs)
			case tt.wantErr != "":
				require.ErrorContains(t, err, tt.wantErr)
			default:
				require.NoError(t, err)
			}
		})
	}
}

// TestExecute_ContextCancellationStopsScript checks that cancelling the
// context interrupts Starlark code that is running, on the script thread and
// on parallel() children, rather than only stopping new work from starting.
func TestExecute_ContextCancellationStopsScript(t *testing.T) {
	t.Parallel()

	const spinForever = `
def spin():
    for _ in range(1 << 30):
        for _ in range(1 << 30):
            pass
`
	tests := []struct {
		name   string
		script string
	}{
		{name: "script thread", script: spinForever + "spin()"},
		{name: "parallel() child", script: spinForever + "parallel([spin, spin])"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			t.Cleanup(cancel)

			done := make(chan error, 1)
			go func() {
				_, err := New(nil, &Config{StepLimit: 1 << 62}).Execute(ctx, tt.script, nil)
				done <- err
			}()

			select {
			case err := <-done:
				require.Error(t, err)
				assert.True(t, errors.Is(err, context.DeadlineExceeded), "error: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("script kept running after its context was done")
			}
		})
	}
}
