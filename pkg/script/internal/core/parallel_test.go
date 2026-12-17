// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"context"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"go.starlark.net/starlark"
)

func TestNewParallelFreezesModuleGlobals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// src defines the module-level function f that every child runs.
		src     string
		wantErr string
	}{
		{
			name:    "append to a global list",
			src:     "g = []\ndef f():\n    g.append(1)\n",
			wantErr: "cannot append to frozen list",
		},
		{
			name:    "insert into a global dict",
			src:     "g = {}\ndef f():\n    g[\"k\"] = 1\n",
			wantErr: "cannot insert into frozen hash table",
		},
		{
			name:    "global reached through another function",
			src:     "g = []\ndef add():\n    g.append(1)\ndef f():\n    add()\n",
			wantErr: "cannot append to frozen list",
		},
		{
			name: "reading a global still works",
			src:  "g = [1, 2]\ndef f():\n    return len(g)\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e := &execution{ctx: context.Background(), shared: starlark.StringDict{}}
			parent, stop := e.newThread("test", nil, 0)
			t.Cleanup(func() { stop() })

			globals, err := starlark.ExecFileOptions(FileOptions(), parent, "module.star", tt.src, nil)
			require.NoError(t, err)
			fn, ok := globals["f"].(starlark.Callable)
			require.True(t, ok)

			const n = 8
			p, err := NewParallel(parent, slices.Repeat([]starlark.Callable{fn}, n))
			require.NoError(t, err)

			// Run the children concurrently, as parallel() does, so the race
			// detector sees any shared value that was left mutable.
			errs := make([]error, n)
			var wg sync.WaitGroup
			for i := range n {
				wg.Go(func() { _, errs[i] = p.Run(i, nil) })
			}
			wg.Wait()
			p.Finish()

			for i, err := range errs {
				if tt.wantErr == "" {
					require.NoError(t, err, "child %d", i)
					continue
				}
				require.ErrorContains(t, err, tt.wantErr, "child %d", i)
			}
		})
	}
}
