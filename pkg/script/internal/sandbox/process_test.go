// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"errors"
	"fmt"
	"runtime/metrics"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExitError(t *testing.T) {
	t.Parallel()

	noResult := fmt.Errorf("%w: %w", errProtocol, errNoResult)
	exit2 := errors.New("exit status 2")
	tests := []struct {
		name      string
		serveErr  error
		stderr    string
		oomKilled bool
		wantIs    error
		wantMsg   string
	}{
		{
			name:     "runtime out of memory",
			serveErr: noResult,
			stderr:   "fatal error: runtime: out of memory\n\nruntime stack:",
			wantIs:   ErrMemoryLimitExceeded,
			wantMsg:  "script exceeded its memory limit (128 MiB)",
		},
		{
			name:     "refused mapping",
			serveErr: noResult,
			stderr:   "fatal error: runtime: cannot allocate memory\n",
			wantIs:   ErrMemoryLimitExceeded,
		},
		{
			name:     "arena metadata",
			serveErr: noResult,
			stderr:   "fatal error: out of memory allocating heap arena metadata\n",
			wantIs:   ErrMemoryLimitExceeded,
		},
		{name: "kernel OOM killer", serveErr: noResult, oomKilled: true, wantIs: ErrMemoryLimitExceeded},
		{
			name:     "other crash",
			serveErr: noResult,
			stderr:   "SIGSEGV: segmentation violation\n",
			wantIs:   ErrCrashed,
			wantMsg:  "script sandbox crashed: exit status 2",
		},
		{
			name:     "protocol violation",
			serveErr: fmt.Errorf("%w: unexpected message", errProtocol),
			wantIs:   errProtocol,
		},
		{
			// Run kills a child that broke the protocol; that is not the
			// kernel OOM killer.
			name:      "protocol violation by a child Run killed",
			serveErr:  fmt.Errorf("%w: unexpected message", errProtocol),
			oomKilled: true,
			wantIs:    errProtocol,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := exitError(tc.serveErr, []byte(tc.stderr), tc.oomKilled, exit2, 128<<20)
			require.ErrorIs(t, err, tc.wantIs)
			if tc.wantMsg != "" {
				assert.Equal(t, tc.wantMsg, err.Error())
			}
		})
	}
}

func TestHeadBuffer(t *testing.T) {
	t.Parallel()
	b := &headBuffer{limit: 4}
	n, err := b.Write([]byte("abc"))
	require.NoError(t, err)
	assert.Equal(t, 3, n)
	n, err = b.Write([]byte("defg"))
	require.NoError(t, err)
	assert.Equal(t, 4, n, "a full buffer still reports the whole write, so the child never blocks")
	assert.Equal(t, "abcd", string(b.Bytes()))
}

// TestRuntimeMemory pins that the soft limit's starting point is the memory
// the Go runtime accounts for, not the process's mapped total: it is in use
// memory (above zero) and leaves out what the runtime has released to the OS.
func TestRuntimeMemory(t *testing.T) {
	t.Parallel()
	samples := []metrics.Sample{{Name: "/memory/classes/total:bytes"}}
	metrics.Read(samples)
	got := runtimeMemory()
	assert.Positive(t, got)
	assert.LessOrEqual(t, got, samples[0].Value.Uint64()+(64<<20),
		"runtimeMemory must not exceed the runtime's own total (plus slack for allocation between reads)")
}
