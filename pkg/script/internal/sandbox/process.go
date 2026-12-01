// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"time"
)

// Arg is the first argument that starts an executable as a sandbox child.
// The script package checks for it at init, before main runs.
const Arg = "__toolhive_script_sandbox__"

// MinMemoryLimit is the smallest memory limit Run accepts: below it the Go
// runtime of the child has too little room to run a script.
const MinMemoryLimit = 32 << 20

// ErrMemoryLimitExceeded marks a script the OS stopped because it used more
// memory than the sandbox allows.
var ErrMemoryLimitExceeded = errors.New("script exceeded its memory limit")

// ErrCrashed marks a child that exited without a result for a reason Run
// cannot name. The Go runtime does not always report a refused memory request
// as running out of memory (it can also fault), so this can be the memory
// limit too.
var ErrCrashed = errors.New("script sandbox crashed")

// stderrCap is how much of the child's stderr Run keeps: enough for the Go
// runtime's fatal error line, not its goroutine dump.
const stderrCap = 8 << 10

// Run runs start in a new child process whose memory is limited to
// memoryLimit bytes (where the OS supports it; see MemoryLimitEnforced),
// answering its tool calls with call. It returns the child's Done message.
//
// When ctx is done the child is killed and Run returns ctx.Err(). When the
// child dies for lack of memory, the error matches ErrMemoryLimitExceeded.
// The child gets an empty environment, so nothing the parent holds in its
// environment, such as credentials, reaches the script.
func Run(ctx context.Context, memoryLimit uint64, start *Start, call CallFunc) (*Done, error) {
	exe, err := executable()
	if err != nil {
		return nil, fmt.Errorf("find executable for the script sandbox: %w", err)
	}
	// #nosec G204 -- exe is this process's own executable and the arguments are fixed.
	cmd := exec.CommandContext(ctx, exe, Arg, strconv.FormatUint(memoryLimit, 10))
	cmd.Env = []string{}
	stderr := &headBuffer{limit: stderrCap}
	cmd.Stderr = stderr
	// Bounds how long Wait waits for the stderr copy after the child exits.
	cmd.WaitDelay = time.Second
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("start script sandbox: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("start script sandbox: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start script sandbox: %w", err)
	}

	done, serveErr := Serve(ctx, NewConn(stdout, stdin), start, call)
	// The child has nothing left to do once Serve returns: it sent its result,
	// broke the protocol, or exited. A child that exited is not killed, so
	// that its exit status is its own; the context still bounds the wait.
	exited := errors.Is(serveErr, errNoResult)
	if !exited {
		_ = cmd.Process.Kill()
	}
	waitErr := cmd.Wait()

	if serveErr == nil {
		return done, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, exitError(serveErr, stderr.Bytes(), exited && killedByOOMKiller(cmd.ProcessState), waitErr, memoryLimit)
}

// exitError names why a child ended without a result: serveErr is what Serve
// returned, stderr the start of the child's stderr, oomKilled whether the
// child exited on its own because the kernel OOM killer stopped it, and
// waitErr its exit status.
func exitError(serveErr error, stderr []byte, oomKilled bool, waitErr error, memoryLimit uint64) error {
	exited := errors.Is(serveErr, errNoResult)
	switch {
	case exited && (outOfMemory(stderr) || oomKilled):
		fmt.Fprintf(os.Stderr, "DEBUG sandbox oom: oomKilled=%v stderr=%q\n", oomKilled, stderr) // DEBUG: drop before merge
		return fmt.Errorf("%w (%d MiB)", ErrMemoryLimitExceeded, memoryLimit>>20)
	case exited:
		fmt.Fprintf(os.Stderr, "DEBUG sandbox crash: %v stderr=%q\n", waitErr, stderr) // DEBUG: drop before merge
		return fmt.Errorf("%w: %w", ErrCrashed, waitErr)
	default:
		return serveErr
	}
}

// LimitMemory limits the memory the calling process can map to limit bytes
// above what it has mapped so far, where the OS supports it, and sets the Go
// runtime's soft limit to three quarters of that growth, so the garbage
// collector works harder before the hard limit stops the process. The child
// calls it before it reads the script.
//
// The soft limit starts from the memory the Go runtime accounts for, not from
// what the process has mapped: the mapped total also counts the executable's
// data and memory the runtime reserves at startup (tens to hundreds of MiB),
// so a soft limit measured from it would sit above the hard limit and never
// engage, leaving the heap to grow to twice its live data.
func LimitMemory(limit uint64) error {
	if limit < MinMemoryLimit {
		return fmt.Errorf("memory limit %d is below the minimum of %d", limit, MinMemoryLimit)
	}
	if err := limitMemory(limit); err != nil {
		return err
	}
	debug.SetMemoryLimit(int64(runtimeMemory() + limit/4*3)) // #nosec G115 -- far below the int64 range.
	return nil
}

// runtimeMemory returns the memory the Go runtime counts against its soft
// limit: everything it has mapped read-write, less what it has returned to
// the OS.
func runtimeMemory() uint64 {
	samples := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(samples)
	return samples[0].Value.Uint64() - samples[1].Value.Uint64()
}

// outOfMemory reports whether stderr holds the fatal error the Go runtime
// prints when the OS refuses it memory.
func outOfMemory(stderr []byte) bool {
	return bytes.Contains(stderr, []byte("out of memory")) ||
		bytes.Contains(stderr, []byte("cannot allocate memory"))
}

// headBuffer keeps the first limit bytes written to it and drops the rest.
type headBuffer struct {
	limit int
	buf   bytes.Buffer
}

func (b *headBuffer) Write(p []byte) (int, error) {
	if room := b.limit - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func (b *headBuffer) Bytes() []byte { return b.buf.Bytes() }
