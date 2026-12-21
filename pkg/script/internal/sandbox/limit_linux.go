// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Race-detector builds use limit_other.go instead: the race runtime's shadow
// memory counts against RLIMIT_DATA, so a child under the limit dies inside
// the race runtime (exit status 66) instead of failing a Go allocation, and
// scripts well within the limit can hit it. Release builds never use -race.

//go:build !race

package sandbox

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"syscall"
)

// MemoryLimitEnforced reports whether the OS enforces the sandbox memory
// limit on this platform.
const MemoryLimitEnforced = true

// limitMemory sets RLIMIT_DATA to limit bytes above what the process has
// mapped so far.
//
// RLIMIT_DATA bounds the private writable memory a process maps, which is
// where the Go heap lives. In a binary built with cgo it also counts the C
// stack of every OS thread started after the limit is set (8 MiB each by
// default), so scripts there hit the limit sooner. Release builds and images
// are built without cgo. It counts mappings, not resident pages, so it also
// counts memory the Go runtime maps at startup and never touches (such as its
// 32 MiB heap arena index), and that footprint grows with the size of the
// executable. Starting the limit above it gives a script the same budget in
// any executable. RLIMIT_AS does not work for Go: the runtime reserves far
// more address space than it uses, so a limit on it stops even small
// programs.
func limitMemory(limit uint64) error {
	base, err := mappedData()
	if err != nil {
		return err
	}
	total := base + limit
	// An unprivileged process cannot raise its hard limit, so stay within a
	// lower one it already has.
	var current syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_DATA, &current); err != nil {
		return fmt.Errorf("get RLIMIT_DATA: %w", err)
	}
	total = min(total, current.Max)
	if err := syscall.Setrlimit(syscall.RLIMIT_DATA, &syscall.Rlimit{Cur: total, Max: total}); err != nil {
		return fmt.Errorf("set RLIMIT_DATA: %w", err)
	}
	return nil
}

// mappedData returns the private writable memory the process has mapped,
// the VmData that RLIMIT_DATA is checked against.
func mappedData() (uint64, error) {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, fmt.Errorf("read process status: %w", err)
	}
	for _, line := range bytes.Split(status, []byte("\n")) {
		rest, ok := bytes.CutPrefix(line, []byte("VmData:"))
		if !ok {
			continue
		}
		fields := bytes.Fields(rest)
		if len(fields) != 2 || string(fields[1]) != "kB" {
			break
		}
		kb, err := strconv.ParseUint(string(fields[0]), 10, 64)
		if err != nil {
			break
		}
		return kb << 10, nil
	}
	return 0, fmt.Errorf("no VmData in /proc/self/status")
}

// executable returns the path that starts this process's own executable,
// even if the file was replaced on disk after the process started.
func executable() (string, error) {
	return "/proc/self/exe", nil
}

// killedByOOMKiller reports whether the child was killed with SIGKILL. Run
// asks only about a child it did not kill itself, so on Linux that is the
// kernel OOM killer, which acts when the pod or host runs out of memory before
// the child reaches its own limit.
func killedByOOMKiller(state *os.ProcessState) bool {
	ws, ok := state.Sys().(syscall.WaitStatus)
	return ok && ws.Signaled() && ws.Signal() == syscall.SIGKILL
}
