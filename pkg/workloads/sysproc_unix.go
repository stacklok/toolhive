// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package workloads

import (
	"os"
	"syscall"
)

// getSysProcAttr returns the platform-specific SysProcAttr for detaching processes
func getSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Setsid: true, // Create a new session (Unix only)
	}
}

// Signal 0 also succeeds for zombies. Reap an exited child without blocking.
func childExited(child *os.Process) bool {
	var status syscall.WaitStatus
	pid, err := syscall.Wait4(child.Pid, &status, syscall.WNOHANG, nil)
	return pid == child.Pid || err == syscall.ECHILD
}
