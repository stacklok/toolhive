// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package process

import gopsutilprocess "github.com/shirou/gopsutil/v4/process"

// CreateTime returns the OS process start timestamp in Unix milliseconds for
// pid, or 0 if it cannot be queried. Storing this alongside a PID allows
// callers to distinguish the original process from an unrelated process that
// later reused the same PID (for example, after a crash or system reboot).
func CreateTime(pid int) int64 {
	if pid <= 0 {
		return 0
	}
	p, err := gopsutilprocess.NewProcess(int32(pid)) //nolint:gosec // G115: PID fits in int32 on all supported platforms
	if err != nil {
		return 0
	}
	created, err := p.CreateTime()
	if err != nil || created <= 0 {
		return 0
	}
	return created
}

// IsAliveWithCreateTime reports whether pid is currently running and, when
// expectedCreateTime > 0, matches that recorded process start timestamp.
func IsAliveWithCreateTime(pid int, expectedCreateTime int64) bool {
	if pid <= 0 {
		return false
	}
	found, err := FindProcess(pid)
	if err != nil || !found {
		return false
	}
	if expectedCreateTime > 0 {
		if current := CreateTime(pid); current > 0 && current != expectedCreateTime {
			return false
		}
	}
	return true
}
