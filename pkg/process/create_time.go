// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package process

import (
	"math"

	gopsutilprocess "github.com/shirou/gopsutil/v4/process"
)

// CreateTime returns the OS process start timestamp in Unix milliseconds for
// pid, or 0 if it cannot be queried. Storing this alongside a PID allows
// callers to distinguish the original process from an unrelated process that
// later reused the same PID (for example, after a crash or system reboot).
func CreateTime(pid int) int64 {
	if pid <= 0 || pid > math.MaxInt32 {
		return 0
	}
	p, err := gopsutilprocess.NewProcess(int32(pid))
	if err != nil {
		return 0
	}
	created, err := p.CreateTime()
	if err != nil || created <= 0 {
		return 0
	}
	return created
}

// createTimeToleranceMs tolerates small boot-time rounding or jitter on Linux
// (for example inside containers where gopsutil computes boot time from
// time.Now() - /proc/uptime truncated to whole seconds, or after small clock
// adjustments) while still detecting PID reuse across restarts or reboots.
const createTimeToleranceMs int64 = 2000

// IsAliveWithCreateTime reports whether pid is currently running and, when
// expectedCreateTime > 0, matches that recorded process start timestamp within
// createTimeToleranceMs.
func IsAliveWithCreateTime(pid int, expectedCreateTime int64) bool {
	if pid <= 0 || pid > math.MaxInt32 {
		return false
	}
	found, err := FindProcess(pid)
	if err != nil || !found {
		return false
	}
	if expectedCreateTime > 0 {
		if current := CreateTime(pid); current > 0 {
			diff := current - expectedCreateTime
			if diff < 0 {
				diff = -diff
			}
			if diff > createTimeToleranceMs {
				return false
			}
		}
	}
	return true
}
