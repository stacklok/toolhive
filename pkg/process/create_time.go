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

func createTimeWithinTolerance(current, expected int64) bool {
	diff := current - expected
	if diff < 0 {
		diff = -diff
	}
	return diff <= createTimeToleranceMs
}

// IsAliveWithCreateTime reports whether pid is currently running and, when
// expectedCreateTime > 0, matches that recorded process start timestamp within
// createTimeToleranceMs. This check is conservative for non-destructive guards
// (such as blocking overwrites or rollbacks): if the process is alive but its
// current start time cannot be queried, it returns true.
func IsAliveWithCreateTime(pid int, expectedCreateTime int64) bool {
	if pid <= 0 || pid > math.MaxInt32 {
		return false
	}
	found, err := FindProcess(pid)
	if err != nil || !found {
		return false
	}
	if expectedCreateTime > 0 {
		if current := CreateTime(pid); current > 0 && !createTimeWithinTolerance(current, expectedCreateTime) {
			return false
		}
	}
	return true
}

// MatchesCreateTime positively verifies that pid is currently running and, when
// expectedCreateTime > 0, that its current OS process start timestamp can be
// queried and matches expectedCreateTime within createTimeToleranceMs. Unlike
// IsAliveWithCreateTime, this fails closed when CreateTime(pid) cannot be read,
// making it safe to gate destructive operations such as sending signals.
func MatchesCreateTime(pid int, expectedCreateTime int64) bool {
	if pid <= 0 || pid > math.MaxInt32 {
		return false
	}
	found, err := FindProcess(pid)
	if err != nil || !found {
		return false
	}
	if expectedCreateTime > 0 {
		current := CreateTime(pid)
		if current <= 0 || !createTimeWithinTolerance(current, expectedCreateTime) {
			return false
		}
	}
	return true
}
