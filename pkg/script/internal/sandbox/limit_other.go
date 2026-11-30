// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package sandbox

import "os"

// MemoryLimitEnforced reports whether the OS enforces the sandbox memory
// limit on this platform. Elsewhere than Linux the child still keeps a
// script's crash out of the server process, but its memory is not limited.
const MemoryLimitEnforced = false

func limitMemory(uint64) (uint64, error) { return 0, nil }

func executable() (string, error) { return os.Executable() }

func killedByOOMKiller(*os.ProcessState) bool { return false }
