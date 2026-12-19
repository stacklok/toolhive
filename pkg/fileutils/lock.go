// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package fileutils

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/stacklok/toolhive/pkg/lockfile"
)

const (
	// DefaultLockTimeout is the maximum time to wait for a file lock.
	DefaultLockTimeout = 5 * time.Second

	// defaultLockRetryInterval is the interval between lock acquisition attempts.
	defaultLockRetryInterval = 100 * time.Millisecond
)

// processLocks provides per-path in-process mutual exclusion.
// flock(2) does NOT provide mutual exclusion between different file descriptors
// within the same process — only between different processes. Since each call to
// WithFileLock opens a new file descriptor, concurrent goroutines can all acquire
// the flock simultaneously. This in-process mutex ensures serialization within a
// single process, while the flock continues to protect cross-process access.
//
// This map is never pruned; callers should ensure the number of distinct
// paths remains bounded (e.g. one secrets file per workload).
var processLocks sync.Map

// getProcessLock returns the in-process mutex for the given path,
// creating one if it does not already exist.
func getProcessLock(path string) *sync.Mutex {
	// Fast path: return the existing mutex without allocating.
	if val, ok := processLocks.Load(path); ok {
		return val.(*sync.Mutex)
	}
	val, _ := processLocks.LoadOrStore(path, &sync.Mutex{})
	return val.(*sync.Mutex)
}

// WithFileLock executes fn while holding both an in-process mutex and an
// OS-level advisory file lock on path + ".lock".
// The in-process mutex serializes goroutines within the same process (where
// flock is ineffective), and the file lock serializes across processes.
//
// The lock file is opened with O_CREATE, which follows symlinks. So that a
// symlink planted at path + ".lock" (for example one committed to a project
// directory ToolHive writes into) cannot make ToolHive create or open a file
// somewhere else, WithFileLock refuses a lock path that exists and is not a
// regular file.
func WithFileLock(path string, fn func() error) error {
	// Acquire in-process lock first to serialize goroutines.
	mu := getProcessLock(path)
	mu.Lock()
	defer mu.Unlock()

	lockPath := path + ".lock"
	if err := checkLockPath(lockPath); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), DefaultLockTimeout)
	defer cancel()

	fileLock, locked, err := lockfile.AcquireTrackedLock(ctx, lockPath, defaultLockRetryInterval)
	if err != nil {
		return fmt.Errorf("failed to acquire lock: %w", err)
	}
	if !locked {
		return fmt.Errorf("failed to acquire lock: timeout after %v", DefaultLockTimeout)
	}
	defer lockfile.ReleaseTrackedLock(lockPath, fileLock)

	// Check again now the lock is held: if the lock path was replaced with a
	// symlink between the check above and the open, fn must not run under a
	// lock other processes may not share.
	if err := checkLockPath(lockPath); err != nil {
		return err
	}

	return fn()
}

// checkLockPath returns an error if lockPath exists and is not a regular
// file. It uses Lstat, so a symlink is reported rather than followed.
func checkLockPath(lockPath string) error {
	info, err := os.Lstat(lockPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("checking lock file %q: %w", lockPath, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to use lock file %q: not a regular file", lockPath)
	}
	return nil
}
