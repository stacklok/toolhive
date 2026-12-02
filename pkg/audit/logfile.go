// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// ErrLogFileNotOpen is returned by ReopenLogFile when no auditor in this
// process has the given path open.
var ErrLogFileNotOpen = errors.New("audit log file is not open")

// ReopenLogFile closes the audit log file open at path and opens path again,
// so the next audit event goes to whatever file is at path now. Call it after
// renaming the file to rotate it: every event written before the call stays in
// the renamed file, and every later one goes to the new file. Each event is
// written whole to exactly one of the two.
//
// path is matched as Config.LogFile is, after filepath.Clean, so every auditor
// in this process whose Config.LogFile names the same path follows the reopen.
// ReopenLogFile returns ErrLogFileNotOpen when no auditor has the path open.
//
// If the new file cannot be opened, the auditors keep writing to the file
// they had open, and the error is returned. If the new file opens but closing
// the previous one fails, the auditors already write to the new file and the
// close error is returned, since it can mean earlier events did not reach the
// disk. The file is opened with the same flags and mode as GetLogWriter uses
// (append, created 0600).
//
// ToolHive does not call ReopenLogFile itself or install a signal handler; a
// program that embeds ToolHive calls it, for example on SIGHUP.
func ReopenLogFile(path string) error {
	key := filepath.Clean(path)

	logFiles.mu.Lock()
	defer logFiles.mu.Unlock()

	shared, ok := logFiles.files[key]
	if !ok {
		return fmt.Errorf("%w: %s", ErrLogFileNotOpen, path)
	}
	return shared.reopen()
}

// logFileHandle is the io.WriteCloser GetLogWriter returns for a log file.
// Each handle holds one reference to the shared file; Close drops it.
type logFileHandle struct {
	shared *sharedLogFile
	closed atomic.Bool
}

// Write writes p to the shared log file in one call, under the lock a reopen
// takes.
func (h *logFileHandle) Write(p []byte) (int, error) {
	if h.closed.Load() {
		return 0, os.ErrClosed
	}
	return h.shared.write(p)
}

// Close releases this handle's reference to the shared log file. The file
// itself is closed when the last handle on its path is closed. As with
// *os.File, closing a handle again returns os.ErrClosed.
func (h *logFileHandle) Close() error {
	if !h.closed.CompareAndSwap(false, true) {
		return os.ErrClosed
	}
	return logFiles.release(h.shared)
}

// logFiles holds one sharedLogFile per cleaned audit log path that some
// auditor in this process has open. Auditors are built in different packages
// (the vMCP request auditor in pkg/vmcp/server, the workflow auditor in
// pkg/vmcp/core) from the same Config, so the registry is what lets them share
// one handle and lets ReopenLogFile reach every auditor writing to a path.
var logFiles = &logFileRegistry{files: make(map[string]*sharedLogFile)}

// logFileRegistry maps cleaned paths to open shared log files.
//
// Lock order: logFileRegistry.mu, then sharedLogFile.mu. Writes take only
// sharedLogFile.mu.
type logFileRegistry struct {
	mu    sync.Mutex
	files map[string]*sharedLogFile
}

// acquire returns a new handle on the shared file for key, opening the file
// if no handle is open yet. If the open file is no longer the one at key (it
// was renamed or removed and nobody called ReopenLogFile), the file is
// reopened first, so a new auditor writes where its Config.LogFile points, as
// it did when each auditor opened its own file.
func (r *logFileRegistry) acquire(key string) (*logFileHandle, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	shared, ok := r.files[key]
	if ok {
		if err := shared.reopenIfMoved(); err != nil {
			return nil, err
		}
	} else {
		file, err := openLogFile(key)
		if err != nil {
			return nil, err
		}
		shared = &sharedLogFile{path: key, file: file}
		r.files[key] = shared
	}
	shared.refs++
	return &logFileHandle{shared: shared}, nil
}

// release drops one reference to shared, closing the file and removing it
// from the registry when the last reference goes.
func (r *logFileRegistry) release(shared *sharedLogFile) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	shared.refs--
	if shared.refs > 0 {
		return nil
	}
	delete(r.files, shared.path)

	// Take the write lock so the file is not closed in the middle of a write.
	// A write that still reaches it afterwards fails with os.ErrClosed.
	shared.mu.Lock()
	defer shared.mu.Unlock()
	return shared.file.Close()
}

// sharedLogFile is one open audit log file shared by every handle on its path.
type sharedLogFile struct {
	path string
	// refs counts open handles; guarded by logFileRegistry.mu.
	refs int

	// mu is held for each Write and across a reopen, so a write lands whole
	// in either the old or the new file.
	mu   sync.Mutex
	file *os.File
}

func (s *sharedLogFile) write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.file.Write(p)
}

// reopen opens s.path again and swaps it in for the current file. If the open
// fails, the current file stays in place and the error is returned. Called
// with logFileRegistry.mu held.
func (s *sharedLogFile) reopen() error {
	file, err := openLogFile(s.path)
	if err != nil {
		return err
	}

	s.mu.Lock()
	old := s.file
	s.file = file
	s.mu.Unlock()

	// The new file is already in use; a close error on the old one can still
	// mean earlier writes did not reach the disk, so report it.
	if err := old.Close(); err != nil {
		return fmt.Errorf("audit log file %s reopened, but closing the previous file failed: %w", s.path, err)
	}
	return nil
}

// reopenIfMoved reopens s.path when the open file is no longer the file at
// s.path. Called with logFileRegistry.mu held, which also keeps s.file from
// changing.
func (s *sharedLogFile) reopenIfMoved() error {
	openInfo, err := s.file.Stat()
	if err != nil {
		return fmt.Errorf("failed to stat open audit log file %s: %w", s.path, err)
	}
	pathInfo, err := os.Stat(s.path)
	if err == nil && os.SameFile(openInfo, pathInfo) {
		return nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("failed to stat audit log file %s: %w", s.path, err)
	}
	return s.reopen()
}

// openLogFile opens path for appending audit events, creating it with mode
// 0600 if it does not exist.
func openLogFile(path string) (*os.File, error) {
	// Callers pass a cleaned path; cleaning again here is a no-op that keeps
	// the directory-traversal guard visible at the open.
	file, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, fmt.Errorf("failed to open audit log file %s: %w", path, err)
	}
	return file, nil
}
