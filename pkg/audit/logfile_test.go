// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every test here uses its own t.TempDir path, so tests running in parallel
// never share an entry in the package-level registry.

func openTestLogWriter(t *testing.T, path string) io.WriteCloser {
	t.Helper()
	w, err := (&Config{LogFile: path}).GetLogWriter()
	require.NoError(t, err)
	wc, ok := w.(io.WriteCloser)
	require.True(t, ok, "a log file writer must implement io.Closer")
	// A test may also close the writer itself; a second Close then returns
	// os.ErrClosed.
	t.Cleanup(func() {
		if err := wc.Close(); err != nil {
			assert.ErrorIs(t, err, os.ErrClosed)
		}
	})
	return wc
}

func writeLine(t *testing.T, w io.Writer, line string) {
	t.Helper()
	_, err := w.Write([]byte(line + "\n"))
	require.NoError(t, err)
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	if len(content) == 0 {
		return nil
	}
	require.True(t, strings.HasSuffix(string(content), "\n"), "file %s must end on a whole line", path)
	return strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
}

func TestReopenLogFile_RenameThenReopen(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	rotated := filepath.Join(dir, "audit.log.1")

	w := openTestLogWriter(t, path)

	writeLine(t, w, "before-1")
	writeLine(t, w, "before-2")

	require.NoError(t, os.Rename(path, rotated))
	// Until the reopen, events keep going to the renamed file.
	writeLine(t, w, "before-3")

	require.NoError(t, ReopenLogFile(path))
	writeLine(t, w, "after-1")

	assert.Equal(t, []string{"before-1", "before-2", "before-3"}, readLines(t, rotated))
	assert.Equal(t, []string{"after-1"}, readLines(t, path))

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

func TestReopenLogFile_TwoAuditorsFollowReopen(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	rotated := filepath.Join(dir, "audit.log.1")
	config := &Config{LogFile: path}

	// The vMCP builds these two from the same Config in different packages.
	auditor, err := NewAuditorWithTransport(config, "streamable-http")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditor.Close() })
	workflowAuditor, err := NewWorkflowAuditor(config)
	require.NoError(t, err)
	t.Cleanup(func() { _ = workflowAuditor.Close() })

	httpEvent := func() {
		handler := auditor.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/test", nil))
	}
	workflowEvent := func(id string) {
		workflowAuditor.LogWorkflowStarted(context.Background(), id, "wf", nil, time.Second)
	}

	httpEvent()
	workflowEvent("wf-before")

	require.NoError(t, os.Rename(path, rotated))
	require.NoError(t, ReopenLogFile(path))

	httpEvent()
	workflowEvent("wf-after")

	eventTypes := func(file string) []string {
		var types []string
		for _, line := range readLines(t, file) {
			var event map[string]any
			require.NoError(t, json.Unmarshal([]byte(line), &event), "line must be one whole JSON event: %q", line)
			types = append(types, fmt.Sprint(event["type"]))
		}
		return types
	}

	assert.Equal(t, []string{EventTypeHTTPRequest, EventTypeWorkflowStarted}, eventTypes(rotated))
	assert.Equal(t, []string{EventTypeHTTPRequest, EventTypeWorkflowStarted}, eventTypes(path))

	// Closing one auditor must not close the file under the other.
	require.NoError(t, auditor.Close())
	workflowEvent("wf-last")
	assert.Equal(t, []string{EventTypeHTTPRequest, EventTypeWorkflowStarted, EventTypeWorkflowStarted}, eventTypes(path))
}

func TestReopenLogFile_ConcurrentWritesDuringReopen(t *testing.T) {
	t.Parallel()

	const (
		writers         = 8
		rotations       = 20
		linePaddingSize = 200
	)

	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")

	// Two handles, as two auditors on one path would hold.
	handles := []io.WriteCloser{openTestLogWriter(t, path), openTestLogWriter(t, path)}

	waitOrFail := func(wg *sync.WaitGroup, what string) {
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Fatalf("timeout waiting for %s", what)
		}
	}

	// Writers run until every rotation is done, so each reopen happens while
	// all of them are writing.
	padding := strings.Repeat("x", linePaddingSize)
	stop := make(chan struct{})
	written := make([]int, writers)
	var started, finished sync.WaitGroup
	for i := range writers {
		started.Add(1)
		finished.Add(1)
		go func() {
			defer finished.Done()
			h := handles[i%len(handles)]
			for j := 0; ; j++ {
				select {
				case <-stop:
					written[i] = j
					return
				default:
				}
				_, err := fmt.Fprintf(h, "w%d-%d-%s\n", i, j, padding)
				assert.NoError(t, err)
				if j == 0 {
					started.Done()
				}
			}
		}()
	}
	// Stopping the writers is also a cleanup, so a failed require below does
	// not leave them writing after the test has finished.
	stopWriters := sync.OnceFunc(func() {
		close(stop)
		waitOrFail(&finished, "writers to finish")
	})
	t.Cleanup(stopWriters)
	waitOrFail(&started, "writers to start")

	rotatedFiles := make([]string, 0, rotations)
	for r := range rotations {
		rotated := filepath.Join(dir, fmt.Sprintf("audit.log.%d", r))
		require.NoError(t, os.Rename(path, rotated))
		require.NoError(t, ReopenLogFile(path))
		rotatedFiles = append(rotatedFiles, rotated)
	}
	stopWriters()

	seen := make(map[string]bool)
	for _, file := range append(rotatedFiles, path) {
		f, err := os.Open(file)
		require.NoError(t, err)
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := scanner.Text()
			var w, n int
			var pad string
			_, err := fmt.Sscanf(line, "w%d-%d-%s", &w, &n, &pad)
			require.NoError(t, err, "line in %s is not whole: %q", file, line)
			require.Equal(t, padding, pad, "line in %s is not whole: %q", file, line)
			key := fmt.Sprintf("%d-%d", w, n)
			require.False(t, seen[key], "line %s written twice", key)
			seen[key] = true
		}
		require.NoError(t, scanner.Err())
		require.NoError(t, f.Close())
	}
	for i, n := range written {
		for j := range n {
			require.True(t, seen[fmt.Sprintf("%d-%d", i, j)], "line %d of writer %d is missing", j, i)
		}
	}
}

func TestReopenLogFile_FailedReopenKeepsOldFile(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dir := filepath.Join(root, "logs")
	movedDir := filepath.Join(root, "logs-moved")
	require.NoError(t, os.Mkdir(dir, 0o700))
	path := filepath.Join(dir, "audit.log")

	w := openTestLogWriter(t, path)
	writeLine(t, w, "before")

	// With the directory gone, the path cannot be opened again.
	require.NoError(t, os.Rename(dir, movedDir))
	err := ReopenLogFile(path)
	require.Error(t, err)
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.NotErrorIs(t, err, ErrLogFileNotOpen)

	// Events still go to the file that was open, not nowhere.
	writeLine(t, w, "after-failed-reopen")
	assert.Equal(t, []string{"before", "after-failed-reopen"}, readLines(t, filepath.Join(movedDir, "audit.log")))

	// Once the path can be opened, a retry succeeds.
	require.NoError(t, os.Mkdir(dir, 0o700))
	require.NoError(t, ReopenLogFile(path))
	writeLine(t, w, "after-retry")
	assert.Equal(t, []string{"after-retry"}, readLines(t, path))
}

func TestGetLogWriter_JoinsMovedFileAtPath(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	rotated := filepath.Join(dir, "audit.log.1")

	first := openTestLogWriter(t, path)
	writeLine(t, first, "before")

	// Renamed without a reopen: a new auditor on the path still writes to
	// the file at the path, as it did when each auditor opened its own file,
	// and the existing one follows it.
	require.NoError(t, os.Rename(path, rotated))
	second := openTestLogWriter(t, path)
	writeLine(t, second, "second")
	writeLine(t, first, "first")

	assert.Equal(t, []string{"before"}, readLines(t, rotated))
	assert.Equal(t, []string{"second", "first"}, readLines(t, path))
}

func TestGetLogWriter_SharedPathErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// breakPath leaves dir/audit.log unusable for a new auditor while
		// first is open, and returns where first's file now is.
		breakPath func(t *testing.T, dir string) string
		wantErr   error
	}{
		{
			name: "renamed and parent directory gone",
			breakPath: func(t *testing.T, dir string) string {
				t.Helper()
				moved := dir + "-moved"
				require.NoError(t, os.Rename(dir, moved))
				return filepath.Join(moved, "audit.log")
			},
			wantErr: os.ErrNotExist,
		},
		{
			name: "parent directory replaced by a file",
			breakPath: func(t *testing.T, dir string) string {
				t.Helper()
				moved := dir + "-moved"
				require.NoError(t, os.Rename(dir, moved))
				require.NoError(t, os.WriteFile(dir, nil, 0o600))
				return filepath.Join(moved, "audit.log")
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := filepath.Join(t.TempDir(), "logs")
			require.NoError(t, os.Mkdir(dir, 0o700))
			path := filepath.Join(dir, "audit.log")

			first := openTestLogWriter(t, path)
			writeLine(t, first, "before")
			openFile := tc.breakPath(t, dir)

			w, err := (&Config{LogFile: path}).GetLogWriter()
			require.Error(t, err)
			assert.Nil(t, w)
			if tc.wantErr != nil {
				assert.ErrorIs(t, err, tc.wantErr)
			}

			// The auditor already writing keeps its file.
			writeLine(t, first, "after")
			assert.Equal(t, []string{"before", "after"}, readLines(t, openFile))
		})
	}
}

func TestGetLogWriter_ReplacesUnusableOpenFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "audit.log")

	first := openTestLogWriter(t, path)
	writeLine(t, first, "before")
	// The open file can neither be stat'ed nor closed again, so the new
	// auditor reopens the path and the failed close is only logged.
	require.NoError(t, first.(*logFileHandle).shared.file.Close())

	second := openTestLogWriter(t, path)
	writeLine(t, second, "second")
	writeLine(t, first, "first")

	assert.Equal(t, []string{"before", "second", "first"}, readLines(t, path))
}

func TestReopenLogFile_ReportsPreviousFileCloseError(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	rotated := filepath.Join(dir, "audit.log.1")

	w := openTestLogWriter(t, path)
	require.NoError(t, os.Rename(path, rotated))
	// Closing the previous file will fail because it is already closed.
	require.NoError(t, w.(*logFileHandle).shared.file.Close())

	err := ReopenLogFile(path)
	require.ErrorIs(t, err, os.ErrClosed)
	assert.Contains(t, err.Error(), "reopened")

	// The swap stands: events go to the new file at path.
	writeLine(t, w, "after")
	assert.Equal(t, []string{"after"}, readLines(t, path))
}

func TestReopenLogFile_NotOpen(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "audit.log")

	err := ReopenLogFile(path)
	require.ErrorIs(t, err, ErrLogFileNotOpen)
	_, statErr := os.Stat(path)
	assert.ErrorIs(t, statErr, os.ErrNotExist, "a reopen of a path nobody has open must not create it")
}

func TestReopenLogFile_EquivalentPaths(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	rotated := filepath.Join(dir, "audit.log.1")

	// Uncleaned spellings of the same path share one file and one reopen.
	first := openTestLogWriter(t, dir+"/./audit.log")
	second := openTestLogWriter(t, dir+"//sub/../audit.log")

	assert.Same(t, first.(*logFileHandle).shared, second.(*logFileHandle).shared)

	writeLine(t, first, "before")
	require.NoError(t, os.Rename(path, rotated))
	require.NoError(t, ReopenLogFile(dir+"/./sub/../audit.log"))
	writeLine(t, second, "after")

	assert.Equal(t, []string{"before"}, readLines(t, rotated))
	assert.Equal(t, []string{"after"}, readLines(t, path))
}

//nolint:paralleltest // t.Chdir changes the working directory of the whole process.
func TestGetLogWriter_RelativePath(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	firstPath := filepath.Join(first, "audit.log")

	t.Chdir(first)
	relative := openTestLogWriter(t, "audit.log")
	absolute := openTestLogWriter(t, firstPath)
	assert.Same(t, relative.(*logFileHandle).shared, absolute.(*logFileHandle).shared,
		"a relative and an absolute spelling of one file share it")

	// After a chdir the same relative LogFile names another file, and the
	// auditor already open keeps writing where it started.
	t.Chdir(second)
	other := openTestLogWriter(t, "audit.log")
	assert.NotSame(t, relative.(*logFileHandle).shared, other.(*logFileHandle).shared)
	writeLine(t, relative, "first")
	writeLine(t, other, "second")

	// A reopen by the absolute path reaches the auditor that opened the file
	// by a relative one.
	rotated := firstPath + ".1"
	require.NoError(t, os.Rename(firstPath, rotated))
	require.NoError(t, ReopenLogFile(firstPath))
	writeLine(t, relative, "after")

	assert.Equal(t, []string{"first"}, readLines(t, rotated))
	assert.Equal(t, []string{"after"}, readLines(t, firstPath))
	assert.Equal(t, []string{"second"}, readLines(t, filepath.Join(second, "audit.log")))
}

func TestLogFileHandle_Close(t *testing.T) {
	t.Parallel()

	t.Run("closing one handle leaves the other writing", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "audit.log")

		first := openTestLogWriter(t, path)
		second := openTestLogWriter(t, path)

		require.NoError(t, first.Close())
		require.ErrorIs(t, first.Close(), os.ErrClosed, "a second Close reports the handle is closed")
		_, err := first.Write([]byte("x\n"))
		require.ErrorIs(t, err, os.ErrClosed)

		writeLine(t, second, "still-open")
		assert.Equal(t, []string{"still-open"}, readLines(t, path))
	})

	t.Run("last close removes the path so the next open is fresh", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.log")
		rotated := filepath.Join(dir, "audit.log.1")

		first := openTestLogWriter(t, path)
		writeLine(t, first, "first")
		require.NoError(t, first.Close())

		require.ErrorIs(t, ReopenLogFile(path), ErrLogFileNotOpen)

		// If the registry still held the old handle, this would append to
		// the renamed file.
		require.NoError(t, os.Rename(path, rotated))
		second := openTestLogWriter(t, path)
		writeLine(t, second, "second")

		assert.Equal(t, []string{"first"}, readLines(t, rotated))
		assert.Equal(t, []string{"second"}, readLines(t, path))
	})
}
