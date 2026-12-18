// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package toolstore

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/vmcp/optimizer/internal/types"
)

// readOnlyTempEnv marks the child process that runs inside the mount namespace
// where SQLite has no writable directory for temporary files.
const readOnlyTempEnv = "TOOLHIVE_TOOLSTORE_READONLY_TEMP_CHILD"

// readOnlyTempTools is large enough that an FTS5 query matching every tool
// spills its sorter to a temporary file. Measured on current main: 20,000
// matching tools still search without one, 50,000 fail with 6410.
const readOnlyTempTools = 30000

// TestSQLiteToolStore_SearchWithoutWritableTempDir is a regression test for
// #7181: with the root filesystem read-only, as the operator runs vMCP,
// find_tool failed with "FTS5 query failed: disk I/O error (6410)" because
// SQLite could not create a temporary file.
//
// SQLite falls back through SQLITE_TMPDIR, TMPDIR, /var/tmp, /usr/tmp, /tmp and
// the working directory, so pointing TMPDIR at an unwritable directory is not
// enough on its own. The test re-executes itself in a user and mount namespace
// where the whole filesystem is read-only, which is the situation in the
// container.
func TestSQLiteToolStore_SearchWithoutWritableTempDir(t *testing.T) {
	t.Parallel()
	if os.Getenv(readOnlyTempEnv) == "1" {
		searchWithoutWritableTempDir(t)
		return
	}
	runInReadOnlyFilesystem(t)
}

// searchWithoutWritableTempDir runs in the child process. It checks that the
// namespace really left no writable temporary directory, then searches.
func searchWithoutWritableTempDir(t *testing.T) {
	t.Helper()
	cwd, err := os.Getwd()
	require.NoError(t, err)
	for _, dir := range []string{"/tmp", "/var/tmp", cwd} {
		f, err := os.CreateTemp(dir, "probe")
		if err == nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
		require.Error(t, err, "%s is writable, the read-only setup did not take effect", dir)
	}

	store, err := NewSQLiteToolStore(nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	s, ok := store.(sqliteToolStore)
	require.True(t, ok)
	names := seedTools(t, s, readOnlyTempTools)

	t.Run("matching query succeeds", func(t *testing.T) {
		t.Parallel()
		results, err := store.Search(context.Background(),
			types.SearchQuery{Description: "github issue repository"}, names)
		require.NoError(t, err)
		require.NotEmpty(t, results)
		require.LessOrEqual(t, len(results), DefaultMaxToolsToReturn)
	})

	t.Run("query matching nothing returns no results", func(t *testing.T) {
		t.Parallel()
		results, err := store.Search(context.Background(),
			types.SearchQuery{Description: "zzqxnonexistent"}, names)
		require.NoError(t, err)
		require.Empty(t, results)
	})

	t.Run("no allowed tools returns no results", func(t *testing.T) {
		t.Parallel()
		results, err := store.Search(context.Background(),
			types.SearchQuery{Description: "github issue repository"}, nil)
		require.NoError(t, err)
		require.Empty(t, results)
	})

	t.Run("every pooled connection keeps temporaries in memory", func(t *testing.T) {
		t.Parallel()
		// Hold several connections at once so the pool has to open new ones,
		// and check the DSN setting reached each of them.
		const held = 4
		conns := make([]*sql.Conn, 0, held)
		for i := 0; i < held; i++ {
			c, err := s.db.Conn(context.Background())
			require.NoError(t, err)
			conns = append(conns, c)
		}
		for _, c := range conns {
			var mode int
			require.NoError(t, c.QueryRowContext(context.Background(), "PRAGMA temp_store").Scan(&mode))
			require.Equal(t, 2, mode, "temp_store should be MEMORY (2)")
		}
		for _, c := range conns {
			require.NoError(t, c.Close())
		}
	})
}

// seedTools inserts n tools with one statement instead of n UpsertTools rows,
// which keeps the test fast under the race detector. The FTS index is kept in
// sync by the table's own triggers, as it is for UpsertTools.
func seedTools(t *testing.T, s sqliteToolStore, n int) []string {
	t.Helper()
	_, err := s.db.ExecContext(context.Background(), `WITH RECURSIVE seq(i) AS (
		SELECT 0 UNION ALL SELECT i + 1 FROM seq WHERE i + 1 < ?)
		INSERT INTO llm_capabilities (name, description)
		SELECT printf('github_tool_%05d', i), 'Create a GitHub issue number ' || i || ' in a repository' FROM seq`, n)
	require.NoError(t, err)
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("github_tool_%05d", i)
	}
	return names
}
