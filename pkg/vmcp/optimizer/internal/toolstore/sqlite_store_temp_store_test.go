// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package toolstore

import (
	"database/sql"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestSQLiteToolStore_TempStoreInMemoryOnEveryConn is a regression test for
// #7181: with the root filesystem read-only, as the operator runs vMCP,
// find_tool failed with "FTS5 query failed: disk I/O error (6410)" because
// SQLite could not create a temporary file for sorts and FTS5 merges.
//
// The store sets temp_store=MEMORY in its DSN so the setting reaches every
// connection database/sql opens, not only the one a one-off PRAGMA would run
// on. The test holds several connections at once so the pool has to open new
// ones, and checks each of them. It runs on every platform and needs no
// special filesystem setup.
func TestSQLiteToolStore_TempStoreInMemoryOnEveryConn(t *testing.T) {
	t.Parallel()
	store, err := NewSQLiteToolStore(nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	s, ok := store.(sqliteToolStore)
	require.True(t, ok)

	ctx := t.Context()
	const held = 4
	conns := make([]*sql.Conn, 0, held)
	for range held {
		c, err := s.db.Conn(ctx)
		require.NoError(t, err)
		conns = append(conns, c)
	}
	for _, c := range conns {
		var mode int
		require.NoError(t, c.QueryRowContext(ctx, "PRAGMA temp_store").Scan(&mode))
		require.Equal(t, 2, mode, "temp_store should be MEMORY (2)")
	}
	for _, c := range conns {
		require.NoError(t, c.Close())
	}
}
