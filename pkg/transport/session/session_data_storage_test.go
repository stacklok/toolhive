// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// testSessionID maps a readable test name to a canonical UUID, the only form
// of session ID the Redis store accepts.
func testSessionID(name string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(name)).String()
}

// runDataStorageTests runs the DataStorage contract tests against any
// DataStorage implementation. Both LocalSessionDataStorage and
// RedisSessionDataStorage must pass the same suite.
func runDataStorageTests(t *testing.T, newStorage func(t *testing.T) DataStorage) {
	t.Helper()

	t.Run("Create and Load round-trip", func(t *testing.T) {
		t.Parallel()
		s := newStorage(t)
		ctx := context.Background()

		meta := map[string]string{"key": "value", "env": "test"}
		stored, err := s.Create(ctx, testSessionID("sess-1"), meta)
		require.NoError(t, err)
		require.True(t, stored)

		loaded, err := s.Load(ctx, testSessionID("sess-1"))
		require.NoError(t, err)
		assert.Equal(t, "value", loaded["key"])
		assert.Equal(t, "test", loaded["env"])
	})

	t.Run("Create nil metadata is treated as empty map", func(t *testing.T) {
		t.Parallel()
		s := newStorage(t)
		ctx := context.Background()

		stored, err := s.Create(ctx, testSessionID("sess-nil-meta"), nil)
		require.NoError(t, err)
		require.True(t, stored)
		loaded, err := s.Load(ctx, testSessionID("sess-nil-meta"))
		require.NoError(t, err)
		assert.NotNil(t, loaded)
	})

	t.Run("LoadMetadata round-trip, miss and empty ID", func(t *testing.T) {
		t.Parallel()
		s := newStorage(t)
		ctx := context.Background()

		_, err := s.Create(ctx, testSessionID("sess-peek"), map[string]string{"key": "value"})
		require.NoError(t, err)
		loaded, err := s.LoadMetadata(ctx, testSessionID("sess-peek"))
		require.NoError(t, err)
		assert.Equal(t, "value", loaded["key"])

		_, err = s.LoadMetadata(ctx, testSessionID("absent"))
		assert.ErrorIs(t, err, ErrSessionNotFound)
		_, err = s.LoadMetadata(ctx, "")
		assert.Error(t, err)
	})

	t.Run("Load miss returns ErrSessionNotFound", func(t *testing.T) {
		t.Parallel()
		s := newStorage(t)
		ctx := context.Background()

		_, err := s.Load(ctx, testSessionID("does-not-exist"))
		assert.ErrorIs(t, err, ErrSessionNotFound)
	})

	t.Run("Load with empty ID returns error", func(t *testing.T) {
		t.Parallel()
		s := newStorage(t)
		ctx := context.Background()

		_, err := s.Load(ctx, "")
		assert.Error(t, err)
	})

	t.Run("Create creates entry when absent", func(t *testing.T) {
		t.Parallel()
		s := newStorage(t)
		ctx := context.Background()

		stored, err := s.Create(ctx, testSessionID("sess-new"), map[string]string{"x": "1"})
		require.NoError(t, err)
		assert.True(t, stored, "should return true when entry was created")

		loaded, err := s.Load(ctx, testSessionID("sess-new"))
		require.NoError(t, err)
		assert.Equal(t, "1", loaded["x"])
	})

	t.Run("Create does not overwrite existing entry", func(t *testing.T) {
		t.Parallel()
		s := newStorage(t)
		ctx := context.Background()

		_, err := s.Create(ctx, testSessionID("sess-existing"), map[string]string{"x": "original"})
		require.NoError(t, err)

		stored, err := s.Create(ctx, testSessionID("sess-existing"), map[string]string{"x": "overwrite"})
		require.NoError(t, err)
		assert.False(t, stored, "should return false when entry already existed")

		loaded, err := s.Load(ctx, testSessionID("sess-existing"))
		require.NoError(t, err)
		assert.Equal(t, "original", loaded["x"], "original value must be preserved")
	})

	t.Run("Create is atomic under concurrent callers", func(t *testing.T) {
		t.Parallel()
		s := newStorage(t)
		ctx := context.Background()

		type result struct {
			stored bool
			err    error
		}
		const goroutines = 20
		results := make(chan result, goroutines)
		for i := range goroutines {
			go func(val string) {
				stored, err := s.Create(ctx, testSessionID("concurrent-key"), map[string]string{"winner": val})
				results <- result{stored: stored, err: err}
			}(fmt.Sprintf("contender-%d", i))
		}

		var winCount int
		for range goroutines {
			r := <-results
			require.NoError(t, r.err)
			if r.stored {
				winCount++
			}
		}
		assert.Equal(t, 1, winCount, "exactly one goroutine should have stored the entry")

		loaded, err := s.Load(ctx, testSessionID("concurrent-key"))
		require.NoError(t, err)
		assert.NotEmpty(t, loaded["winner"], "stored value must be one of the contenders")
	})

	t.Run("Create with empty ID returns error", func(t *testing.T) {
		t.Parallel()
		s := newStorage(t)
		ctx := context.Background()

		_, err := s.Create(ctx, "", map[string]string{})
		assert.Error(t, err)
	})

	t.Run("Delete removes entry; subsequent Load returns ErrSessionNotFound", func(t *testing.T) {
		t.Parallel()
		s := newStorage(t)
		ctx := context.Background()

		_, err := s.Create(ctx, testSessionID("sess-del"), map[string]string{})
		require.NoError(t, err)
		require.NoError(t, s.Delete(ctx, testSessionID("sess-del")))

		_, err = s.Load(ctx, testSessionID("sess-del"))
		assert.ErrorIs(t, err, ErrSessionNotFound)
	})

	t.Run("Delete is idempotent for absent key", func(t *testing.T) {
		t.Parallel()
		s := newStorage(t)
		ctx := context.Background()

		err := s.Delete(ctx, testSessionID("sess-never-stored"))
		assert.NoError(t, err)
	})

	t.Run("Delete with empty ID returns error", func(t *testing.T) {
		t.Parallel()
		s := newStorage(t)
		ctx := context.Background()

		err := s.Delete(ctx, "")
		assert.Error(t, err)
	})

	t.Run("Update overwrites existing entry and returns true", func(t *testing.T) {
		t.Parallel()
		s := newStorage(t)
		ctx := context.Background()

		_, err := s.Create(ctx, testSessionID("sess-update"), map[string]string{"v": "original"})
		require.NoError(t, err)

		updated, err := s.Update(ctx, testSessionID("sess-update"), map[string]string{"v": "updated"})
		require.NoError(t, err)
		assert.True(t, updated, "should return true when key exists")

		loaded, err := s.Load(ctx, testSessionID("sess-update"))
		require.NoError(t, err)
		assert.Equal(t, "updated", loaded["v"])
	})

	t.Run("Update on missing key returns (false, nil) without creating it", func(t *testing.T) {
		t.Parallel()
		s := newStorage(t)
		ctx := context.Background()

		updated, err := s.Update(ctx, testSessionID("sess-absent"), map[string]string{"v": "new"})
		require.NoError(t, err)
		assert.False(t, updated, "should return false when key does not exist")

		// The key must not have been created.
		_, err = s.Load(ctx, testSessionID("sess-absent"))
		assert.ErrorIs(t, err, ErrSessionNotFound, "Update must not create a missing key")
	})

	t.Run("Update after Delete returns (false, nil)", func(t *testing.T) {
		t.Parallel()
		s := newStorage(t)
		ctx := context.Background()

		_, err := s.Create(ctx, testSessionID("sess-deleted"), map[string]string{"v": "1"})
		require.NoError(t, err)
		require.NoError(t, s.Delete(ctx, testSessionID("sess-deleted")))

		updated, err := s.Update(ctx, testSessionID("sess-deleted"), map[string]string{"v": "2"})
		require.NoError(t, err)
		assert.False(t, updated, "should return false after key was deleted")
	})

	t.Run("Update with empty ID returns error", func(t *testing.T) {
		t.Parallel()
		s := newStorage(t)
		ctx := context.Background()

		_, err := s.Update(ctx, "", map[string]string{})
		assert.Error(t, err)
	})

	t.Run("Update nil metadata is treated as empty map", func(t *testing.T) {
		t.Parallel()
		s := newStorage(t)
		ctx := context.Background()

		_, err := s.Create(ctx, testSessionID("sess-update-nil"), map[string]string{"v": "original"})
		require.NoError(t, err)

		updated, err := s.Update(ctx, testSessionID("sess-update-nil"), nil)
		require.NoError(t, err)
		assert.True(t, updated)

		loaded, err := s.Load(ctx, testSessionID("sess-update-nil"))
		require.NoError(t, err)
		assert.NotNil(t, loaded)
	})
}

// ---------------------------------------------------------------------------
// LocalSessionDataStorage
// ---------------------------------------------------------------------------

func TestLocalSessionDataStorage(t *testing.T) {
	t.Parallel()

	newLocal := func(t *testing.T) DataStorage {
		t.Helper()
		s, err := NewLocalSessionDataStorage(time.Hour)
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Close() })
		return s
	}

	runDataStorageTests(t, newLocal)

	t.Run("TTL eviction removes idle entries", func(t *testing.T) {
		t.Parallel()
		const ttl = time.Hour
		s, err := NewLocalSessionDataStorage(ttl)
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Close() })
		ctx := context.Background()

		_, err = s.Create(ctx, "ttl-sess", map[string]string{"k": "v"})
		require.NoError(t, err)
		backdateLocalEntry(t, s, "ttl-sess", ttl+time.Millisecond)
		s.deleteExpired()

		_, err = s.Load(ctx, "ttl-sess")
		assert.ErrorIs(t, err, ErrSessionNotFound, "idle session should be evicted after TTL")
	})

	t.Run("Load refreshes TTL so active entries survive eviction", func(t *testing.T) {
		t.Parallel()
		const ttl = time.Hour
		s, err := NewLocalSessionDataStorage(ttl)
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Close() })
		ctx := context.Background()

		_, err = s.Create(ctx, "active-sess", map[string]string{})
		require.NoError(t, err)
		backdateLocalEntry(t, s, "active-sess", ttl+time.Millisecond)

		// Load should refresh the entry's timestamp.
		_, err = s.Load(ctx, "active-sess")
		require.NoError(t, err)

		// Eviction run should not remove the entry because Load just refreshed it.
		s.deleteExpired()

		_, err = s.Load(ctx, "active-sess")
		assert.NoError(t, err, "actively loaded session should not be evicted")
	})

	t.Run("LoadMetadata does not refresh TTL", func(t *testing.T) {
		t.Parallel()
		const ttl = time.Hour
		s, err := NewLocalSessionDataStorage(ttl)
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Close() })
		ctx := context.Background()

		_, err = s.Create(ctx, "peek-sess", map[string]string{"k": "v"})
		require.NoError(t, err)
		backdateLocalEntry(t, s, "peek-sess", ttl+time.Millisecond)

		loaded, err := s.LoadMetadata(ctx, "peek-sess")
		require.NoError(t, err)
		assert.Equal(t, "v", loaded["k"])

		s.deleteExpired()
		_, err = s.LoadMetadata(ctx, "peek-sess")
		assert.ErrorIs(t, err, ErrSessionNotFound, "LoadMetadata must not have refreshed the entry")
	})

}

// backdateLocalEntry moves the last-access timestamp of id back by age,
// simulating an entry that has been idle for that duration.
func backdateLocalEntry(t *testing.T, s *LocalSessionDataStorage, id string, age time.Duration) {
	t.Helper()
	s.mu.Lock()
	entry, ok := s.sessions[id]
	s.mu.Unlock()
	require.True(t, ok, "entry %q not found for backdating", id)
	entry.lastAccessNano.Store(time.Now().Add(-age).UnixNano())
}
