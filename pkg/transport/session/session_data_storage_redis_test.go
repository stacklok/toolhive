// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package session_test

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/redisconn"
	"github.com/stacklok/toolhive/pkg/transport/session"
	sessionredis "github.com/stacklok/toolhive/pkg/transport/session/redisstore"
)

// ---------------------------------------------------------------------------
// RedisSessionDataStorage
// ---------------------------------------------------------------------------

func newTestRedisDataStorage(t *testing.T) (*sessionredis.RedisSessionDataStorage, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	s, err := sessionredis.NewRedisSessionDataStorage(
		context.Background(), redisconn.Config{Addr: mr.Addr()}, "test:data:", 30*time.Minute)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s, mr
}

func TestRedisSessionDataStorage(t *testing.T) {
	t.Parallel()

	newRedis := func(t *testing.T) session.DataStorage {
		t.Helper()
		s, _ := newTestRedisDataStorage(t)
		return s
	}

	session.RunDataStorageTests(t, newRedis)

	t.Run("Load refreshes TTL via GETEX", func(t *testing.T) {
		t.Parallel()
		s, mr := newTestRedisDataStorage(t)
		ctx := context.Background()

		_, err := s.Create(ctx, "ttl-refresh", map[string]string{})
		require.NoError(t, err)
		mr.FastForward(29 * time.Minute)

		_, err = s.Load(ctx, "ttl-refresh")
		require.NoError(t, err, "load should succeed before expiry")

		// Advance past the original TTL; load should have reset the clock.
		mr.FastForward(2 * time.Minute)

		_, err = s.Load(ctx, "ttl-refresh")
		assert.NoError(t, err, "session should still be alive after TTL reset by Load")
	})

	t.Run("Key expires after TTL when not refreshed", func(t *testing.T) {
		t.Parallel()
		s, mr := newTestRedisDataStorage(t)
		ctx := context.Background()

		_, err := s.Create(ctx, "expiring", map[string]string{})
		require.NoError(t, err)
		mr.FastForward(31 * time.Minute)

		_, err = s.Load(ctx, "expiring")
		assert.ErrorIs(t, err, session.ErrSessionNotFound)
	})

	t.Run("LoadMetadata does not refresh TTL", func(t *testing.T) {
		t.Parallel()
		s, mr := newTestRedisDataStorage(t)
		ctx := context.Background()

		_, err := s.Create(ctx, "peek", map[string]string{})
		require.NoError(t, err)
		mr.FastForward(29 * time.Minute)
		_, err = s.LoadMetadata(ctx, "peek")
		require.NoError(t, err, "LoadMetadata should succeed before expiry")

		mr.FastForward(2 * time.Minute)
		_, err = s.LoadMetadata(ctx, "peek")
		assert.ErrorIs(t, err, session.ErrSessionNotFound, "LoadMetadata must not have extended the TTL")
	})

	t.Run("a key holding something else is undecodable, not missing", func(t *testing.T) {
		t.Parallel()
		s, mr := newTestRedisDataStorage(t)
		ctx := context.Background()

		require.NoError(t, mr.Set("test:data:other:feature", "\x00\x01\x02\x03"))

		_, err := s.LoadMetadata(ctx, "other:feature")
		assert.ErrorIs(t, err, session.ErrUndecodableSessionData)
		_, err = s.Load(ctx, "other:feature")
		assert.ErrorIs(t, err, session.ErrUndecodableSessionData)
	})

	t.Run("Create uses SET NX — key format is {prefix}{id}", func(t *testing.T) {
		t.Parallel()
		s, mr := newTestRedisDataStorage(t)
		ctx := context.Background()

		stored, err := s.Create(ctx, "nx-test", map[string]string{"a": "b"})
		require.NoError(t, err)
		require.True(t, stored)

		val, err := mr.Get("test:data:nx-test")
		require.NoError(t, err)
		assert.NotEmpty(t, val)
	})

	t.Run("Update refreshes TTL via SET XX", func(t *testing.T) {
		t.Parallel()
		s, mr := newTestRedisDataStorage(t)
		ctx := context.Background()

		_, err := s.Create(ctx, "ttl-update", map[string]string{"v": "1"})
		require.NoError(t, err)
		mr.FastForward(29 * time.Minute)

		updated, err := s.Update(ctx, "ttl-update", map[string]string{"v": "2"})
		require.NoError(t, err)
		assert.True(t, updated)

		// Advance past the original TTL; Update should have reset the clock.
		mr.FastForward(2 * time.Minute)

		loaded, err := s.Load(ctx, "ttl-update")
		require.NoError(t, err, "session should still be alive after TTL reset by Update")
		assert.Equal(t, "2", loaded["v"])
	})
}
