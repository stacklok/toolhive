// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package session_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/redisconn"
	"github.com/stacklok/toolhive/pkg/transport/session"
	sessionredis "github.com/stacklok/toolhive/pkg/transport/session/redisstore"
)

// ---------------------------------------------------------------------------
// RedisSessionDataStorage
// ---------------------------------------------------------------------------

// sid maps a readable test name to a canonical UUID, the only form of session
// ID the Redis store accepts.
func sid(name string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(name)).String()
}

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

		_, err := s.Create(ctx, sid("ttl-refresh"), map[string]string{})
		require.NoError(t, err)
		mr.FastForward(29 * time.Minute)

		_, err = s.Load(ctx, sid("ttl-refresh"))
		require.NoError(t, err, "load should succeed before expiry")

		// Advance past the original TTL; load should have reset the clock.
		mr.FastForward(2 * time.Minute)

		_, err = s.Load(ctx, sid("ttl-refresh"))
		assert.NoError(t, err, "session should still be alive after TTL reset by Load")
	})

	t.Run("Key expires after TTL when not refreshed", func(t *testing.T) {
		t.Parallel()
		s, mr := newTestRedisDataStorage(t)
		ctx := context.Background()

		_, err := s.Create(ctx, sid("expiring"), map[string]string{})
		require.NoError(t, err)
		mr.FastForward(31 * time.Minute)

		_, err = s.Load(ctx, sid("expiring"))
		assert.ErrorIs(t, err, session.ErrSessionNotFound)
	})

	t.Run("LoadMetadata does not refresh TTL", func(t *testing.T) {
		t.Parallel()
		s, mr := newTestRedisDataStorage(t)
		ctx := context.Background()

		_, err := s.Create(ctx, sid("peek"), map[string]string{})
		require.NoError(t, err)
		mr.FastForward(29 * time.Minute)
		_, err = s.LoadMetadata(ctx, sid("peek"))
		require.NoError(t, err, "LoadMetadata should succeed before expiry")

		mr.FastForward(2 * time.Minute)
		_, err = s.LoadMetadata(ctx, sid("peek"))
		assert.ErrorIs(t, err, session.ErrSessionNotFound, "LoadMetadata must not have extended the TTL")
	})

	t.Run("a key holding something else is undecodable, not missing", func(t *testing.T) {
		t.Parallel()
		s, mr := newTestRedisDataStorage(t)
		ctx := context.Background()

		id := sid("other-feature")
		require.NoError(t, mr.Set("test:data:"+id, "\x00\x01\x02\x03"))

		_, err := s.LoadMetadata(ctx, id)
		assert.ErrorIs(t, err, session.ErrUndecodableSessionData)
		_, err = s.Load(ctx, id)
		assert.ErrorIs(t, err, session.ErrUndecodableSessionData)
	})

	// vMCP checks ownership only after reading a record, so a client-supplied
	// ID that is not a canonical UUID must never name a key: with a base
	// prefix that another vMCP's scoped prefix starts with, "{...}:<uuid>"
	// would otherwise read the other vMCP's record.
	t.Run("Non-canonical IDs never reach a key", func(t *testing.T) {
		t.Parallel()
		s, mr := newTestRedisDataStorage(t)
		ctx := context.Background()

		id := sid("nested")
		nestedKey := "test:data:{virtualmcpserver:ns:other}:" + id
		require.NoError(t, mr.Set(nestedKey, `{"owner":"x"}`))

		for _, bad := range []string{
			"{virtualmcpserver:ns:other}:" + id,
			"{" + id + "}",
			"urn:uuid:" + id,
			strings.ToUpper(id),
			"not-a-uuid",
		} {
			_, err := s.Load(ctx, bad)
			assert.ErrorIs(t, err, session.ErrSessionNotFound, bad)
			_, err = s.LoadMetadata(ctx, bad)
			assert.ErrorIs(t, err, session.ErrSessionNotFound, bad)
			updated, err := s.Update(ctx, bad, map[string]string{"owner": "y"})
			assert.NoError(t, err, bad)
			assert.False(t, updated, bad)
			assert.NoError(t, s.Delete(ctx, bad), bad)
			stored, err := s.Create(ctx, bad, map[string]string{})
			assert.Error(t, err, bad)
			assert.False(t, stored, bad)
		}
		val, err := mr.Get(nestedKey)
		require.NoError(t, err)
		assert.JSONEq(t, `{"owner":"x"}`, val, "the nested record must be untouched")
		assert.Len(t, mr.Keys(), 1, "no key may be written for a non-canonical ID")
	})

	t.Run("Create uses SET NX — key format is {prefix}{id}", func(t *testing.T) {
		t.Parallel()
		s, mr := newTestRedisDataStorage(t)
		ctx := context.Background()

		stored, err := s.Create(ctx, sid("nx-test"), map[string]string{"a": "b"})
		require.NoError(t, err)
		require.True(t, stored)

		val, err := mr.Get("test:data:" + sid("nx-test"))
		require.NoError(t, err)
		assert.NotEmpty(t, val)
	})

	t.Run("Update refreshes TTL via SET XX", func(t *testing.T) {
		t.Parallel()
		s, mr := newTestRedisDataStorage(t)
		ctx := context.Background()

		_, err := s.Create(ctx, sid("ttl-update"), map[string]string{"v": "1"})
		require.NoError(t, err)
		mr.FastForward(29 * time.Minute)

		updated, err := s.Update(ctx, sid("ttl-update"), map[string]string{"v": "2"})
		require.NoError(t, err)
		assert.True(t, updated)

		// Advance past the original TTL; Update should have reset the clock.
		mr.FastForward(2 * time.Minute)

		loaded, err := s.Load(ctx, sid("ttl-update"))
		require.NoError(t, err, "session should still be alive after TTL reset by Update")
		assert.Equal(t, "2", loaded["v"])
	})
}
