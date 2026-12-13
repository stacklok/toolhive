// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"testing"

	"github.com/alicebob/miniredis/v2"
)

var WithClientClock = withClientClock

// RedisTestBackend builds a Redis-backed Storage over a fresh miniredis using
// RedisTestPrefix. redis_backend_test.go sets it, since this package cannot
// import the Redis implementation.
var RedisTestBackend func(t *testing.T) (Storage, *miniredis.Miniredis)

const RedisTestPrefix = "test:auth:"

func newTestRedisStorage(t *testing.T) (Storage, *miniredis.Miniredis) {
	t.Helper()
	return RedisTestBackend(t)
}

func withRedisStorage(t *testing.T, fn func(context.Context, Storage, *miniredis.Miniredis)) {
	t.Helper()
	t.Parallel()
	s, mr := newTestRedisStorage(t)
	t.Cleanup(func() {
		_ = s.Close()
		mr.Close()
	})
	fn(context.Background(), s, mr)
}

func redisTestKey(keyType, id string) string { return RedisTestPrefix + keyType + ":" + id }
