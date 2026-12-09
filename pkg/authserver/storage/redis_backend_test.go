// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package storage_test

import (
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"github.com/stacklok/toolhive/pkg/authserver/storage"
	storageredis "github.com/stacklok/toolhive/pkg/authserver/storage/redisstore"
)

func init() {
	storage.RedisTestBackend = func(t *testing.T) (storage.Storage, *miniredis.Miniredis) {
		t.Helper()
		mr := miniredis.RunT(t)
		client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
		return storageredis.NewRedisStorageWithClient(client, storage.RedisTestPrefix), mr
	}
}
