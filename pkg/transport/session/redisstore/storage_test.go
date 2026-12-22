// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Tests use the withRedisStorage helper which calls t.Parallel() internally,
// making all subtests parallel despite not having explicit t.Parallel() calls.
//
//nolint:paralleltest // parallel execution handled by withRedisStorage helper
package redisstore

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/redisconn"
	transportsession "github.com/stacklok/toolhive/pkg/transport/session"
)

// --- Test Helpers ---

func newTestRedisStorage(t *testing.T) (*RedisStorage, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})

	storage := newRedisStorageWithClient(client, "test:session:", 30*time.Minute)
	return storage, mr
}

func withRedisStorage(t *testing.T, fn func(context.Context, *RedisStorage, *miniredis.Miniredis)) {
	t.Helper()
	t.Parallel()
	storage, mr := newTestRedisStorage(t)
	defer func() {
		_ = storage.Close()
		mr.Close()
	}()
	fn(context.Background(), storage, mr)
}

// --- Config Validation Tests ---
//
// Connection-mode topology, TLS plumbing, and timeout defaults are validated by
// the shared toolhive-core redis package and are exercised in its own test
// suite. The cases below cover only the session-specific invariants enforced
// by NewRedisStorage (key prefix conventions, TTL bounds, ACL pass-through).

func TestNewRedisStorageInvariants(t *testing.T) {
	t.Parallel()

	// These cases fail in validateSessionInvariants before any Redis call, so
	// the Addr below is never dialed.
	tests := []struct {
		name      string
		keyPrefix string
		ttl       time.Duration
		wantErr   string
	}{
		{
			name:      "empty key prefix",
			keyPrefix: "",
			ttl:       time.Minute,
			wantErr:   "key prefix is required",
		},
		{
			name:      "key prefix without trailing colon",
			keyPrefix: "thvsession",
			ttl:       time.Minute,
			wantErr:   "must end with ':'",
		},
		{
			name:      "zero ttl",
			keyPrefix: "test:",
			ttl:       0,
			wantErr:   "ttl",
		},
		{
			name:      "negative ttl",
			keyPrefix: "test:",
			ttl:       -1 * time.Second,
			wantErr:   "ttl",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewRedisStorage(
				context.Background(),
				redisconn.Config{Addr: "localhost:0"},
				tc.keyPrefix,
				tc.ttl,
			)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestNewRedisStorageACLAuth(t *testing.T) {
	t.Parallel()

	t.Run("connects with valid ACL username and password", func(t *testing.T) {
		t.Parallel()
		mr := miniredis.RunT(t)
		defer mr.Close()
		mr.RequireUserAuth("alice", "secret")

		storage, err := NewRedisStorage(context.Background(), redisconn.Config{
			Addr:     mr.Addr(),
			Username: "alice",
			Password: "secret",
		}, "test:acl:", time.Minute)
		require.NoError(t, err)
		defer storage.Close()

		// Verify a round-trip works under ACL auth.
		sess := transportsession.NewProxySession("cccccccc-0001-0001-0001-000000000001")
		require.NoError(t, storage.Store(context.Background(), sess))
		loaded, err := storage.Load(context.Background(), sess.ID())
		require.NoError(t, err)
		assert.Equal(t, sess.ID(), loaded.ID())
	})

	t.Run("fails to connect with wrong password", func(t *testing.T) {
		t.Parallel()
		mr := miniredis.RunT(t)
		defer mr.Close()
		mr.RequireUserAuth("alice", "secret")

		_, err := NewRedisStorage(context.Background(), redisconn.Config{
			Addr:     mr.Addr(),
			Username: "alice",
			Password: "wrong",
		}, "test:acl:", time.Minute)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to connect")
	})
}

// redisTestIDs holds fixed UUIDs for use across Redis storage tests.
// Each test uses a distinct UUID to prevent cross-test key collisions.
const (
	rtID           = "aaaaaaaa-0001-0001-0001-000000000001"
	deleteID       = "aaaaaaaa-0002-0001-0001-000000000002"
	notFoundID     = "aaaaaaaa-0003-0001-0001-000000000003"
	noOpID         = "aaaaaaaa-0004-0001-0001-000000000004"
	ttlID          = "aaaaaaaa-0005-0001-0001-000000000005"
	loadRefreshID  = "aaaaaaaa-0006-0001-0001-000000000006"
	expiringID     = "aaaaaaaa-0007-0001-0001-000000000007"
	upsertID       = "aaaaaaaa-0008-0001-0001-000000000008"
	keyFormatID    = "aaaaaaaa-0009-0001-0001-000000000009"
	beforeCloseID  = "aaaaaaaa-000a-0001-0001-00000000000a"
	sseRtID        = "aaaaaaaa-000b-0001-0001-00000000000b"
	streamRtID     = "aaaaaaaa-000c-0001-0001-00000000000c"
	mcpRtID        = "aaaaaaaa-000d-0001-0001-00000000000d"
	deleteNonExist = "aaaaaaaa-000e-0001-0001-00000000000e"
)

// --- Unit Tests ---

func TestRedisStorage(t *testing.T) {
	t.Parallel()

	t.Run("Store and Load round-trip", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			session := transportsession.NewProxySession(rtID)
			session.SetMetadata("key1", "value1")

			require.NoError(t, s.Store(ctx, session))

			loaded, err := s.Load(ctx, rtID)
			require.NoError(t, err)
			assert.Equal(t, session.ID(), loaded.ID())
			assert.Equal(t, session.Type(), loaded.Type())
			assert.Equal(t, "value1", loaded.GetMetadata()["key1"])
		})
	})

	t.Run("Store with nil session returns error", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			err := s.Store(ctx, nil)
			assert.Error(t, err)
			assert.Contains(t, err.Error(), "nil session")
		})
	})

	t.Run("Store with empty session ID returns error", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			session := &transportsession.ProxySession{} // empty ID
			err := s.Store(ctx, session)
			assert.Error(t, err)
			assert.Contains(t, err.Error(), "empty ID")
		})
	})

	t.Run("Load non-existent key returns ErrSessionNotFound", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			loaded, err := s.Load(ctx, notFoundID)
			assert.Equal(t, transportsession.ErrSessionNotFound, err)
			assert.Nil(t, loaded)
		})
	})

	t.Run("Load with empty ID returns error", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			loaded, err := s.Load(ctx, "")
			assert.Error(t, err)
			assert.Contains(t, err.Error(), "empty ID")
			assert.Nil(t, loaded)
		})
	})

	t.Run("Delete removes key; subsequent Load returns ErrSessionNotFound", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			session := transportsession.NewProxySession(deleteID)
			require.NoError(t, s.Store(ctx, session))

			require.NoError(t, s.Delete(ctx, deleteID))

			_, err := s.Load(ctx, deleteID)
			assert.Equal(t, transportsession.ErrSessionNotFound, err)
		})
	})

	t.Run("Delete non-existent key returns nil", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			err := s.Delete(ctx, deleteNonExist)
			assert.NoError(t, err)
		})
	})

	t.Run("Delete with empty ID returns error", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			err := s.Delete(ctx, "")
			assert.Error(t, err)
			assert.Contains(t, err.Error(), "empty ID")
		})
	})

	t.Run("DeleteExpired is a no-op", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			session := transportsession.NewProxySession(noOpID)
			require.NoError(t, s.Store(ctx, session))

			err := s.DeleteExpired(ctx, time.Now().Add(1*time.Hour))
			assert.NoError(t, err)

			// Key should still exist — DeleteExpired is a no-op
			_, err = s.Load(ctx, noOpID)
			assert.NoError(t, err)
		})
	})

	t.Run("TTL is refreshed on Store", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			session := transportsession.NewProxySession(ttlID)
			require.NoError(t, s.Store(ctx, session))

			// Advance time by almost the full TTL
			mr.FastForward(29 * time.Minute)

			// Store again to refresh the TTL
			require.NoError(t, s.Store(ctx, session))

			// Advance past the original expiry
			mr.FastForward(2 * time.Minute)

			// Key should still be alive because TTL was refreshed
			_, err := s.Load(ctx, ttlID)
			assert.NoError(t, err)
		})
	})

	t.Run("Load refreshes TTL via GETEX", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			session := transportsession.NewProxySession(loadRefreshID)
			require.NoError(t, s.Store(ctx, session))

			// Advance time by almost the full TTL
			mr.FastForward(29 * time.Minute)

			// Load refreshes the TTL (GETEX)
			_, err := s.Load(ctx, loadRefreshID)
			require.NoError(t, err)

			// Advance past the original expiry; key should still be alive
			mr.FastForward(2 * time.Minute)

			_, err = s.Load(ctx, loadRefreshID)
			assert.NoError(t, err)
		})
	})

	t.Run("Key expires after TTL when not refreshed", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			session := transportsession.NewProxySession(expiringID)
			require.NoError(t, s.Store(ctx, session))

			// Advance past TTL without refreshing
			mr.FastForward(31 * time.Minute)

			_, err := s.Load(ctx, expiringID)
			assert.Equal(t, transportsession.ErrSessionNotFound, err)
		})
	})

	t.Run("Store is idempotent upsert", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			session := transportsession.NewProxySession(upsertID)
			session.SetMetadata("v", "1")
			require.NoError(t, s.Store(ctx, session))

			session.SetMetadata("v", "2")
			require.NoError(t, s.Store(ctx, session))

			loaded, err := s.Load(ctx, upsertID)
			require.NoError(t, err)
			assert.Equal(t, "2", loaded.GetMetadata()["v"])
		})
	})

	t.Run("Key format is {KeyPrefix}{sessionID}", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			session := transportsession.NewProxySession(keyFormatID)
			require.NoError(t, s.Store(ctx, session))

			val, err := mr.Get("test:session:" + keyFormatID)
			require.NoError(t, err)
			assert.NotEmpty(t, val)
		})
	})

	// uuid.Parse accepts these spellings too. Only the canonical form may
	// become a key, so an ID cannot spell a key under a longer, nested prefix.
	t.Run("Non-canonical UUID IDs never reach a key", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			const owner = "issuer\x00subject"
			// A record under a prefix nested inside this storage's prefix.
			nested := transportsession.NewProxySession(keyFormatID)
			nested.SetMetadata(transportsession.MetadataKeyIdentityBinding, owner)
			data, err := transportsession.SerializeSession(nested)
			require.NoError(t, err)
			require.NoError(t, mr.Set("test:session:{workload::a}:"+keyFormatID, string(data)))

			for _, id := range []string{
				"{workload::a}:" + keyFormatID,
				"{" + keyFormatID + "}",
				"urn:uuid:" + keyFormatID,
				"AAAAAAAA-0009-0001-0001-000000000009",
			} {
				_, err := s.Load(ctx, id)
				assert.ErrorIs(t, err, transportsession.ErrSessionNotFound, id)
				_, err = s.LoadIfOwner(ctx, id, owner)
				assert.ErrorIs(t, err, transportsession.ErrSessionNotFound, id)
				_, err = s.LoadMetadata(ctx, id)
				assert.ErrorIs(t, err, transportsession.ErrSessionNotFound, id)
				deleted, err := s.DeleteIfOwner(ctx, id, owner)
				assert.NoError(t, err, id)
				assert.False(t, deleted, id)
				assert.NoError(t, s.Delete(ctx, id), id)
				bad := transportsession.NewProxySession(id)
				bad.SetMetadata(transportsession.MetadataKeyIdentityBinding, owner)
				assert.ErrorIs(t, s.Store(ctx, bad), errNonCanonicalSessionID, id)
				assert.ErrorIs(t, s.Create(ctx, bad), errNonCanonicalSessionID, id)
				_, err = s.StoreIfOwner(ctx, bad, owner)
				assert.ErrorIs(t, err, errNonCanonicalSessionID, id)
			}
			assert.True(t, mr.Exists("test:session:{workload::a}:"+keyFormatID), "the nested record must be untouched")
			assert.Len(t, mr.Keys(), 1, "no key may be written for a non-canonical ID")
		})
	})

	t.Run("Close closes client; subsequent operations return error", func(t *testing.T) {
		// Not using withRedisStorage so we control Close timing
		t.Parallel()
		storage, mr := newTestRedisStorage(t)
		defer mr.Close()

		// Store something to confirm it works before close
		ctx := context.Background()
		session := transportsession.NewProxySession(beforeCloseID)
		require.NoError(t, storage.Store(ctx, session))

		require.NoError(t, storage.Close())

		// After close, operations should fail
		err := storage.Store(ctx, session)
		assert.Error(t, err)
	})

	t.Run("SSESession round-trip", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			session := transportsession.NewSSESession(sseRtID)
			session.SetMetadata("client", "browser")
			require.NoError(t, s.Store(ctx, session))

			loaded, err := s.Load(ctx, sseRtID)
			require.NoError(t, err)
			assert.Equal(t, transportsession.SessionTypeSSE, loaded.Type())
			assert.Equal(t, "browser", loaded.GetMetadata()["client"])
		})
	})

	t.Run("StreamableSession round-trip", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			session := transportsession.NewStreamableSession(streamRtID)
			session.SetMetadata("protocol", "http")
			require.NoError(t, s.Store(ctx, session))

			loaded, err := s.Load(ctx, streamRtID)
			require.NoError(t, err)
			assert.Equal(t, transportsession.SessionTypeStreamable, loaded.Type())
			assert.Equal(t, "http", loaded.GetMetadata()["protocol"])
		})
	})

	t.Run("MCPSession round-trip", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			session := transportsession.NewTypedProxySession(mcpRtID, transportsession.SessionTypeMCP)
			session.SetMetadata("env", "prod")
			require.NoError(t, s.Store(ctx, session))

			loaded, err := s.Load(ctx, mcpRtID)
			require.NoError(t, err)
			assert.Equal(t, transportsession.SessionTypeMCP, loaded.Type())
			assert.Equal(t, "prod", loaded.GetMetadata()["env"])
		})
	})
}

// newRedisStorageWithClient creates a RedisStorage with a pre-configured
// client, bypassing the Ping that NewRedisStorage performs.
func newRedisStorageWithClient(client redis.UniversalClient, keyPrefix string, ttl time.Duration) *RedisStorage {
	return &RedisStorage{
		client:    client,
		keyPrefix: keyPrefix,
		ttl:       ttl,
	}
}
