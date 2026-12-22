// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package session_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/redisconn"
	"github.com/stacklok/toolhive/pkg/transport/session"
	sessionredis "github.com/stacklok/toolhive/pkg/transport/session/redisstore"
)

func TestLookupOwnerDoesNotRefreshTTL(t *testing.T) {
	t.Parallel()

	t.Run("local", func(t *testing.T) {
		t.Parallel()
		storage := session.NewLocalStorage()
		manager := session.NewManagerWithStorage(time.Hour, func(id string) session.Session { return session.NewProxySession(id) }, storage)
		t.Cleanup(func() { require.NoError(t, manager.Stop()) })
		id := uuid.NewString()
		sess := session.NewProxySession(id)
		sess.SetMetadata(session.MetadataKeyIdentityBinding, "issuer\x00subject")
		session.StoreAged(storage, sess)

		owner, err := manager.LookupOwner(t.Context(), id)
		require.NoError(t, err)
		require.Equal(t, "issuer\x00subject", owner)
		require.NoError(t, storage.DeleteExpired(t.Context(), time.Now().Add(-time.Hour)))
		_, err = storage.LoadMetadata(t.Context(), id)
		require.ErrorIs(t, err, session.ErrSessionNotFound)
	})

	t.Run("redis", func(t *testing.T) {
		t.Parallel()
		storage, mr := newTestRedisStorage(t)
		manager := session.NewManagerWithStorage(time.Hour, func(id string) session.Session { return session.NewProxySession(id) }, storage)
		t.Cleanup(func() { require.NoError(t, manager.Stop()) })
		id := uuid.NewString()
		sess := session.NewProxySession(id)
		sess.SetMetadata(session.MetadataKeyIdentityBinding, "issuer\x00subject")
		require.NoError(t, manager.AddSession(sess))
		mr.FastForward(29 * time.Minute)

		owner, err := manager.LookupOwner(t.Context(), id)
		require.NoError(t, err)
		require.Equal(t, "issuer\x00subject", owner)
		mr.FastForward(2 * time.Minute)
		_, err = storage.LoadMetadata(t.Context(), id)
		require.ErrorIs(t, err, session.ErrSessionNotFound)
	})
}

func TestLoadIfOwnerReturnsValidatedSnapshotAndRefreshesOnlyMatches(t *testing.T) {
	t.Parallel()

	t.Run("local", func(t *testing.T) {
		t.Parallel()
		storage := session.NewLocalStorage()
		manager := session.NewManagerWithStorage(time.Hour, func(id string) session.Session { return session.NewProxySession(id) }, storage)
		t.Cleanup(func() { require.NoError(t, manager.Stop()) })

		ownedID := uuid.NewString()
		owned := session.NewProxySession(ownedID)
		owned.SetMetadata(session.MetadataKeyIdentityBinding, "issuer\x00subject")
		owned.SetMetadata("version", "owned-snapshot")
		session.StoreAged(storage, owned)
		loaded, err := manager.LoadIfOwner(ownedID, "issuer\x00subject")
		require.NoError(t, err)
		require.Equal(t, "owned-snapshot", loaded.GetMetadata()["version"])
		require.NoError(t, storage.DeleteExpired(t.Context(), time.Now().Add(-time.Hour)))
		_, err = storage.LoadMetadata(t.Context(), ownedID)
		require.NoError(t, err, "successful owner load must refresh last access")

		foreignID := uuid.NewString()
		foreign := session.NewProxySession(foreignID)
		foreign.SetMetadata(session.MetadataKeyIdentityBinding, "issuer\x00foreign")
		session.StoreAged(storage, foreign)
		_, err = manager.LoadIfOwner(foreignID, "issuer\x00subject")
		require.ErrorIs(t, err, session.ErrSessionNotFound)
		require.NoError(t, storage.DeleteExpired(t.Context(), time.Now().Add(-time.Hour)))
		_, err = storage.LoadMetadata(t.Context(), foreignID)
		require.ErrorIs(t, err, session.ErrSessionNotFound, "foreign mismatch must not refresh last access")
	})

	t.Run("redis", func(t *testing.T) {
		t.Parallel()
		storage, mr := newTestRedisStorage(t)
		manager := session.NewManagerWithStorage(time.Hour, func(id string) session.Session { return session.NewProxySession(id) }, storage)
		t.Cleanup(func() { require.NoError(t, manager.Stop()) })

		ownedID := uuid.NewString()
		owned := session.NewProxySession(ownedID)
		owned.SetMetadata(session.MetadataKeyIdentityBinding, "issuer\x00subject")
		owned.SetMetadata("version", "owned-snapshot")
		require.NoError(t, manager.AddSession(owned))
		mr.FastForward(29 * time.Minute)
		loaded, err := manager.LoadIfOwner(ownedID, "issuer\x00subject")
		require.NoError(t, err)
		require.Equal(t, "owned-snapshot", loaded.GetMetadata()["version"])
		mr.FastForward(2 * time.Minute)
		_, err = storage.LoadMetadata(t.Context(), ownedID)
		require.NoError(t, err, "successful owner load must refresh TTL")

		foreignID := uuid.NewString()
		foreign := session.NewProxySession(foreignID)
		foreign.SetMetadata(session.MetadataKeyIdentityBinding, "issuer\x00foreign")
		require.NoError(t, manager.AddSession(foreign))
		mr.FastForward(29 * time.Minute)
		_, err = manager.LoadIfOwner(foreignID, "issuer\x00subject")
		require.ErrorIs(t, err, session.ErrSessionNotFound)
		mr.FastForward(2 * time.Minute)
		_, err = storage.LoadMetadata(t.Context(), foreignID)
		require.ErrorIs(t, err, session.ErrSessionNotFound, "foreign mismatch must not refresh TTL")
	})
}

func TestOwnerConditionalMutationsPreserveRacedRecord(t *testing.T) {
	t.Parallel()
	for _, backend := range []string{"memory", "redis"} {
		t.Run(backend, func(t *testing.T) {
			t.Parallel()
			var storage session.Storage
			if backend == "redis" {
				storage, _ = newTestRedisStorage(t)
			} else {
				storage = session.NewLocalStorage()
			}
			manager := session.NewManagerWithStorage(time.Hour, func(id string) session.Session { return session.NewProxySession(id) }, storage)
			t.Cleanup(func() { require.NoError(t, manager.Stop()) })
			id := uuid.NewString()
			original := session.NewProxySession(id)
			original.SetMetadata(session.MetadataKeyIdentityBinding, "issuer\x00original")
			require.NoError(t, manager.AddSession(original))

			raced := session.NewProxySession(id)
			raced.SetMetadata(session.MetadataKeyIdentityBinding, "issuer\x00foreign")
			raced.SetMetadata("version", "raced")
			require.NoError(t, storage.Store(t.Context(), raced))

			require.ErrorIs(t, manager.DeleteIfOwner(id, "issuer\x00original"), session.ErrSessionNotFound)
			replacement := session.NewProxySession(id)
			replacement.SetMetadata(session.MetadataKeyIdentityBinding, "issuer\x00original")
			replacement.SetMetadata("version", "stale-update")
			require.ErrorIs(t, manager.UpsertSessionIfOwner(replacement, "issuer\x00original"), session.ErrSessionNotFound)

			metadata, err := storage.LoadMetadata(t.Context(), id)
			require.NoError(t, err)
			require.Equal(t, "issuer\x00foreign", metadata[session.MetadataKeyIdentityBinding])
			require.Equal(t, "raced", metadata["version"])

			currentReplacement := session.NewProxySession(id)
			currentReplacement.SetMetadata(session.MetadataKeyIdentityBinding, "issuer\x00foreign")
			currentReplacement.SetMetadata("version", "updated")
			require.NoError(t, manager.UpsertSessionIfOwner(currentReplacement, "issuer\x00foreign"))
			require.NoError(t, manager.DeleteIfOwner(id, "issuer\x00foreign"))
			_, err = storage.LoadMetadata(t.Context(), id)
			require.ErrorIs(t, err, session.ErrSessionNotFound)
		})
	}
}

func TestDelegatedStorageOwnership(t *testing.T) {
	t.Parallel()
	for _, backend := range []string{"memory", "redis"} {
		t.Run(backend, func(t *testing.T) {
			t.Parallel()
			var storage session.Storage
			var store func(*session.ProxySession)
			var age, expire func()
			if backend == "redis" {
				redisStorage, mr := newTestRedisStorage(t)
				t.Cleanup(func() { require.NoError(t, redisStorage.Close()) })
				storage = redisStorage
				store = func(sess *session.ProxySession) { require.NoError(t, storage.Store(t.Context(), sess)) }
				age = func() { mr.FastForward(29 * time.Minute) }
				expire = func() { mr.FastForward(2 * time.Minute) }
			} else {
				local := session.NewLocalStorage()
				storage = local
				store = func(sess *session.ProxySession) { session.StoreAged(local, sess) }
				age = func() {}
				expire = func() { require.NoError(t, storage.DeleteExpired(t.Context(), time.Now().Add(-time.Hour))) }
			}
			checkExactDelegatedOwner(t, storage)
			original := newDelegatedStorageSession()
			store(original)
			age()
			checkDelegatedPrefixRejected(t, storage, original)
			expire()
			_, err := storage.LoadMetadata(t.Context(), original.ID())
			require.ErrorIs(t, err, session.ErrSessionNotFound, "a rejected prefix must not refresh last access or the TTL")
		})
	}
}

const delegatedStorageBinding = "issuer\x00subject\x00delegated\x00client\x00actor-iss\x00actor-sub"

func newDelegatedStorageSession() *session.ProxySession {
	sess := session.NewProxySession(uuid.NewString())
	sess.SetMetadata(session.MetadataKeyIdentityBinding, delegatedStorageBinding)
	sess.SetMetadata("version", "original")
	return sess
}

func checkExactDelegatedOwner(t *testing.T, storage session.Storage) {
	t.Helper()
	ctx := t.Context()
	// LookupOwner only reads storage; no session manager lifecycle is needed here.
	manager := session.NewStorageOnlyManager(storage)
	original := newDelegatedStorageSession()
	id := original.ID()
	require.NoError(t, storage.Store(ctx, original))
	owner, err := manager.LookupOwner(ctx, id)
	require.NoError(t, err)
	require.Equal(t, delegatedStorageBinding, owner)

	loaded, err := storage.LoadIfOwner(ctx, id, delegatedStorageBinding)
	require.NoError(t, err)
	require.Equal(t, original.GetMetadata(), loaded.GetMetadata())

	updated := session.NewProxySession(id)
	updated.SetMetadata(session.MetadataKeyIdentityBinding, delegatedStorageBinding)
	updated.SetMetadata("version", "updated")
	stored, err := storage.StoreIfOwner(ctx, updated, delegatedStorageBinding)
	require.NoError(t, err)
	require.True(t, stored)
	metadata, err := storage.LoadMetadata(ctx, id)
	require.NoError(t, err)
	require.Equal(t, updated.GetMetadata(), metadata)

	deleted, err := storage.DeleteIfOwner(ctx, id, delegatedStorageBinding)
	require.NoError(t, err)
	require.True(t, deleted)
	_, err = manager.LookupOwner(ctx, id)
	require.ErrorIs(t, err, session.ErrSessionNotFound)
}

func checkDelegatedPrefixRejected(t *testing.T, storage session.Storage, original *session.ProxySession) {
	t.Helper()
	const prefix = "issuer\x00subject"
	ctx := t.Context()
	id := original.ID()
	want := original.GetMetadata()
	_, err := storage.LoadIfOwner(ctx, id, prefix)
	require.ErrorIs(t, err, session.ErrSessionNotFound)

	// Make the replacement match the supplied prefix so the stored owner is the deciding check.
	update := session.NewProxySession(id)
	update.SetMetadata(session.MetadataKeyIdentityBinding, prefix)
	update.SetMetadata("version", "foreign-update")
	stored, err := storage.StoreIfOwner(ctx, update, prefix)
	require.NoError(t, err)
	require.False(t, stored)
	deleted, err := storage.DeleteIfOwner(ctx, id, prefix)
	require.NoError(t, err)
	require.False(t, deleted)
	metadata, err := storage.LoadMetadata(ctx, id)
	require.NoError(t, err)
	require.Equal(t, want, metadata)
}

func TestConditionalCreationPreservesOwner(t *testing.T) {
	t.Parallel()
	for _, backend := range []string{"memory", "redis"} {
		t.Run(backend, func(t *testing.T) {
			t.Parallel()
			var storage session.Storage
			if backend == "redis" {
				storage, _ = newTestRedisStorage(t)
			} else {
				storage = session.NewLocalStorage()
			}
			manager := session.NewManagerWithStorage(time.Hour, func(id string) session.Session { return session.NewProxySession(id) }, storage)
			t.Cleanup(func() { require.NoError(t, manager.Stop()) })
			id := uuid.NewString()
			results := make(chan error, 16)
			for i := 0; i < 16; i++ {
				go func() {
					sess := session.NewProxySession(id)
					sess.SetMetadata(session.MetadataKeyIdentityBinding, "issuer\x00subject")
					results <- manager.AddSession(sess)
				}()
			}
			created := 0
			for i := 0; i < 16; i++ {
				select {
				case err := <-results:
					if err == nil {
						created++
					} else {
						require.ErrorIs(t, err, session.ErrSessionAlreadyExists)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("conditional creation timed out")
				}
			}
			require.Equal(t, 1, created)
			foreign := session.NewProxySession(id)
			foreign.SetMetadata(session.MetadataKeyIdentityBinding, "other\x00subject")
			require.ErrorIs(t, manager.AddSession(foreign), session.ErrSessionAlreadyExists)
			require.True(t, errors.Is(manager.AddWithID(id), session.ErrSessionAlreadyExists))
			owner, err := manager.LookupOwner(t.Context(), id)
			require.NoError(t, err)
			require.Equal(t, "issuer\x00subject", owner, "metadata must survive Redis serialization and colliding writes")
		})
	}
}

func newTestRedisStorage(t *testing.T) (*sessionredis.RedisStorage, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	storage, err := sessionredis.NewRedisStorage(
		context.Background(), redisconn.Config{Addr: mr.Addr()}, "test:session:", 30*time.Minute)
	require.NoError(t, err)
	return storage, mr
}
