// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

//nolint:paralleltest // parallel execution handled by withMemoryStorage helper
package storage_test

import (
	"context"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/storage/internal/storagetest"
)

func withMemoryStorage(t *testing.T, fn func(context.Context, *storage.MemoryStorage)) {
	t.Helper()
	t.Parallel()
	s := storage.NewMemoryStorage()
	defer s.Close()
	fn(t.Context(), s)
}

func TestMemoryStorage_GetClientRechecksPrivateKeyJWTKeys(t *testing.T) {
	t.Parallel()
	for _, tt := range storagetest.StoredPrivateKeyJWTClientCases() {
		t.Run(tt.Name, func(t *testing.T) {
			withMemoryStorage(t, func(ctx context.Context, s *storage.MemoryStorage) {
				client := storagetest.StoredPrivateKeyJWTClient("stored-client", tt.Keys)
				require.NoError(t, s.RegisterClient(ctx, client))
				got, err := s.GetClient(ctx, client.GetID())
				if tt.WantErr {
					require.ErrorIs(t, err, oauth2.ErrInvalidClient)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, client.GetID(), got.GetID())
			})
		})
	}
}

func TestMemoryStorage_ReconcileConfiguredSecretClientShapes(t *testing.T) {
	t.Parallel()
	s := storage.NewMemoryStorage()
	defer s.Close()
	storagetest.RequireSecretClientShapes(t, s)
}

func TestMemoryStorage_ReconcileConfiguredPrivateKeyJWTClient(t *testing.T) {
	t.Parallel()
	s := storage.NewMemoryStorage()
	defer s.Close()
	storagetest.RequireKeyRotationOverwrites(t, s)
}

// TestMemoryStorage_DCRCredentials_UpdateIfUnchangedPerField runs the shared
// per-field comparison test against the memory backend.
func TestMemoryStorage_DCRCredentials_UpdateIfUnchangedPerField(t *testing.T) {
	t.Parallel()
	storagetest.RunDCRCASPerFieldTest(t, func(t *testing.T) storage.DCRCredentialStore {
		t.Helper()
		s := storage.NewMemoryStorage()
		t.Cleanup(func() { _ = s.Close() })
		return s
	})
}

func TestMemoryStorage_ExchangeGrantContract(t *testing.T) {
	t.Parallel()
	storagetest.RunExchangeGrantStorageContract(t, func(t *testing.T) (
		storage.ExchangeGrantStorage, func(time.Duration),
	) {
		t.Helper()
		clock := storagetest.NewManualClock(storagetest.ContractEpoch)
		s := storage.NewMemoryStorage(storage.WithClientClock(clock.Now))
		t.Cleanup(func() { _ = s.Close() })
		return s, clock.Advance
	})
}

func TestMemoryStorage_UserIdentityContract(t *testing.T) {
	t.Parallel()
	storagetest.RunUserIdentityStorageContract(t, func(t *testing.T) storage.UserStorage {
		t.Helper()
		s := storage.NewMemoryStorage()
		t.Cleanup(func() { _ = s.Close() })
		return s
	})
}
