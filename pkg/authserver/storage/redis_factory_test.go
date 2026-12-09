// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"testing"

	"github.com/stretchr/testify/require"
)

//nolint:paralleltest // Clears the package-level factory the test binary registers.
func TestNewRedisStorageFromRunConfigRequiresRedisstorePackage(t *testing.T) {
	redisFactoryMu.Lock()
	saved := redisFactory
	redisFactory = nil
	redisFactoryMu.Unlock()
	t.Cleanup(func() { RegisterRedisStorageFactory(saved) })

	_, err := NewRedisStorageFromRunConfig(t.Context(), &RedisRunConfig{}, 0)
	require.ErrorContains(t, err,
		"import github.com/stacklok/toolhive/pkg/authserver/storage/redisstore")
}
