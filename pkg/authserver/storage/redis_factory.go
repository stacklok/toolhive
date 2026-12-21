// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"errors"
	"sync"
)

// RedisStorageFactory builds Redis-backed storage from cfg, capping DCR clients at maxDCRClients.
type RedisStorageFactory func(ctx context.Context, cfg *RedisRunConfig, maxDCRClients int) (Storage, error)

var (
	redisFactoryMu sync.RWMutex
	redisFactory   RedisStorageFactory
)

// RegisterRedisStorageFactory sets the factory NewRedisStorageFromRunConfig
// uses. pkg/authserver/storage/redisstore registers it from init.
func RegisterRedisStorageFactory(factory RedisStorageFactory) {
	redisFactoryMu.Lock()
	defer redisFactoryMu.Unlock()
	redisFactory = factory
}

// NewRedisStorageFromRunConfig builds Redis-backed storage through the registered factory.
func NewRedisStorageFromRunConfig(ctx context.Context, cfg *RedisRunConfig, maxDCRClients int) (Storage, error) {
	redisFactoryMu.RLock()
	factory := redisFactory
	redisFactoryMu.RUnlock()
	if factory == nil {
		return nil, errors.New(
			"redis storage is not linked in: import github.com/stacklok/toolhive/pkg/authserver/storage/redisstore")
	}
	return factory(ctx, cfg, maxDCRClients)
}
