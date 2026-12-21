// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package redisbackend holds the Redis session backend that
// pkg/vmcp/server/redisstorage registers for the vMCP server.
package redisbackend

import (
	"context"
	"errors"
	"sync"
	"time"

	transportsession "github.com/stacklok/toolhive/pkg/transport/session"
	vmcpconfig "github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/optimizer"
)

// Backend connects session data storage, and the optimizer's shared
// embeddings, to the Redis that a session storage configuration describes.
type Backend interface {
	DataStorage(
		ctx context.Context,
		storage *vmcpconfig.SessionStorageConfig,
		ttl time.Duration,
	) (transportsession.DataStorage, error)
	SharedEmbeddings(storage *vmcpconfig.SessionStorageConfig) (optimizer.FactoryOption, error)
}

var (
	mu      sync.RWMutex
	backend Backend
)

// Register sets the backend Get returns.
func Register(b Backend) {
	mu.Lock()
	defer mu.Unlock()
	backend = b
}

// Get returns the registered backend.
func Get() (Backend, error) {
	mu.RLock()
	defer mu.RUnlock()
	if backend == nil {
		return nil, errors.New(
			"redis session storage is not linked in: import github.com/stacklok/toolhive/pkg/vmcp/server/redisstorage")
	}
	return backend, nil
}
