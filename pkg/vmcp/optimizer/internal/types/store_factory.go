// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"context"
	"sync"
)

// EmbeddingCache holds encoded tool embeddings outside the process, keyed by
// embedding cache key. A key names the embedded text and the backend identity,
// so its vector is valid wherever it was computed.
type EmbeddingCache interface {
	// GetEmbeddings returns the stored vectors among keys; absent keys are
	// omitted. A value longer than the store's cap may be returned truncated,
	// one byte past the cap.
	GetEmbeddings(ctx context.Context, keys []string) (map[string][]byte, error)
	// PutEmbeddings stores each vector under its key.
	PutEmbeddings(ctx context.Context, entries map[string][]byte) error
	// Close releases the cache's connections. It may be called more than once.
	Close() error
}

// FactoryOptions carries the optimizer factory options to the store factory.
type FactoryOptions struct {
	// SharedEmbeddings opens the cache through which replicas share embeddings.
	SharedEmbeddings func(ctx context.Context) (EmbeddingCache, error)
}

// StoreFactory builds the ToolStore the optimizer indexes tools into.
type StoreFactory func(cfg *OptimizerConfig, opts FactoryOptions) (ToolStore, error)

var (
	storeFactoryMu sync.RWMutex
	storeFactory   StoreFactory
)

// RegisterStoreFactory sets the factory returned by RegisteredStoreFactory.
func RegisterStoreFactory(factory StoreFactory) {
	storeFactoryMu.Lock()
	defer storeFactoryMu.Unlock()
	storeFactory = factory
}

// RegisteredStoreFactory returns the registered StoreFactory, or nil.
func RegisteredStoreFactory() StoreFactory {
	storeFactoryMu.RLock()
	defer storeFactoryMu.RUnlock()
	return storeFactory
}
