// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package sqlitestore links the SQLite tool store, and the Redis cache that
// shares tool embeddings, into optimizer.NewOptimizerFactory.
package sqlitestore

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/stacklok/toolhive-core/redisconn"
	"github.com/stacklok/toolhive/pkg/vmcp/optimizer"
	"github.com/stacklok/toolhive/pkg/vmcp/optimizer/internal/similarity"
	"github.com/stacklok/toolhive/pkg/vmcp/optimizer/internal/toolstore"
	"github.com/stacklok/toolhive/pkg/vmcp/optimizer/internal/types"
)

func init() {
	types.RegisterStoreFactory(newStore)
}

// WithSharedEmbeddings shares tool embeddings through Redis, so each vMCP
// replica using the same Redis and keyPrefix (which must end with ':') reuses
// the vectors any of them computed instead of embedding the catalogue again.
//
// It shares vectors only: each replica still builds its own index from its own
// sessions, and replicas that miss the same vectors at the same moment both
// embed them. Only vectors embedded under a verified model identity are
// published. A build reads Redis at most once, before it waits for its turn to
// embed, and writes at most once, after it commits. A slow Redis therefore
// delays only that build, by the Redis timeouts on those calls, and a Redis
// failure after startup costs reuse but never fails a session.
// Anyone who can write the keyspace can replace vectors and so change find_tool
// ranking, so the instance needs the access control the session data needs.
func WithSharedEmbeddings(redisCfg redisconn.Config, keyPrefix string) optimizer.FactoryOption {
	return func(o *types.FactoryOptions) {
		o.SharedEmbeddings = func(ctx context.Context) (types.EmbeddingCache, error) {
			return toolstore.NewRedisEmbeddingCache(ctx, redisCfg, keyPrefix)
		}
	}
}

// sharedEmbeddingsConnectTimeout bounds the startup connection check.
const sharedEmbeddingsConnectTimeout = 10 * time.Second

func newStore(cfg *types.OptimizerConfig, o types.FactoryOptions) (types.ToolStore, error) {
	embClient, err := similarity.NewEmbeddingClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create embedding client: %w", err)
	}

	var storeOpts []toolstore.Option
	var sharedCache toolstore.EmbeddingCache
	if o.SharedEmbeddings != nil && embClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), sharedEmbeddingsConnectTimeout)
		sharedCache, err = o.SharedEmbeddings(ctx)
		cancel()
		if err != nil {
			return nil, errors.Join(fmt.Errorf("failed to create shared embedding cache: %w", err), embClient.Close())
		}
		storeOpts = append(storeOpts, toolstore.WithEmbeddingCache(sharedCache))
	}

	store, err := toolstore.NewSQLiteToolStore(embClient, cfg, storeOpts...)
	if err != nil {
		err = fmt.Errorf("failed to create optimizer store: %w", err)
		if sharedCache != nil {
			err = errors.Join(err, sharedCache.Close()) // the store owns it only once created
		}
		return nil, err
	}

	slog.Debug("optimizer factory created",
		"embedding_service", cfg.EmbeddingService,
		"semantic_search_enabled", embClient != nil,
		"shared_embeddings_enabled", sharedCache != nil,
	)
	return store, nil
}
