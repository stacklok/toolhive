// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package redisstorage links Redis session storage, and Redis-shared optimizer
// embeddings, into the vMCP server.
package redisstorage

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/stacklok/toolhive-core/redisconn"
	"github.com/stacklok/toolhive/pkg/redisconfig/tlsload"
	transportsession "github.com/stacklok/toolhive/pkg/transport/session"
	sessionredis "github.com/stacklok/toolhive/pkg/transport/session/redisstore"
	vmcpconfig "github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/optimizer"
	"github.com/stacklok/toolhive/pkg/vmcp/optimizer/sqlitestore"
	"github.com/stacklok/toolhive/pkg/vmcp/server/internal/redisbackend"
)

func init() {
	redisbackend.Register(backend{})
}

type backend struct{}

func (backend) DataStorage(
	ctx context.Context,
	storage *vmcpconfig.SessionStorageConfig,
	ttl time.Duration,
) (transportsession.DataStorage, error) {
	redisCfg, keyPrefix, err := sessionRedisConfig(storage)
	if err != nil {
		return nil, err
	}
	// Distinguish an authenticated connection (INFO) from a no-auth one (WARN):
	// an unset password is an intended no-auth connection, but the downgrade
	// should still be visible in logs rather than silent. The store holds session
	// data, so name it either way. Both records carry a "store" attribute matching
	// the embedded auth server's no-auth WARN (convertRedisRunConfig), so a single
	// log-based alert can match one key across both Redis consumers.
	// sessionRedisConfig rejects a set-but-empty password, so an empty one here
	// means the variable is unset.
	if redisCfg.Password == "" {
		slog.Warn("vMCP Redis session storage connecting without authentication "+
			"(THV_SESSION_REDIS_PASSWORD is not set)",
			"store", storage.Address,
			"address", storage.Address,
			"db", storage.DB,
			"key_prefix", keyPrefix,
		)
	} else {
		slog.Info("using Redis session storage",
			"store", storage.Address,
			"address", storage.Address,
			"db", storage.DB,
			"key_prefix", keyPrefix,
		)
	}
	return sessionredis.NewRedisSessionDataStorage(ctx, redisCfg, keyPrefix, ttl)
}

func (backend) SharedEmbeddings(storage *vmcpconfig.SessionStorageConfig) (optimizer.FactoryOption, error) {
	redisCfg, keyPrefix, err := sessionRedisConfig(storage)
	if err != nil {
		return nil, err
	}
	return sqlitestore.WithSharedEmbeddings(redisCfg, keyPrefix), nil
}

// sessionRedisConfig resolves the connection and key prefix of Redis session
// storage, which the optimizer's shared embeddings reuse (SharedEmbeddings).
// The password comes from THV_SESSION_REDIS_PASSWORD.
func sessionRedisConfig(storage *vmcpconfig.SessionStorageConfig) (redisconn.Config, string, error) {
	keyPrefix := storage.KeyPrefix
	if keyPrefix == "" {
		keyPrefix = vmcpconfig.DefaultSessionKeyPrefix
	}
	password, passwordSet := os.LookupEnv(vmcpconfig.RedisPasswordEnvVar)
	// A set-but-empty password is a misconfiguration (the operator injected the
	// var from a passwordRef whose secret resolved empty), not a no-auth request.
	// Fail loudly rather than silently downgrading a store that holds session data.
	if passwordSet && password == "" {
		return redisconn.Config{}, "", fmt.Errorf(
			"%s is set but empty; unset it for a no-auth connection or fix the referenced secret",
			vmcpconfig.RedisPasswordEnvVar)
	}
	tlsCfg, err := tlsload.Load(storage.TLS)
	if err != nil {
		return redisconn.Config{}, "", fmt.Errorf("redis session storage TLS configuration: %w", err)
	}
	return redisconn.Config{
		Addr:     storage.Address,
		Password: password,
		DB:       int(storage.DB),
		TLS:      tlsCfg,
	}, keyPrefix, nil
}
