// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package redisstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/stacklok/toolhive-core/redisconn"
	transportsession "github.com/stacklok/toolhive/pkg/transport/session"
)

// RedisSessionDataStorage implements DataStorage backed by Redis/Valkey.
//
// Metadata is serialized as a JSON object and stored with a sliding-window TTL:
// each Create/Update/Load call refreshes the key's expiry so that active sessions
// never expire while they are in use.
//
// Because only plain map[string]string is stored, there are no type assertions
// or deserialization tricks — Redis round-trips the map cleanly.
type RedisSessionDataStorage struct {
	client    redis.UniversalClient
	keyPrefix string
	ttl       time.Duration
}

// NewRedisSessionDataStorage constructs a RedisSessionDataStorage. Connection-mode
// topology, timeouts, TLS, and credentials are configured through cfg; keyPrefix
// is the per-tenant key prefix (e.g. "thv:vmcp:session:") and must end with ':'
// to avoid key collisions. ttl is the sliding-window expiry applied on every
// Create/Update and Load. The caller must call Close when done.
//
// Connection-mode validation, timeout defaults, client construction (standalone,
// cluster, or sentinel), TLS plumbing, and connectivity verification are
// delegated to the shared toolhive-core redis package.
// A connection without verified TLS is allowed but logged at WARN.
func NewRedisSessionDataStorage(
	ctx context.Context,
	cfg redisconn.Config,
	keyPrefix string,
	ttl time.Duration,
) (*RedisSessionDataStorage, error) {
	if err := validateSessionInvariants(keyPrefix, ttl); err != nil {
		return nil, err
	}
	warnInsecureRedisTransport(&cfg)
	client, err := redisconn.NewClient(ctx, &cfg)
	if err != nil {
		return nil, err
	}
	return &RedisSessionDataStorage{
		client:    client,
		keyPrefix: keyPrefix,
		ttl:       ttl,
	}, nil
}

// key returns the Redis key of a session; see sessionKey. vMCP only mints
// canonical UUIDs, and it checks ownership after reading a record, so a
// non-canonical ID never reaches Redis.
func (s *RedisSessionDataStorage) key(id string) (string, error) {
	return sessionKey(s.keyPrefix, id)
}

// Load retrieves metadata from Redis and refreshes the key's TTL via GETEX.
// Returns ErrSessionNotFound if the key does not exist.
func (s *RedisSessionDataStorage) Load(ctx context.Context, id string) (map[string]string, error) {
	if id == "" {
		return nil, fmt.Errorf("cannot load session data with empty ID")
	}
	key, err := s.key(id)
	if err != nil {
		return nil, transportsession.ErrSessionNotFound
	}
	data, err := s.client.GetEx(ctx, key, s.ttl).Bytes()
	return decodeRedisSessionData(data, err)
}

// LoadMetadata retrieves metadata from Redis with a plain GET, leaving the
// key's TTL unchanged. Returns ErrSessionNotFound if the key does not exist.
func (s *RedisSessionDataStorage) LoadMetadata(ctx context.Context, id string) (map[string]string, error) {
	if id == "" {
		return nil, fmt.Errorf("cannot load session data with empty ID")
	}
	key, err := s.key(id)
	if err != nil {
		return nil, transportsession.ErrSessionNotFound
	}
	data, err := s.client.Get(ctx, key).Bytes()
	return decodeRedisSessionData(data, err)
}

// decodeRedisSessionData maps a Redis read result to session metadata.
func decodeRedisSessionData(data []byte, err error) (map[string]string, error) {
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, transportsession.ErrSessionNotFound
		}
		return nil, fmt.Errorf("failed to load session metadata: %w", err)
	}
	var metadata map[string]string
	if err := json.Unmarshal(data, &metadata); err != nil {
		return nil, fmt.Errorf("%w: %w", transportsession.ErrUndecodableSessionData, err)
	}
	return metadata, nil
}

// Update overwrites session metadata only if the key already exists.
// Uses Redis SET XX (set-if-exists) to prevent resurrecting a session that
// was deleted by a concurrent Delete call (e.g. from another pod).
// Returns (true, nil) if updated, (false, nil) if the key was not found.
func (s *RedisSessionDataStorage) Update(ctx context.Context, id string, metadata map[string]string) (bool, error) {
	if id == "" {
		return false, fmt.Errorf("cannot write session data with empty ID")
	}
	key, err := s.key(id)
	if err != nil {
		return false, nil // No session can exist under a non-canonical ID.
	}
	if metadata == nil {
		metadata = make(map[string]string)
	}
	data, err := json.Marshal(metadata)
	if err != nil {
		return false, fmt.Errorf("failed to serialize session metadata: %w", err)
	}
	// Mode "XX" means "only set if the key already exists".
	res, err := s.client.SetArgs(ctx, key, data, redis.SetArgs{
		Mode: "XX",
		TTL:  s.ttl,
	}).Result()
	if err != nil {
		// go-redis surfaces the "key does not exist" nil bulk reply as redis.Nil.
		if errors.Is(err, redis.Nil) {
			return false, nil
		}
		return false, fmt.Errorf("failed to conditionally update session metadata: %w", err)
	}
	// SetArgs with Mode "XX" returns "" when the key does not exist and "OK"
	// when the write succeeded.
	return res == "OK", nil
}

// Create atomically creates session metadata only if the key does not
// already exist. Uses Redis SET NX (set-if-not-exists) to avoid the
// read-then-write TOCTOU race that a Load-then-unconditional-write pattern
// would introduce in multi-pod deployments.
func (s *RedisSessionDataStorage) Create(ctx context.Context, id string, metadata map[string]string) (bool, error) {
	if id == "" {
		return false, fmt.Errorf("cannot write session data with empty ID")
	}
	key, err := s.key(id)
	if err != nil {
		return false, err
	}
	if metadata == nil {
		metadata = make(map[string]string)
	}
	data, err := json.Marshal(metadata)
	if err != nil {
		return false, fmt.Errorf("failed to serialize session metadata: %w", err)
	}
	ok, err := s.client.SetNX(ctx, key, data, s.ttl).Result()
	if err != nil {
		return false, fmt.Errorf("failed to atomically store session metadata: %w", err)
	}
	return ok, nil
}

// Delete removes the Redis key. A missing key is not an error.
func (s *RedisSessionDataStorage) Delete(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("cannot delete session data with empty ID")
	}
	key, err := s.key(id)
	if err != nil {
		return nil // No session can exist under a non-canonical ID.
	}
	if err := s.client.Del(ctx, key).Err(); err != nil {
		return fmt.Errorf("failed to delete session metadata: %w", err)
	}
	return nil
}

// Close closes the underlying Redis client.
func (s *RedisSessionDataStorage) Close() error {
	return s.client.Close()
}
