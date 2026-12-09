// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package redisstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/stacklok/toolhive-core/redisconn"
	transportsession "github.com/stacklok/toolhive/pkg/transport/session"
)

var (
	loadIfOwnerScript = redis.NewScript(`
local current = redis.call("GET", KEYS[1])
if not current then return false end
local decoded = cjson.decode(current)
if not decoded.metadata or decoded.metadata[ARGV[1]] ~= ARGV[2] then return false end
redis.call("PEXPIRE", KEYS[1], ARGV[3])
return current`)
	storeIfOwnerScript = redis.NewScript(`
local current = redis.call("GET", KEYS[1])
if not current then return 0 end
local decoded = cjson.decode(current)
if not decoded.metadata or decoded.metadata[ARGV[1]] ~= ARGV[2] then return 0 end
local replacement = cjson.decode(ARGV[3])
if not replacement.metadata or replacement.metadata[ARGV[1]] ~= ARGV[2] then return 0 end
redis.call("SET", KEYS[1], ARGV[3], "PX", ARGV[4])
return 1`)
	deleteIfOwnerScript = redis.NewScript(`
local current = redis.call("GET", KEYS[1])
if not current then return 0 end
local decoded = cjson.decode(current)
if not decoded.metadata or decoded.metadata[ARGV[1]] ~= ARGV[2] then return 0 end
return redis.call("DEL", KEYS[1])`)
)

// RedisStorage implements the Storage interface backed by Redis.
type RedisStorage struct {
	client    redis.UniversalClient
	keyPrefix string
	ttl       time.Duration
}

// NewRedisStorage constructs a RedisStorage. Connection-mode topology, timeouts,
// TLS, and credentials are configured through cfg; keyPrefix is the per-tenant
// key prefix (e.g. "thv:proxy:session:") and must end with ':' to avoid key
// collisions. ttl is the sliding-window expiry applied to every key on Store
// and refreshed on every Load (sliding window): sessions remain valid
// indefinitely while actively used; revocation requires an explicit Delete call.
//
// Connection-mode validation, timeout defaults, client construction (standalone,
// cluster, or sentinel), TLS plumbing, and connectivity verification are
// delegated to the shared toolhive-core redisconn package.
// A connection without verified TLS is allowed but logged at WARN.
func NewRedisStorage(ctx context.Context, cfg redisconn.Config, keyPrefix string, ttl time.Duration) (*RedisStorage, error) {
	if err := validateSessionInvariants(keyPrefix, ttl); err != nil {
		return nil, err
	}
	warnInsecureRedisTransport(&cfg)
	client, err := redisconn.NewClient(ctx, &cfg)
	if err != nil {
		return nil, err
	}
	return &RedisStorage{
		client:    client,
		keyPrefix: keyPrefix,
		ttl:       ttl,
	}, nil
}

// validateSessionInvariants checks the per-storage invariants that the shared
// toolhive-core redis package does not enforce (key-prefix conventions, TTL
// bounds).
func validateSessionInvariants(keyPrefix string, ttl time.Duration) error {
	if keyPrefix == "" {
		return errors.New("invalid redis configuration: key prefix is required")
	}
	if keyPrefix[len(keyPrefix)-1] != ':' {
		return errors.New(
			`invalid redis configuration: key prefix must end with ':' to avoid key collisions (e.g. "thv:vmcp:session:")`,
		)
	}
	if ttl <= 0 {
		return fmt.Errorf("ttl must be a positive duration")
	}
	return nil
}

// errNonCanonicalSessionID rejects a session ID that is not in canonical UUID
// form. Every proxy and vMCP mints its IDs with uuid.UUID.String().
var errNonCanonicalSessionID = errors.New("session ID must be a canonical lowercase UUID")

// sessionKey returns the Redis key of a session under keyPrefix. Only the
// canonical form of a UUID (uuid.UUID.String(),
// "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" in lowercase) is accepted. uuid.Parse
// also accepts "{...}" and "urn:uuid:..." forms, which would let a
// client-supplied ID such as "{workload::a}:<uuid>" spell a key under another
// workload's prefix when one prefix starts another. Callers on read and delete
// paths treat a rejected ID as a missing session. Both the proxy store and the
// vMCP store build their keys here.
func sessionKey(keyPrefix, id string) (string, error) {
	parsed, err := uuid.Parse(id)
	if err != nil || parsed.String() != id {
		return "", errNonCanonicalSessionID
	}
	return keyPrefix + id, nil
}

func (s *RedisStorage) key(id string) (string, error) {
	return sessionKey(s.keyPrefix, id)
}

// Create persists the complete session atomically with SET NX and an expiry.
func (s *RedisStorage) Create(ctx context.Context, session transportsession.Session) error {
	if session == nil || session.ID() == "" {
		return fmt.Errorf("cannot create nil session or empty ID")
	}
	key, err := s.key(session.ID())
	if err != nil {
		return err
	}
	data, err := transportsession.SerializeSession(session)
	if err != nil {
		return fmt.Errorf("failed to serialize session: %w", err)
	}
	created, err := s.client.SetNX(ctx, key, data, s.ttl).Result()
	if err != nil {
		return err
	}
	if !created {
		return transportsession.ErrSessionAlreadyExists
	}
	return nil
}

// Store serializes the session and persists it with SET … EX, refreshing the TTL on every call.
func (s *RedisStorage) Store(ctx context.Context, session transportsession.Session) error {
	if session == nil {
		return fmt.Errorf("cannot store nil session")
	}
	if session.ID() == "" {
		return fmt.Errorf("cannot store session with empty ID")
	}
	key, err := s.key(session.ID())
	if err != nil {
		return err
	}

	data, err := transportsession.SerializeSession(session)
	if err != nil {
		return fmt.Errorf("failed to serialize session: %w", err)
	}

	return s.client.Set(ctx, key, data, s.ttl).Err()
}

// Load retrieves a session by ID. Returns ErrSessionNotFound when the key does not exist.
// The Redis eviction TTL is refreshed atomically via GETEX on every read so that active
// sessions are not evicted between accesses. The session's UpdatedAt timestamp is not modified.
//
// Lifetime note: this implements a sliding-window TTL. A session accessed at least once per
// TTL window will never expire and can live indefinitely while the client keeps making requests.
// Session revocation therefore depends entirely on explicit Delete calls (e.g. on logout or
// token invalidation); there is no absolute maximum session lifetime enforced here. If a hard
// cap is required in future, a MaxLifetime field checked against the session's CreatedAt would
// be the path forward.
func (s *RedisStorage) Load(ctx context.Context, id string) (transportsession.Session, error) {
	if id == "" {
		return nil, fmt.Errorf("cannot load session with empty ID")
	}
	key, err := s.key(id)
	if err != nil {
		return nil, transportsession.ErrSessionNotFound
	}

	data, err := s.client.GetEx(ctx, key, s.ttl).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, transportsession.ErrSessionNotFound
		}
		return nil, fmt.Errorf("failed to load session: %w", err)
	}

	session, err := transportsession.DeserializeSession(data)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize session: %w", err)
	}

	return session, nil
}

// LoadIfOwner atomically validates ownership, refreshes the TTL, and returns the validated record.
func (s *RedisStorage) LoadIfOwner(ctx context.Context, id, expectedOwner string) (transportsession.Session, error) {
	if id == "" {
		return nil, fmt.Errorf("cannot load session with empty ID")
	}
	key, err := s.key(id)
	if err != nil {
		return nil, transportsession.ErrSessionNotFound
	}
	result, err := loadIfOwnerScript.Run(ctx, s.client, []string{key},
		transportsession.MetadataKeyIdentityBinding, expectedOwner, max(s.ttl.Milliseconds(), 1)).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, transportsession.ErrSessionNotFound
		}
		return nil, fmt.Errorf("failed to conditionally load session: %w", err)
	}
	data, ok := result.(string)
	if !ok {
		return nil, fmt.Errorf("failed to conditionally load session: unexpected response type %T", result)
	}
	sess, err := transportsession.DeserializeSession([]byte(data))
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize session: %w", err)
	}
	return sess, nil
}

// LoadMetadata retrieves authoritative metadata with GET, without refreshing the key TTL.
func (s *RedisStorage) LoadMetadata(ctx context.Context, id string) (map[string]string, error) {
	if id == "" {
		return nil, fmt.Errorf("cannot load session metadata with empty ID")
	}
	key, err := s.key(id)
	if err != nil {
		return nil, transportsession.ErrSessionNotFound
	}
	data, err := s.client.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, transportsession.ErrSessionNotFound
		}
		return nil, fmt.Errorf("failed to load session metadata: %w", err)
	}
	metadata, err := transportsession.SerializedMetadata(data)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize session metadata: %w", err)
	}
	return metadata, nil
}

// StoreIfOwner atomically replaces a session only while its ownership binding matches.
func (s *RedisStorage) StoreIfOwner(ctx context.Context, session transportsession.Session, expectedOwner string) (bool, error) {
	if session == nil || session.ID() == "" {
		return false, fmt.Errorf("cannot store nil session or empty ID")
	}
	key, err := s.key(session.ID())
	if err != nil {
		return false, err
	}
	data, err := transportsession.SerializeSession(session)
	if err != nil {
		return false, fmt.Errorf("failed to serialize session: %w", err)
	}
	ttlMilliseconds := max(s.ttl.Milliseconds(), 1)
	result, err := storeIfOwnerScript.Run(ctx, s.client, []string{key},
		transportsession.MetadataKeyIdentityBinding, expectedOwner, data, ttlMilliseconds).Int()
	if err != nil {
		return false, fmt.Errorf("failed to conditionally store session: %w", err)
	}
	return result == 1, nil
}

// Delete removes the Redis key. A missing key is not an error.
func (s *RedisStorage) Delete(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("cannot delete session with empty ID")
	}
	key, err := s.key(id)
	if err != nil {
		return nil // No session can exist under a non-canonical ID.
	}

	if err := s.client.Del(ctx, key).Err(); err != nil {
		return fmt.Errorf("failed to delete session: %w", err)
	}

	return nil
}

// DeleteIfOwner atomically removes a session only while its ownership binding matches.
func (s *RedisStorage) DeleteIfOwner(ctx context.Context, id, expectedOwner string) (bool, error) {
	if id == "" {
		return false, fmt.Errorf("cannot delete session with empty ID")
	}
	key, err := s.key(id)
	if err != nil {
		return false, nil
	}
	result, err := deleteIfOwnerScript.Run(ctx, s.client, []string{key},
		transportsession.MetadataKeyIdentityBinding, expectedOwner).Int()
	if err != nil {
		return false, fmt.Errorf("failed to conditionally delete session: %w", err)
	}
	return result == 1, nil
}

// DeleteExpired is a no-op. Redis TTL handles key expiry natively.
func (*RedisStorage) DeleteExpired(_ context.Context, _ time.Time) error {
	return nil
}

// Close closes the underlying Redis client connection.
func (s *RedisStorage) Close() error {
	return s.client.Close()
}
