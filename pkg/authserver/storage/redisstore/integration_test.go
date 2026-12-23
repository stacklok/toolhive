// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build integration

// Tests use the withIntegrationStorage helper which calls t.Parallel() internally,
// making all subtests parallel despite not having explicit t.Parallel() calls.
//
//nolint:paralleltest // parallel execution handled by withIntegrationStorage helper
package redisstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcnetwork "github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/stacklok/toolhive/pkg/authserver/server/session"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/storage/internal/storagetest"
)

// --- Constants ---

const (
	testMasterName = "mymaster"
	testACLUser    = "thvuser"
	testACLPass    = "integration-test-password"
	testRedisImage = "redis:7-alpine"
)

// --- Redis Sentinel Cluster ---

// redisSentinelCluster manages a Docker-based Redis Sentinel cluster for integration testing.
// It consists of 1 primary + 2 replicas + 3 sentinels.
type redisSentinelCluster struct {
	primary  testcontainers.Container
	replicas [2]testcontainers.Container
	sents    [3]testcontainers.Container
	net      *testcontainers.DockerNetwork

	// Host-accessible sentinel addresses (localhost:port).
	SentinelAddrs []string

	// Maps Docker-internal addresses to host-accessible addresses for the Dialer.
	addrMap map[string]string
}

// newRedisSentinelCluster creates a Redis Sentinel cluster for testing.
// Returns nil and an error if Docker is unavailable.
func newRedisSentinelCluster(ctx context.Context) (_ *redisSentinelCluster, retErr error) {
	c := &redisSentinelCluster{addrMap: make(map[string]string)}
	defer func() {
		if retErr != nil {
			_ = c.close(ctx)
		}
	}()

	// Create Docker network.
	n, err := tcnetwork.New(ctx)
	if err != nil {
		return nil, fmt.Errorf("create docker network: %w", err)
	}
	c.net = n
	netName := n.Name

	// Start primary.
	c.primary, err = startRedisNode(ctx, netName, "redis-primary", nil)
	if err != nil {
		return nil, fmt.Errorf("start primary: %w", err)
	}
	if err := configureACL(ctx, c.primary); err != nil {
		return nil, fmt.Errorf("configure ACL on primary: %w", err)
	}

	primaryIP, err := c.primary.ContainerIP(ctx)
	if err != nil {
		return nil, fmt.Errorf("get primary IP: %w", err)
	}
	primaryPort, err := c.primary.MappedPort(ctx, "6379/tcp")
	if err != nil {
		return nil, fmt.Errorf("get primary mapped port: %w", err)
	}
	c.addrMap[primaryIP+":6379"] = "localhost:" + primaryPort.Port()

	// Start replicas.
	for i := range c.replicas {
		alias := fmt.Sprintf("redis-replica-%d", i)
		c.replicas[i], err = startRedisNode(ctx, netName, alias, []string{primaryIP, "6379"})
		if err != nil {
			return nil, fmt.Errorf("start replica %d: %w", i, err)
		}
		if err := configureACL(ctx, c.replicas[i]); err != nil {
			return nil, fmt.Errorf("configure ACL on replica %d: %w", i, err)
		}
		ip, err := c.replicas[i].ContainerIP(ctx)
		if err != nil {
			return nil, fmt.Errorf("get replica %d IP: %w", i, err)
		}
		port, err := c.replicas[i].MappedPort(ctx, "6379/tcp")
		if err != nil {
			return nil, fmt.Errorf("get replica %d mapped port: %w", i, err)
		}
		c.addrMap[ip+":6379"] = "localhost:" + port.Port()
	}

	// Generate sentinel config.
	sentConf := fmt.Sprintf(
		"port 26379\nsentinel monitor %s %s 6379 2\nsentinel down-after-milliseconds %s 5000\nsentinel failover-timeout %s 10000\nsentinel parallel-syncs %s 1\n",
		testMasterName, primaryIP, testMasterName, testMasterName, testMasterName,
	)

	// Start sentinels.
	for i := range c.sents {
		c.sents[i], err = startSentinel(ctx, netName, sentConf)
		if err != nil {
			return nil, fmt.Errorf("start sentinel %d: %w", i, err)
		}
		sentPort, err := c.sents[i].MappedPort(ctx, "26379/tcp")
		if err != nil {
			return nil, fmt.Errorf("get sentinel %d mapped port: %w", i, err)
		}
		c.SentinelAddrs = append(c.SentinelAddrs, "localhost:"+sentPort.Port())
	}

	// Wait for sentinels to discover the master.
	if err := c.waitForSentinelReady(ctx); err != nil {
		return nil, fmt.Errorf("sentinel readiness: %w", err)
	}

	return c, nil
}

func startRedisNode(ctx context.Context, networkName, alias string, replicaOf []string) (testcontainers.Container, error) {
	cmd := []string{"redis-server", "--protected-mode", "no", "--port", "6379"}
	if len(replicaOf) == 2 {
		cmd = append(cmd, "--replicaof", replicaOf[0], replicaOf[1])
	}
	req := testcontainers.ContainerRequest{
		Image:        testRedisImage,
		ExposedPorts: []string{"6379/tcp"},
		Networks:     []string{networkName},
		NetworkAliases: map[string][]string{
			networkName: {alias},
		},
		Cmd:        cmd,
		WaitingFor: wait.ForLog("Ready to accept connections").WithStartupTimeout(30 * time.Second),
	}
	return testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
}

func startSentinel(ctx context.Context, networkName, config string) (testcontainers.Container, error) {
	req := testcontainers.ContainerRequest{
		Image:        testRedisImage,
		ExposedPorts: []string{"26379/tcp"},
		Networks:     []string{networkName},
		Cmd:          []string{"redis-sentinel", "/data/sentinel.conf"},
		Files: []testcontainers.ContainerFile{
			{
				Reader:            strings.NewReader(config),
				ContainerFilePath: "/data/sentinel.conf",
				FileMode:          0o664,
			},
		},
		WaitingFor: wait.ForLog("+monitor master").WithStartupTimeout(30 * time.Second),
	}
	return testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
}

func configureACL(ctx context.Context, container testcontainers.Container) error {
	exitCode, reader, err := container.Exec(ctx, []string{
		"redis-cli", "ACL", "SETUSER", testACLUser, "on",
		">" + testACLPass, "~thv:*", "&*", "+@all",
	})
	if reader != nil {
		_, _ = io.ReadAll(reader)
	}
	if err != nil {
		return err
	}
	if exitCode != 0 {
		return fmt.Errorf("ACL SETUSER exited with code %d", exitCode)
	}
	return nil
}

func (c *redisSentinelCluster) waitForSentinelReady(ctx context.Context) error {
	deadline := time.Now().Add(30 * time.Second)
	for i, addr := range c.SentinelAddrs {
		if err := waitForSentinel(ctx, addr, deadline); err != nil {
			return fmt.Errorf("sentinel %d (%s): %w", i, addr, err)
		}
	}
	return nil
}

func waitForSentinel(ctx context.Context, addr string, deadline time.Time) error {
	sentClient := redis.NewSentinelClient(&redis.Options{Addr: addr})
	defer sentClient.Close()

	for time.Now().Before(deadline) {
		master, err := sentClient.GetMasterAddrByName(ctx, testMasterName).Result()
		if err == nil && len(master) == 2 {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("did not discover master %q within deadline", testMasterName)
}

func (c *redisSentinelCluster) close(ctx context.Context) error {
	var errs []error
	for i := range c.sents {
		if c.sents[i] != nil {
			errs = append(errs, c.sents[i].Terminate(ctx))
		}
	}
	for i := range c.replicas {
		if c.replicas[i] != nil {
			errs = append(errs, c.replicas[i].Terminate(ctx))
		}
	}
	if c.primary != nil {
		errs = append(errs, c.primary.Terminate(ctx))
	}
	if c.net != nil {
		errs = append(errs, c.net.Remove(ctx))
	}
	return errors.Join(errs...)
}

// newTestClient creates a go-redis failover client with address translation.
// The custom Dialer translates Docker-internal addresses to host-mapped ports.
func (c *redisSentinelCluster) newTestClient() redis.UniversalClient {
	return redis.NewFailoverClient(&redis.FailoverOptions{
		MasterName:    testMasterName,
		SentinelAddrs: c.SentinelAddrs,
		Username:      testACLUser,
		Password:      testACLPass,
		DB:            0,
		DialTimeout:   5 * time.Second,
		ReadTimeout:   3 * time.Second,
		WriteTimeout:  3 * time.Second,
		Dialer: func(_ context.Context, network, addr string) (net.Conn, error) {
			if mapped, ok := c.addrMap[addr]; ok {
				addr = mapped
			}
			return net.DialTimeout(network, addr, 5*time.Second)
		},
	})
}

// triggerFailover forces a Sentinel failover for testing.
func (c *redisSentinelCluster) triggerFailover(ctx context.Context) error {
	sentClient := redis.NewSentinelClient(&redis.Options{Addr: c.SentinelAddrs[0]})
	defer sentClient.Close()
	return sentClient.Failover(ctx, testMasterName).Err()
}

// getMasterAddr returns the current master address as reported by Sentinel.
func (c *redisSentinelCluster) getMasterAddr(ctx context.Context) (string, error) {
	sentClient := redis.NewSentinelClient(&redis.Options{Addr: c.SentinelAddrs[0]})
	defer sentClient.Close()
	master, err := sentClient.GetMasterAddrByName(ctx, testMasterName).Result()
	if err != nil {
		return "", err
	}
	return master[0] + ":" + master[1], nil
}

// waitForFailover polls Sentinel until it reports a different master than originalAddr.
// This replaces a fixed sleep with an adaptive wait that completes as soon as failover finishes.
func (c *redisSentinelCluster) waitForFailover(ctx context.Context, originalAddr string) error {
	sentClient := redis.NewSentinelClient(&redis.Options{Addr: c.SentinelAddrs[0]})
	defer sentClient.Close()

	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		master, err := sentClient.GetMasterAddrByName(ctx, testMasterName).Result()
		if err == nil && len(master) == 2 {
			currentAddr := master[0] + ":" + master[1]
			if currentAddr != originalAddr {
				return nil
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("failover did not complete within deadline: master still at %s", originalAddr)
}

// --- Package-level Setup ---

var testCluster *redisSentinelCluster

func TestMain(m *testing.M) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	var err error
	testCluster, err = newRedisSentinelCluster(ctx)
	cancel()

	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to set up Redis Sentinel cluster: %v\n", err)
		os.Exit(1)
	}

	code := m.Run()

	if testCluster != nil {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		_ = testCluster.close(cleanupCtx)
		cleanupCancel()
	}

	os.Exit(code)
}

// --- Test Helpers ---

func withIntegrationStorage(t *testing.T, fn func(context.Context, *RedisStorage)) {
	t.Helper()
	if testCluster == nil {
		t.Skip("Redis Sentinel cluster not available")
	}
	t.Parallel()

	client := testCluster.newTestClient()
	prefix := storage.DeriveKeyPrefix("inttest", sanitizeTestName(t.Name()))
	store := NewRedisStorageWithClient(client, prefix)
	t.Cleanup(func() { _ = store.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	fn(ctx, store)
}

func sanitizeTestName(name string) string {
	return strings.NewReplacer("/", "-", " ", "_").Replace(name)
}

// --- Storage Interface: Client Operations ---

func TestIntegration_ClientOperations(t *testing.T) {
	t.Parallel()

	t.Run("register and retrieve", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			client := &mockClient{id: "int-client", scopes: []string{"openid", "profile"}}
			require.NoError(t, s.RegisterClient(ctx, client))

			retrieved, err := s.GetClient(ctx, "int-client")
			require.NoError(t, err)
			assert.Equal(t, "int-client", retrieved.GetID())
			assert.Equal(t, client.GetScopes(), retrieved.GetScopes())
		})
	})

	t.Run("get non-existent", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			_, err := s.GetClient(ctx, "no-such-client")
			requireRedisNotFoundError(t, err)
		})
	})
}

func TestIntegration_ClientAssertionJWT(t *testing.T) {
	t.Parallel()

	t.Run("unknown JTI is valid", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			require.NoError(t, s.ClientAssertionJWTValid(ctx, "test-client", "unknown-jti"))
		})
	})

	t.Run("known JTI is invalid", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			require.NoError(t, s.SetClientAssertionJWT(ctx, "test-client", "int-jti", time.Now().Add(time.Minute)))
			assert.ErrorIs(t, s.ClientAssertionJWTValid(ctx, "test-client", "int-jti"), oauth2.ErrJTIKnown)
		})
	})
}

// --- Storage Interface: Authorization Code ---

func TestIntegration_AuthorizeCodeFlow(t *testing.T) {
	t.Parallel()

	t.Run("create and get", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-ac-1", client)
			require.NoError(t, s.CreateAuthorizeCodeSession(ctx, "code-int-1", request))

			retrieved, err := s.GetAuthorizeCodeSession(ctx, "code-int-1", nil)
			require.NoError(t, err)
			assert.Equal(t, "req-ac-1", retrieved.GetID())
		})
	})

	t.Run("invalidate code", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-ac-inv", client)
			require.NoError(t, s.CreateAuthorizeCodeSession(ctx, "code-inv", request))
			require.NoError(t, s.InvalidateAuthorizeCodeSession(ctx, "code-inv"))

			retrieved, err := s.GetAuthorizeCodeSession(ctx, "code-inv", nil)
			assert.ErrorIs(t, err, oauth2.ErrInvalidatedAuthorizeCode)
			assert.NotNil(t, retrieved, "must return request with invalidated error")
		})
	})

	t.Run("get non-existent", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			_, err := s.GetAuthorizeCodeSession(ctx, "no-such-code", nil)
			requireRedisNotFoundError(t, err)
		})
	})
}

// --- Storage Interface: Access Tokens ---

func TestIntegration_AccessTokenLifecycle(t *testing.T) {
	t.Parallel()

	t.Run("create get delete", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-at-1", client)
			require.NoError(t, s.CreateAccessTokenSession(ctx, "at-sig-1", request))

			retrieved, err := s.GetAccessTokenSession(ctx, "at-sig-1", nil)
			require.NoError(t, err)
			assert.Equal(t, "req-at-1", retrieved.GetID())

			require.NoError(t, s.DeleteAccessTokenSession(ctx, "at-sig-1"))

			_, err = s.GetAccessTokenSession(ctx, "at-sig-1", nil)
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("get non-existent", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			_, err := s.GetAccessTokenSession(ctx, "no-such-at", nil)
			requireRedisNotFoundError(t, err)
		})
	})
}

// --- Storage Interface: Refresh Tokens ---

func TestIntegration_RefreshTokenLifecycle(t *testing.T) {
	t.Parallel()

	t.Run("create get delete", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-rt-1", client)
			require.NoError(t, s.CreateRefreshTokenSession(ctx, "rt-sig-1", "at-sig-1", request))

			retrieved, err := s.GetRefreshTokenSession(ctx, "rt-sig-1", nil)
			require.NoError(t, err)
			assert.Equal(t, "req-rt-1", retrieved.GetID())

			require.NoError(t, s.DeleteRefreshTokenSession(ctx, "rt-sig-1"))

			_, err = s.GetRefreshTokenSession(ctx, "rt-sig-1", nil)
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("rotation deletes access tokens and tombstones the refresh token", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-rotate", client)
			require.NoError(t, s.CreateRefreshTokenSession(ctx, "rt-rotate", "at-rotate", request))
			require.NoError(t, s.CreateAccessTokenSession(ctx, "at-rotate", request))

			require.NoError(t, s.RotateRefreshToken(ctx, "req-rotate", "rt-rotate"))

			_, err := s.GetRefreshTokenSession(ctx, "rt-rotate", nil)
			requireRedisNotFoundError(t, err)
			assert.NotErrorIs(t, err, oauth2.ErrInactiveToken)
			_, err = s.GetAccessTokenSession(ctx, "at-rotate", nil)
			requireRedisNotFoundError(t, err)

			time.Sleep(storage.RecentRotationWindow + 500*time.Millisecond)
			got, err := s.GetRefreshTokenSession(ctx, "rt-rotate", nil)
			require.ErrorIs(t, err, oauth2.ErrInactiveToken)
			require.NotNil(t, got)
			assert.Equal(t, "req-rotate", got.GetID())
		})
	})

	t.Run("rotate non-existent fails with a serialization failure", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			err := s.RotateRefreshToken(ctx, "no-req", "no-sig")
			require.ErrorIs(t, err, oauth2.ErrSerializationFailure)
		})
	})
}

// --- Storage Interface: Refresh Token Reuse ---

func TestIntegration_RefreshTokenReuse(t *testing.T) {
	t.Parallel()

	t.Run("delete of an unknown signature is not found", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			requireRedisNotFoundError(t, s.DeleteRefreshTokenSession(ctx, "unknown-sig"))
		})
	})

	t.Run("reuse after the window revokes the grant and refuses a later live token", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-reuse", client)
			require.NoError(t, s.CreateRefreshTokenSession(ctx, "rt-old", "", request))
			require.NoError(t, s.RotateRefreshToken(ctx, "req-reuse", "rt-old"))

			time.Sleep(storage.RecentRotationWindow + 500*time.Millisecond)

			got, err := s.GetRefreshTokenSession(ctx, "rt-old", nil)
			require.ErrorIs(t, err, oauth2.ErrInactiveToken)
			require.NotNil(t, got)
			assert.Equal(t, "req-reuse", got.GetID())

			require.NoError(t, s.DeleteRefreshTokenSession(ctx, "rt-old"))
			require.NoError(t, s.RevokeRefreshToken(ctx, "req-reuse"))
			ttl, err := s.client.PTTL(ctx, redisKey(s.keyPrefix, storage.KeyTypeRevokedGrant, "req-reuse")).Result()
			require.NoError(t, err)
			assert.Positive(t, ttl)
			assert.LessOrEqual(t, ttl, storage.RevokedGrantTTL)

			// A successor stored after the revocation ran.
			require.NoError(t, s.CreateRefreshTokenSession(ctx, "rt-late", "", request))
			got, err = s.GetRefreshTokenSession(ctx, "rt-late", nil)
			require.ErrorIs(t, err, oauth2.ErrInactiveToken)
			require.NotNil(t, got)
			assert.Equal(t, "req-reuse", got.GetID())

			require.NoError(t, s.DeleteRefreshTokenSession(ctx, "rt-late"))
			_, err = s.GetRefreshTokenSession(ctx, "rt-late", nil)
			requireRedisNotFoundError(t, err)

			// Another grant is unaffected.
			other := newRedisTestRequester("req-other", client)
			require.NoError(t, s.CreateRefreshTokenSession(ctx, "rt-other", "", other))
			_, err = s.GetRefreshTokenSession(ctx, "rt-other", nil)
			require.NoError(t, err)
		})
	})
}

// --- Storage Interface: Token Revocation ---

func TestIntegration_TokenRevocation(t *testing.T) {
	t.Parallel()

	t.Run("revoke access tokens by request ID", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-revoke-at", client)
			require.NoError(t, s.CreateAccessTokenSession(ctx, "at-rev-1", request))
			require.NoError(t, s.CreateAccessTokenSession(ctx, "at-rev-2", request))

			require.NoError(t, s.RevokeAccessToken(ctx, "req-revoke-at"))

			_, err := s.GetAccessTokenSession(ctx, "at-rev-1", nil)
			requireRedisNotFoundError(t, err)
			_, err = s.GetAccessTokenSession(ctx, "at-rev-2", nil)
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("revoke refresh tokens by request ID", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-revoke-rt", client)
			require.NoError(t, s.CreateRefreshTokenSession(ctx, "rt-rev-1", "at-rev-1", request))

			require.NoError(t, s.RevokeRefreshToken(ctx, "req-revoke-rt"))

			_, err := s.GetRefreshTokenSession(ctx, "rt-rev-1", nil)
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("revoke refresh tokens with grace period", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-revoke-gp", client)
			require.NoError(t, s.CreateRefreshTokenSession(ctx, "rt-gp-1", "at-gp-1", request))

			require.NoError(t, s.RevokeRefreshTokenMaybeGracePeriod(ctx, "req-revoke-gp", "rt-gp-1"))

			_, err := s.GetRefreshTokenSession(ctx, "rt-gp-1", nil)
			requireRedisNotFoundError(t, err)
		})
	})
}

// --- Storage Interface: PKCE ---

func TestIntegration_PKCEFlow(t *testing.T) {
	t.Parallel()

	t.Run("create get delete", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-pkce-1", client)
			require.NoError(t, s.CreatePKCERequestSession(ctx, "pkce-sig-1", request))

			retrieved, err := s.GetPKCERequestSession(ctx, "pkce-sig-1", nil)
			require.NoError(t, err)
			assert.Equal(t, "req-pkce-1", retrieved.GetID())

			require.NoError(t, s.DeletePKCERequestSession(ctx, "pkce-sig-1"))

			_, err = s.GetPKCERequestSession(ctx, "pkce-sig-1", nil)
			requireRedisNotFoundError(t, err)
		})
	})
}

// --- Storage Interface: Upstream Tokens ---

func TestIntegration_UpstreamTokens(t *testing.T) {
	t.Parallel()

	t.Run("store and get", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			tokens := &storage.UpstreamTokens{
				ProviderID:      "google",
				AccessToken:     "upstream-access",
				RefreshToken:    "upstream-refresh",
				IDToken:         "upstream-id",
				ExpiresAt:       time.Now().Add(time.Hour),
				UserID:          "user-up-1",
				UpstreamSubject: "google-sub",
				ClientID:        "client-up-1",
			}
			require.NoError(t, s.StoreUpstreamTokens(ctx, "sess-up-1", "provider-a", tokens))

			retrieved, err := s.GetUpstreamTokens(ctx, "sess-up-1", "provider-a")
			require.NoError(t, err)
			assert.Equal(t, "upstream-access", retrieved.AccessToken)
			assert.Equal(t, "user-up-1", retrieved.UserID)
			assert.Equal(t, "google-sub", retrieved.UpstreamSubject)
		})
	})

	t.Run("nil tokens stored and retrieved", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "sess-nil", "provider-a", nil))
			retrieved, err := s.GetUpstreamTokens(ctx, "sess-nil", "provider-a")
			require.NoError(t, err)
			assert.Nil(t, retrieved)
		})
	})

	t.Run("overwrite tokens", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "sess-ow", "provider-a", &storage.UpstreamTokens{
				AccessToken: "old", UserID: "user1", ExpiresAt: time.Now().Add(time.Hour),
			}))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "sess-ow", "provider-a", &storage.UpstreamTokens{
				AccessToken: "new", UserID: "user2", ExpiresAt: time.Now().Add(time.Hour),
			}))
			retrieved, err := s.GetUpstreamTokens(ctx, "sess-ow", "provider-a")
			require.NoError(t, err)
			assert.Equal(t, "new", retrieved.AccessToken)
			assert.Equal(t, "user2", retrieved.UserID)
		})
	})

	t.Run("expired tokens return ErrExpired with token data", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "sess-exp", "provider-a", &storage.UpstreamTokens{
				AccessToken:  "expired-token",
				RefreshToken: "expired-refresh",
				ExpiresAt:    time.Now().Add(-time.Hour),
			}))
			tokens, err := s.GetUpstreamTokens(ctx, "sess-exp", "provider-a")
			assert.ErrorIs(t, err, storage.ErrExpired)
			// Expired tokens should still return the data (needed for refresh)
			require.NotNil(t, tokens, "expired tokens should return data for refresh")
			assert.Equal(t, "expired-token", tokens.AccessToken)
			assert.Equal(t, "expired-refresh", tokens.RefreshToken)
		})
	})

	t.Run("delete", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "sess-del", "provider-a", &storage.UpstreamTokens{
				AccessToken: "del-me", ExpiresAt: time.Now().Add(time.Hour),
			}))
			require.NoError(t, s.DeleteUpstreamTokens(ctx, "sess-del"))
			_, err := s.GetUpstreamTokens(ctx, "sess-del", "provider-a")
			requireRedisNotFoundError(t, err)
		})
	})
}

func TestIntegration_RememberedConsent(t *testing.T) {
	withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
		expiry := time.Now().Add(time.Hour)
		require.NoError(t, s.StoreConsentSession(ctx, "digest", &storage.ConsentSession{UserID: "user", ProviderID: "first", ProviderSubject: "sub", ExpiresAt: expiry}))
		require.NoError(t, s.StoreClientApproval(ctx, "user", "client", &storage.ClientApproval{RedirectURI: "https://client.example/callback", Scopes: []string{"openid"}, Resource: "https://resource.example", ExpiresAt: expiry}))
		session, err := s.GetConsentSession(ctx, "digest")
		require.NoError(t, err)
		require.Equal(t, "sub", session.ProviderSubject)
		approval, err := s.GetClientApproval(ctx, "user", "client")
		require.NoError(t, err)
		require.Equal(t, []string{"openid"}, approval.Scopes)
		require.NoError(t, s.DeleteConsentSession(ctx, "digest"))
		_, err = s.GetConsentSession(ctx, "digest")
		require.ErrorIs(t, err, storage.ErrNotFound)
		_, err = s.GetClientApproval(ctx, "other", "client")
		require.ErrorIs(t, err, storage.ErrNotFound)
	})
}

// --- Storage Interface: Pending Authorization ---

func TestIntegration_PendingAuthorization(t *testing.T) {
	t.Parallel()

	makePending := func(state string) *storage.PendingAuthorization {
		return &storage.PendingAuthorization{
			ClientID: "pa-client", RedirectURI: "https://example.com/callback",
			State: "client-state", PKCEChallenge: "challenge", PKCEMethod: "S256",
			Scopes: []string{"openid"}, InternalState: state,
			UpstreamPKCEVerifier: "verifier", UpstreamNonce: "nonce",
			BrowserBindingHash: "binding-hash", CreatedAt: time.Now(),
		}
	}

	t.Run("store load delete", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			pending := makePending("int-state-1")
			require.NoError(t, s.StorePendingAuthorization(ctx, "int-state-1", pending))

			retrieved, err := s.LoadPendingAuthorization(ctx, "int-state-1")
			require.NoError(t, err)
			assert.Equal(t, "pa-client", retrieved.ClientID)
			assert.Equal(t, "challenge", retrieved.PKCEChallenge)

			require.NoError(t, s.DeletePendingAuthorization(ctx, "int-state-1"))

			_, err = s.LoadPendingAuthorization(ctx, "int-state-1")
			requireRedisNotFoundError(t, err)
		})
	})
}

// --- Storage Interface: User Management ---

func TestIntegration_UserManagement(t *testing.T) {
	t.Parallel()

	t.Run("create get delete", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			now := time.Now()
			user := &storage.User{ID: "user-int-1", CreatedAt: now, UpdatedAt: now}
			require.NoError(t, s.CreateUser(ctx, user))

			retrieved, err := s.GetUser(ctx, "user-int-1")
			require.NoError(t, err)
			assert.Equal(t, "user-int-1", retrieved.ID)

			require.NoError(t, s.DeleteUser(ctx, "user-int-1"))

			_, err = s.GetUser(ctx, "user-int-1")
			assert.ErrorIs(t, err, storage.ErrNotFound)
		})
	})

	t.Run("duplicate creation fails", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			now := time.Now()
			user := &storage.User{ID: "user-dup", CreatedAt: now, UpdatedAt: now}
			require.NoError(t, s.CreateUser(ctx, user))
			assert.ErrorIs(t, s.CreateUser(ctx, user), storage.ErrAlreadyExists)
		})
	})
}

// --- Storage Interface: Provider Identity ---

func TestIntegration_ProviderIdentity(t *testing.T) {
	t.Parallel()

	t.Run("create and get", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &storage.User{ID: "pi-user-1", CreatedAt: now, UpdatedAt: now}))

			identity := &storage.ProviderIdentity{
				UserID: "pi-user-1", ProviderID: "google",
				ProviderSubject: "google-sub-1", LinkedAt: now, LastUsedAt: now,
			}
			require.NoError(t, s.CreateProviderIdentity(ctx, identity))

			retrieved, err := s.GetProviderIdentity(ctx, "google", "google-sub-1")
			require.NoError(t, err)
			assert.Equal(t, "pi-user-1", retrieved.UserID)
			assert.Equal(t, "google", retrieved.ProviderID)
		})
	})

	t.Run("list user identities", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &storage.User{ID: "pi-user-multi", CreatedAt: now, UpdatedAt: now}))

			require.NoError(t, s.CreateProviderIdentity(ctx, &storage.ProviderIdentity{
				UserID: "pi-user-multi", ProviderID: "google", ProviderSubject: "g-sub", LinkedAt: now,
			}))
			require.NoError(t, s.CreateProviderIdentity(ctx, &storage.ProviderIdentity{
				UserID: "pi-user-multi", ProviderID: "github", ProviderSubject: "gh-sub", LinkedAt: now,
			}))

			identities, err := s.GetUserProviderIdentities(ctx, "pi-user-multi")
			require.NoError(t, err)
			assert.Len(t, identities, 2)

			providers := map[string]bool{}
			for _, id := range identities {
				providers[id.ProviderID] = true
			}
			assert.True(t, providers["google"])
			assert.True(t, providers["github"])
		})
	})

	t.Run("update last used", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &storage.User{ID: "pi-user-upd", CreatedAt: now, UpdatedAt: now}))
			require.NoError(t, s.CreateProviderIdentity(ctx, &storage.ProviderIdentity{
				UserID: "pi-user-upd", ProviderID: "google", ProviderSubject: "g-upd", LinkedAt: now,
			}))

			newTime := now.Add(time.Hour)
			require.NoError(t, s.UpdateProviderIdentityLastUsed(ctx, "google", "g-upd", newTime))

			retrieved, err := s.GetProviderIdentity(ctx, "google", "g-upd")
			require.NoError(t, err)
			assert.WithinDuration(t, newTime, retrieved.LastUsedAt, time.Second)
		})
	})

	t.Run("delete user cascades identities and tokens", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &storage.User{ID: "cascade-user", CreatedAt: now, UpdatedAt: now}))
			require.NoError(t, s.CreateProviderIdentity(ctx, &storage.ProviderIdentity{
				UserID: "cascade-user", ProviderID: "google", ProviderSubject: "cascade-sub", LinkedAt: now,
			}))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "cascade-sess", "provider-a", &storage.UpstreamTokens{
				ProviderID: "google", AccessToken: "cascade-token",
				UserID: "cascade-user", ExpiresAt: now.Add(time.Hour),
			}))

			require.NoError(t, s.DeleteUser(ctx, "cascade-user"))

			_, err := s.GetUser(ctx, "cascade-user")
			assert.ErrorIs(t, err, storage.ErrNotFound)
			_, err = s.GetProviderIdentity(ctx, "google", "cascade-sub")
			assert.ErrorIs(t, err, storage.ErrNotFound)
			_, err = s.GetUpstreamTokens(ctx, "cascade-sess", "provider-a")
			assert.ErrorIs(t, err, storage.ErrNotFound)
		})
	})
}

// --- Session Round-Trip ---

func TestIntegration_SessionRoundTrip(t *testing.T) {
	withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
		client := testClient()
		require.NoError(t, s.RegisterClient(ctx, client))

		sess := session.New("user-rt", "upstream-sess-rt", "test-client-id", session.UserClaims{})
		request := &oauth2.Request{
			ID:             "req-rt-jwt",
			RequestedAt:    time.Now(),
			Client:         client,
			RequestedScope: oauth2.Arguments{"openid"},
			GrantedScope:   oauth2.Arguments{"openid"},
			Form:           make(url.Values),
			Session:        sess,
		}

		require.NoError(t, s.CreateAccessTokenSession(ctx, "rt-jwt-sig", request))

		retrieved, err := s.GetAccessTokenSession(ctx, "rt-jwt-sig", nil)
		require.NoError(t, err)

		upstreamSess, ok := retrieved.GetSession().(session.UpstreamSession)
		require.True(t, ok, "session must implement UpstreamSession")

		claims := upstreamSess.GetJWTClaims().ToMapClaims()
		assert.Equal(t, "user-rt", claims["sub"])
		assert.Equal(t, "upstream-sess-rt", claims["tsid"])
		assert.Equal(t, "upstream-sess-rt", upstreamSess.GetIDPSessionID())
	})
}

// --- Health Check ---

func TestIntegration_Health(t *testing.T) {
	withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
		require.NoError(t, s.Health(ctx))
	})
}

// --- Sentinel-Specific Tests ---
//
// Note: Quorum-based failover detection is configured (quorum=2 of 3 sentinels)
// but not explicitly tested. A quorum test would require stopping individual
// sentinel containers to verify that failover succeeds with 2/3 sentinels and
// fails with only 1/3. This is deferred as a future enhancement.

func TestIntegration_SentinelConnection(t *testing.T) {
	if testCluster == nil {
		t.Skip("Redis Sentinel cluster not available")
	}
	t.Parallel()

	// Verify connection through Sentinel works end-to-end.
	client := testCluster.newTestClient()
	defer client.Close()

	ctx := context.Background()
	require.NoError(t, client.Ping(ctx).Err(), "should connect to Redis via Sentinel")

	// Verify we can write and read data through the Sentinel-routed connection.
	key := "thv:auth:sentinel-test:ping"
	require.NoError(t, client.Set(ctx, key, "pong", time.Minute).Err())
	val, err := client.Get(ctx, key).Result()
	require.NoError(t, err)
	assert.Equal(t, "pong", val)
}

func TestIntegration_SentinelFailover(t *testing.T) {
	if testCluster == nil {
		t.Skip("Redis Sentinel cluster not available")
	}

	ctx := context.Background()
	client := testCluster.newTestClient()
	defer client.Close()

	// Write data before failover.
	key := "thv:auth:failover-test:data"
	require.NoError(t, client.Set(ctx, key, "pre-failover", 5*time.Minute).Err())

	// Wait for replication to propagate to at least one replica.
	// WAIT blocks until the write is acknowledged by N replicas or timeout (ms).
	result, err := client.Do(ctx, "WAIT", 1, 5000).Int64()
	require.NoError(t, err)
	require.GreaterOrEqual(t, result, int64(1), "at least one replica should acknowledge the write")

	// Capture original master address before triggering failover.
	originalAddr, err := testCluster.getMasterAddr(ctx)
	require.NoError(t, err, "should get current master address from sentinel")

	// Trigger failover.
	require.NoError(t, testCluster.triggerFailover(ctx))

	// Poll Sentinel until it reports a different master, adapting to actual failover duration.
	require.NoError(t, testCluster.waitForFailover(ctx, originalAddr), "failover should complete")

	// Verify data is still accessible after failover.
	// The failover client should automatically reconnect to the new master.
	var val string
	for i := 0; i < 20; i++ {
		val, err = client.Get(ctx, key).Result()
		if err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	require.NoError(t, err, "data should be accessible after failover")
	assert.Equal(t, "pre-failover", val)

	// Verify we can write new data after failover.
	for i := 0; i < 10; i++ {
		err = client.Set(ctx, key, "post-failover", 5*time.Minute).Err()
		if err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	require.NoError(t, err, "should write after failover")
	val, err = client.Get(ctx, key).Result()
	require.NoError(t, err)
	assert.Equal(t, "post-failover", val)
}

// --- ACL Authentication Tests ---

func TestIntegration_ACLValidCredentials(t *testing.T) {
	if testCluster == nil {
		t.Skip("Redis Sentinel cluster not available")
	}
	t.Parallel()

	// The standard test client uses ACL credentials — verify operations succeed.
	client := testCluster.newTestClient()
	defer client.Close()

	ctx := context.Background()
	key := "thv:auth:acl-test:valid"
	require.NoError(t, client.Set(ctx, key, "ok", time.Minute).Err())
	val, err := client.Get(ctx, key).Result()
	require.NoError(t, err)
	assert.Equal(t, "ok", val)
}

func TestIntegration_ACLInvalidCredentials(t *testing.T) {
	if testCluster == nil {
		t.Skip("Redis Sentinel cluster not available")
	}
	t.Parallel()

	t.Run("wrong username", func(t *testing.T) {
		t.Parallel()
		client := redis.NewFailoverClient(&redis.FailoverOptions{
			MasterName:    testMasterName,
			SentinelAddrs: testCluster.SentinelAddrs,
			Username:      "wrong-user",
			Password:      testACLPass,
			DialTimeout:   3 * time.Second,
			Dialer: func(_ context.Context, network, addr string) (net.Conn, error) {
				if mapped, ok := testCluster.addrMap[addr]; ok {
					addr = mapped
				}
				return net.DialTimeout(network, addr, 3*time.Second)
			},
		})
		defer client.Close()

		err := client.Ping(context.Background()).Err()
		require.Error(t, err, "connection with wrong username should fail")
	})

	t.Run("wrong password", func(t *testing.T) {
		t.Parallel()
		client := redis.NewFailoverClient(&redis.FailoverOptions{
			MasterName:    testMasterName,
			SentinelAddrs: testCluster.SentinelAddrs,
			Username:      testACLUser,
			Password:      "wrong-password",
			DialTimeout:   3 * time.Second,
			Dialer: func(_ context.Context, network, addr string) (net.Conn, error) {
				if mapped, ok := testCluster.addrMap[addr]; ok {
					addr = mapped
				}
				return net.DialTimeout(network, addr, 3*time.Second)
			},
		})
		defer client.Close()

		err := client.Ping(context.Background()).Err()
		require.Error(t, err, "connection with wrong password should fail")
	})
}

func TestIntegration_ACLKeyPatternRestriction(t *testing.T) {
	if testCluster == nil {
		t.Skip("Redis Sentinel cluster not available")
	}
	t.Parallel()

	client := testCluster.newTestClient()
	defer client.Close()
	ctx := context.Background()

	// Operations on thv:* keys should succeed.
	require.NoError(t, client.Set(ctx, "thv:auth:acl:allowed", "yes", time.Minute).Err())

	// Operations outside thv:* should fail.
	err := client.Set(ctx, "forbidden:key", "no", time.Minute).Err()
	require.Error(t, err, "writing to non-thv: key should be denied by ACL")
}

// --- TTL Expiration Tests (Real Redis) ---

func TestIntegration_RealTTLExpiration(t *testing.T) {
	t.Parallel()

	t.Run("access token expires via Redis TTL", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			// Create token with 2-second TTL.
			request := newRedisTestRequesterWithExpiration(
				"req-ttl-at", client, oauth2.AccessToken, time.Now().Add(2*time.Second),
			)
			require.NoError(t, s.CreateAccessTokenSession(ctx, "ttl-at-sig", request))

			// Should exist immediately.
			_, err := s.GetAccessTokenSession(ctx, "ttl-at-sig", nil)
			require.NoError(t, err)

			// Wait for expiration.
			time.Sleep(3 * time.Second)

			// Should be gone.
			_, err = s.GetAccessTokenSession(ctx, "ttl-at-sig", nil)
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("JTI expires via Redis TTL", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			require.NoError(t, s.SetClientAssertionJWT(ctx, "test-client", "ttl-jti", time.Now().Add(2*time.Second)))
			assert.ErrorIs(t, s.ClientAssertionJWTValid(ctx, "test-client", "ttl-jti"), oauth2.ErrJTIKnown)

			time.Sleep(3 * time.Second)

			require.NoError(t, s.ClientAssertionJWTValid(ctx, "test-client", "ttl-jti"))
		})
	})

	t.Run("deadline in the past is refused and stays reserved", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			require.NoError(t, s.ClientAssertionJWTValid(ctx, "test-client", "refused-jti"))

			err := s.SetClientAssertionJWT(ctx, "test-client", "refused-jti", time.Now().Add(-time.Hour))

			var rfcErr *oauth2.RFC6749Error
			require.ErrorAs(t, err, &rfcErr)
			assert.Equal(t, oauth2.ErrInvalidClient.ErrorField, rfcErr.ErrorField)
			assert.ErrorIs(t, s.ClientAssertionJWTValid(ctx, "test-client", "refused-jti"), oauth2.ErrJTIKnown)
		})
	})

	t.Run("TTL matches session expiration", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			expiry := time.Now().Add(30 * time.Second)
			request := newRedisTestRequesterWithExpiration("req-ttl-check", client, oauth2.AccessToken, expiry)
			require.NoError(t, s.CreateAccessTokenSession(ctx, "ttl-check-sig", request))

			// Verify the Redis TTL on the key matches the session expiration.
			key := redisKey(s.keyPrefix, storage.KeyTypeAccess, "ttl-check-sig")
			ttl := s.client.TTL(ctx, key).Val()
			assert.InDelta(t, 30, ttl.Seconds(), 5, "Redis TTL should be close to session expiry")
		})
	})
}

// --- Concurrent Access Tests (Real Redis) ---

func TestIntegration_ConcurrentAccess(t *testing.T) {
	t.Parallel()

	t.Run("concurrent writes to different keys", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			var wg sync.WaitGroup
			for i := 0; i < 50; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					request := newRedisTestRequester(fmt.Sprintf("conc-req-%d", idx), client)
					_ = s.CreateAccessTokenSession(ctx, fmt.Sprintf("conc-at-%d", idx), request)
				}(i)
			}
			wg.Wait()

			// Verify all tokens exist.
			for i := 0; i < 50; i++ {
				_, err := s.GetAccessTokenSession(ctx, fmt.Sprintf("conc-at-%d", i), nil)
				require.NoError(t, err, "token %d should exist", i)
			}
		})
	})

	t.Run("concurrent reads and writes", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			// Preload data.
			for i := 0; i < 10; i++ {
				request := newRedisTestRequester(fmt.Sprintf("pre-%d", i), client)
				require.NoError(t, s.CreateAccessTokenSession(ctx, fmt.Sprintf("pre-%d", i), request))
			}

			var wg sync.WaitGroup
			for i := 0; i < 50; i++ {
				wg.Add(2)
				go func(idx int) {
					defer wg.Done()
					request := newRedisTestRequester(fmt.Sprintf("rw-req-%d", idx), client)
					_ = s.CreateAccessTokenSession(ctx, fmt.Sprintf("rw-at-%d", idx), request)
				}(i)
				go func(idx int) {
					defer wg.Done()
					_, _ = s.GetAccessTokenSession(ctx, fmt.Sprintf("pre-%d", idx%10), nil)
				}(i)
			}
			wg.Wait()
		})
	})

	t.Run("concurrent client registration and lookup", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			numClients := 25

			var wg sync.WaitGroup
			for i := 0; i < numClients; i++ {
				wg.Add(2)
				go func(idx int) {
					defer wg.Done()
					_ = s.RegisterClient(ctx, &mockClient{id: fmt.Sprintf("conc-cl-%d", idx)})
				}(i)
				go func(idx int) {
					defer wg.Done()
					_, _ = s.GetClient(ctx, fmt.Sprintf("conc-cl-%d", idx))
				}(i)
			}
			wg.Wait()

			// Verify all clients exist.
			for i := 0; i < numClients; i++ {
				cl, err := s.GetClient(ctx, fmt.Sprintf("conc-cl-%d", i))
				require.NoError(t, err, "client %d should exist", i)
				assert.Equal(t, fmt.Sprintf("conc-cl-%d", i), cl.GetID())
			}
		})
	})
}

// --- Unicode and Edge Case Tests ---

func TestIntegration_UnicodeInIdentifiers(t *testing.T) {
	withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
		now := time.Now()

		// Create user with Unicode ID.
		userID := "user-日本語-émojis-🎉"
		require.NoError(t, s.CreateUser(ctx, &storage.User{ID: userID, CreatedAt: now, UpdatedAt: now}))

		retrieved, err := s.GetUser(ctx, userID)
		require.NoError(t, err)
		assert.Equal(t, userID, retrieved.ID)

		// Create provider identity with Unicode subject.
		require.NoError(t, s.CreateProviderIdentity(ctx, &storage.ProviderIdentity{
			UserID: userID, ProviderID: "keycloak",
			ProviderSubject: "sub-données-中文", LinkedAt: now,
		}))

		pi, err := s.GetProviderIdentity(ctx, "keycloak", "sub-données-中文")
		require.NoError(t, err)
		assert.Equal(t, userID, pi.UserID)
		assert.Equal(t, "sub-données-中文", pi.ProviderSubject)
	})
}

// --- Legacy Data Migration (Real Redis) ---
//
// These tests verify the one-shot bulk migration against real Redis,
// catching SCAN behavior, pipeline atomicity, and TTL handling that
// miniredis may not reproduce faithfully.

func TestIntegration_MigrateLegacyUpstreamData(t *testing.T) {
	t.Parallel()

	t.Run("full migration lifecycle", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			// Seed a user (needed for DeleteUser cascade test later).
			userID := "migrate-user"
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &storage.User{ID: userID, CreatedAt: now, UpdatedAt: now}))

			// Seed a legacy upstream token key: upstream:{sessionID} (no provider suffix).
			sessionID := "legacy-sess-1"
			legacyTokenKey := redisKey(s.keyPrefix, storage.KeyTypeUpstream, sessionID)
			legacyTokenJSON := fmt.Sprintf(
				`{"provider_id":"oidc","access_token":"legacy-at","refresh_token":"legacy-rt","id_token":"legacy-idt","expires_at":0,"user_id":"%s","upstream_subject":"upstream-sub","client_id":"test-client"}`,
				userID,
			)
			require.NoError(t, s.client.Set(ctx, legacyTokenKey, legacyTokenJSON, time.Hour).Err())

			// Seed a legacy provider identity: provider:4:oidc:{subject}
			legacyIdentityKey := redisProviderKey(s.keyPrefix, "oidc", "upstream-sub")
			legacyIdentityJSON := fmt.Sprintf(
				`{"user_id":"%s","provider_id":"oidc","provider_subject":"upstream-sub","linked_at":%d,"last_used_at":%d}`,
				userID, now.Unix(), now.Unix(),
			)
			require.NoError(t, s.client.Set(ctx, legacyIdentityKey, legacyIdentityJSON, 0).Err())

			// Also add the legacy identity to the user's provider set (as origin/main would).
			userProviderSetKey := redisSetKey(s.keyPrefix, storage.KeyTypeUserProviders, userID)
			require.NoError(t, s.client.SAdd(ctx, userProviderSetKey, legacyIdentityKey).Err())

			// --- Run migration ---
			require.NoError(t, s.MigrateLegacyUpstreamData(ctx, "default", "oidc"))

			// --- Verify token migration ---

			// Legacy key should be gone.
			exists, err := s.client.Exists(ctx, legacyTokenKey).Result()
			require.NoError(t, err)
			assert.Equal(t, int64(0), exists, "legacy token key should be deleted after migration")

			// Token should be readable under the new key format.
			tokens, err := s.GetUpstreamTokens(ctx, sessionID, "default")
			require.NoError(t, err)
			require.NotNil(t, tokens)
			assert.Equal(t, "legacy-at", tokens.AccessToken)
			assert.Equal(t, "legacy-rt", tokens.RefreshToken)
			assert.Equal(t, "default", tokens.ProviderID, "ProviderID should be patched to logical name")
			assert.Equal(t, userID, tokens.UserID)
			assert.Equal(t, "upstream-sub", tokens.UpstreamSubject)
			assert.Equal(t, "test-client", tokens.ClientID)

			// Session index set should contain the new key.
			idxKey := redisSetKey(s.keyPrefix, storage.KeyTypeUpstreamIdx, sessionID)
			newTokenKey := redisUpstreamKey(s.keyPrefix, sessionID, "default")
			isMember, err := s.client.SIsMember(ctx, idxKey, newTokenKey).Result()
			require.NoError(t, err)
			assert.True(t, isMember, "session index should contain the migrated token key")

			// User:upstream reverse index should contain the new key (for DeleteUser cascade).
			userUpstreamKey := redisSetKey(s.keyPrefix, storage.KeyTypeUserUpstream, userID)
			isMember, err = s.client.SIsMember(ctx, userUpstreamKey, newTokenKey).Result()
			require.NoError(t, err)
			assert.True(t, isMember, "user:upstream set should contain the migrated token key")

			// --- Verify identity migration ---

			// New identity should be readable under the logical provider name.
			identity, err := s.GetProviderIdentity(ctx, "default", "upstream-sub")
			require.NoError(t, err)
			assert.Equal(t, userID, identity.UserID)
			assert.Equal(t, "default", identity.ProviderID)

			// Legacy identity should still exist (not deleted for safe rollback).
			legacyIdentity, err := s.GetProviderIdentity(ctx, "oidc", "upstream-sub")
			require.NoError(t, err)
			assert.Equal(t, userID, legacyIdentity.UserID, "legacy identity should be preserved")

			// --- Verify DeleteUser cascade includes migrated token ---
			require.NoError(t, s.DeleteUser(ctx, userID))

			_, err = s.GetUpstreamTokens(ctx, sessionID, "default")
			assert.ErrorIs(t, err, storage.ErrNotFound, "migrated token should be removed by DeleteUser cascade")

			_, err = s.GetUser(ctx, userID)
			assert.ErrorIs(t, err, storage.ErrNotFound)
		})
	})

	t.Run("idempotent: second run is a no-op", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			// Seed and migrate.
			legacyKey := redisKey(s.keyPrefix, storage.KeyTypeUpstream, "idem-sess")
			legacyJSON := `{"provider_id":"oidc","access_token":"idem-at","expires_at":0,"user_id":"u1","upstream_subject":"s1","client_id":"c1"}`
			require.NoError(t, s.client.Set(ctx, legacyKey, legacyJSON, time.Hour).Err())

			require.NoError(t, s.MigrateLegacyUpstreamData(ctx, "default", "oidc"))

			// Verify migrated.
			tokens, err := s.GetUpstreamTokens(ctx, "idem-sess", "default")
			require.NoError(t, err)
			assert.Equal(t, "idem-at", tokens.AccessToken)

			// Run migration again — should be a no-op.
			require.NoError(t, s.MigrateLegacyUpstreamData(ctx, "default", "oidc"))

			// Token should still be there, unchanged.
			tokens, err = s.GetUpstreamTokens(ctx, "idem-sess", "default")
			require.NoError(t, err)
			assert.Equal(t, "idem-at", tokens.AccessToken)
		})
	})

	t.Run("no legacy data is a clean no-op", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			// Run migration on an empty store — should succeed silently.
			require.NoError(t, s.MigrateLegacyUpstreamData(ctx, "default", "oidc"))
		})
	})

	t.Run("TTL preserved during migration", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			legacyKey := redisKey(s.keyPrefix, storage.KeyTypeUpstream, "ttl-sess")
			legacyJSON := `{"provider_id":"oidc","access_token":"ttl-at","expires_at":0,"user_id":"u1","upstream_subject":"s1","client_id":"c1"}`
			require.NoError(t, s.client.Set(ctx, legacyKey, legacyJSON, 30*time.Second).Err())

			require.NoError(t, s.MigrateLegacyUpstreamData(ctx, "default", "oidc"))

			// Verify the new key has a TTL close to the original.
			newKey := redisUpstreamKey(s.keyPrefix, "ttl-sess", "default")
			ttl := s.client.TTL(ctx, newKey).Val()
			assert.InDelta(t, 30, ttl.Seconds(), 5, "migrated key TTL should be close to original")
		})
	})

	t.Run("SCAN pagination with >100 legacy keys", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			// Seed 150 legacy keys to force at least 2 SCAN iterations (batch size = 100).
			const keyCount = 150
			for i := 0; i < keyCount; i++ {
				legacyKey := redisKey(s.keyPrefix, storage.KeyTypeUpstream, fmt.Sprintf("page-sess-%d", i))
				data := fmt.Sprintf(
					`{"provider_id":"oidc","access_token":"at-%d","expires_at":0,"user_id":"u-%d","upstream_subject":"s-%d","client_id":"c-%d"}`,
					i, i, i, i,
				)
				require.NoError(t, s.client.Set(ctx, legacyKey, data, time.Hour).Err())
			}

			require.NoError(t, s.MigrateLegacyUpstreamData(ctx, "default", "oidc"))

			// Every legacy key should have been migrated.
			for i := 0; i < keyCount; i++ {
				tokens, err := s.GetUpstreamTokens(ctx, fmt.Sprintf("page-sess-%d", i), "default")
				require.NoError(t, err, "key %d should be migrated", i)
				assert.Equal(t, fmt.Sprintf("at-%d", i), tokens.AccessToken)
				assert.Equal(t, "default", tokens.ProviderID)
			}

			// No legacy keys should remain.
			for i := 0; i < keyCount; i++ {
				legacyKey := redisKey(s.keyPrefix, storage.KeyTypeUpstream, fmt.Sprintf("page-sess-%d", i))
				exists, err := s.client.Exists(ctx, legacyKey).Result()
				require.NoError(t, err)
				assert.Equal(t, int64(0), exists, "legacy key %d should be deleted", i)
			}
		})
	})

	t.Run("new-format keys not touched by migration", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			// Store a token via the normal write path (new format).
			require.NoError(t, s.StoreUpstreamTokens(ctx, "new-sess", "github", &storage.UpstreamTokens{
				ProviderID: "github", AccessToken: "new-at",
				UserID: "u1", ExpiresAt: time.Now().Add(time.Hour),
			}))

			require.NoError(t, s.MigrateLegacyUpstreamData(ctx, "default", "oidc"))

			// The new-format token should be unchanged.
			tokens, err := s.GetUpstreamTokens(ctx, "new-sess", "github")
			require.NoError(t, err)
			assert.Equal(t, "new-at", tokens.AccessToken)
			assert.Equal(t, "github", tokens.ProviderID, "new-format token ProviderID should be untouched")
		})
	})
}

// --- DCR Credentials ---
//
// storagetest.DCRFixtureKey is the canonical DCR fixture key shared by unit
// and integration tests.

func TestIntegration_DCRCredentials_RoundTrip(t *testing.T) {
	t.Parallel()

	t.Run("store and get all fields", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			createdAt := time.Now().Truncate(time.Second)
			expiresAt := createdAt.Add(24 * time.Hour)

			creds := &storage.DCRCredentials{
				Key:                     storagetest.DCRFixtureKey(),
				ProviderName:            "atlassian",
				ClientID:                "client-int-abc",
				ClientSecret:            "secret-int-xyz",
				TokenEndpointAuthMethod: "client_secret_basic",
				RegistrationAccessToken: "rat-int-123",
				RegistrationClientURI:   "https://idp.example.com/register/client-int-abc",
				AuthorizationEndpoint:   "https://idp.example.com/authorize",
				TokenEndpoint:           "https://idp.example.com/token",
				CreatedAt:               createdAt,
				ClientSecretExpiresAt:   expiresAt,
			}

			authoritative, err := s.StoreDCRCredentialsIfAbsent(ctx, creds)
			require.NoError(t, err)
			assert.Equal(t, *creds, *authoritative)

			got, err := s.GetDCRCredentials(ctx, creds.Key)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, *creds, *got)
		})
	})

	t.Run("get non-existent", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			_, err := s.GetDCRCredentials(ctx, storagetest.DCRFixtureKey())
			requireRedisNotFoundError(t, err)
		})
	})
}

func TestIntegration_DCRCredentials_DistinctKeysCoexist(t *testing.T) {
	withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
		mkKey := func(issuer, upstreamID, redirect string, scopes []string) storage.DCRKey {
			return storage.DCRKey{Issuer: issuer, UpstreamID: upstreamID, RedirectURI: redirect, ScopesHash: storage.ScopesHash(scopes)}
		}
		mk := func(key storage.DCRKey, clientID string) *storage.DCRCredentials {
			return &storage.DCRCredentials{
				Key:                   key,
				ClientID:              clientID,
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
			}
		}
		entries := []*storage.DCRCredentials{
			mk(mkKey("https://idp-a.example.com", "https://up-a", "https://x/cb", []string{"openid"}), "a"),
			mk(mkKey("https://idp-b.example.com", "https://up-a", "https://x/cb", []string{"openid"}), "b"),
			mk(mkKey("https://idp-a.example.com", "https://up-a", "https://y/cb", []string{"openid"}), "c"),
			mk(mkKey("https://idp-a.example.com", "https://up-a", "https://x/cb", []string{"openid", "email"}), "d"),
			// Differs from entry "a" only by UpstreamID — the two-upstreams-in-
			// one-authserver shape that collided before #5823.
			mk(mkKey("https://idp-a.example.com", "https://up-b", "https://x/cb", []string{"openid"}), "e"),
		}
		for _, e := range entries {
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, e)
			require.NoError(t, err)
		}

		for _, want := range entries {
			got, err := s.GetDCRCredentials(ctx, want.Key)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, want.ClientID, got.ClientID)
		}
	})
}

// TestIntegration_DCRCredentials_FirstClaimWins pins the create-if-absent
// WATCH/MULTI claim against a real Redis Sentinel cluster: a second
// StoreDCRCredentialsIfAbsent for a key that already holds a value must not
// overwrite it, and the loser must get back the winner's credentials.
func TestIntegration_DCRCredentials_FirstClaimWins(t *testing.T) {
	withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
		key := storagetest.DCRFixtureKey()
		mk := func(clientID string) *storage.DCRCredentials {
			return &storage.DCRCredentials{
				Key:                   key,
				ClientID:              clientID,
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
			}
		}

		first, err := s.StoreDCRCredentialsIfAbsent(ctx, mk("first"))
		require.NoError(t, err)
		assert.Equal(t, "first", first.ClientID)

		second, err := s.StoreDCRCredentialsIfAbsent(ctx, mk("second"))
		require.NoError(t, err)
		assert.Equal(t, "first", second.ClientID,
			"the loser must get back the winner's credentials, not its own")

		got, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, "first", got.ClientID)
	})
}

// TestIntegration_DCRCredentials_UpdateIfPresent pins the
// UpdateDCRCredentialsIfPresent SET XX path against a real Redis Sentinel
// cluster (miniredis's SET flag and TTL semantics only approximate it): an
// existing row is rewritten in place with a refreshed TTL, and an update to an
// absent key returns a wrapped not-found without creating the row.
func TestIntegration_DCRCredentials_UpdateIfPresent(t *testing.T) {
	t.Parallel()

	t.Run("replaces existing row and refreshes TTL", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			key := storagetest.DCRFixtureKey()
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, &storage.DCRCredentials{
				Key:                   key,
				ClientID:              "client-int-abc",
				ClientSecret:          "secret-original",
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
				// Stored persistent (no expiry).
			})
			require.NoError(t, err)

			future := time.Now().Add(24 * time.Hour).Truncate(time.Second)
			updated := &storage.DCRCredentials{
				Key:                     key,
				ClientID:                "client-int-abc",
				ClientSecret:            "secret-rotated",
				TokenEndpointAuthMethod: "client_secret_basic",
				AuthorizationEndpoint:   "https://idp.example.com/auth",
				TokenEndpoint:           "https://idp.example.com/token",
				ClientSecretExpiresAt:   future,
			}
			got, err := s.UpdateDCRCredentialsIfPresent(ctx, updated)
			require.NoError(t, err)
			assert.Equal(t, *updated, *got)

			reread, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)
			assert.Equal(t, "secret-rotated", reread.ClientSecret)
			assert.Equal(t, future.Unix(), reread.ClientSecretExpiresAt.Unix(),
				"update must refresh the row's expiry from the incoming creds")

			// Wire-level TTL check against the real cluster: the row was stored
			// persistent (no TTL), so this proves the update actually applied a
			// positive Redis TTL derived from the incoming future expiry —
			// something miniredis-based unit tests only approximate.
			ttl, err := s.client.TTL(ctx, redisDCRKey(s.keyPrefix, key)).Result()
			require.NoError(t, err)
			assert.Greater(t, ttl, time.Duration(0),
				"update with a future expiry must set a positive TTL on the real cluster")
			assert.LessOrEqual(t, ttl, 24*time.Hour)
		})
	})

	t.Run("absent key returns not-found and does not create", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			key := storagetest.DCRFixtureKey()
			_, err := s.UpdateDCRCredentialsIfPresent(ctx, &storage.DCRCredentials{
				Key:                   key,
				ClientID:              "client-int-abc",
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
			})
			requireRedisNotFoundError(t, err)

			_, getErr := s.GetDCRCredentials(ctx, key)
			requireRedisNotFoundError(t, getErr)
		})
	})
}

// TestIntegration_DCRCredentials_UpdateIfUnchanged pins the
// UpdateDCRCredentialsIfUnchanged WATCH/MULTI path against a real Redis
// Sentinel cluster: an unchanged row is overwritten with a TTL derived from the
// incoming creds, and a row replaced after the caller's read is refused and
// left intact.
func TestIntegration_DCRCredentials_UpdateIfUnchanged(t *testing.T) {
	t.Parallel()

	t.Run("unchanged row is overwritten and TTL applied", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			key := storagetest.DCRFixtureKey()
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, storagetest.DCRCASFixture(key, "original"))
			require.NoError(t, err)
			expected, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)

			replacement := storagetest.DCRCASFixture(key, "replacement")
			replacement.ClientSecretExpiresAt = time.Now().Add(24 * time.Hour).Truncate(time.Second)
			_, err = s.UpdateDCRCredentialsIfUnchanged(ctx, replacement, expected)
			require.NoError(t, err)

			reread, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)
			assert.Equal(t, "replacement", reread.ClientSecret)

			ttl, err := s.client.TTL(ctx, redisDCRKey(s.keyPrefix, key)).Result()
			require.NoError(t, err)
			assert.Greater(t, ttl, time.Duration(0))
			assert.LessOrEqual(t, ttl, 24*time.Hour)
		})
	})

	t.Run("changed row is refused and left intact", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			key := storagetest.DCRFixtureKey()
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, storagetest.DCRCASFixture(key, "original"))
			require.NoError(t, err)
			stale, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)

			_, err = s.UpdateDCRCredentialsIfPresent(ctx, storagetest.DCRCASFixture(key, "newer"))
			require.NoError(t, err)

			_, err = s.UpdateDCRCredentialsIfUnchanged(ctx, storagetest.DCRCASFixture(key, "stale-writer"), stale)
			require.ErrorIs(t, err, storage.ErrDCRCredentialsChanged)

			reread, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)
			assert.Equal(t, "newer", reread.ClientSecret)
		})
	})
}

// TestIntegration_DCRCredentials_TTL pins the RFC 7591 §3.2.1 TTL contract
// against a real Redis Sentinel cluster: TTL command observes the expected
// state for both the expiring and the never-expires cases. The unit-level
// miniredis test pins the in-process behaviour; this test pins the wire
// behaviour against real Redis where TTL returns -1 for "no TTL" and -2 for
// "key does not exist".
func TestIntegration_DCRCredentials_TTL(t *testing.T) {
	t.Parallel()

	t.Run("non-zero expiry sets observable TTL", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			key := storagetest.DCRFixtureKey()
			expires := time.Now().Add(24 * time.Hour).Truncate(time.Second)
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, &storage.DCRCredentials{
				Key:                   key,
				ClientID:              "client-with-expiry",
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
				ClientSecretExpiresAt: expires,
			})
			require.NoError(t, err)

			ttl, err := s.client.TTL(ctx, redisDCRKey(s.keyPrefix, key)).Result()
			require.NoError(t, err)
			assert.Greater(t, ttl, time.Duration(0), "TTL must be positive when ClientSecretExpiresAt is in the future")
			// Allow 1 second of slack: the wall-clock value is truncated to
			// second precision and Redis itself reports TTL with second
			// granularity, so an exact 24h bound would be off by up to a
			// second on busy CI without changing the underlying behaviour.
			assert.LessOrEqual(t, ttl, 24*time.Hour+time.Second, "TTL must not exceed the configured expiry window")
		})
	})

	t.Run("zero expiry means no TTL", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			key := storagetest.DCRFixtureKey()
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, &storage.DCRCredentials{
				Key:                   key,
				ClientID:              "client-no-expiry",
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
				// ClientSecretExpiresAt deliberately zero.
			})
			require.NoError(t, err)

			ttl, err := s.client.TTL(ctx, redisDCRKey(s.keyPrefix, key)).Result()
			require.NoError(t, err)
			// go-redis maps Redis "TTL -1" (no expiry) to time.Duration(-1).
			assert.Equal(t, time.Duration(-1), ttl, "real Redis must report -1 for a row stored without a TTL")
		})
	})
}

// TestIntegration_DCRCredentials_ConcurrentAccess pins race-freedom against
// real Redis. Mirrors the unit-test sibling (overlapping + disjoint
// keyspaces) using the shared runDCRConcurrentAccess helper from
// redis_test.go (visible across build tags), with a longer timeout to
// absorb real-Redis network latency. Run with -race to validate the
// data-race detector is clean.
func TestIntegration_DCRCredentials_ConcurrentAccess(t *testing.T) {
	t.Parallel()

	t.Run("overlapping_key", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			runDCRConcurrentAccess(ctx, t, s, dcrConcurrentOverlappingKey, 30*time.Second)
		})
	})

	t.Run("disjoint_keys", func(t *testing.T) {
		withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
			runDCRConcurrentAccess(ctx, t, s, dcrConcurrentDisjointKeys, 30*time.Second)
		})
	})
}

// --- Storage Interface: Exchange Grants ---

func TestIntegration_ExchangeGrantConcurrentCreateOneJTI(t *testing.T) {
	withIntegrationStorage(t, func(ctx context.Context, s *RedisStorage) {
		const workers = 20
		now := time.Now()

		var ready, done sync.WaitGroup
		start := make(chan struct{})
		errs := make([]error, workers)
		ready.Add(workers)
		done.Add(workers)
		for i := 0; i < workers; i++ {
			go func() {
				defer done.Done()
				g := &storage.ExchangeGrant{
					Signature:          fmt.Sprintf("sig-%d", i),
					ClientID:           "client-a",
					Subject:            "user-1",
					SourceIssuer:       "https://issuer.example",
					SourceJTI:          "shared-jti",
					SourceExpiresAt:    now.Add(10 * time.Minute),
					IssuableTokenTypes: []string{"urn:ietf:params:oauth:token-type:refresh_token"},
					CreatedAt:          now,
					ExpiresAt:          now.Add(time.Hour),
				}
				ready.Done()
				<-start
				errs[i] = s.CreateExchangeGrant(ctx, g)
			}()
		}
		ready.Wait()
		close(start)
		done.Wait()

		var created []string
		for i, err := range errs {
			switch {
			case err == nil:
				created = append(created, fmt.Sprintf("sig-%d", i))
			case errors.Is(err, oauth2.ErrJTIKnown):
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}
		require.Len(t, created, 1, "exactly one create must win the jti")

		for i := 0; i < workers; i++ {
			sig := fmt.Sprintf("sig-%d", i)
			_, err := s.GetExchangeGrant(ctx, sig)
			if sig == created[0] {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, storage.ErrNotFound, sig)
			}
		}
	})
}
