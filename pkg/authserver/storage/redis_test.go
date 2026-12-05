// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Tests use the withRedisStorage helper which calls t.Parallel() internally,
// making all subtests parallel despite not having explicit t.Parallel() calls.
//
//nolint:paralleltest // parallel execution handled by withRedisStorage helper
package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	miniserver "github.com/alicebob/miniredis/v2/server"
	"github.com/go-jose/go-jose/v4"
	"github.com/ory/fosite"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"

	"github.com/stacklok/toolhive-core/redisconn"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authserver/server/session"
	"github.com/stacklok/toolhive/pkg/oauthproto"
	"github.com/stacklok/toolhive/pkg/oauthproto/cimd"
)

// withRedisClock sets the clock that drives DCR cap index scores and every
// exchange grant TTL and expiry decision. It also stamps the refresh token
// rotation time and measures the rotation window. Tests use it to keep the
// clock in step with miniredis's key TTLs.
func withRedisClock(now func() time.Time) RedisStorageOption {
	return func(s *RedisStorage) {
		s.now = now
	}
}

// --- Test Helpers ---

func newTestRedisStorage(t *testing.T) (*RedisStorage, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})

	storage := NewRedisStorageWithClient(client, "test:auth:")
	return storage, mr
}

// errSimulatedConnectionFailure is what newUnreachableRedisClient's dialer returns.
var errSimulatedConnectionFailure = errors.New("simulated connection failure")

// newUnreachableRedisClient returns a client whose every dial fails. Tests that
// need a connection failure use it instead of closing a miniredis and dialing
// the freed address: that port can be handed to another parallel test's
// miniredis, which then answers the command and hides the failure.
func newUnreachableRedisClient(t *testing.T) *redis.Client {
	t.Helper()

	client := redis.NewClient(&redis.Options{
		Addr: "unreachable.invalid:6379", // never dialed; Dialer always fails
		Dialer: func(context.Context, string, string) (net.Conn, error) {
			return nil, errSimulatedConnectionFailure
		},
		DialerRetries: 1,
		MaxRetries:    -1,
	})
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func withRedisStorage(t *testing.T, fn func(context.Context, *RedisStorage, *miniredis.Miniredis)) {
	t.Helper()
	t.Parallel()
	storage, mr := newTestRedisStorage(t)
	t.Cleanup(func() {
		_ = storage.Close()
		mr.Close()
	})
	fn(context.Background(), storage, mr)
}

// withClockedRedisStorage is withRedisStorage with a storage clock the test
// moves by hand. The clock drives the rotation window; miniredis's FastForward
// drives key TTLs.
func withClockedRedisStorage(t *testing.T, fn func(context.Context, *RedisStorage, *miniredis.Miniredis, *manualClock)) {
	t.Helper()
	t.Parallel()
	mr := miniredis.RunT(t)
	clock := newManualClock()
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	s := NewRedisStorageWithClient(client, "test:auth:", withRedisClock(clock.Now))
	t.Cleanup(func() {
		_ = s.Close()
		mr.Close()
	})
	fn(context.Background(), s, mr, clock)
}

// newRedisTestRequester creates a fosite.Request with a real session.Session
// that can be properly serialized/deserialized through JSON for Redis storage.
func newRedisTestRequester(id string, client fosite.Client) fosite.Requester {
	return &fosite.Request{
		ID:                id,
		RequestedAt:       time.Now(),
		Client:            client,
		RequestedScope:    fosite.Arguments{"openid", "profile"},
		GrantedScope:      fosite.Arguments{"openid"},
		RequestedAudience: fosite.Arguments{},
		GrantedAudience:   fosite.Arguments{},
		Form:              make(url.Values),
		Session:           session.New("test-subject", "", "", session.UserClaims{}),
	}
}

// newRedisTestRequesterWithExpiration creates a fosite.Request with a real session.Session
// and a specific expiration time for the given token type.
func newRedisTestRequesterWithExpiration(id string, client fosite.Client, tokenType fosite.TokenType, expiresAt time.Time) fosite.Requester {
	sess := session.New("test-subject", "", "", session.UserClaims{})
	sess.SetExpiresAt(tokenType, expiresAt)
	return &fosite.Request{
		ID:                id,
		RequestedAt:       time.Now(),
		Client:            client,
		RequestedScope:    fosite.Arguments{"openid", "profile"},
		GrantedScope:      fosite.Arguments{"openid"},
		RequestedAudience: fosite.Arguments{},
		GrantedAudience:   fosite.Arguments{},
		Form:              make(url.Values),
		Session:           sess,
	}
}

func requireRedisNotFoundError(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrNotFound, "should match storage.ErrNotFound")
	assert.ErrorIs(t, err, fosite.ErrNotFound, "should match fosite.ErrNotFound")
}

// newDCRClient builds a DCR-issued client via the real registration.New path so
// TTL tests exercise the registration.DCRIssued marker that gates the TTL. It
// fails the test (not silently works around it) if registration.New ever stops
// marking its output DCR-issued.
func newDCRClient(t *testing.T, id, method, secret string) fosite.Client {
	t.Helper()
	client, err := registration.New(registration.Config{
		ID:                      id,
		TokenEndpointAuthMethod: method,
		Secret:                  secret,
		RedirectURIs:            []string{"http://127.0.0.1/callback"},
	})
	require.NoError(t, err)
	require.True(t, registration.DCRIssued(client), "registration.New must return a DCR-issued client")
	return client
}

// --- Configuration Tests ---

// TestNewRedisStorage_Validation covers the auth-server-specific invariants
// enforced by NewRedisStorage. Connection-mode topology (Addr XOR Sentinel,
// cluster requires Addr, sentinel master name and addresses) and credentials
// are validated by the shared toolhive-core redisconn package and exercised in its
// own tests; NewRedisStorage does not mandate a password.
func TestNewRedisStorage_Validation(t *testing.T) {
	t.Parallel()

	validCfg := func() redisconn.Config {
		return redisconn.Config{Addr: "localhost:6379", Username: "user", Password: "pass"}
	}

	tests := []struct {
		name      string
		cfg       redisconn.Config
		keyPrefix string
		wantErr   string
	}{
		{
			name:      "missing key prefix",
			cfg:       validCfg(),
			keyPrefix: "",
			wantErr:   "key prefix is required",
		},
	}

	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewRedisStorage(ctx, tt.cfg, tt.keyPrefix)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestNewRedisStorage_ConnectionFailure(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  redisconn.Config
	}{
		{
			name: "sentinel mode",
			cfg: redisconn.Config{
				SentinelConfig: &redisconn.SentinelConfig{
					MasterName:    "mymaster",
					SentinelAddrs: []string{"localhost:99999"}, // Invalid port
				},
				Username:    "user",
				Password:    "pass",
				DialTimeout: 100 * time.Millisecond,
			},
		},
		{
			name: "standalone mode",
			cfg: redisconn.Config{
				Addr:        "localhost:19999",
				Username:    "user",
				Password:    "pass",
				DialTimeout: 100 * time.Millisecond,
			},
		},
		{
			name: "cluster mode",
			cfg: redisconn.Config{
				Addr:        "localhost:19998",
				ClusterMode: true,
				Username:    "user",
				Password:    "pass",
				DialTimeout: 100 * time.Millisecond,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
			t.Cleanup(cancel)

			_, err := NewRedisStorage(ctx, tt.cfg, "test:")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "failed to connect")
		})
	}
}

func TestNewRedisStorage_Standalone_WithMiniredis(t *testing.T) {
	t.Parallel()

	mr := miniredis.RunT(t)
	// Register a non-default ACL user. miniredis enforces ACL when credentials are
	// supplied, so we use RequireUserAuth to match the configured username/password.
	mr.RequireUserAuth("testuser", "testpass")

	cfg := redisconn.Config{
		Addr:     mr.Addr(),
		Username: "testuser",
		Password: "testpass",
	}

	ctx := context.Background()
	s, err := NewRedisStorage(ctx, cfg, "test:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	require.NoError(t, s.Health(ctx))
}

// TestNewRedisStorage_Standalone_Passwordless verifies that an auth-disabled
// Redis (no ACL) is accepted, matching toolhive-core's Config contract where
// Password "may be empty when the server does not require authentication".
func TestNewRedisStorage_Standalone_Passwordless(t *testing.T) {
	t.Parallel()

	mr := miniredis.RunT(t) // no RequireUserAuth → auth disabled

	cfg := redisconn.Config{Addr: mr.Addr()}

	ctx := context.Background()
	s, err := NewRedisStorage(ctx, cfg, "test:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	require.NoError(t, s.Health(ctx))
}

// --- Client Tests ---

func TestRedisStorage_Client(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		clientID string
		setup    func(context.Context, *RedisStorage)
		wantErr  bool
	}{
		{"existing client", "test-client", func(ctx context.Context, s *RedisStorage) {
			_ = s.RegisterClient(ctx, &mockClient{id: "test-client"})
		}, false},
		{"non-existent client", "non-existent", func(_ context.Context, _ *RedisStorage) {}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
				tt.setup(ctx, s)
				client, err := s.GetClient(ctx, tt.clientID)
				if tt.wantErr {
					requireRedisNotFoundError(t, err)
					assert.Nil(t, client)
				} else {
					require.NoError(t, err)
					assert.Equal(t, tt.clientID, client.GetID())
				}
			})
		})
	}
}

func TestRedisStorage_RegisterClient(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		client := &mockClient{id: "test-client", scopes: []string{"openid", "profile"}}
		require.NoError(t, s.RegisterClient(ctx, client))

		retrieved, err := s.GetClient(ctx, "test-client")
		require.NoError(t, err)
		assert.Equal(t, client.GetID(), retrieved.GetID())
		assert.Equal(t, client.GetScopes(), retrieved.GetScopes())
	})
}

func TestRedisStorage_RegisterClient_RejectsSyntheticPrefix(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		client := &mockClient{id: SyntheticClientIDPrefix + "delegate"}
		err := s.RegisterClient(ctx, client)
		require.ErrorIs(t, err, ErrReservedClientID)

		_, err = s.GetClient(ctx, client.id)
		require.ErrorIs(t, err, ErrNotFound)
	})
}

// TestRedisStorage_ClientAuthMethodPersistence pins the fail-closed read/write
// behaviour for token_endpoint_auth_method: drift between the Public flag and
// the stored method may only ever add secret verification, never remove it,
// and rows written before confidential-client support must keep their exact
// pre-upgrade behaviour.
func TestRedisStorage_ClientAuthMethodPersistence(t *testing.T) {
	t.Parallel()

	newOIDCClient := func(method string, public bool) *fosite.DefaultOpenIDConnectClient {
		return &fosite.DefaultOpenIDConnectClient{
			DefaultClient: &fosite.DefaultClient{
				ID:            "oidc-client",
				Secret:        []byte("already-hashed-secret"),
				RedirectURIs:  []string{"https://app.example/cb"},
				GrantTypes:    []string{"authorization_code", "refresh_token"},
				ResponseTypes: []string{"code"},
				Scopes:        []string{"openid"},
				Audience:      []string{"https://mcp.example"},
				Public:        public,
			},
			TokenEndpointAuthMethod: method,
		}
	}

	t.Run("OIDC client round-trips method and confidential status", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			client := newOIDCClient(oauthproto.TokenEndpointAuthMethodClientSecretBasic, false)
			require.NoError(t, s.RegisterClient(ctx, client))

			retrieved, err := s.GetClient(ctx, "oidc-client")
			require.NoError(t, err)

			// The returned value must satisfy fosite.OpenIDConnectClient: that
			// assertion, not the Public field, is what activates fosite's
			// token-endpoint method enforcement.
			oidc, ok := retrieved.(fosite.OpenIDConnectClient)
			require.True(t, ok, "modern row must deserialize as fosite.OpenIDConnectClient")
			assert.Equal(t, oauthproto.TokenEndpointAuthMethodClientSecretBasic, oidc.GetTokenEndpointAuthMethod())
			assert.False(t, retrieved.IsPublic())

			// The stored secret is already hashed; round-tripping must not re-hash it.
			assert.Equal(t, []byte("already-hashed-secret"), retrieved.GetHashedSecret())
		})
	})

	t.Run("private_key_jwt client round-trips metadata without private keys", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)
			client, err := registration.New(registration.Config{
				ID:                                "private-key-client",
				TokenEndpointAuthMethod:           oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
				TokenEndpointAuthSigningAlgorithm: "RS256",
				JSONWebKeys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
					Key: privateKey, KeyID: "client-key", Algorithm: "RS256", Use: "sig",
				}}},
				GrantTypes:    []string{"authorization_code", "refresh_token"},
				ResponseTypes: []string{"code"},
				Scopes:        []string{"openid", "profile"},
				Audience:      []string{"https://mcp.example"},
				RedirectURIs:  []string{"https://app.example/cb"},
			})
			require.NoError(t, err)
			require.NoError(t, s.RegisterClient(ctx, client))

			data, err := s.client.Get(ctx, redisKey(s.keyPrefix, KeyTypeClient, client.GetID())).Bytes()
			require.NoError(t, err)
			assert.NotContains(t, string(data), `"d"`, "private RSA exponent must not be persisted")

			retrieved, err := s.GetClient(ctx, client.GetID())
			require.NoError(t, err)
			oidc, ok := retrieved.(fosite.OpenIDConnectClient)
			require.True(t, ok)
			assert.Equal(t, oauthproto.TokenEndpointAuthMethodPrivateKeyJWT, oidc.GetTokenEndpointAuthMethod())
			assert.Equal(t, "RS256", oidc.GetTokenEndpointAuthSigningAlgorithm())
			assert.Equal(t, []string{"authorization_code", "refresh_token"}, []string(retrieved.GetGrantTypes()))
			assert.Equal(t, []string{"openid", "profile"}, []string(retrieved.GetScopes()))
			assert.Equal(t, []string{"https://mcp.example"}, []string(retrieved.GetAudience()))
			jwks := oidc.GetJSONWebKeys()
			require.NotNil(t, jwks)
			require.Len(t, jwks.Keys, 1)
			assert.True(t, jwks.Keys[0].IsPublic())
			assert.Equal(t, "client-key", jwks.Keys[0].KeyID)
			assert.True(t, registration.DCRIssued(retrieved))
			assert.False(t, retrieved.IsPublic())
		})
	})

	// writeLegacyRow bypasses RegisterClient to simulate a row written by a
	// release that predates the token_endpoint_auth_method column, with ttl
	// controlling whether the key carries an expiry (mirroring how
	// RegisterClient originally wrote DCR-issued vs. pre-provisioned rows).
	writeLegacyRow := func(ctx context.Context, s *RedisStorage, id string, public bool, secret []byte, ttl time.Duration) {
		key := redisKey(s.keyPrefix, KeyTypeClient, id)
		data, err := json.Marshal(storedClient{
			ID:           id,
			Secret:       secret,
			RedirectURIs: []string{"https://app.example/cb"},
			GrantTypes:   []string{"authorization_code"},
			Public:       public,
		})
		require.NoError(t, err)
		require.NoError(t, s.client.Set(ctx, key, data, ttl).Err())
	}

	t.Run("legacy public row with a live TTL stays non-OIDC and reads back DCR-marked", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// A TTL on the key is how RegisterClient originally wrote a
			// DCR-issued public client, so this shape must be compensated for.
			writeLegacyRow(ctx, s, "legacy-public-ttl", true, nil, DefaultDCRClientTTL)

			retrieved, err := s.GetClient(ctx, "legacy-public-ttl")
			require.NoError(t, err)
			assert.True(t, retrieved.IsPublic())

			// A legacy row never had a pinned method, public or confidential
			// alike, so it must not gain method enforcement on read-back: the
			// rebuilt client must not satisfy fosite.OpenIDConnectClient,
			// matching the pre-branch behaviour fosite applied to it.
			_, ok := retrieved.(fosite.OpenIDConnectClient)
			assert.False(t, ok, "legacy public row must not satisfy fosite.OpenIDConnectClient")

			assert.True(t, registration.DCRIssued(retrieved),
				"a legacy public row with a live TTL must be treated as DCR-issued so it keeps renewing on use")
		})
	})

	t.Run("legacy public row with no TTL stays non-OIDC and reads back unmarked", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// No TTL on the key is how RegisterClient originally wrote a
			// pre-provisioned public client. Marking it DCR-issued would let its
			// first token exchange call EXPIRE on a key that never had a TTL,
			// handing a permanent client a 30-day expiry.
			writeLegacyRow(ctx, s, "legacy-public-no-ttl", true, nil, 0)

			retrieved, err := s.GetClient(ctx, "legacy-public-no-ttl")
			require.NoError(t, err)
			assert.True(t, retrieved.IsPublic())

			_, ok := retrieved.(fosite.OpenIDConnectClient)
			assert.False(t, ok, "legacy public row must not satisfy fosite.OpenIDConnectClient")

			assert.False(t, registration.DCRIssued(retrieved),
				"a legacy public row with no TTL must not be treated as DCR-issued")
		})
	})

	t.Run("legacy confidential row keeps pre-upgrade behaviour and stays unmarked", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			writeLegacyRow(ctx, s, "legacy-confidential", false, []byte("hashed"), 0)

			retrieved, err := s.GetClient(ctx, "legacy-confidential")
			require.NoError(t, err)
			assert.False(t, retrieved.IsPublic())

			// Upgrade-safety pin: pre-upgrade confidential rows had no method
			// recorded and fosite skipped method enforcement for them. The
			// rebuilt client must NOT satisfy fosite.OpenIDConnectClient so the
			// skip stays in place and the upgrade is a no-op.
			_, ok := retrieved.(fosite.OpenIDConnectClient)
			assert.False(t, ok, "legacy confidential row must remain a non-OIDC client")
			assert.Equal(t, []byte("hashed"), retrieved.GetHashedSecret())

			// A legacy confidential row predates confidential DCR support
			// entirely, so it must never be marked DCR-issued — doing so
			// would hand a pre-provisioned permanent client an anti-bloat TTL.
			assert.False(t, registration.DCRIssued(retrieved),
				"legacy confidential row must not be treated as DCR-issued")
		})
	})

	t.Run("row with recorded method still enforces it regardless of Public", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// Regression guard for the fail-closed path: a row that DOES carry
			// a recorded token_endpoint_auth_method must still satisfy
			// fosite.OpenIDConnectClient and pin that method, unaffected by
			// the no-method symmetry fix above.
			key := redisKey(s.keyPrefix, KeyTypeClient, "pinned-method")
			data, err := json.Marshal(storedClient{
				ID:                      "pinned-method",
				Secret:                  []byte("hashed"),
				RedirectURIs:            []string{"https://app.example/cb"},
				GrantTypes:              []string{"authorization_code"},
				Public:                  false,
				TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretBasic,
			})
			require.NoError(t, err)
			require.NoError(t, s.client.Set(ctx, key, data, 0).Err())

			retrieved, err := s.GetClient(ctx, "pinned-method")
			require.NoError(t, err)

			oidc, ok := retrieved.(fosite.OpenIDConnectClient)
			require.True(t, ok, "a row with a recorded method must satisfy fosite.OpenIDConnectClient")
			assert.Equal(t, oauthproto.TokenEndpointAuthMethodClientSecretBasic, oidc.GetTokenEndpointAuthMethod())
			assert.False(t, retrieved.IsPublic())
		})
	})

	t.Run("explicit DCRIssued=true row reads back marked regardless of TTL", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			for name, ttl := range map[string]time.Duration{"no-ttl": 0, "with-ttl": DefaultDCRClientTTL} {
				id := "explicit-dcr-" + name
				key := redisKey(s.keyPrefix, KeyTypeClient, id)
				data, err := json.Marshal(storedClient{
					ID:                      id,
					RedirectURIs:            []string{"https://app.example/cb"},
					Public:                  false,
					TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretBasic,
					Secret:                  []byte("hashed"),
					DCRIssued:               true,
				})
				require.NoError(t, err)
				require.NoError(t, s.client.Set(ctx, key, data, ttl).Err())

				retrieved, err := s.GetClient(ctx, id)
				require.NoError(t, err)
				assert.True(t, registration.DCRIssued(retrieved),
					"row persisted with DCRIssued=true must read back marked (%s)", name)
			}
		})
	})

	t.Run("drift row fails closed to confidential", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// public=true combined with a secret-based method: impossible via
			// RegisterClient, but if it ever occurs the row must read back
			// confidential so secret verification is added, not dropped.
			key := redisKey(s.keyPrefix, KeyTypeClient, "drift-client")
			data, err := json.Marshal(storedClient{
				ID:                      "drift-client",
				Secret:                  []byte("hashed"),
				RedirectURIs:            []string{"https://app.example/cb"},
				Public:                  true,
				TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretBasic,
			})
			require.NoError(t, err)
			require.NoError(t, s.client.Set(ctx, key, data, 0).Err())

			retrieved, err := s.GetClient(ctx, "drift-client")
			require.NoError(t, err)
			assert.False(t, retrieved.IsPublic(), "drift row must fail closed to confidential")
		})
	})

	t.Run("non-OIDC client round-trips as non-public without method", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// mockClient does not implement fosite.OpenIDConnectClient; the
			// write path must leave the method column empty rather than
			// substituting a "none" fallback that would reclassify the row.
			require.NoError(t, s.RegisterClient(ctx, &mockClient{id: "mock-conf", public: false}))

			retrieved, err := s.GetClient(ctx, "mock-conf")
			require.NoError(t, err)
			assert.False(t, retrieved.IsPublic())
			_, ok := retrieved.(fosite.OpenIDConnectClient)
			assert.False(t, ok, "non-OIDC client must round-trip as a non-OIDC client")
		})
	})
}

func TestRedisStorage_GetClientRechecksPrivateKeyJWTKeys(t *testing.T) {
	t.Parallel()
	for _, tt := range storedPrivateKeyJWTClientCases() {
		t.Run(tt.name, func(t *testing.T) {
			withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
				client := storedPrivateKeyJWTClient("stored-client", tt.keys)
				require.NoError(t, s.RegisterClient(ctx, client))
				got, err := s.GetClient(ctx, client.GetID())
				if tt.wantErr {
					require.ErrorIs(t, err, fosite.ErrInvalidClient)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, client.GetID(), got.GetID())
			})
		})
	}
}

func TestStoredJWKS_JSONRoundTrip(t *testing.T) {
	t.Parallel()

	oversized := `{"keys":[{"kty":"RSA","n":"` +
		base64.RawURLEncoding.EncodeToString(new(big.Int).Lsh(big.NewInt(1), 8193).Bytes()) +
		`","e":"AQAB"}]}`
	valid := func() string {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		data, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1"}}})
		require.NoError(t, err)
		return string(data)
	}()

	tests := []struct {
		name        string
		jwks        string
		wantInvalid bool
	}{
		{name: "valid key set decodes", jwks: valid},
		{name: "modulus above the go-jose limit is kept invalid", jwks: oversized, wantInvalid: true},
		{name: "non-object key set is kept invalid", jwks: `5`, wantInvalid: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stored storedClient
			require.NoError(t, json.Unmarshal([]byte(`{"id":"c1","jwks":`+tt.jwks+`}`), &stored))
			require.NotNil(t, stored.JSONWebKeys)
			assert.Equal(t, tt.wantInvalid, stored.JSONWebKeys.invalid)
			assert.Equal(t, tt.wantInvalid, stored.JSONWebKeys.keySet() == nil)

			// Rewriting the row preserves the key set as stored.
			rewritten, err := json.Marshal(stored)
			require.NoError(t, err)
			var fields map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(rewritten, &fields))
			assert.JSONEq(t, tt.jwks, string(fields["jwks"]))
		})
	}
}

// TestRedisStorage_ForceConfidentialPlainClientRoundTrip pins the storage
// shape of registration.NewConfidentialPlain (the client the DCR force-
// confidential override builds): it must round-trip through Redis as a
// non-public, non-OIDC client that still reads back DCR-marked, so the
// TTL/anti-bloat retention behaviour applies to it exactly as it does to any
// other DCR-issued client.
func TestRedisStorage_ForceConfidentialPlainClientRoundTrip(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		client, err := registration.NewConfidentialPlain(registration.Config{
			ID:           "forced-plain-client",
			Secret:       "my-secret",
			RedirectURIs: []string{"https://app.example/cb"},
		})
		require.NoError(t, err)
		require.True(t, registration.DCRIssued(client), "precondition: NewConfidentialPlain must be DCR-issued")

		require.NoError(t, s.RegisterClient(ctx, client))

		retrieved, err := s.GetClient(ctx, "forced-plain-client")
		require.NoError(t, err)

		assert.False(t, retrieved.IsPublic(), "must round-trip as a confidential client")
		_, isOIDC := retrieved.(fosite.OpenIDConnectClient)
		assert.False(t, isOIDC,
			"must round-trip as a non-OIDC client: registration.New/RegisterClient only "+
				"records token_endpoint_auth_method for fosite.OpenIDConnectClient implementations, "+
				"and this shape was never that")
		assert.True(t, registration.DCRIssued(retrieved),
			"must still read back DCR-marked so it keeps the anti-bloat TTL")

		err = registration.SHA256Hasher.Compare(ctx, retrieved.GetHashedSecret(), []byte("my-secret"))
		assert.NoError(t, err, "hashed secret must round-trip and verify against the original plaintext")
	})
}

// TestRedisStorage_DCRClientTTL pins the RegisterClient TTL gating contract:
// only clients carrying the registration.DCRIssued marker expire, regardless of
// public/confidential status. Pre-provisioned clients (no marker) are stored
// without a TTL so a permanent client never acquires an expiry — Redis EXPIRE on
// a TTL-less key would otherwise create one, handing an existing permanent client
// an expiry on its first token request after upgrade.
func TestRedisStorage_DCRClientTTL(t *testing.T) {
	t.Parallel()

	t.Run("DCR-issued confidential client gets a TTL", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			client := newDCRClient(t, "dcr-confidential",
				oauthproto.TokenEndpointAuthMethodClientSecretBasic, "secret")
			require.NoError(t, s.RegisterClient(ctx, client))

			key := redisKey(s.keyPrefix, KeyTypeClient, "dcr-confidential")
			assert.Positive(t, mr.TTL(key), "DCR-issued confidential client must carry a TTL")
		})
	})

	t.Run("DCR-issued public client gets a TTL", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			client := newDCRClient(t, "dcr-public", oauthproto.TokenEndpointAuthMethodNone, "")
			require.NoError(t, s.RegisterClient(ctx, client))

			key := redisKey(s.keyPrefix, KeyTypeClient, "dcr-public")
			assert.Positive(t, mr.TTL(key), "DCR-issued public client must carry a TTL")
		})
	})

	t.Run("pre-provisioned confidential client has no TTL", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			// mockClient is a plain fosite.Client with no DCRIssued marker — the
			// shape of a pre-provisioned confidential client not issued via DCR.
			client := &mockClient{id: "preprov-conf", public: false, secret: []byte("hashed")}
			require.False(t, registration.DCRIssued(client), "precondition: mockClient must not be DCR-issued")
			require.NoError(t, s.RegisterClient(ctx, client))

			key := redisKey(s.keyPrefix, KeyTypeClient, "preprov-conf")
			assert.Equal(t, time.Duration(0), mr.TTL(key), "pre-provisioned client must not acquire a TTL")
		})
	})

	t.Run("pre-provisioned public client has no TTL", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			client := &mockClient{id: "preprov-public", public: true}
			require.False(t, registration.DCRIssued(client), "precondition: mockClient must not be DCR-issued")
			require.NoError(t, s.RegisterClient(ctx, client))

			key := redisKey(s.keyPrefix, KeyTypeClient, "preprov-public")
			assert.Equal(t, time.Duration(0), mr.TTL(key), "pre-provisioned public client must not acquire a TTL")
		})
	})

	t.Run("ReconcileConfiguredClient refuses to overwrite a DCR client, TTL untouched", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			dcrClient := newDCRClient(t, "delegate", oauthproto.TokenEndpointAuthMethodClientSecretBasic, "old-secret")
			require.NoError(t, s.RegisterClient(ctx, dcrClient))
			key := redisKey(s.keyPrefix, KeyTypeClient, "delegate")
			require.Positive(t, mr.TTL(key))

			staticClient, err := registration.NewStaticDelegateClient(registration.Config{
				ID: "delegate", Secret: "new-secret", GrantTypes: []string{oauthproto.GrantTypeTokenExchange},
				Scopes: []string{"openid"}, Audience: []string{"https://mcp.example"},
			})
			require.NoError(t, err)

			err = s.ReconcileConfiguredClient(ctx, staticClient)
			require.ErrorIs(t, err, ErrAlreadyExists)

			// The original DCR-issued registration and its TTL must be untouched.
			retrieved, err := s.GetClient(ctx, "delegate")
			require.NoError(t, err)
			assert.True(t, registration.DCRIssued(retrieved))
			assert.Positive(t, mr.TTL(key))
		})
	})
}

func TestRedisStorage_DCRClientName(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		create func() (fosite.Client, error)
		method string
	}{
		{"public", func() (fosite.Client, error) {
			return registration.New(registration.Config{
				ID: "named", ClientName: "Example", TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodNone,
			})
		}, oauthproto.TokenEndpointAuthMethodNone},
		{"confidential", func() (fosite.Client, error) {
			return registration.New(registration.Config{
				ID: "named", ClientName: "Example", Secret: "secret", TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretBasic,
			})
		}, oauthproto.TokenEndpointAuthMethodClientSecretBasic},
		{"forced plain", func() (fosite.Client, error) {
			return registration.NewConfidentialPlain(registration.Config{
				ID: "named", ClientName: "Example", Secret: "secret",
			})
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
				client, err := tc.create()
				require.NoError(t, err)
				require.NoError(t, s.RegisterClient(ctx, client))
				loaded, err := s.GetClient(ctx, "named")
				require.NoError(t, err)
				assert.Equal(t, "Example", registration.ClientName(loaded))
				assert.True(t, registration.DCRIssued(loaded))
				_, oidc := loaded.(fosite.OpenIDConnectClient)
				assert.Equal(t, tc.method != "", oidc)
				if oidc {
					assert.Equal(t, tc.method, loaded.(fosite.OpenIDConnectClient).GetTokenEndpointAuthMethod())
				}
				assert.True(t, fingerprintOfClient(loaded).equal(fingerprintOfClient(client)))

				key := redisKey(s.keyPrefix, KeyTypeClient, "named")
				row := storedClient{}
				encoded, err := mr.Get(key)
				require.NoError(t, err)
				require.NoError(t, json.Unmarshal([]byte(encoded), &row))
				assert.Equal(t, "Example", row.ClientName)
				row.ClientName = "Changed only in display metadata"
				assert.True(t, row.fingerprint().equal(buildStoredClient(client).fingerprint()))
			})
		})
	}

	// Rows predating the DCR marker and client_name still load without changing auth shape.
	t.Run("legacy public with TTL", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			client, err := registration.New(registration.Config{ID: "old", TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodNone})
			require.NoError(t, err)
			row := buildStoredClient(client)
			row.DCRIssued = false
			row.TokenEndpointAuthMethod = ""
			data, err := json.Marshal(row)
			require.NoError(t, err)
			key := redisKey(s.keyPrefix, KeyTypeClient, "old")
			require.NoError(t, mr.Set(key, string(data)))
			mr.SetTTL(key, time.Hour)
			loaded, err := s.GetClient(ctx, "old")
			require.NoError(t, err)
			assert.Empty(t, registration.ClientName(loaded))
			assert.True(t, registration.DCRIssued(loaded))
			_, oidc := loaded.(fosite.OpenIDConnectClient)
			assert.False(t, oidc)
		})
	})
}

// TestClientFingerprint_StoredAndReconstructedAgree builds a storedClient by
// hand and the fosite.Client it round-trips to via clientFromStored, then
// asserts their fingerprints agree. This is the stronger companion to
// TestClientFingerprintFieldsAreJustified (types_test.go): the field-name
// canary only catches a field left out of clientFingerprint entirely, not one
// wired to the wrong source. If, say, fingerprintOfClient read GetAudience()
// into the responseTypes slot, the canary would still pass but this test
// would fail, because a fully-populated stored row's live-client fingerprint
// would then have a mismatched responseTypes value.
func TestClientFingerprint_StoredAndReconstructedAgree(t *testing.T) {
	t.Parallel()

	stored := storedClient{
		ID:            "configured",
		Scopes:        []string{"openid", "profile"},
		Audience:      []string{"https://mcp.example"},
		GrantTypes:    []string{oauthproto.GrantTypeTokenExchange},
		ResponseTypes: []string{"token"},
		RedirectURIs:  []string{"https://app.example/cb"},
		Public:        false,
	}

	rebuilt := clientFromStored(stored, false)

	assert.True(t, fingerprintOfClient(rebuilt).equal(stored.fingerprint()),
		"a storedClient's fingerprint must agree with the fingerprint of the fosite.Client it reconstructs to")
}

// TestBuildStoredClient_StoresRawTokenEndpointAuthMethod pins that the stored
// token endpoint auth method is the raw field. fosite's
// DefaultClient.GetGrantTypes and GetResponseTypes substitute defaults for
// empty fields, which is why storedClient.fingerprint reads the raw fields.
// GetTokenEndpointAuthMethod must not: if a future fosite version defaults ""
// to client_secret_basic, rows written before the upgrade would no longer
// match live clients. The require on the stored method is the guard; the
// fingerprint check cannot catch it, because both sides read the same getter.
func TestBuildStoredClient_StoresRawTokenEndpointAuthMethod(t *testing.T) {
	t.Parallel()

	baseClient := func() *fosite.DefaultClient {
		return &fosite.DefaultClient{
			ID:            "configured",
			Scopes:        []string{"openid", "profile"},
			Audience:      []string{"https://mcp.example"},
			GrantTypes:    []string{oauthproto.GrantTypeTokenExchange},
			ResponseTypes: []string{"token"},
		}
	}

	tests := []struct {
		name       string
		client     func() fosite.Client
		wantMethod string
	}{
		{
			name: "oidc client with empty method",
			client: func() fosite.Client {
				return &fosite.DefaultOpenIDConnectClient{DefaultClient: baseClient(), TokenEndpointAuthMethod: ""}
			},
			wantMethod: "",
		},
		{
			name:       "plain DefaultClient",
			client:     func() fosite.Client { return baseClient() },
			wantMethod: "",
		},
		{
			name: "client_secret_basic",
			client: func() fosite.Client {
				return &fosite.DefaultOpenIDConnectClient{
					DefaultClient:           baseClient(),
					TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretBasic,
				}
			},
			wantMethod: oauthproto.TokenEndpointAuthMethodClientSecretBasic,
		},
		{
			name: "client_secret_post",
			client: func() fosite.Client {
				return &fosite.DefaultOpenIDConnectClient{
					DefaultClient:           baseClient(),
					TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretPost,
				}
			},
			wantMethod: oauthproto.TokenEndpointAuthMethodClientSecretPost,
		},
		{
			name: "private_key_jwt",
			client: func() fosite.Client {
				return &fosite.DefaultOpenIDConnectClient{
					DefaultClient:           baseClient(),
					TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
				}
			},
			wantMethod: oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
		},
		{
			name: "none (public)",
			client: func() fosite.Client {
				c := baseClient()
				c.Public = true
				return &fosite.DefaultOpenIDConnectClient{
					DefaultClient:           c,
					TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodNone,
				}
			},
			wantMethod: oauthproto.TokenEndpointAuthMethodNone,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			c := tt.client()
			stored := buildStoredClient(c)

			require.Equal(t, tt.wantMethod, stored.TokenEndpointAuthMethod,
				"the stored auth method must equal the raw field, not a getter default")
			assert.True(t, fingerprintOfClient(c).equal(stored.fingerprint()),
				"the live client's fingerprint must agree with the stored row's fingerprint")
		})
	}
}

// TestRedisStorage_ReconcileConfiguredClient covers the create/idempotent/
// reject matrix ReconcileConfiguredClient must implement over Redis: create
// when absent (no TTL), no-op on an equivalent record, and refuse with
// ErrAlreadyExists when the existing record is DCR-issued. Replacing a
// configured client is covered by TestReconcileConfiguredClient_SharedBehaviour.
func TestRedisStorage_ReconcileConfiguredClient(t *testing.T) {
	t.Parallel()

	newConfigured := func(id, secret string, scopes []string) fosite.Client {
		client, err := registration.NewStaticDelegateClient(registration.Config{
			ID: id, Secret: secret, GrantTypes: []string{oauthproto.GrantTypeTokenExchange},
			Scopes: scopes, Audience: []string{"https://mcp.example"},
		})
		require.NoError(t, err)
		return client
	}

	t.Run("creates when absent, no TTL", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			client := newConfigured("configured", "secret", []string{"openid"})
			require.NoError(t, s.ReconcileConfiguredClient(ctx, client))

			retrieved, err := s.GetClient(ctx, "configured")
			require.NoError(t, err)
			assert.False(t, registration.DCRIssued(retrieved))
			key := redisKey(s.keyPrefix, KeyTypeClient, "configured")
			assert.Equal(t, time.Duration(0), mr.TTL(key))
		})
	})

	t.Run("idempotent on matching fingerprint, secret rotation applies", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.ReconcileConfiguredClient(ctx, newConfigured("configured", "old-secret", []string{"openid"})))
			require.NoError(t, s.ReconcileConfiguredClient(ctx, newConfigured("configured", "new-secret", []string{"openid"})))

			retrieved, err := s.GetClient(ctx, "configured")
			require.NoError(t, err)
			assert.NoError(t, registration.SHA256Hasher.Compare(ctx, retrieved.GetHashedSecret(), []byte("new-secret")))
		})
	})

	t.Run("rejects a client carrying the DCR-issued marker", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			err := s.ReconcileConfiguredClient(ctx, newDCRClient(t, "configured", oauthproto.TokenEndpointAuthMethodClientSecretBasic, "secret"))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "must not carry the DCR-issued marker")
		})
	})
}

// TestRedisStorage_CIMDBuiltClientRoundTrip pins that a client built by the
// CIMD decorator survives UpsertDCRIssuedClient + GetClient intact, since the
// decorator serves that row when its fetch limiter refuses a lookup.
func TestRedisStorage_CIMDBuiltClientRoundTrip(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		id := "https://client.example.com/metadata.json"
		built := registration.MarkDCRIssued(buildFositeClient(fositeClientParams{
			doc: &cimd.ClientMetadataDocument{
				ClientID:     id,
				RedirectURIs: []string{"https://client.example.com/cb", "http://localhost/cb"},
			},
			resolvedScopes:          []string{"openid", "profile"},
			grantTypes:              []string{"authorization_code", "refresh_token"},
			responseTypes:           []string{"code"},
			tokenEndpointAuthMethod: defaultCIMDTokenEndpointAuthMethod,
			allowedAudiences:        []string{"https://mcp.example.com"},
		}))
		require.NoError(t, s.UpsertDCRIssuedClient(ctx, built))

		got, err := s.GetClient(ctx, id)
		require.NoError(t, err)
		assert.True(t, got.IsPublic())
		assert.True(t, registration.DCRIssued(got))
		assert.Equal(t, built.GetRedirectURIs(), got.GetRedirectURIs())
		assert.ElementsMatch(t, built.GetGrantTypes(), got.GetGrantTypes())
		assert.ElementsMatch(t, built.GetResponseTypes(), got.GetResponseTypes())
		assert.ElementsMatch(t, built.GetScopes(), got.GetScopes())
		assert.ElementsMatch(t, built.GetAudience(), got.GetAudience())
		oidc, ok := got.(fosite.OpenIDConnectClient)
		require.True(t, ok)
		assert.Equal(t, oauthproto.TokenEndpointAuthMethodNone, oidc.GetTokenEndpointAuthMethod())
		_, ok = registration.RegisteredLoopbackRedirectURI(got, "http://localhost:54321/cb")
		assert.True(t, ok, "loopback dynamic-port matching must survive the round trip")
	})
}

func TestRedisStorage_ReconcileConfiguredSecretClientShapes(t *testing.T) {
	withRedisStorage(t, func(_ context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		requireSecretClientShapes(t, s)
	})
}

func TestRedisStorage_ReconcileConfiguredPrivateKeyJWTClient(t *testing.T) {
	withRedisStorage(t, func(_ context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
		requireKeyRotationOverwrites(t, s)
		assert.Equal(t, time.Duration(0), mr.TTL(redisKey(s.keyPrefix, KeyTypeClient, "broker")))
	})
}

// TestRedisStorage_UpsertDCRIssuedClient covers the create/replace/reject
// matrix UpsertDCRIssuedClient must implement: create when absent (with the
// DCR TTL, not permanent), replace and renew the TTL when the existing row is
// itself DCR-issued, refuse with ErrAlreadyExists when the existing row is NOT
// DCR-issued (the critical protection: a configured/SPIFFE client must never
// be clobbered by this path), and refuse when the incoming client itself does
// not carry the DCR-issued marker (misuse guard).
func TestRedisStorage_UpsertDCRIssuedClient(t *testing.T) {
	t.Parallel()

	newConfigured := func(id, secret string) fosite.Client {
		client, err := registration.NewStaticDelegateClient(registration.Config{
			ID: id, Secret: secret, GrantTypes: []string{oauthproto.GrantTypeTokenExchange},
			Scopes: []string{"openid"}, Audience: []string{"https://mcp.example"},
		})
		require.NoError(t, err)
		return client
	}

	t.Run("creates when absent, with the DCR TTL", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			client := newDCRClient(t, "https://cimd.example/client.json", oauthproto.TokenEndpointAuthMethodNone, "")
			require.NoError(t, s.UpsertDCRIssuedClient(ctx, client))

			retrieved, err := s.GetClient(ctx, "https://cimd.example/client.json")
			require.NoError(t, err)
			assert.True(t, registration.DCRIssued(retrieved))
			key := redisKey(s.keyPrefix, KeyTypeClient, "https://cimd.example/client.json")
			assert.InDelta(t, DefaultDCRClientTTL.Seconds(), mr.TTL(key).Seconds(), 60)
		})
	})

	t.Run("replaces and renews when existing row is DCR-issued", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			first := newDCRClient(t, "https://cimd.example/client.json", oauthproto.TokenEndpointAuthMethodNone, "")
			require.NoError(t, s.UpsertDCRIssuedClient(ctx, first))

			key := redisKey(s.keyPrefix, KeyTypeClient, "https://cimd.example/client.json")
			mr.FastForward(DefaultDCRClientTTL - time.Hour)

			second, err := registration.New(registration.Config{
				ID:                      "https://cimd.example/client.json",
				TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodNone,
				RedirectURIs:            []string{"https://app.example/cb-v2"},
			})
			require.NoError(t, err)
			require.NoError(t, s.UpsertDCRIssuedClient(ctx, second))

			retrieved, err := s.GetClient(ctx, "https://cimd.example/client.json")
			require.NoError(t, err)
			assert.Equal(t, []string{"https://app.example/cb-v2"}, retrieved.GetRedirectURIs(),
				"second call must replace the stored row's data")
			assert.InDelta(t, DefaultDCRClientTTL.Seconds(), mr.TTL(key).Seconds(), 60,
				"second call must renew the TTL")
		})
	})

	t.Run("refuses to overwrite a non-DCR-issued client", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			configured := newConfigured("https://cimd.example/configured.json", "secret")
			require.NoError(t, s.ReconcileConfiguredClient(ctx, configured))

			err := s.UpsertDCRIssuedClient(ctx, newDCRClient(t, "https://cimd.example/configured.json", oauthproto.TokenEndpointAuthMethodNone, ""))
			require.ErrorIs(t, err, ErrAlreadyExists)

			retrieved, err := s.GetClient(ctx, "https://cimd.example/configured.json")
			require.NoError(t, err)
			assert.False(t, registration.DCRIssued(retrieved), "the configured client must be untouched")
		})
	})

	t.Run("rejects a client not carrying the DCR-issued marker", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			err := s.UpsertDCRIssuedClient(ctx, newConfigured("not-dcr", "secret"))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "must carry the DCR-issued marker")

			_, err = s.GetClient(ctx, "not-dcr")
			require.ErrorIs(t, err, ErrNotFound)
		})
	})
}

// TestRedisStorage_GetClient_SupportsLoopbackRedirectMatching pins that a
// public client round-tripped through Redis still supports RFC 8252 §7.3
// loopback dynamic-port redirect_uri matching.
func TestRedisStorage_GetClient_SupportsLoopbackRedirectMatching(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		client, err := registration.New(registration.Config{
			ID:                      "loopback-redis-client",
			RedirectURIs:            []string{"http://localhost/callback"},
			TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodNone,
		})
		require.NoError(t, err)
		require.NoError(t, s.RegisterClient(ctx, client))

		retrieved, err := s.GetClient(ctx, "loopback-redis-client")
		require.NoError(t, err)

		registered, ok := registration.RegisteredLoopbackRedirectURI(retrieved, "http://localhost:54321/callback")
		require.True(t, ok, "a dynamic-port localhost request must still match the registered portless URI")
		assert.Equal(t, "http://localhost/callback", registered)
	})
}

// TestRedisStorage_GetClient_ConfidentialClientDoesNotMatchAsLoopback pins that
// a confidential client stored in Redis never matches as a loopback client,
// even if its redirect URIs happen to look loopback-shaped.
func TestRedisStorage_GetClient_ConfidentialClientDoesNotMatchAsLoopback(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		client, err := registration.New(registration.Config{
			ID:                      "confidential-redis-client",
			Secret:                  "s3cr3t",
			RedirectURIs:            []string{"http://localhost/callback"},
			TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretBasic,
		})
		require.NoError(t, err)
		require.NoError(t, s.RegisterClient(ctx, client))

		retrieved, err := s.GetClient(ctx, "confidential-redis-client")
		require.NoError(t, err)

		_, ok := registration.RegisteredLoopbackRedirectURI(retrieved, "http://localhost:54321/callback")
		assert.False(t, ok, "a confidential client must not get loopback dynamic-port matching")
	})
}

// TestRedisStorage_CIMDClientSessionRehydration is the issue #6187 scenario:
// a session created for a CIMD-resolved client must survive rehydration, which
// resolves the client through the bare RedisStorage row lookup rather than the
// CIMD decorator. The decorator's write-through persistence is what makes that
// row exist. The document server is shut down before rehydration to prove no
// re-fetch is involved — the session survives even if the document has rotated
// or disappeared since authorize time.
func TestRedisStorage_CIMDClientSessionRehydration(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
		srv := serveCIMDDocWithFields(t, nil)
		decorated, err := NewCIMDStorageDecorator(s, CIMDDecoratorConfig{
			Enabled:           true,
			CacheMaxSize:      10,
			FallbackTTL:       time.Minute,
			AllowHTTPLoopback: true,
		})
		require.NoError(t, err)
		dec := decorated.(*CIMDStorageDecorator)

		id := srv.URL + "/meta.json"
		client, err := dec.fetchOrCached(ctx, id)
		require.NoError(t, err)

		// The persisted row must carry the anti-bloat TTL: unauthenticated
		// authorize traffic can mint these rows, so they must never be
		// permanent.
		require.Positive(t, mr.TTL(redisKey(s.keyPrefix, KeyTypeClient, id)),
			"persisted CIMD client row must expire")

		request := newRedisTestRequester("req-cimd", client)
		require.NoError(t, s.CreateAuthorizeCodeSession(ctx, "cimd-code", request))

		srv.Close()

		retrieved, err := s.GetAuthorizeCodeSession(ctx, "cimd-code", nil)
		require.NoError(t, err,
			"rehydration must find the persisted CIMD client without the decorator or a document re-fetch")
		assert.Equal(t, id, retrieved.GetClient().GetID())
	})
}

// TestRedisStorage_RenewClientTTL pins the RenewClientTTL contract: it refreshes
// a DCR-issued client's TTL to DefaultDCRClientTTL on proven use, leaves
// pre-provisioned clients (no DCRIssued marker) untouched so a permanent client
// never gains an expiry, and is a safe no-op for a client whose row was never
// persisted or has been evicted.
func TestRedisStorage_RenewClientTTL(t *testing.T) {
	t.Parallel()

	t.Run("DCR-issued public client TTL is renewed", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			client := newDCRClient(t, "dcr-public-renew", oauthproto.TokenEndpointAuthMethodNone, "")
			require.NoError(t, s.RegisterClient(ctx, client))

			key := redisKey(s.keyPrefix, KeyTypeClient, "dcr-public-renew")

			// Age the registration so only a small slice of its unused TTL remains.
			mr.FastForward(DefaultUnusedDCRClientTTL - time.Hour)
			ttlBefore := mr.TTL(key)
			require.Positive(t, ttlBefore)
			require.Less(t, ttlBefore, 2*time.Hour, "precondition: TTL should be near expiry")

			require.NoError(t, s.RenewClientTTL(ctx, client))

			ttlAfter := mr.TTL(key)
			assert.Greater(t, ttlAfter, ttlBefore, "RenewClientTTL should extend the client TTL")
			assert.InDelta(t, DefaultDCRClientTTL.Seconds(), ttlAfter.Seconds(), 60,
				"renewed TTL should be ~DefaultDCRClientTTL")
		})
	})

	t.Run("pre-provisioned confidential client stays TTL-less", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			client := &mockClient{id: "preprov-conf-renew", public: false, secret: []byte("hashed")}
			require.NoError(t, s.RegisterClient(ctx, client))

			key := redisKey(s.keyPrefix, KeyTypeClient, "preprov-conf-renew")
			require.Equal(t, time.Duration(0), mr.TTL(key), "precondition: no TTL after RegisterClient")

			require.NoError(t, s.RenewClientTTL(ctx, client))

			assert.Equal(t, time.Duration(0), mr.TTL(key),
				"RenewClientTTL must not introduce a TTL on a pre-provisioned client")
		})
	})

	t.Run("pre-provisioned public client stays TTL-less", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			client := &mockClient{id: "preprov-public-renew", public: true}
			require.NoError(t, s.RegisterClient(ctx, client))

			key := redisKey(s.keyPrefix, KeyTypeClient, "preprov-public-renew")
			require.Equal(t, time.Duration(0), mr.TTL(key), "precondition: no TTL after RegisterClient")

			require.NoError(t, s.RenewClientTTL(ctx, client))

			assert.Equal(t, time.Duration(0), mr.TTL(key),
				"RenewClientTTL must not introduce a TTL on a pre-provisioned public client")
		})
	})

	t.Run("pre-provisioned OIDC confidential client stays TTL-less", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			// The natural pre-provisioned shape: a DefaultOpenIDConnectClient
			// with a pinned auth method but no DCRIssued marker. RegisterClient
			// records the method, so a GetClient round-trip must not infer
			// DCR-issued from it — otherwise RenewClientTTL would hand this
			// permanent client an expiry on its first token request.
			client := &fosite.DefaultOpenIDConnectClient{
				DefaultClient: &fosite.DefaultClient{
					ID:     "preprov-oidc-renew",
					Secret: []byte("hashed"),
				},
				TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretBasic,
			}
			require.False(t, registration.DCRIssued(client), "precondition: pre-provisioned client is not DCR-issued")
			require.NoError(t, s.RegisterClient(ctx, client))

			key := redisKey(s.keyPrefix, KeyTypeClient, "preprov-oidc-renew")
			require.Equal(t, time.Duration(0), mr.TTL(key), "precondition: no TTL after RegisterClient")

			reread, err := s.GetClient(ctx, "preprov-oidc-renew")
			require.NoError(t, err)
			require.False(t, registration.DCRIssued(reread),
				"a pre-provisioned client must not read back as DCR-issued")

			require.NoError(t, s.RenewClientTTL(ctx, reread))

			assert.Equal(t, time.Duration(0), mr.TTL(key),
				"RenewClientTTL must not introduce a TTL on a pre-provisioned OIDC client")
		})
	})

	t.Run("unknown client is a safe no-op", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			// A DCR-issued client whose row was never persisted (or has been
			// evicted): RenewClientTTL reaches EXPIRE, which is a no-op on a
			// missing key, so no key is created.
			ghost := newDCRClient(t, "ghost", oauthproto.TokenEndpointAuthMethodNone, "")
			key := redisKey(s.keyPrefix, KeyTypeClient, "ghost")
			require.NoError(t, s.RenewClientTTL(ctx, ghost))
			assert.False(t, mr.Exists(key), "renewing an unknown client must not create a key")
		})
	})
}

func TestRedisStorage_ClientAssertionJWT(t *testing.T) {
	t.Parallel()

	t.Run("unknown JTI is valid", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			err := s.ClientAssertionJWTValid(ctx, "unknown-jti")
			require.NoError(t, err)
		})
	})

	t.Run("known JTI is invalid", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.SetClientAssertionJWT(ctx, "test-jti", time.Now().Add(time.Minute)))
			err := s.ClientAssertionJWTValid(ctx, "test-jti")
			assert.ErrorIs(t, err, fosite.ErrJTIKnown)
		})
	})

	t.Run("backend failure is recorded for the client authentication strategy", func(t *testing.T) {
		t.Parallel()
		s := NewRedisStorageWithClient(newUnreachableRedisClient(t), "test:auth:")
		ctx, recorded := server.NewClientAssertionStoreFailureContext(context.Background())
		err := s.ClientAssertionJWTValid(ctx, "any-jti")
		require.Error(t, err)
		assert.NotErrorIs(t, err, fosite.ErrJTIKnown)
		assert.Equal(t, err, recorded())
	})

	t.Run("failure to record the jti is recorded for the client authentication strategy", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			ctx, recorded := server.NewClientAssertionStoreFailureContext(ctx)
			mr.Close()
			err := s.SetClientAssertionJWT(ctx, "any-jti", time.Now().Add(time.Minute))
			require.Error(t, err)
			assert.Equal(t, err, recorded())
		})
	})

	t.Run("replay is not recorded as a backend failure", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			ctx, recorded := server.NewClientAssertionStoreFailureContext(ctx)
			require.NoError(t, s.SetClientAssertionJWT(ctx, "test-jti", time.Now().Add(time.Minute)))
			require.ErrorIs(t, s.ClientAssertionJWTValid(ctx, "test-jti"), fosite.ErrJTIKnown)
			assert.NoError(t, recorded())
		})
	})

	t.Run("deadline in the past is invalid_client and leaves the reservation", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, s.ClientAssertionJWTValid(ctx, "past-jti"))
			key := redisKey(s.keyPrefix, KeyTypeJWT, "past-jti")
			ttlBefore := mr.TTL(key)
			require.Positive(t, ttlBefore)

			ctx, recorded := server.NewClientAssertionStoreFailureContext(ctx)
			err := s.SetClientAssertionJWT(ctx, "past-jti", time.Now().Add(-time.Hour))
			var rfcErr *fosite.RFC6749Error
			require.ErrorAs(t, err, &rfcErr)
			assert.Equal(t, fosite.ErrInvalidClient.ErrorField, rfcErr.ErrorField)
			assert.Equal(t, 401, rfcErr.CodeField)
			assert.NoError(t, recorded())

			assert.Equal(t, ttlBefore, mr.TTL(key), "the reservation must stay as it was")
			assert.ErrorIs(t, s.ClientAssertionJWTValid(ctx, "past-jti"), fosite.ErrJTIKnown)
		})
	})

	t.Run("the key gets the deadline it is given as its TTL", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, s.ClientAssertionJWTValid(ctx, "ttl-jti"))
			deadline := time.Now().Add(2 * time.Minute)
			require.NoError(t, s.SetClientAssertionJWT(ctx, "ttl-jti", deadline))
			ttl := mr.TTL(redisKey(s.keyPrefix, KeyTypeJWT, "ttl-jti"))
			assert.InDelta(t, time.Until(deadline), ttl, float64(2*time.Second), "the backend must not add retention of its own")
		})
	})

	t.Run("excessive lifetime is invalid_client", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			err := s.SetClientAssertionJWT(ctx, "long-jti", time.Now().Add(time.Hour))
			var rfcErr *fosite.RFC6749Error
			require.ErrorAs(t, err, &rfcErr)
			assert.Equal(t, fosite.ErrInvalidClient.ErrorField, rfcErr.ErrorField)
			assert.Equal(t, 401, rfcErr.CodeField)
		})
	})

	t.Run("deadline just in the past is refused and the jti stays reserved", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, s.ClientAssertionJWTValid(ctx, "past-grace-jti"))

			ctx, recorded := server.NewClientAssertionStoreFailureContext(ctx)
			err := s.SetClientAssertionJWT(ctx, "past-grace-jti", time.Now().Add(-time.Second))

			var rfcErr *fosite.RFC6749Error
			require.ErrorAs(t, err, &rfcErr)
			assert.Equal(t, fosite.ErrInvalidClient.ErrorField, rfcErr.ErrorField)
			assert.NoError(t, recorded())
			assert.True(t, mr.Exists(redisKey(s.keyPrefix, KeyTypeJWT, "past-grace-jti")))
			assert.ErrorIs(t, s.ClientAssertionJWTValid(ctx, "past-grace-jti"), fosite.ErrJTIKnown)
		})
	})

	t.Run("deadline cap allows the retention extra", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			maxDeadline := server.ClientAssertionMaxMarkerAhead
			require.NoError(t, s.SetClientAssertionJWT(ctx, "cap-ok-jti", time.Now().Add(maxDeadline-5*time.Second)))

			err := s.SetClientAssertionJWT(ctx, "cap-over-jti", time.Now().Add(maxDeadline+5*time.Second))
			var rfcErr *fosite.RFC6749Error
			require.ErrorAs(t, err, &rfcErr)
			assert.Equal(t, fosite.ErrInvalidClient.ErrorField, rfcErr.ErrorField)
			assert.Contains(t, rfcErr.HintField, "must be at most")
		})
	})
}

// TestRedisStorage_ClientAssertionJWT_ConcurrentReplay proves
// ClientAssertionJWTValid's SET NX reservation is atomic: of many
// goroutines racing to validate the identical jti, exactly one must
// observe it as unused. Before the reserve-then-confirm fix, the
// Exists-then-Set pair let concurrent requests carrying the same assertion
// both pass the check before either recorded it.
func TestRedisStorage_ClientAssertionJWT_ConcurrentReplay(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		const attempts = 20
		var succeeded atomic.Int32
		var wg sync.WaitGroup
		wg.Add(attempts)
		for range attempts {
			go func() {
				defer wg.Done()
				if err := s.ClientAssertionJWTValid(ctx, "race-jti"); err == nil {
					succeeded.Add(1)
				}
			}()
		}
		wg.Wait()

		assert.Equal(t, int32(1), succeeded.Load(), "exactly one concurrent validator must win the reservation")
	})
}

func TestRedisStorage_ConsumeAssertionJWT(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
		const purpose = "jwt-bearer"
		const issuer = "https://issuer.example"
		const jti = "shared-jti"
		exp := time.Now().Add(time.Hour)
		require.NoError(t, s.ConsumeAssertionJWT(ctx, purpose, issuer, jti, exp))
		require.ErrorIs(t, s.ConsumeAssertionJWT(ctx, purpose, issuer, jti, exp), fosite.ErrJTIKnown)

		assert.True(t, mr.Exists(redisAssertionJWTKey(s.keyPrefix, purpose, issuer, jti)))
		assert.False(t, mr.Exists(redisKey(s.keyPrefix, KeyTypeAssertionJWT, jti)))

		for _, assertion := range []struct {
			purpose string
			issuer  string
		}{
			{purpose: "client-auth", issuer: issuer},
			{purpose: purpose, issuer: "https://other-issuer.example"},
		} {
			require.NoError(t, s.ConsumeAssertionJWT(ctx, assertion.purpose, assertion.issuer, jti, exp))
		}

		mr.FastForward(time.Hour + time.Second)
		require.NoError(t, s.ConsumeAssertionJWT(ctx, purpose, issuer, jti, time.Now().Add(time.Hour)))
	})
}

func TestRedisStorage_ConsumeAssertionJWT_Concurrent(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		const consumers = 32
		var successes atomic.Int32
		errs := make(chan error, consumers)
		var wg sync.WaitGroup
		wg.Add(consumers)
		for range consumers {
			go func() {
				defer wg.Done()
				err := s.ConsumeAssertionJWT(ctx, "jwt-bearer", "https://issuer.example", "concurrent-jti", time.Now().Add(time.Hour))
				if err == nil {
					successes.Add(1)
					return
				}
				if !errors.Is(err, fosite.ErrJTIKnown) {
					errs <- err
				}
			}()
		}

		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("timeout waiting for concurrent assertion JWT consumers")
		}
		close(errs)
		for err := range errs {
			require.NoError(t, err)
		}
		assert.Equal(t, int32(1), successes.Load())
	})
}

// --- Authorization Code Tests ---

func TestRedisStorage_AuthorizeCode(t *testing.T) {
	t.Parallel()

	t.Run("create and get", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// First register the client
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-1", client)
			require.NoError(t, s.CreateAuthorizeCodeSession(ctx, "code-123", request))

			retrieved, err := s.GetAuthorizeCodeSession(ctx, "code-123", nil)
			require.NoError(t, err)
			assert.Equal(t, request.GetID(), retrieved.GetID())
		})
	})

	t.Run("get non-existent", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			_, err := s.GetAuthorizeCodeSession(ctx, "non-existent", nil)
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("invalidate code", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-1", client)
			require.NoError(t, s.CreateAuthorizeCodeSession(ctx, "code-123", request))
			require.NoError(t, s.InvalidateAuthorizeCodeSession(ctx, "code-123"))

			retrieved, err := s.GetAuthorizeCodeSession(ctx, "code-123", nil)
			require.Error(t, err)
			assert.ErrorIs(t, err, fosite.ErrInvalidatedAuthorizeCode)
			assert.NotNil(t, retrieved, "must return request with invalidated error")
		})
	})

	t.Run("invalidation extends auth code TTL and returns requester", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-1", client)
			require.NoError(t, s.CreateAuthorizeCodeSession(ctx, "code-replay", request))

			// Record the initial TTL of the auth code key.
			codeKey := redisKey(s.keyPrefix, KeyTypeAuthCode, "code-replay")
			initialTTL := mr.TTL(codeKey)

			require.NoError(t, s.InvalidateAuthorizeCodeSession(ctx, "code-replay"))

			// Verify the auth code TTL was extended to match the invalidation marker.
			extendedTTL := mr.TTL(codeKey)
			assert.Greater(t, extendedTTL, initialTTL, "auth code TTL should be extended on invalidation")

			// Fast-forward past the original auth code TTL but within the extended TTL.
			// The auth code data must still be available for replay detection.
			mr.FastForward(initialTTL + time.Second)

			retrieved, err := s.GetAuthorizeCodeSession(ctx, "code-replay", nil)
			require.Error(t, err)
			assert.ErrorIs(t, err, fosite.ErrInvalidatedAuthorizeCode)
			assert.NotNil(t, retrieved, "must return request with invalidated error for replay detection")
		})
	})

	t.Run("invalidate non-existent code", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			err := s.InvalidateAuthorizeCodeSession(ctx, "non-existent")
			requireRedisNotFoundError(t, err)
		})
	})
}

// --- Access Token Tests ---

func TestRedisStorage_AccessToken(t *testing.T) {
	t.Parallel()

	t.Run("create and get", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-1", client)
			require.NoError(t, s.CreateAccessTokenSession(ctx, "sig-123", request))

			retrieved, err := s.GetAccessTokenSession(ctx, "sig-123", nil)
			require.NoError(t, err)
			assert.Equal(t, request.GetID(), retrieved.GetID())
		})
	})

	t.Run("get non-existent", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			_, err := s.GetAccessTokenSession(ctx, "non-existent", nil)
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("delete", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-1", client)
			require.NoError(t, s.CreateAccessTokenSession(ctx, "to-delete", request))
			require.NoError(t, s.DeleteAccessTokenSession(ctx, "to-delete"))

			_, err := s.GetAccessTokenSession(ctx, "to-delete", nil)
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("delete non-existent returns error", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			err := s.DeleteAccessTokenSession(ctx, "non-existent")
			requireRedisNotFoundError(t, err)
		})
	})

	// A clientless grant (e.g. RFC 7523 JWT-bearer) attaches a synthetic
	// client (NewSyntheticClient) rather than a registered one, since it
	// skips client authentication entirely and never has a real
	// fosite.Client. Before storedSession.ClientID handled that case,
	// marshalRequester's request.GetClient().GetID() call panicked on the
	// resulting nil interface for every Redis-backed deployment — this test
	// proves the full create/get round trip through Redis serialization
	// works without ever registering the client.
	t.Run("synthetic client from a clientless grant round-trips without registration", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			syntheticID := SyntheticClientIDPrefix + "jwt-bearer-test"
			request := newRedisTestRequester("jwt-bearer-req", NewSyntheticClient(syntheticID))

			require.NoError(t, s.CreateAccessTokenSession(ctx, "jwt-bearer-sig", request))

			retrieved, err := s.GetAccessTokenSession(ctx, "jwt-bearer-sig", nil)
			require.NoError(t, err)
			assert.Equal(t, request.GetID(), retrieved.GetID())
			require.NotNil(t, retrieved.GetClient())
			assert.Equal(t, syntheticID, retrieved.GetClient().GetID())
			assert.True(t, retrieved.GetClient().IsPublic())
		})
	})
}

// TestMarshalRequester_NilClient is defense in depth alongside the synthetic
// client mechanism above: a request whose GetClient() is nil (rather than a
// synthetic one) must not panic when marshaled.
func TestMarshalRequester_NilClient(t *testing.T) {
	t.Parallel()

	request := &fosite.Request{
		ID:          "req-nil-client",
		RequestedAt: time.Now(),
		Client:      nil,
		Form:        make(url.Values),
		Session:     session.New("test-subject", "", "", session.UserClaims{}),
	}

	data, err := marshalRequester(request)
	require.NoError(t, err)

	var stored storedSession
	require.NoError(t, json.Unmarshal(data, &stored))
	assert.Empty(t, stored.ClientID)
}

// --- Session Round-Trip Tests ---

func TestRedisStorage_SessionRoundTrip(t *testing.T) {
	t.Parallel()

	t.Run("JWT claims survive serialization", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			// Create a session with JWT claims and upstream session ID
			sess := session.New("user-123", "upstream-session-456", "test-client", session.UserClaims{})
			request := &fosite.Request{
				ID:             "req-jwt",
				RequestedAt:    time.Now(),
				Client:         client,
				RequestedScope: fosite.Arguments{"openid"},
				GrantedScope:   fosite.Arguments{"openid"},
				Form:           make(url.Values),
				Session:        sess,
			}

			require.NoError(t, s.CreateAccessTokenSession(ctx, "jwt-sig", request))

			retrieved, err := s.GetAccessTokenSession(ctx, "jwt-sig", nil)
			require.NoError(t, err)

			// Verify the session implements UpstreamSession (required for token refresh)
			upstreamSess, ok := retrieved.GetSession().(session.UpstreamSession)
			require.True(t, ok, "session must implement UpstreamSession for token refresh")

			// Verify JWT claims are preserved
			jwtClaims := upstreamSess.GetJWTClaims()
			require.NotNil(t, jwtClaims)
			claims := jwtClaims.ToMapClaims()
			assert.Equal(t, "user-123", claims["sub"])
			assert.Equal(t, "upstream-session-456", claims["tsid"])
			assert.Equal(t, "test-client", claims["client_id"])

			// Verify upstream session ID is preserved
			assert.Equal(t, "upstream-session-456", upstreamSess.GetIDPSessionID())
		})
	})

	t.Run("verified upstream identity survives access and refresh token storage", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			sess := session.New("user-123", "upstream-session-456", "test-client", session.UserClaims{})
			sess.VerifiedUpstream = testVerifiedUpstream
			request := &fosite.Request{
				ID:             "req-verified",
				RequestedAt:    time.Now(),
				Client:         client,
				RequestedScope: fosite.Arguments{"openid"},
				GrantedScope:   fosite.Arguments{"openid"},
				Form:           make(url.Values),
				Session:        sess,
			}
			require.NoError(t, s.CreateAccessTokenSession(ctx, "verified-access", request))
			require.NoError(t, s.CreateRefreshTokenSession(ctx, "verified-refresh", "verified-access", request))

			gotAccess, err := s.GetAccessTokenSession(ctx, "verified-access", nil)
			require.NoError(t, err)
			accessSess, ok := gotAccess.GetSession().(*session.Session)
			require.True(t, ok)
			assert.Equal(t, testVerifiedUpstream, accessSess.VerifiedUpstream)

			gotRefresh, err := s.GetRefreshTokenSession(ctx, "verified-refresh", nil)
			require.NoError(t, err)
			refreshSess, ok := gotRefresh.GetSession().(*session.Session)
			require.True(t, ok)
			assert.Equal(t, testVerifiedUpstream, refreshSess.VerifiedUpstream)
		})
	})

}

// --- Refresh Token Tests ---

func TestRedisStorage_RefreshToken(t *testing.T) {
	t.Parallel()

	t.Run("create and get", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-1", client)
			require.NoError(t, s.CreateRefreshTokenSession(ctx, "refresh-sig", "access-sig", request))

			retrieved, err := s.GetRefreshTokenSession(ctx, "refresh-sig", nil)
			require.NoError(t, err)
			assert.Equal(t, request.GetID(), retrieved.GetID())
		})
	})

	t.Run("get non-existent", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			_, err := s.GetRefreshTokenSession(ctx, "non-existent", nil)
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("delete", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-1", client)
			require.NoError(t, s.CreateRefreshTokenSession(ctx, "to-delete", "access-sig", request))
			require.NoError(t, s.DeleteRefreshTokenSession(ctx, "to-delete"))

			_, err := s.GetRefreshTokenSession(ctx, "to-delete", nil)
			requireRedisNotFoundError(t, err)
		})
	})
}

func TestRedisStorage_RotateRefreshToken(t *testing.T) {
	t.Parallel()

	t.Run("rotate deletes access tokens and reports not found inside the window", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("request-123", client)

			require.NoError(t, s.CreateRefreshTokenSession(ctx, "refresh-sig", "access-sig", request))
			require.NoError(t, s.CreateAccessTokenSession(ctx, "access-sig", request))
			require.NoError(t, s.RotateRefreshToken(ctx, "request-123", "refresh-sig"))

			_, err := s.GetRefreshTokenSession(ctx, "refresh-sig", nil)
			requireRedisNotFoundError(t, err)
			assert.NotErrorIs(t, err, fosite.ErrInactiveToken)
			_, err = s.GetAccessTokenSession(ctx, "access-sig", nil)
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("rotate non-existent token fails with a serialization failure", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			err := s.RotateRefreshToken(ctx, "non-existent", "non-existent")
			require.ErrorIs(t, err, fosite.ErrSerializationFailure)
			assert.Empty(t, mr.Keys(), "a losing rotation must write nothing")
		})
	})
}

// rotateRefreshFixture creates refresh token "refresh-sig" of request
// "request-123" and rotates it.
func rotateRefreshFixture(ctx context.Context, t *testing.T, s *RedisStorage) {
	t.Helper()
	client := testClient()
	require.NoError(t, s.RegisterClient(ctx, client))
	request := newRedisTestRequester("request-123", client)
	require.NoError(t, s.CreateRefreshTokenSession(ctx, "refresh-sig", "access-sig", request))
	require.NoError(t, s.RotateRefreshToken(ctx, "request-123", "refresh-sig"))
}

func TestRedisStorage_RotatedRefreshToken_Reuse(t *testing.T) {
	t.Parallel()

	t.Run("not found inside the window, reuse after it", func(t *testing.T) {
		withClockedRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis, clock *manualClock) {
			rotateRefreshFixture(ctx, t, s)

			clock.Advance(recentRotationWindow - time.Millisecond)
			_, err := s.GetRefreshTokenSession(ctx, "refresh-sig", nil)
			requireRedisNotFoundError(t, err)
			assert.NotErrorIs(t, err, fosite.ErrInactiveToken)

			clock.Advance(time.Millisecond)
			got, err := s.GetRefreshTokenSession(ctx, "refresh-sig", nil)
			require.ErrorIs(t, err, fosite.ErrInactiveToken)
			require.NotNil(t, got)
			assert.Equal(t, "request-123", got.GetID())
		})
	})

	t.Run("exactly at the window boundary is reuse", func(t *testing.T) {
		withClockedRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis, clock *manualClock) {
			rotateRefreshFixture(ctx, t, s)

			clock.Advance(recentRotationWindow)
			_, err := s.GetRefreshTokenSession(ctx, "refresh-sig", nil)
			require.ErrorIs(t, err, fosite.ErrInactiveToken)
		})
	})

	t.Run("reader clock behind the rotation time is not found", func(t *testing.T) {
		withClockedRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis, clock *manualClock) {
			clock.Advance(time.Minute)
			rotateRefreshFixture(ctx, t, s)

			clock.Advance(-30 * time.Second)
			got, err := s.GetRefreshTokenSession(ctx, "refresh-sig", nil)
			requireRedisNotFoundError(t, err)
			assert.Nil(t, got)
			assert.NotErrorIs(t, err, fosite.ErrInactiveToken)
		})
	})

	t.Run("rotation writes the tombstone with the rotation time and no marker key", func(t *testing.T) {
		withClockedRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis, clock *manualClock) {
			rotateRefreshFixture(ctx, t, s)

			raw, err := mr.Get(redisKey(s.keyPrefix, KeyTypeRotatedRefresh, "refresh-sig"))
			require.NoError(t, err)
			var tomb rotatedRefreshTombstone
			require.NoError(t, json.Unmarshal([]byte(raw), &tomb))
			assert.Equal(t, clock.Now().UnixMilli(), tomb.RotatedAtMs)

			for _, k := range mr.Keys() {
				assert.NotContains(t, k, "recent")
			}
			assert.True(t, mr.Exists(redisKey(s.keyPrefix, KeyTypeRotatedRefresh, "refresh-sig")))
		})
	})

	t.Run("tombstone without a rotation time returns an error and a nil requester", func(t *testing.T) {
		for name, value := range map[string]string{
			"missing":  `{"request_id":"request-123","client_id":"c"}`,
			"zero":     `{"request_id":"request-123","client_id":"c","rotated_at_ms":0}`,
			"negative": `{"request_id":"request-123","client_id":"c","rotated_at_ms":-5}`,
		} {
			t.Run(name, func(t *testing.T) {
				withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
					mr.Set(redisKey(s.keyPrefix, KeyTypeRotatedRefresh, "old-sig"), value)

					got, err := s.GetRefreshTokenSession(ctx, "old-sig", nil)
					require.ErrorContains(t, err, "rotated_at_ms")
					assert.Nil(t, got)
					assert.NotErrorIs(t, err, fosite.ErrInactiveToken)
					assert.NotErrorIs(t, err, fosite.ErrNotFound)
				})
			})
		}
	})

	t.Run("rotation removes the signature from the request index", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			rotateRefreshFixture(ctx, t, s)
			members, err := mr.SMembers(redisSetKey(s.keyPrefix, KeyTypeReqIDRefresh, "request-123"))
			if err != nil {
				assert.ErrorIs(t, err, miniredis.ErrKeyNotFound)
			}
			assert.NotContains(t, members, "refresh-sig")
			assert.False(t, mr.Exists(redisKey(s.keyPrefix, KeyTypeRefresh, "refresh-sig")))
		})
	})

	t.Run("second rotate fails and keeps access tokens", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			rotateRefreshFixture(ctx, t, s)
			winner := newRedisTestRequester("request-123", testClient())
			require.NoError(t, s.CreateAccessTokenSession(ctx, "winner-access", winner))

			err := s.RotateRefreshToken(ctx, "request-123", "refresh-sig")
			require.ErrorIs(t, err, fosite.ErrSerializationFailure)

			_, err = s.GetAccessTokenSession(ctx, "winner-access", nil)
			require.NoError(t, err)
		})
	})

	t.Run("rotate after revocation fails", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			request := newRedisTestRequester("request-9", testClient())
			require.NoError(t, s.CreateRefreshTokenSession(ctx, "sig-9", "", request))
			require.NoError(t, s.RevokeRefreshToken(ctx, "request-9"))

			err := s.RotateRefreshToken(ctx, "request-9", "sig-9")
			require.ErrorIs(t, err, fosite.ErrSerializationFailure)
		})
	})

	t.Run("delete on a tombstone returns nil and keeps it", func(t *testing.T) {
		withClockedRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis, clock *manualClock) {
			rotateRefreshFixture(ctx, t, s)
			clock.Advance(recentRotationWindow)

			require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
			require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))

			_, err := s.GetRefreshTokenSession(ctx, "refresh-sig", nil)
			require.ErrorIs(t, err, fosite.ErrInactiveToken)
		})
	})

	t.Run("delete without a live row or tombstone is not found", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			requireRedisNotFoundError(t, s.DeleteRefreshTokenSession(ctx, "unknown"))
		})
	})

	t.Run("tombstone expires with the live row", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))
			request := newRedisTestRequesterWithExpiration("request-123", client, fosite.RefreshToken, time.Now().Add(time.Hour))
			require.NoError(t, s.CreateRefreshTokenSession(ctx, "refresh-sig", "", request))
			liveTTL := mr.TTL(redisKey(s.keyPrefix, KeyTypeRefresh, "refresh-sig"))
			require.NoError(t, s.RotateRefreshToken(ctx, "request-123", "refresh-sig"))

			tombKey := redisKey(s.keyPrefix, KeyTypeRotatedRefresh, "refresh-sig")
			assert.Equal(t, liveTTL, mr.TTL(tombKey))

			mr.FastForward(2 * time.Hour)
			_, err := s.GetRefreshTokenSession(ctx, "refresh-sig", nil)
			requireRedisNotFoundError(t, err)
			requireRedisNotFoundError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
		})
	})

	t.Run("live row without a TTL gets the default TTL", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			rotateRefreshFixture(ctx, t, s)
			liveKey := redisKey(s.keyPrefix, KeyTypeRefresh, "persist-sig")
			mr.Set(liveKey, `{"client_id":"c1","request_id":"request-p"}`)
			require.Zero(t, mr.TTL(liveKey))

			require.NoError(t, s.RotateRefreshToken(ctx, "request-p", "persist-sig"))
			assert.Equal(t, DefaultRefreshTokenTTL, mr.TTL(redisKey(s.keyPrefix, KeyTypeRotatedRefresh, "persist-sig")))
		})
	})

	t.Run("live row with a 1ms TTL still rotates", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			liveKey := redisKey(s.keyPrefix, KeyTypeRefresh, "edge-sig")
			mr.Set(liveKey, `{"client_id":"c1","request_id":"request-e"}`)
			mr.SetTTL(liveKey, time.Millisecond)

			require.NoError(t, s.RotateRefreshToken(ctx, "request-e", "edge-sig"))
			assert.True(t, mr.Exists(redisKey(s.keyPrefix, KeyTypeRotatedRefresh, "edge-sig")))
		})
	})

	t.Run("tombstone without a request ID returns an error and a nil requester", func(t *testing.T) {
		withClockedRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis, clock *manualClock) {
			mr.Set(redisKey(s.keyPrefix, KeyTypeRotatedRefresh, "noid-sig"),
				fmt.Sprintf(`{"request_id":"","client_id":"c","rotated_at_ms":%d}`, clock.Now().UnixMilli()))
			clock.Advance(recentRotationWindow + time.Second)

			got, err := s.GetRefreshTokenSession(ctx, "noid-sig", nil)
			require.ErrorContains(t, err, "no request ID")
			assert.Nil(t, got)
			assert.NotErrorIs(t, err, fosite.ErrInactiveToken)
			assert.NotErrorIs(t, err, fosite.ErrNotFound)

			require.ErrorContains(t, s.DeleteRefreshTokenSession(ctx, "noid-sig"), "no request ID")
		})
	})

	t.Run("tombstone with a rotation time in exponent form returns an error", func(t *testing.T) {
		withClockedRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis, clock *manualClock) {
			mr.Set(redisKey(s.keyPrefix, KeyTypeRotatedRefresh, "exp-sig"),
				`{"request_id":"r","client_id":"c","rotated_at_ms":1.7e12}`)
			clock.Advance(recentRotationWindow + time.Second)

			got, err := s.GetRefreshTokenSession(ctx, "exp-sig", nil)
			require.ErrorContains(t, err, "not valid JSON")
			assert.Nil(t, got)
			assert.NotErrorIs(t, err, fosite.ErrInactiveToken)
			assert.NotErrorIs(t, err, fosite.ErrNotFound)
		})
	})

	t.Run("delete on an undecodable tombstone returns an error", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			mr.Set(redisKey(s.keyPrefix, KeyTypeRotatedRefresh, "bad-sig"), "not json")
			err := s.DeleteRefreshTokenSession(ctx, "bad-sig")
			require.ErrorContains(t, err, "not valid JSON")
			assert.NotContains(t, err.Error(), "bad-sig")
		})
	})

	t.Run("live row that is not JSON still rotates with an empty client ID", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			mr.Set(redisKey(s.keyPrefix, KeyTypeRefresh, "junk-sig"), "not json")

			require.NoError(t, s.RotateRefreshToken(ctx, "request-j", "junk-sig"))

			raw, err := mr.Get(redisKey(s.keyPrefix, KeyTypeRotatedRefresh, "junk-sig"))
			require.NoError(t, err)
			var tomb rotatedRefreshTombstone
			require.NoError(t, json.Unmarshal([]byte(raw), &tomb))
			assert.Equal(t, "request-j", tomb.RequestID)
			assert.Empty(t, tomb.ClientID)
			assert.Positive(t, tomb.RotatedAtMs)
		})
	})

	t.Run("undecodable tombstone returns an error and a nil requester", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			mr.Set(redisKey(s.keyPrefix, KeyTypeRotatedRefresh, "bad-sig"), "not json")

			got, err := s.GetRefreshTokenSession(ctx, "bad-sig", nil)
			require.ErrorContains(t, err, "not valid JSON")
			assert.Nil(t, got)
			assert.NotErrorIs(t, err, fosite.ErrInactiveToken)
			assert.NotErrorIs(t, err, fosite.ErrNotFound)
		})
	})

	t.Run("32 concurrent rotations have exactly one winner", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))
			request := newRedisTestRequester("request-race", client)
			require.NoError(t, s.CreateRefreshTokenSession(ctx, "race-sig", "", request))

			const racers = 32
			var wins, losses atomic.Int32
			var wg sync.WaitGroup
			start := make(chan struct{})
			for range racers {
				wg.Go(func() {
					<-start
					err := s.RotateRefreshToken(ctx, "request-race", "race-sig")
					switch {
					case err == nil:
						wins.Add(1)
					case errors.Is(err, fosite.ErrSerializationFailure):
						losses.Add(1)
					}
				})
			}
			close(start)
			waitOrFail(t, &wg, "concurrent rotations did not finish")

			assert.Equal(t, int32(1), wins.Load())
			assert.Equal(t, int32(racers-1), losses.Load())
		})
	})
}

// TestRedisStorage_RotatedRefreshToken_ReuseWarnedOnce does not run in
// parallel: it swaps the global slog default.
//
//nolint:paralleltest // captures the process-global slog default
func TestRedisStorage_RotatedRefreshToken_ReuseWarnedOnce(t *testing.T) {
	logs := captureSlog(t)
	mr := miniredis.RunT(t)
	clock := newManualClock()
	s := NewRedisStorageWithClient(redis.NewClient(&redis.Options{Addr: mr.Addr()}), "test:auth:", withRedisClock(clock.Now))
	t.Cleanup(func() { _ = s.Close() })
	ctx := t.Context()
	rotateRefreshFixture(ctx, t, s)
	clock.Advance(recentRotationWindow)

	require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
	require.Len(t, logs.warnsFor(testClient().GetID()), 1, "the first delete reports the reuse")
	assert.Equal(t, "request-123", logs.warnsFor(testClient().GetID())[0]["request_id"])

	require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
	require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
	assert.Len(t, logs.warnsFor(testClient().GetID()), 1, "replays must not warn again")

	// A second rotated token of the same grant is the same reuse.
	request := newRedisTestRequester("request-123", testClient())
	require.NoError(t, s.CreateRefreshTokenSession(ctx, "refresh-sig-2", "", request))
	require.NoError(t, s.RotateRefreshToken(ctx, "request-123", "refresh-sig-2"))
	clock.Advance(recentRotationWindow)
	require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig-2"))
	assert.Len(t, logs.warnsFor(testClient().GetID()), 1, "one warning per grant")
}

// attrsFor returns the attributes of every captured record of the given level and message.
func (c *capturedLogs) attrsFor(level slog.Level, msg string) []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []map[string]any
	for _, r := range c.records {
		if r.Level != level || r.Message != msg {
			continue
		}
		attrs := map[string]any{}
		r.Attrs(func(a slog.Attr) bool {
			attrs[a.Key] = a.Value.Any()
			return true
		})
		out = append(out, attrs)
	}
	return out
}

// logCount returns how many records of the given level and message were captured.
func (c *capturedLogs) logCount(level slog.Level, msg string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, r := range c.records {
		if r.Level == level && r.Message == msg {
			n++
		}
	}
	return n
}

// TestRedisStorage_RevokedGrant_WriteFailureLogging does not run in parallel:
// it swaps the global slog default and the process-level warning limiter.
//
//nolint:paralleltest // captures the process-global slog default
func TestRedisStorage_RevokedGrant_WriteFailureLogging(t *testing.T) {
	const failedMsg = "refresh token reuse detected; failed to record revoked grant"
	oomOnSet := func(c *miniserver.Peer, cmd string, _ ...string) bool {
		if strings.EqualFold(cmd, "SET") {
			c.WriteError("OOM command not allowed when used memory > 'maxmemory'")
			return true
		}
		return false
	}
	setup := func(t *testing.T) (context.Context, *RedisStorage, *miniredis.Miniredis, *capturedLogs) {
		t.Helper()
		logs := captureSlog(t)
		orig := revokedGrantWriteWarn
		revokedGrantWriteWarn = &rate.Sometimes{Interval: time.Minute}
		t.Cleanup(func() { revokedGrantWriteWarn = orig })

		mr := miniredis.RunT(t)
		clock := newManualClock()
		s := NewRedisStorageWithClient(redis.NewClient(&redis.Options{Addr: mr.Addr()}), "test:auth:", withRedisClock(clock.Now))
		t.Cleanup(func() { _ = s.Close() })
		ctx := t.Context()
		rotateRefreshFixture(ctx, t, s)
		clock.Advance(recentRotationWindow)
		return ctx, s, mr, logs
	}

	t.Run("the first failure warns and replays are rate limited", func(t *testing.T) {
		ctx, s, mr, logs := setup(t)
		mr.Server().SetPreHook(oomOnSet)

		require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
		require.Len(t, logs.warnsFor(testClient().GetID()), 1)
		warn := logs.warnsFor(testClient().GetID())[0]
		assert.Equal(t, "request-123", warn["request_id"])
		assert.NotNil(t, warn["error"])
		assert.Equal(t, 1, logs.logCount(slog.LevelWarn, failedMsg))

		for range 5 {
			require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
		}
		assert.Equal(t, 1, logs.logCount(slog.LevelWarn, failedMsg), "replays must not warn again")
		assert.Equal(t, 5, logs.logCount(slog.LevelDebug, failedMsg), "replays log at debug")
	})

	t.Run("an existing marker logs at debug only", func(t *testing.T) {
		ctx, s, mr, logs := setup(t)
		require.NoError(t, mr.Set(redisKey(s.keyPrefix, KeyTypeRevokedGrant, "request-123"), "1"))
		mr.Server().SetPreHook(oomOnSet)

		require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
		assert.Empty(t, logs.warnsFor(testClient().GetID()))
		assert.Zero(t, logs.logCount(slog.LevelWarn, failedMsg))
		assert.Equal(t, 1, logs.logCount(slog.LevelDebug, "refresh token reuse replayed"))
	})

	t.Run("a failed existence check still warns", func(t *testing.T) {
		ctx, s, mr, logs := setup(t)
		mr.Server().SetPreHook(func(c *miniserver.Peer, cmd string, args ...string) bool {
			if strings.EqualFold(cmd, "EXISTS") {
				c.WriteError("ERR boom")
				return true
			}
			return oomOnSet(c, cmd, args...)
		})

		require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
		assert.Equal(t, 1, logs.logCount(slog.LevelWarn, failedMsg))
	})

	t.Run("a refused live token warns", func(t *testing.T) {
		ctx, s, _, logs := setup(t)
		require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
		require.NoError(t, s.CreateRefreshTokenSession(ctx, "successor-sig", "", newRedisTestRequester("request-123", testClient())))

		_, err := s.GetRefreshTokenSession(ctx, "successor-sig", nil)
		require.ErrorIs(t, err, fosite.ErrInactiveToken)
		assert.Equal(t, 1, logs.logCount(slog.LevelWarn, "refresh token of a revoked grant refused"))
		for _, a := range logs.attrsFor(slog.LevelWarn, "refresh token of a revoked grant refused") {
			assert.Equal(t, "request-123", a["request_id"])
			assert.Equal(t, testClient().GetID(), a["client_id"])
			assert.NotContains(t, a, "signature")
		}
	})
}

func TestRedisStorage_RevokedGrant(t *testing.T) {
	t.Parallel()

	t.Run("successor stored after the revocation is refused on first use", func(t *testing.T) {
		withClockedRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis, clock *manualClock) {
			rotateRefreshFixture(ctx, t, s)
			clock.Advance(recentRotationWindow)

			require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
			require.NoError(t, s.RevokeRefreshToken(ctx, "request-123"))
			require.NoError(t, s.CreateRefreshTokenSession(ctx, "successor-sig", "", newRedisTestRequester("request-123", testClient())))

			got, err := s.GetRefreshTokenSession(ctx, "successor-sig", nil)
			require.ErrorIs(t, err, fosite.ErrInactiveToken)
			require.NotNil(t, got)
			assert.Equal(t, "request-123", got.GetID())

			require.NoError(t, s.DeleteRefreshTokenSession(ctx, "successor-sig"))
			_, err = s.GetRefreshTokenSession(ctx, "successor-sig", nil)
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("a different grant is unaffected", func(t *testing.T) {
		withClockedRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis, clock *manualClock) {
			rotateRefreshFixture(ctx, t, s)
			clock.Advance(recentRotationWindow)
			require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))

			require.NoError(t, s.CreateRefreshTokenSession(ctx, "other-sig", "", newRedisTestRequester("request-456", testClient())))
			got, err := s.GetRefreshTokenSession(ctx, "other-sig", nil)
			require.NoError(t, err)
			assert.Equal(t, "request-456", got.GetID())
		})
	})

	t.Run("marker key has the grant's request ID and the designed TTL", func(t *testing.T) {
		withClockedRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis, clock *manualClock) {
			rotateRefreshFixture(ctx, t, s)
			clock.Advance(recentRotationWindow)
			require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))

			key := redisKey(s.keyPrefix, KeyTypeRevokedGrant, "request-123")
			assert.True(t, mr.Exists(key))
			assert.Equal(t, revokedGrantTTL, mr.TTL(key))
			assert.GreaterOrEqual(t, revokedGrantTTL, DefaultRefreshTokenTTL)

			mr.FastForward(time.Minute)
			require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
			assert.Equal(t, revokedGrantTTL-time.Minute, mr.TTL(key), "a replay must not extend the marker")
		})
	})

	t.Run("a token stored in the gap is removed when the successor is refused", func(t *testing.T) {
		withClockedRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis, clock *manualClock) {
			rotateRefreshFixture(ctx, t, s)
			clock.Advance(recentRotationWindow)

			require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
			require.NoError(t, s.RevokeRefreshToken(ctx, "request-123"))
			require.NoError(t, s.RevokeAccessToken(ctx, "request-123"))

			request := newRedisTestRequester("request-123", testClient())
			require.NoError(t, s.CreateRefreshTokenSession(ctx, "successor-sig", "", request))
			require.NoError(t, s.CreateAccessTokenSession(ctx, "gap-access-sig", request))

			_, err := s.GetRefreshTokenSession(ctx, "successor-sig", nil)
			require.ErrorIs(t, err, fosite.ErrInactiveToken)
			require.NoError(t, s.DeleteRefreshTokenSession(ctx, "successor-sig"))
			require.NoError(t, s.RevokeRefreshToken(ctx, "request-123"))
			require.NoError(t, s.RevokeAccessToken(ctx, "request-123"))

			_, err = s.GetAccessTokenSession(ctx, "gap-access-sig", nil)
			requireRedisNotFoundError(t, err)
			_, err = s.GetRefreshTokenSession(ctx, "successor-sig", nil)
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("delete still succeeds when the marker write fails", func(t *testing.T) {
		withClockedRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis, clock *manualClock) {
			rotateRefreshFixture(ctx, t, s)
			clock.Advance(recentRotationWindow)
			mr.Server().SetPreHook(func(c *miniserver.Peer, cmd string, _ ...string) bool {
				if strings.EqualFold(cmd, "SET") {
					c.WriteError("OOM command not allowed when used memory > 'maxmemory'")
					return true
				}
				return false
			})

			require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
			assert.False(t, mr.Exists(redisKey(s.keyPrefix, KeyTypeRevokedGrant, "request-123")))
			assert.True(t, mr.Exists(redisKey(s.keyPrefix, KeyTypeRotatedRefresh, "refresh-sig")), "the tombstone stays")
		})
	})

	t.Run("a failed marker read is a plain error", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, s.RegisterClient(ctx, testClient()))
			require.NoError(t, s.CreateRefreshTokenSession(ctx, "live-sig", "", newRedisTestRequester("request-123", testClient())))
			mr.Server().SetPreHook(func(c *miniserver.Peer, cmd string, _ ...string) bool {
				if strings.EqualFold(cmd, "EXISTS") {
					c.WriteError("ERR boom")
					return true
				}
				return false
			})

			got, err := s.GetRefreshTokenSession(ctx, "live-sig", nil)
			require.Error(t, err)
			assert.Nil(t, got)
			assert.NotErrorIs(t, err, fosite.ErrInactiveToken)
			assert.NotErrorIs(t, err, fosite.ErrNotFound)
		})
	})
}

// --- Token Revocation Tests ---

func TestRedisStorage_RevokeAccessToken(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		client := testClient()
		require.NoError(t, s.RegisterClient(ctx, client))

		request := newRedisTestRequester("request-123", client)

		// Create multiple access tokens with same request ID
		require.NoError(t, s.CreateAccessTokenSession(ctx, "access-1", request))
		require.NoError(t, s.CreateAccessTokenSession(ctx, "access-2", request))

		// Revoke by request ID
		require.NoError(t, s.RevokeAccessToken(ctx, "request-123"))

		// Both should be gone
		_, err := s.GetAccessTokenSession(ctx, "access-1", nil)
		requireRedisNotFoundError(t, err)
		_, err = s.GetAccessTokenSession(ctx, "access-2", nil)
		requireRedisNotFoundError(t, err)
	})
}

func TestRedisStorage_RevokeRefreshToken(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		client := testClient()
		require.NoError(t, s.RegisterClient(ctx, client))

		request := newRedisTestRequester("request-123", client)

		require.NoError(t, s.CreateRefreshTokenSession(ctx, "refresh-1", "access-1", request))

		require.NoError(t, s.RevokeRefreshToken(ctx, "request-123"))

		_, err := s.GetRefreshTokenSession(ctx, "refresh-1", nil)
		requireRedisNotFoundError(t, err)
	})
}

// --- PKCE Tests ---

func TestRedisStorage_PKCE(t *testing.T) {
	t.Parallel()

	t.Run("create and get", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-1", client)
			require.NoError(t, s.CreatePKCERequestSession(ctx, "pkce-sig", request))

			retrieved, err := s.GetPKCERequestSession(ctx, "pkce-sig", nil)
			require.NoError(t, err)
			assert.Equal(t, request.GetID(), retrieved.GetID())
		})
	})

	t.Run("get non-existent", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			_, err := s.GetPKCERequestSession(ctx, "non-existent", nil)
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("delete", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			request := newRedisTestRequester("req-1", client)
			require.NoError(t, s.CreatePKCERequestSession(ctx, "to-delete", request))
			require.NoError(t, s.DeletePKCERequestSession(ctx, "to-delete"))

			_, err := s.GetPKCERequestSession(ctx, "to-delete", nil)
			requireRedisNotFoundError(t, err)
		})
	})
}

// --- Upstream Token Tests ---

func TestRedisStorage_UpstreamTokens(t *testing.T) {
	t.Parallel()

	t.Run("store and get", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			tokens := &UpstreamTokens{
				ProviderID:   "google",
				AccessToken:  "upstream-access",
				RefreshToken: "upstream-refresh",
				IDToken:      "upstream-id",
				ExpiresAt:    time.Now().Add(time.Hour),
				UserID:       "user-123",
				ClientID:     "test-client-id",
			}
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-123", "provider-a", tokens))

			retrieved, err := s.GetUpstreamTokens(ctx, "session-123", "provider-a")
			require.NoError(t, err)
			assert.Equal(t, tokens.AccessToken, retrieved.AccessToken)
			assert.Equal(t, tokens.RefreshToken, retrieved.RefreshToken)
			assert.Equal(t, tokens.UserID, retrieved.UserID)
			assert.Equal(t, tokens.ClientID, retrieved.ClientID)
		})
	})

	t.Run("get non-existent", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			_, err := s.GetUpstreamTokens(ctx, "non-existent", "provider-a")
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("delete", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "to-delete", "provider-a", &UpstreamTokens{AccessToken: "test", ExpiresAt: time.Now().Add(time.Hour)}))
			require.NoError(t, s.DeleteUpstreamTokens(ctx, "to-delete"))
			_, err := s.GetUpstreamTokens(ctx, "to-delete", "provider-a")
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("overwrite existing tokens", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session", "provider-a", &UpstreamTokens{AccessToken: "token-1", UserID: "user1", ExpiresAt: time.Now().Add(time.Hour)}))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session", "provider-a", &UpstreamTokens{AccessToken: "token-2", UserID: "user2", ExpiresAt: time.Now().Add(time.Hour)}))

			retrieved, err := s.GetUpstreamTokens(ctx, "session", "provider-a")
			require.NoError(t, err)
			assert.Equal(t, "token-2", retrieved.AccessToken)
			assert.Equal(t, "user2", retrieved.UserID)
		})
	})

	t.Run("get expired tokens returns ErrExpired with token data", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// Store with an ExpiresAt that's already in the past.
			// The TTL includes DefaultRefreshTokenTTL so the key survives
			// past access token expiry, allowing refresh token retrieval.
			require.NoError(t, s.StoreUpstreamTokens(ctx, "expired", "provider-a", &UpstreamTokens{
				AccessToken:  "expired-token",
				RefreshToken: "refresh-token",
				ExpiresAt:    time.Now().Add(-time.Hour),
			}))

			retrieved, err := s.GetUpstreamTokens(ctx, "expired", "provider-a")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrExpired)
			// Tokens should be returned alongside ErrExpired for refresh purposes
			require.NotNil(t, retrieved)
			assert.Equal(t, "expired-token", retrieved.AccessToken)
			assert.Equal(t, "refresh-token", retrieved.RefreshToken)
		})
	})

	t.Run("zero ExpiresAt tokens are stored without Redis TTL", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			// Non-expiring tokens (ExpiresAt zero) must be stored without a Redis TTL
			// so they are never automatically evicted.
			require.NoError(t, s.StoreUpstreamTokens(ctx, "no-expiry", "provider-a", &UpstreamTokens{
				AccessToken: "no-expiry-token",
				ProviderID:  "test-provider",
			}))

			retrieved, err := s.GetUpstreamTokens(ctx, "no-expiry", "provider-a")
			require.NoError(t, err)
			require.NotNil(t, retrieved)
			assert.Equal(t, "no-expiry-token", retrieved.AccessToken)
			assert.Equal(t, "test-provider", retrieved.ProviderID)
			assert.True(t, retrieved.ExpiresAt.IsZero())

			// Verify the key has no Redis TTL (miniredis returns 0 for keys without expiry).
			key := redisUpstreamKey(s.keyPrefix, "no-expiry", "provider-a")
			assert.Equal(t, time.Duration(0), mr.TTL(key), "non-expiring token must have no Redis TTL")
		})
	})

	t.Run("mixed-expiry session: non-expiring write removes index set TTL", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			// First store an expiring token — this sets a TTL on the index set.
			err := s.StoreUpstreamTokens(ctx, "mixed-session", "provider-expiring", &UpstreamTokens{
				AccessToken: "expiring-token",
				ProviderID:  "provider-expiring",
				ExpiresAt:   time.Now().Add(time.Hour),
			})
			require.NoError(t, err)

			// Then store a non-expiring token for the same session.
			err = s.StoreUpstreamTokens(ctx, "mixed-session", "provider-nonexpiring", &UpstreamTokens{
				AccessToken: "non-expiring-token",
				ProviderID:  "provider-nonexpiring",
				// ExpiresAt intentionally zero
			})
			require.NoError(t, err)

			// The index set must now have no TTL (PERSIST removed it).
			idxKey := redisSetKey(s.keyPrefix, KeyTypeUpstreamIdx, "mixed-session")
			assert.Equal(t, time.Duration(0), mr.TTL(idxKey),
				"index set TTL must be removed when a non-expiring token is added to the session")
		})
	})

	t.Run("mixed-expiry session: expiring write after non-expiring keeps index persistent", func(t *testing.T) {
		// Regression test for the inverse ordering of the prior subtest. When a
		// non-expiring token is written first and an expiring token follows, the
		// Lua script must NOT re-apply a TTL to the index set — that would evict
		// the index and orphan the non-expiring token's per-provider key.
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			// Non-expiring first: index gets PERSIST'd.
			err := s.StoreUpstreamTokens(ctx, "inverse-session", "provider-nonexpiring", &UpstreamTokens{
				AccessToken: "non-expiring-token",
				ProviderID:  "provider-nonexpiring",
				// ExpiresAt intentionally zero
			})
			require.NoError(t, err)

			// Expiring second: must NOT re-apply a TTL.
			err = s.StoreUpstreamTokens(ctx, "inverse-session", "provider-expiring", &UpstreamTokens{
				AccessToken: "expiring-token",
				ProviderID:  "provider-expiring",
				ExpiresAt:   time.Now().Add(time.Hour),
			})
			require.NoError(t, err)

			idxKey := redisSetKey(s.keyPrefix, KeyTypeUpstreamIdx, "inverse-session")
			assert.Equal(t, time.Duration(0), mr.TTL(idxKey),
				"index set TTL must remain unset after an expiring write follows a non-expiring one")

			// Fast-forward past the expiring token's TTL. The expiring per-provider
			// key evicts; the non-expiring one remains; the index stays intact.
			mr.FastForward(time.Hour + DefaultRefreshTokenTTL + time.Second)

			all, err := s.GetAllUpstreamTokens(ctx, "inverse-session")
			require.NoError(t, err)
			require.Contains(t, all, "provider-nonexpiring",
				"non-expiring token must remain reachable through the index")
			assert.NotContains(t, all, "provider-expiring",
				"expiring token must have been evicted by Redis TTL")
		})
	})

	t.Run("fresh expiring write applies index TTL", func(t *testing.T) {
		// Regression guard: the Lua script must apply a TTL on the very first
		// expiring write to a session (where the index set is being created
		// fresh by the SADD). Without this, the index would never expire.
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "fresh-session", "provider-a", &UpstreamTokens{
				AccessToken: "expiring-token",
				ProviderID:  "provider-a",
				ExpiresAt:   time.Now().Add(time.Hour),
			}))

			idxKey := redisSetKey(s.keyPrefix, KeyTypeUpstreamIdx, "fresh-session")
			ttl := mr.TTL(idxKey)
			assert.Greater(t, ttl, time.Duration(0),
				"index set must have a TTL after a fresh expiring write")
		})
	})

	t.Run("longer expiring write after shorter extends index TTL", func(t *testing.T) {
		// Locks down the idxTTL < ttlMs branch: when a member with longer TTL
		// is added, the index TTL must be extended to match.
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "extend-session", "provider-short", &UpstreamTokens{
				AccessToken: "short-token",
				ProviderID:  "provider-short",
				ExpiresAt:   time.Now().Add(15 * time.Minute),
			}))

			idxKey := redisSetKey(s.keyPrefix, KeyTypeUpstreamIdx, "extend-session")
			shortTTL := mr.TTL(idxKey)
			require.Greater(t, shortTTL, time.Duration(0))

			// Add a member with a much longer TTL.
			require.NoError(t, s.StoreUpstreamTokens(ctx, "extend-session", "provider-long", &UpstreamTokens{
				AccessToken: "long-token",
				ProviderID:  "provider-long",
				ExpiresAt:   time.Now().Add(24 * time.Hour),
			}))

			longTTL := mr.TTL(idxKey)
			assert.Greater(t, longTTL, shortTTL,
				"index TTL must be extended when a longer-lived member is added")
		})
	})

	t.Run("shorter expiring write after longer leaves index TTL unchanged", func(t *testing.T) {
		// Locks down the idxTTL >= ttlMs no-op branch: shorter-TTL members must
		// not shrink the index — the longest-lived member governs.
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "noshrink-session", "provider-long", &UpstreamTokens{
				AccessToken: "long-token",
				ProviderID:  "provider-long",
				ExpiresAt:   time.Now().Add(24 * time.Hour),
			}))

			idxKey := redisSetKey(s.keyPrefix, KeyTypeUpstreamIdx, "noshrink-session")
			longTTL := mr.TTL(idxKey)
			require.Greater(t, longTTL, time.Duration(0))

			// Add a member with a shorter TTL.
			require.NoError(t, s.StoreUpstreamTokens(ctx, "noshrink-session", "provider-short", &UpstreamTokens{
				AccessToken: "short-token",
				ProviderID:  "provider-short",
				ExpiresAt:   time.Now().Add(15 * time.Minute),
			}))

			afterTTL := mr.TTL(idxKey)
			// Allow tiny clock-drift tolerance: TTL must not have shrunk meaningfully.
			assert.GreaterOrEqual(t, afterTTL, longTTL-time.Second,
				"index TTL must not shrink when a shorter-lived member is added")
		})
	})

	t.Run("same provider rewrite from non-expiring to expiring keeps PERSIST'd until rewrite", func(t *testing.T) {
		// When the SAME provider rewrites from non-expiring to expiring, the
		// index set is no longer intentionally persistent (the only non-expiring
		// member is gone). With the current "leave PERSIST'd alone" rule, the
		// index stays without a TTL until something else evicts the entry. This
		// is acceptable for now — documented limitation, not a leak in practice
		// because DeleteUpstreamTokens cleans up the whole session.
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "rewrite-session", "provider-a", &UpstreamTokens{
				AccessToken: "non-expiring",
				ProviderID:  "provider-a",
			}))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "rewrite-session", "provider-a", &UpstreamTokens{
				AccessToken: "now-expiring",
				ProviderID:  "provider-a",
				ExpiresAt:   time.Now().Add(time.Hour),
			}))

			idxKey := redisSetKey(s.keyPrefix, KeyTypeUpstreamIdx, "rewrite-session")
			// Pre-existing PERSIST is preserved; we accept this trade-off rather
			// than tracking per-member TTL state in Lua. DeleteUpstreamTokens
			// remains the cleanup path.
			assert.Equal(t, time.Duration(0), mr.TTL(idxKey),
				"index TTL is left alone on same-provider rewrite (acceptable limitation)")

			// The new value is reachable.
			retrieved, err := s.GetUpstreamTokens(ctx, "rewrite-session", "provider-a")
			require.NoError(t, err)
			require.NotNil(t, retrieved)
			assert.Equal(t, "now-expiring", retrieved.AccessToken)
		})
	})

	t.Run("non-expiring token with SessionExpiresAt gets proper Redis TTL", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			sessionExpiry := time.Now().Add(time.Hour)
			require.NoError(t, s.StoreUpstreamTokens(ctx, "sess-bound", "github", &UpstreamTokens{
				AccessToken:      "pat-token",
				ProviderID:       "github",
				SessionExpiresAt: sessionExpiry,
			}))

			retrieved, err := s.GetUpstreamTokens(ctx, "sess-bound", "github")
			require.NoError(t, err)
			require.NotNil(t, retrieved)
			assert.Equal(t, "pat-token", retrieved.AccessToken)
			assert.True(t, retrieved.ExpiresAt.IsZero(), "ExpiresAt must remain zero for non-expiring token")
			// Assert field survives JSON round-trip (Unix truncation → 1s tolerance).
			// RefreshAndStore carries SessionExpiresAt forward; silent zeroing here
			// would cause every token refresh to lose the session bound.
			assert.WithinDuration(t, sessionExpiry, retrieved.SessionExpiresAt, time.Second,
				"SessionExpiresAt must survive Store→Get round-trip")

			// Fast-forward past SessionExpiresAt + DefaultRefreshTokenTTL
			mr.FastForward(time.Hour + DefaultRefreshTokenTTL + time.Second)

			_, err = s.GetUpstreamTokens(ctx, "sess-bound", "github")
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("deeply stale ExpiresAt branch clamps TTL to one second", func(t *testing.T) {
		// Regression guard for the clamp introduced in marshalUpstreamTokensWithTTL.
		// Pre-fix, a token whose access expiry + DefaultRefreshTokenTTL had both
		// elapsed was stored with a full 30-day grace (DefaultRefreshTokenTTL),
		// retaining stale tokens far longer than necessary.  The fix clamps to
		// time.Second so deeply-stale rows evict promptly.  Cold-path callers
		// (refresher races, admin rewrites, legacy-row migrations) must observe
		// the 1-second lifetime — not the old 30-day grace — so this test pins
		// the behavior and will fail loudly if the clamp is reverted.
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			stalePast := time.Now().Add(-(DefaultRefreshTokenTTL + time.Hour))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "stale-expires-session", "provider-a", &UpstreamTokens{
				AccessToken: "stale-token",
				ProviderID:  "provider-a",
				ExpiresAt:   stalePast,
			}))

			key := redisUpstreamKey(s.keyPrefix, "stale-expires-session", "provider-a")
			assert.LessOrEqual(t, mr.TTL(key), 2*time.Second,
				"deeply-stale ExpiresAt token must be stored with a 1s TTL, not the full DefaultRefreshTokenTTL grace")
		})
	})

	t.Run("deeply stale SessionExpiresAt branch clamps TTL to one second", func(t *testing.T) {
		// Mirror of the previous subtest for the SessionExpiresAt branch.
		// When ExpiresAt is zero but SessionExpiresAt + DefaultRefreshTokenTTL
		// have both elapsed, the same clamp must apply so that session-bound
		// non-expiring tokens (e.g. GitHub PATs) don't linger for 30 days after
		// the session itself has long expired.
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			stalePast := time.Now().Add(-(DefaultRefreshTokenTTL + time.Hour))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "stale-session-expires-session", "github", &UpstreamTokens{
				AccessToken:      "stale-pat",
				ProviderID:       "github",
				SessionExpiresAt: stalePast,
				// ExpiresAt intentionally zero — exercises the SessionExpiresAt branch
			}))

			key := redisUpstreamKey(s.keyPrefix, "stale-session-expires-session", "github")
			assert.LessOrEqual(t, mr.TTL(key), 2*time.Second,
				"deeply-stale SessionExpiresAt token must be stored with a 1s TTL, not the full DefaultRefreshTokenTTL grace")
		})
	})

	t.Run("nil tokens is valid", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-id", "provider-a", nil))
			retrieved, err := s.GetUpstreamTokens(ctx, "session-id", "provider-a")
			require.NoError(t, err)
			assert.Nil(t, retrieved)
		})
	})

	t.Run("multi-provider store and get", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			tokensA := &UpstreamTokens{
				ProviderID:  "github",
				AccessToken: "github-access",
				UserID:      "user-1",
				ExpiresAt:   time.Now().Add(time.Hour),
			}
			tokensB := &UpstreamTokens{
				ProviderID:  "google",
				AccessToken: "google-access",
				UserID:      "user-1",
				ExpiresAt:   time.Now().Add(time.Hour),
			}
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-multi", "github", tokensA))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-multi", "google", tokensB))

			retrievedA, err := s.GetUpstreamTokens(ctx, "session-multi", "github")
			require.NoError(t, err)
			assert.Equal(t, "github-access", retrievedA.AccessToken)

			retrievedB, err := s.GetUpstreamTokens(ctx, "session-multi", "google")
			require.NoError(t, err)
			assert.Equal(t, "google-access", retrievedB.AccessToken)
		})
	})

	t.Run("GetAllUpstreamTokens with two providers", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			tokensA := &UpstreamTokens{
				ProviderID:  "github",
				AccessToken: "github-access",
				UserID:      "user-1",
				ExpiresAt:   time.Now().Add(time.Hour),
			}
			tokensB := &UpstreamTokens{
				ProviderID:  "google",
				AccessToken: "google-access",
				UserID:      "user-1",
				ExpiresAt:   time.Now().Add(time.Hour),
			}
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-all", "github", tokensA))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-all", "google", tokensB))

			allTokens, err := s.GetAllUpstreamTokens(ctx, "session-all")
			require.NoError(t, err)
			require.Len(t, allTokens, 2)

			assert.Equal(t, "github-access", allTokens["github"].AccessToken)
			assert.Equal(t, "google-access", allTokens["google"].AccessToken)
		})
	})

	t.Run("GetAllUpstreamTokens unknown session", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			allTokens, err := s.GetAllUpstreamTokens(ctx, "unknown-session")
			require.NoError(t, err)
			assert.Empty(t, allTokens)
		})
	})

	t.Run("session delete wipes all providers", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-wipe", "github", &UpstreamTokens{
				AccessToken: "gh-token", ExpiresAt: time.Now().Add(time.Hour),
			}))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-wipe", "google", &UpstreamTokens{
				AccessToken: "gl-token", ExpiresAt: time.Now().Add(time.Hour),
			}))

			require.NoError(t, s.DeleteUpstreamTokens(ctx, "session-wipe"))

			_, err := s.GetUpstreamTokens(ctx, "session-wipe", "github")
			requireRedisNotFoundError(t, err)

			_, err = s.GetUpstreamTokens(ctx, "session-wipe", "google")
			requireRedisNotFoundError(t, err)

			allTokens, err := s.GetAllUpstreamTokens(ctx, "session-wipe")
			require.NoError(t, err)
			assert.Empty(t, allTokens)
		})
	})

	t.Run("empty providerName returns error for Store and Get", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			err := s.StoreUpstreamTokens(ctx, "session-ep", "", &UpstreamTokens{AccessToken: "t"})
			require.Error(t, err)
			require.ErrorIs(t, err, fosite.ErrInvalidRequest)

			_, err = s.GetUpstreamTokens(ctx, "session-ep", "")
			require.Error(t, err)
			require.ErrorIs(t, err, fosite.ErrInvalidRequest)
		})
	})

	t.Run("legacy JSON without session_expires_at decodes with zero SessionExpiresAt", func(t *testing.T) {
		// Pin the wire-shape contract: pre-PR Redis data that has no
		// "session_expires_at" key must deserialise to SessionExpiresAt.IsZero().
		// A future DisallowUnknownFields flip or JSON tag rename would break this
		// without failing any other test in the suite.
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			futureExpiry := time.Now().Add(time.Hour).Unix()
			legacyJSON := fmt.Sprintf(`{
				"provider_id": "github",
				"access_token": "legacy-access",
				"refresh_token": "legacy-refresh",
				"id_token": "legacy-id",
				"expires_at": %d,
				"user_id": "legacy-user-uuid",
				"upstream_subject": "github-sub-123",
				"client_id": "legacy-client"
			}`, futureExpiry)

			// Inject directly into miniredis, bypassing the Store path, to simulate
			// a pre-PR row written without "session_expires_at".
			key := redisUpstreamKey(s.keyPrefix, "legacy-session", "github")
			require.NoError(t, mr.Set(key, legacyJSON))

			retrieved, err := s.GetUpstreamTokens(ctx, "legacy-session", "github")
			require.NoError(t, err)
			require.NotNil(t, retrieved)

			assert.Equal(t, "github", retrieved.ProviderID)
			assert.Equal(t, "legacy-access", retrieved.AccessToken)
			assert.Equal(t, "legacy-refresh", retrieved.RefreshToken)
			assert.Equal(t, "legacy-id", retrieved.IDToken)
			assert.Equal(t, "legacy-user-uuid", retrieved.UserID)
			assert.Equal(t, "github-sub-123", retrieved.UpstreamSubject)
			assert.Equal(t, "legacy-client", retrieved.ClientID)
			assert.Equal(t, time.Unix(futureExpiry, 0), retrieved.ExpiresAt)
			assert.True(t, retrieved.SessionExpiresAt.IsZero(),
				"SessionExpiresAt must be zero when absent from legacy JSON")
		})
	})

	t.Run("DeleteUpstreamTokensForProvider leaves sibling intact", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-a", &UpstreamTokens{
				ProviderID: "provider-a", AccessToken: "a", ExpiresAt: time.Now().Add(time.Hour),
			}))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-b", &UpstreamTokens{
				ProviderID: "provider-b", AccessToken: "b", ExpiresAt: time.Now().Add(time.Hour),
			}))

			require.NoError(t, s.DeleteUpstreamTokensForProvider(ctx, "session-1", "provider-a"))

			_, err := s.GetUpstreamTokens(ctx, "session-1", "provider-a")
			requireRedisNotFoundError(t, err)

			got, err := s.GetUpstreamTokens(ctx, "session-1", "provider-b")
			require.NoError(t, err)
			assert.Equal(t, "b", got.AccessToken)

			all, err := s.GetAllUpstreamTokens(ctx, "session-1")
			require.NoError(t, err)
			assert.Len(t, all, 1)

			idxKey := redisSetKey(s.keyPrefix, KeyTypeUpstreamIdx, "session-1")
			assert.False(t, setHas(mr, idxKey, redisUpstreamKey(s.keyPrefix, "session-1", "provider-a")))
			assert.True(t, setHas(mr, idxKey, redisUpstreamKey(s.keyPrefix, "session-1", "provider-b")),
				"sibling's session index member must stay")
		})
	})

	t.Run("DeleteUpstreamTokensForProvider absent row is non-fatal", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.DeleteUpstreamTokensForProvider(ctx, "no-such-session", "provider-a"))
		})
	})

}

// TestRedisStorage_CompareAndSwapUpstreamTokens exercises the coordination
// primitive for redeeming a single-use, rotating upstream refresh
// token safely across multiple replicas of an application sharing this Redis:
// a write only lands if the caller's expected refresh token still matches
// what is currently stored, via casUpstreamTokensScript.
func TestRedisStorage_CompareAndSwapUpstreamTokens(t *testing.T) {
	t.Parallel()

	t.Run("matching expected value writes and returns nil", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session", "provider-a", &UpstreamTokens{
				AccessToken: "old-access", RefreshToken: "old-refresh", UserID: "user-1", ExpiresAt: time.Now().Add(time.Hour),
			}))

			err := s.CompareAndSwapUpstreamTokens(ctx, "session", "provider-a", "old-refresh", &UpstreamTokens{
				AccessToken: "new-access", RefreshToken: "new-refresh", UserID: "user-2", ExpiresAt: time.Now().Add(time.Hour),
			})
			require.NoError(t, err)

			retrieved, err := s.GetUpstreamTokens(ctx, "session", "provider-a")
			require.NoError(t, err)
			assert.Equal(t, "new-access", retrieved.AccessToken)
			assert.Equal(t, "new-refresh", retrieved.RefreshToken)

			// A successful CAS write must run the same index/TTL maintenance as
			// StoreUpstreamTokens: the shared Lua body (see
			// upstreamTokenWriteAndIndexScriptBody) must have applied the session
			// index TTL and rolled the user reverse-index from the old to the new
			// UserID.
			key := redisUpstreamKey(s.keyPrefix, "session", "provider-a")
			idxKey := redisSetKey(s.keyPrefix, KeyTypeUpstreamIdx, "session")
			assert.Greater(t, mr.TTL(idxKey), time.Duration(0),
				"session index set must carry a TTL after an expiring CAS write")
			members, err := mr.SMembers(idxKey)
			require.NoError(t, err)
			assert.Contains(t, members, key, "session index set must reference the written row")

			oldUserSetKey := redisSetKey(s.keyPrefix, KeyTypeUserUpstream, "user-1")
			oldMembers, _ := mr.SMembers(oldUserSetKey)
			assert.NotContains(t, oldMembers, key,
				"the old UserID's reverse index must be cleared by a CAS write that changes UserID")

			newUserSetKey := redisSetKey(s.keyPrefix, KeyTypeUserUpstream, "user-2")
			newMembers, err := mr.SMembers(newUserSetKey)
			require.NoError(t, err)
			assert.Contains(t, newMembers, key,
				"the new UserID's reverse index must be updated by the CAS write")
		})
	})

	t.Run("stale expected value returns ErrConcurrentRefresh and leaves the row untouched", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session", "provider-a", &UpstreamTokens{
				AccessToken: "winner-access", RefreshToken: "winner-refresh", ExpiresAt: time.Now().Add(time.Hour),
			}))

			// A loser redeemed "old-refresh" (the value before the winner's write
			// above) and now tries to persist its own rotation.
			err := s.CompareAndSwapUpstreamTokens(ctx, "session", "provider-a", "old-refresh", &UpstreamTokens{
				AccessToken: "loser-access", RefreshToken: "loser-refresh", ExpiresAt: time.Now().Add(time.Hour),
			})
			require.ErrorIs(t, err, ErrConcurrentRefresh)

			retrieved, err := s.GetUpstreamTokens(ctx, "session", "provider-a")
			require.NoError(t, err)
			assert.Equal(t, "winner-access", retrieved.AccessToken,
				"the winner's write must survive a losing CAS attempt")
			assert.Equal(t, "winner-refresh", retrieved.RefreshToken)
		})
	})

	t.Run("does not resurrect a row deleted between read and write", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session", "provider-a", &UpstreamTokens{
				AccessToken: "old-access", RefreshToken: "old-refresh", ExpiresAt: time.Now().Add(time.Hour),
			}))

			// Simulates a logout (or TTL eviction) racing a refresh: the row is
			// gone by the time the refresher's redemption tries to persist.
			require.NoError(t, s.DeleteUpstreamTokensForProvider(ctx, "session", "provider-a"))

			err := s.CompareAndSwapUpstreamTokens(ctx, "session", "provider-a", "old-refresh", &UpstreamTokens{
				AccessToken: "redeemed-access", RefreshToken: "redeemed-refresh", ExpiresAt: time.Now().Add(time.Hour),
			})
			require.ErrorIs(t, err, ErrConcurrentRefresh,
				"CAS must refuse to write over an absent row rather than resurrect it "+
					"(unlike StoreUpstreamTokens, which would happily recreate it)")

			_, err = s.GetUpstreamTokens(ctx, "session", "provider-a")
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("empty expected value matches an absent row - first write succeeds", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			err := s.CompareAndSwapUpstreamTokens(ctx, "session", "provider-a", "", &UpstreamTokens{
				AccessToken: "first-access", RefreshToken: "first-refresh", ExpiresAt: time.Now().Add(time.Hour),
			})
			require.NoError(t, err)

			retrieved, err := s.GetUpstreamTokens(ctx, "session", "provider-a")
			require.NoError(t, err)
			assert.Equal(t, "first-access", retrieved.AccessToken)
		})
	})

	t.Run("empty expected value against an already-populated row returns ErrConcurrentRefresh", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session", "provider-a", &UpstreamTokens{
				AccessToken: "existing-access", RefreshToken: "existing-refresh", ExpiresAt: time.Now().Add(time.Hour),
			}))

			// "" must never be usable to silently overwrite a row that already
			// carries a non-empty refresh token. ("" also matches a present row
			// whose RefreshToken is itself empty, or a nil-tokens row - this test
			// pins only the has-a-real-refresh-token case, which must be rejected.)
			err := s.CompareAndSwapUpstreamTokens(ctx, "session", "provider-a", "", &UpstreamTokens{
				AccessToken: "attacker-access", RefreshToken: "attacker-refresh", ExpiresAt: time.Now().Add(time.Hour),
			})
			require.ErrorIs(t, err, ErrConcurrentRefresh)

			retrieved, err := s.GetUpstreamTokens(ctx, "session", "provider-a")
			require.NoError(t, err)
			assert.Equal(t, "existing-access", retrieved.AccessToken,
				"the existing row must survive a mismatched empty-expected CAS attempt")
		})
	})

	t.Run("concurrent CAS attempts against the same row - exactly one wins", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session", "provider-a", &UpstreamTokens{
				AccessToken: "old-access", RefreshToken: "shared-old-refresh", ExpiresAt: time.Now().Add(time.Hour),
			}))

			const n = 10
			errs := make([]error, n)
			var wg sync.WaitGroup
			wg.Add(n)
			for i := range n {
				go func(i int) {
					defer wg.Done()
					errs[i] = s.CompareAndSwapUpstreamTokens(ctx, "session", "provider-a", "shared-old-refresh", &UpstreamTokens{
						AccessToken:  fmt.Sprintf("access-%d", i),
						RefreshToken: fmt.Sprintf("refresh-%d", i),
						ExpiresAt:    time.Now().Add(time.Hour),
					})
				}(i)
			}

			done := make(chan struct{})
			go func() {
				wg.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("timeout waiting for concurrent CAS attempts")
			}

			successes, conflicts := 0, 0
			for _, err := range errs {
				switch {
				case err == nil:
					successes++
				case errors.Is(err, ErrConcurrentRefresh):
					conflicts++
				default:
					require.NoError(t, err, "unexpected error from concurrent CAS")
				}
			}
			assert.Equal(t, 1, successes,
				"exactly one of %d concurrent CAS attempts against the same row must win", n)
			assert.Equal(t, n-1, conflicts,
				"every other attempt must observe ErrConcurrentRefresh, never silently overwrite the winner")

			// The stored row must be exactly one of the attempted writes, never a
			// mix (which would be impossible anyway under SET, but pins the intent).
			retrieved, err := s.GetUpstreamTokens(ctx, "session", "provider-a")
			require.NoError(t, err)
			assert.Contains(t, retrieved.RefreshToken, "refresh-")
		})
	})

	t.Run("empty session ID or provider name is rejected", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			assert.Error(t, s.CompareAndSwapUpstreamTokens(ctx, "", "provider-a", "", &UpstreamTokens{}))
			assert.Error(t, s.CompareAndSwapUpstreamTokens(ctx, "session", "", "", &UpstreamTokens{}))
		})
	})
}

// --- Bulk Migration Tests ---

func TestRedisStorage_MigrateLegacyUpstreamData(t *testing.T) {
	t.Parallel()

	t.Run("migrates legacy token key to new format", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// Write directly to the legacy key format (upstream:{sessionID})
			legacyKey := redisKey(s.keyPrefix, KeyTypeUpstream, "legacy-session")
			legacyData := `{"provider_id":"oidc","access_token":"legacy-at","refresh_token":"legacy-rt","expires_at":0,"user_id":"user-1","upstream_subject":"sub-1","client_id":"client-1"}`
			require.NoError(t, s.client.Set(ctx, legacyKey, legacyData, time.Hour).Err())

			require.NoError(t, s.MigrateLegacyUpstreamData(ctx, "default", "oidc"))

			// Legacy key should be deleted
			exists, err := s.client.Exists(ctx, legacyKey).Result()
			require.NoError(t, err)
			assert.Equal(t, int64(0), exists, "legacy key should be deleted after migration")

			// New key should be readable
			tokens, err := s.GetUpstreamTokens(ctx, "legacy-session", "default")
			require.NoError(t, err)
			require.NotNil(t, tokens)
			assert.Equal(t, "legacy-at", tokens.AccessToken)
			assert.Equal(t, "legacy-rt", tokens.RefreshToken)
			assert.Equal(t, "default", tokens.ProviderID)
			assert.Equal(t, "user-1", tokens.UserID)
		})
	})

	t.Run("skips legacy token with logical provider name", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// Write a token under the legacy key with a logical provider name
			legacyKey := redisKey(s.keyPrefix, KeyTypeUpstream, "logical-session")
			legacyData := `{"provider_id":"some-logical-name","access_token":"logical-at","expires_at":0}`
			require.NoError(t, s.client.Set(ctx, legacyKey, legacyData, time.Hour).Err())

			require.NoError(t, s.MigrateLegacyUpstreamData(ctx, "default", "oidc"))

			// Legacy key should still exist (not migrated)
			exists, err := s.client.Exists(ctx, legacyKey).Result()
			require.NoError(t, err)
			assert.Equal(t, int64(1), exists, "legacy key should not be deleted for non-legacy provider ID")

			// New key should not exist
			_, err = s.GetUpstreamTokens(ctx, "logical-session", "default")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("idempotent: skips when new key already exists", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// Write legacy key
			legacyKey := redisKey(s.keyPrefix, KeyTypeUpstream, "both-keys")
			legacyData := `{"provider_id":"oidc","access_token":"old-token","expires_at":0}`
			require.NoError(t, s.client.Set(ctx, legacyKey, legacyData, time.Hour).Err())

			// Write new-format key
			newTokens := &UpstreamTokens{ProviderID: "default", AccessToken: "new-token", ExpiresAt: time.Now().Add(time.Hour)}
			require.NoError(t, s.StoreUpstreamTokens(ctx, "both-keys", "default", newTokens))

			require.NoError(t, s.MigrateLegacyUpstreamData(ctx, "default", "oidc"))

			// New key should have the original new-format data, not the legacy data
			tokens, err := s.GetUpstreamTokens(ctx, "both-keys", "default")
			require.NoError(t, err)
			assert.Equal(t, "new-token", tokens.AccessToken)
		})
	})

	t.Run("migrates provider identity under new name", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			now := time.Now()
			// Create a user first
			require.NoError(t, s.CreateUser(ctx, &User{ID: "user-migrate", CreatedAt: now, UpdatedAt: now}))

			// Create identity under legacy provider ID
			legacyIdentity := &ProviderIdentity{
				UserID: "user-migrate", ProviderID: "oidc", ProviderSubject: "sub-123",
				LinkedAt: now, LastUsedAt: now,
			}
			require.NoError(t, s.CreateProviderIdentity(ctx, legacyIdentity))

			require.NoError(t, s.MigrateLegacyUpstreamData(ctx, "my-upstream", "oidc"))

			// Identity should now be findable under the new provider name
			newIdentity, err := s.GetProviderIdentity(ctx, "my-upstream", "sub-123")
			require.NoError(t, err)
			assert.Equal(t, "user-migrate", newIdentity.UserID)
			assert.Equal(t, "my-upstream", newIdentity.ProviderID)

			// Legacy identity should still exist (not deleted for safe rollback)
			legacyRetrieved, err := s.GetProviderIdentity(ctx, "oidc", "sub-123")
			require.NoError(t, err)
			assert.Equal(t, "user-migrate", legacyRetrieved.UserID)
		})
	})

	t.Run("skips provider identity migration when names match", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &User{ID: "user-same", CreatedAt: now, UpdatedAt: now}))

			// Create identity where legacy ID equals provider name
			identity := &ProviderIdentity{
				UserID: "user-same", ProviderID: "oidc", ProviderSubject: "sub-same",
				LinkedAt: now, LastUsedAt: now,
			}
			require.NoError(t, s.CreateProviderIdentity(ctx, identity))

			// When legacyProviderID == providerName, nothing should be migrated
			require.NoError(t, s.MigrateLegacyUpstreamData(ctx, "oidc", "oidc"))

			// Only the original identity should exist
			retrieved, err := s.GetProviderIdentity(ctx, "oidc", "sub-same")
			require.NoError(t, err)
			assert.Equal(t, "user-same", retrieved.UserID)
		})
	})

	t.Run("no-op on empty database", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.MigrateLegacyUpstreamData(ctx, "default", "oidc"))
		})
	})

	t.Run("migrates multiple legacy token keys", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// Write multiple legacy keys
			for i := 0; i < 3; i++ {
				legacyKey := redisKey(s.keyPrefix, KeyTypeUpstream, fmt.Sprintf("session-%d", i))
				legacyData := fmt.Sprintf(`{"provider_id":"oidc","access_token":"at-%d","refresh_token":"rt-%d","expires_at":0,"user_id":"user-%d"}`, i, i, i)
				require.NoError(t, s.client.Set(ctx, legacyKey, legacyData, time.Hour).Err())
			}

			require.NoError(t, s.MigrateLegacyUpstreamData(ctx, "default", "oidc"))

			// All should be readable under new format
			for i := 0; i < 3; i++ {
				tokens, err := s.GetUpstreamTokens(ctx, fmt.Sprintf("session-%d", i), "default")
				require.NoError(t, err)
				assert.Equal(t, fmt.Sprintf("at-%d", i), tokens.AccessToken)
				assert.Equal(t, "default", tokens.ProviderID)
			}
		})
	})

	t.Run("does not touch new-format keys during scan", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// Write a new-format key directly
			newTokens := &UpstreamTokens{
				ProviderID: "default", AccessToken: "new-at", ExpiresAt: time.Now().Add(time.Hour),
			}
			require.NoError(t, s.StoreUpstreamTokens(ctx, "new-session", "default", newTokens))

			require.NoError(t, s.MigrateLegacyUpstreamData(ctx, "default", "oidc"))

			// New key should be unchanged
			tokens, err := s.GetUpstreamTokens(ctx, "new-session", "default")
			require.NoError(t, err)
			assert.Equal(t, "new-at", tokens.AccessToken)
		})
	})

	t.Run("DeleteUser removes migrated upstream tokens", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// Create a user so DeleteUser has something to delete.
			userID := "migrate-delete-user"
			require.NoError(t, s.CreateUser(ctx, &User{
				ID: userID, CreatedAt: time.Now(), UpdatedAt: time.Now(),
			}))

			// Write a legacy token key with that user's ID.
			legacyKey := redisKey(s.keyPrefix, KeyTypeUpstream, "del-session")
			legacyData := fmt.Sprintf(
				`{"provider_id":"oidc","access_token":"del-at","refresh_token":"del-rt","expires_at":0,"user_id":"%s","upstream_subject":"sub-del","client_id":"client-del"}`,
				userID,
			)
			require.NoError(t, s.client.Set(ctx, legacyKey, legacyData, time.Hour).Err())

			// Migrate — this should populate user:upstream:{userID} with the new key.
			require.NoError(t, s.MigrateLegacyUpstreamData(ctx, "default", "oidc"))

			// Sanity: token is reachable under the new key.
			tokens, err := s.GetUpstreamTokens(ctx, "del-session", "default")
			require.NoError(t, err)
			assert.Equal(t, "del-at", tokens.AccessToken)

			// Delete the user — cascade should remove the migrated upstream token.
			require.NoError(t, s.DeleteUser(ctx, userID))

			// The upstream token must be gone.
			_, err = s.GetUpstreamTokens(ctx, "del-session", "default")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound, "migrated token should be removed by DeleteUser cascade")
		})
	})
}

// --- Pending Authorization Tests ---

func TestRedisStorage_PendingAuthorization(t *testing.T) {
	t.Parallel()

	makePending := func(state string) *PendingAuthorization {
		return &PendingAuthorization{
			ClientID: "test-client", RedirectURI: "https://example.com/callback",
			State: "client-state", PKCEChallenge: "challenge", PKCEMethod: "S256",
			Scopes: []string{"openid", "profile"}, Resource: "https://api.example.com",
			ConsentStage: ConsentStageApproved, InternalState: state,
			UpstreamPKCEVerifier: "verifier", UpstreamNonce: "nonce",
			BrowserBindingHash: "binding-hash",
			SingleLeg:          true, ChainUpstreams: []string{"provider-1", "provider-2"},
			VerifiedUpstream: testVerifiedUpstream,
			CreatedAt:        time.Now(),
		}
	}

	t.Run("store and load", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			pending := makePending("internal-state")
			require.NoError(t, s.StorePendingAuthorization(ctx, "internal-state", pending))

			retrieved, err := s.LoadPendingAuthorization(ctx, "internal-state")
			require.NoError(t, err)
			assert.Equal(t, pending.ClientID, retrieved.ClientID)
			assert.Equal(t, pending.PKCEChallenge, retrieved.PKCEChallenge)
			assert.Equal(t, pending.Scopes, retrieved.Scopes)
			assert.Equal(t, pending.Resource, retrieved.Resource)
			assert.Equal(t, pending.ConsentStage, retrieved.ConsentStage)
			assert.Equal(t, pending.BrowserBindingHash, retrieved.BrowserBindingHash)
			assert.Equal(t, pending.SingleLeg, retrieved.SingleLeg)
			assert.Equal(t, pending.ChainUpstreams, retrieved.ChainUpstreams)
			assert.Equal(t, pending.VerifiedUpstream, retrieved.VerifiedUpstream)
			assert.WithinDuration(t, pending.CreatedAt, retrieved.CreatedAt, time.Nanosecond)
		})
	})

	t.Run("connect target round trip", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			pending := makePending("connect-state")
			pending.Connect = &ConnectTarget{Provider: "github"}
			require.NoError(t, s.StorePendingAuthorization(ctx, "connect-state", pending))

			raw, err := mr.Get(redisKey(s.keyPrefix, KeyTypePending, "connect-state"))
			require.NoError(t, err)
			assert.Contains(t, raw, `"connect":{"provider":"github"}`)

			retrieved, err := s.LoadPendingAuthorization(ctx, "connect-state")
			require.NoError(t, err)
			require.NotNil(t, retrieved.Connect)
			assert.Equal(t, "github", retrieved.Connect.Provider)

			require.NoError(t, s.StorePendingAuthorization(ctx, "plain-state", makePending("plain-state")))
			plain, err := s.LoadPendingAuthorization(ctx, "plain-state")
			require.NoError(t, err)
			assert.Nil(t, plain.Connect)
		})
	})

	t.Run("re-store retains original deadline", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			pending := makePending("near-deadline")
			pending.CreatedAt = time.Now().Add(-DefaultPendingAuthorizationTTL + 3*time.Second)
			key := redisKey(s.keyPrefix, KeyTypePending, "near-deadline")
			require.NoError(t, s.StorePendingAuthorization(ctx, "near-deadline", pending))
			require.NoError(t, s.StorePendingAuthorization(ctx, "near-deadline", pending))
			assert.InDelta(t, 3*time.Second, mr.TTL(key), float64(time.Second))
			loaded, err := s.LoadPendingAuthorization(ctx, "near-deadline")
			require.NoError(t, err)
			assert.Equal(t, pending.CreatedAt.UnixNano(), loaded.CreatedAt.UnixNano())

			pending.CreatedAt = time.Now().Add(-DefaultPendingAuthorizationTTL - time.Second)
			require.ErrorIs(t, s.StorePendingAuthorization(ctx, "near-deadline", pending), ErrExpired)
			assert.InDelta(t, 3*time.Second, mr.TTL(key), float64(time.Second))
			mr.FastForward(4 * time.Second)
			_, err = s.LoadPendingAuthorization(ctx, "near-deadline")
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("missing creation time is expired", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.ErrorIs(t, s.StorePendingAuthorization(ctx, "missing-time", &PendingAuthorization{}), ErrExpired)
			assert.False(t, mr.Exists(redisKey(s.keyPrefix, KeyTypePending, "missing-time")))
		})
	})

	t.Run("legacy JSON without chain_upstreams decodes with empty ChainUpstreams", func(t *testing.T) {
		// Pin the wire-shape contract: pre-feature Redis data that has no
		// "chain_upstreams" key must deserialise to an empty ChainUpstreams, which
		// the callback treats as "no chain computed yet". A JSON tag rename or a
		// DisallowUnknownFields flip would break this without failing another test.
		// The same row has no "browser_binding_hash" key and must decode with an
		// empty BrowserBindingHash, which the callback rejects as unbound.
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			legacyJSON := fmt.Sprintf(`{
				"client_id": "legacy-client",
				"redirect_uri": "https://example.com/callback",
				"state": "client-state",
				"pkce_challenge": "challenge",
				"pkce_method": "S256",
				"scopes": ["openid"],
				"internal_state": "legacy-internal-state",
				"upstream_pkce_verifier": "verifier",
				"upstream_nonce": "nonce",
				"session_id": "legacy-session",
				"created_at": %d
			}`, time.Now().Unix())

			// Inject directly into miniredis, bypassing the Store path, to simulate a
			// pre-feature row written without "chain_upstreams".
			key := redisKey(s.keyPrefix, KeyTypePending, "legacy-internal-state")
			require.NoError(t, mr.Set(key, legacyJSON))

			retrieved, err := s.LoadPendingAuthorization(ctx, "legacy-internal-state")
			require.NoError(t, err)
			require.NotNil(t, retrieved)

			assert.Empty(t, retrieved.ChainUpstreams, "legacy record must decode with empty ChainUpstreams")
			assert.Empty(t, retrieved.BrowserBindingHash, "legacy record must decode with empty BrowserBindingHash")
			assert.Empty(t, retrieved.Resource)
			assert.Empty(t, retrieved.ConsentStage)
			// Sanity-check that unrelated fields still populate from the legacy blob.
			assert.Equal(t, "legacy-client", retrieved.ClientID)
			assert.Equal(t, "legacy-session", retrieved.SessionID)
		})
	})

	t.Run("expired legacy row without Redis TTL is rejected", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			key := redisKey(s.keyPrefix, KeyTypePending, "legacy-expired")
			require.NoError(t, mr.Set(key, fmt.Sprintf(`{"created_at":%d}`, time.Now().Add(-DefaultPendingAuthorizationTTL-time.Second).Unix())))
			_, err := s.LoadPendingAuthorization(ctx, "legacy-expired")
			require.ErrorIs(t, err, ErrExpired)
		})
	})

	t.Run("load non-existent", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			_, err := s.LoadPendingAuthorization(ctx, "non-existent")
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("delete", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StorePendingAuthorization(ctx, "to-delete", makePending("to-delete")))
			require.NoError(t, s.DeletePendingAuthorization(ctx, "to-delete"))
			_, err := s.LoadPendingAuthorization(ctx, "to-delete")
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("delete non-existent returns error", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			err := s.DeletePendingAuthorization(ctx, "non-existent")
			requireRedisNotFoundError(t, err)
		})
	})
}

func TestRedisStorage_PendingDeviceLogin(t *testing.T) {
	t.Parallel()

	makePending := func() *PendingDeviceLogin {
		return &PendingDeviceLogin{
			DeviceCode: "device-code", UserCode: "USER-CODE",
			UpstreamPKCEVerifier: "verifier", UpstreamNonce: "nonce",
			BrowserBindingHash:   "binding-hash",
			UpstreamProviderName: "provider-1", CreatedAt: time.Now(),
		}
	}

	t.Run("store and load", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			pending := makePending()
			require.NoError(t, s.StorePendingDeviceLogin(ctx, "state-1", pending))

			retrieved, err := s.LoadPendingDeviceLogin(ctx, "state-1")
			require.NoError(t, err)
			assert.Equal(t, pending.DeviceCode, retrieved.DeviceCode)
			assert.Equal(t, pending.UserCode, retrieved.UserCode)
			assert.Equal(t, pending.UpstreamPKCEVerifier, retrieved.UpstreamPKCEVerifier)
			assert.Equal(t, pending.UpstreamNonce, retrieved.UpstreamNonce)
			assert.Equal(t, pending.BrowserBindingHash, retrieved.BrowserBindingHash)
			assert.Equal(t, pending.UpstreamProviderName, retrieved.UpstreamProviderName)
		})
	})

	t.Run("load non-existent", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			_, err := s.LoadPendingDeviceLogin(ctx, "non-existent")
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("delete", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StorePendingDeviceLogin(ctx, "to-delete", makePending()))
			require.NoError(t, s.DeletePendingDeviceLogin(ctx, "to-delete"))
			_, err := s.LoadPendingDeviceLogin(ctx, "to-delete")
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("delete non-existent returns error", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			err := s.DeletePendingDeviceLogin(ctx, "non-existent")
			requireRedisNotFoundError(t, err)
		})
	})
}

func TestRedisStorage_PendingDeviceConfirmation(t *testing.T) {
	t.Parallel()

	makePending := func() *PendingDeviceConfirmation {
		return &PendingDeviceConfirmation{
			DeviceCode: "device-code", UserCode: "USER-CODE",
			ResolvedUserID: "user-1", ResolvedUserName: "Ada Lovelace",
			ResolvedUserEmail: "ada@example.com",
			VerifiedUpstream:  testVerifiedUpstream,
			CreatedAt:         time.Now(),
		}
	}

	t.Run("store and load", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			pending := makePending()
			require.NoError(t, s.StorePendingDeviceConfirmation(ctx, "token-1", pending))

			retrieved, err := s.LoadPendingDeviceConfirmation(ctx, "token-1")
			require.NoError(t, err)
			assert.Equal(t, pending.DeviceCode, retrieved.DeviceCode)
			assert.Equal(t, pending.UserCode, retrieved.UserCode)
			assert.Equal(t, pending.ResolvedUserID, retrieved.ResolvedUserID)
			assert.Equal(t, pending.ResolvedUserName, retrieved.ResolvedUserName)
			assert.Equal(t, pending.ResolvedUserEmail, retrieved.ResolvedUserEmail)
			assert.Equal(t, pending.VerifiedUpstream, retrieved.VerifiedUpstream)
		})
	})

	t.Run("load non-existent", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			_, err := s.LoadPendingDeviceConfirmation(ctx, "non-existent")
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("delete", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StorePendingDeviceConfirmation(ctx, "to-delete", makePending()))
			require.NoError(t, s.DeletePendingDeviceConfirmation(ctx, "to-delete"))
			_, err := s.LoadPendingDeviceConfirmation(ctx, "to-delete")
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("delete non-existent returns error", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			err := s.DeletePendingDeviceConfirmation(ctx, "non-existent")
			requireRedisNotFoundError(t, err)
		})
	})
}

// --- User Storage Tests ---

func TestRedisStorage_User(t *testing.T) {
	t.Parallel()

	makeUser := func(id string) *User {
		now := time.Now()
		return &User{ID: id, CreatedAt: now, UpdatedAt: now}
	}

	t.Run("create and get", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			user := makeUser("user-123")
			require.NoError(t, s.CreateUser(ctx, user))

			retrieved, err := s.GetUser(ctx, "user-123")
			require.NoError(t, err)
			assert.Equal(t, user.ID, retrieved.ID)
		})
	})

	t.Run("get non-existent", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			_, err := s.GetUser(ctx, "non-existent")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("create duplicate", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			user := makeUser("user-123")
			require.NoError(t, s.CreateUser(ctx, user))
			err := s.CreateUser(ctx, user)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrAlreadyExists)
		})
	})

	t.Run("delete", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.CreateUser(ctx, makeUser("to-delete")))
			require.NoError(t, s.DeleteUser(ctx, "to-delete"))
			_, err := s.GetUser(ctx, "to-delete")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("delete non-existent", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			err := s.DeleteUser(ctx, "non-existent")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})
}

func TestRedisStorage_DeleteUser_CascadesAssociatedData(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		now := time.Now()
		user := &User{ID: "user-cascade", CreatedAt: now, UpdatedAt: now}
		require.NoError(t, s.CreateUser(ctx, user))

		// Create another user for comparison
		otherUser := &User{ID: "other-user", CreatedAt: now, UpdatedAt: now}
		require.NoError(t, s.CreateUser(ctx, otherUser))

		// Link multiple provider identities to the user
		identity1 := &ProviderIdentity{UserID: "user-cascade", ProviderID: "google", ProviderSubject: "google-sub", LinkedAt: now}
		identity2 := &ProviderIdentity{UserID: "user-cascade", ProviderID: "github", ProviderSubject: "github-sub", LinkedAt: now}
		require.NoError(t, s.CreateProviderIdentity(ctx, identity1))
		require.NoError(t, s.CreateProviderIdentity(ctx, identity2))

		// Also create an identity for a different user to ensure it is not deleted
		otherIdentity := &ProviderIdentity{UserID: "other-user", ProviderID: "google", ProviderSubject: "other-google-sub", LinkedAt: now}
		require.NoError(t, s.CreateProviderIdentity(ctx, otherIdentity))

		// Store upstream tokens for both users
		userTokens := &UpstreamTokens{
			ProviderID: "google", AccessToken: "user-token", UserID: "user-cascade",
			UpstreamSubject: "google-sub", ClientID: "client-1", ExpiresAt: now.Add(time.Hour),
		}
		otherTokens := &UpstreamTokens{
			ProviderID: "google", AccessToken: "other-token", UserID: "other-user",
			UpstreamSubject: "other-google-sub", ClientID: "client-1", ExpiresAt: now.Add(time.Hour),
		}
		require.NoError(t, s.StoreUpstreamTokens(ctx, "session-user", "provider-a", userTokens))
		require.NoError(t, s.StoreUpstreamTokens(ctx, "session-other", "provider-a", otherTokens))

		// Delete the user - should cascade delete associated data
		require.NoError(t, s.DeleteUser(ctx, "user-cascade"))

		// Verify the user is gone
		_, err := s.GetUser(ctx, "user-cascade")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrNotFound)

		// Verify the user's identities are gone
		_, err = s.GetProviderIdentity(ctx, "google", "google-sub")
		assert.ErrorIs(t, err, ErrNotFound)
		_, err = s.GetProviderIdentity(ctx, "github", "github-sub")
		assert.ErrorIs(t, err, ErrNotFound)

		// Verify the user's upstream tokens are gone
		_, err = s.GetUpstreamTokens(ctx, "session-user", "provider-a")
		assert.ErrorIs(t, err, ErrNotFound)

		// Verify the other user still exists
		otherUserRetrieved, err := s.GetUser(ctx, "other-user")
		require.NoError(t, err)
		assert.Equal(t, "other-user", otherUserRetrieved.ID)

		// Verify the other user's identity is still there
		retrieved, err := s.GetProviderIdentity(ctx, "google", "other-google-sub")
		require.NoError(t, err)
		assert.Equal(t, "other-user", retrieved.UserID)

		// Verify the other user's upstream tokens are still there
		otherRetrieved, err := s.GetUpstreamTokens(ctx, "session-other", "provider-a")
		require.NoError(t, err)
		assert.Equal(t, "other-token", otherRetrieved.AccessToken)
	})
}

// --- Provider Identity Tests ---

func TestRedisStorage_ProviderIdentity(t *testing.T) {
	t.Parallel()

	makeIdentity := func(providerID, providerSubject, userID string) *ProviderIdentity {
		now := time.Now()
		return &ProviderIdentity{
			UserID:          userID,
			ProviderID:      providerID,
			ProviderSubject: providerSubject,
			LinkedAt:        now,
			LastUsedAt:      now,
		}
	}

	t.Run("create and get", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &User{ID: "user-123", CreatedAt: now, UpdatedAt: now}))

			identity := makeIdentity("google", "google-sub-123", "user-123")
			require.NoError(t, s.CreateProviderIdentity(ctx, identity))

			retrieved, err := s.GetProviderIdentity(ctx, "google", "google-sub-123")
			require.NoError(t, err)
			assert.Equal(t, identity.UserID, retrieved.UserID)
			assert.Equal(t, identity.ProviderID, retrieved.ProviderID)
			assert.Equal(t, identity.ProviderSubject, retrieved.ProviderSubject)
		})
	})

	t.Run("create sets up reverse index for GetUserProviderIdentities", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &User{ID: "user-reverse-idx", CreatedAt: now, UpdatedAt: now}))

			// Create a provider identity
			identity := makeIdentity("github", "github-sub-456", "user-reverse-idx")
			require.NoError(t, s.CreateProviderIdentity(ctx, identity))

			// Verify the reverse index was set up by calling GetUserProviderIdentities
			// This confirms the user:providers:{userID} set was populated correctly
			identities, err := s.GetUserProviderIdentities(ctx, "user-reverse-idx")
			require.NoError(t, err)
			require.Len(t, identities, 1, "reverse index should contain exactly one identity")
			assert.Equal(t, "github", identities[0].ProviderID)
			assert.Equal(t, "github-sub-456", identities[0].ProviderSubject)
			assert.Equal(t, "user-reverse-idx", identities[0].UserID)
		})
	})

	t.Run("get non-existent", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			_, err := s.GetProviderIdentity(ctx, "github", "non-existent")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("create for non-existent user", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			identity := makeIdentity("google", "google-sub-123", "non-existent-user")
			err := s.CreateProviderIdentity(ctx, identity)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("create duplicate", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &User{ID: "user-123", CreatedAt: now, UpdatedAt: now}))

			identity := makeIdentity("google", "google-sub-123", "user-123")
			require.NoError(t, s.CreateProviderIdentity(ctx, identity))
			err := s.CreateProviderIdentity(ctx, identity)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrAlreadyExists)
		})
	})

	t.Run("update last used at", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &User{ID: "user-update", CreatedAt: now, UpdatedAt: now}))
			identity := makeIdentity("google", "google-sub-update", "user-update")
			require.NoError(t, s.CreateProviderIdentity(ctx, identity))

			newLastUsed := now.Add(time.Hour)
			require.NoError(t, s.UpdateProviderIdentityLastUsed(ctx, "google", "google-sub-update", newLastUsed))

			retrieved, err := s.GetProviderIdentity(ctx, "google", "google-sub-update")
			require.NoError(t, err)
			assert.WithinDuration(t, newLastUsed, retrieved.LastUsedAt, time.Second)
		})
	})

	t.Run("update last used at for non-existent identity", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			err := s.UpdateProviderIdentityLastUsed(ctx, "github", "non-existent", time.Now())
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})
}

func TestRedisStorage_GetUserProviderIdentities(t *testing.T) {
	t.Parallel()

	t.Run("returns all identities for user", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &User{ID: "user-1", CreatedAt: now, UpdatedAt: now}))

			id1 := &ProviderIdentity{UserID: "user-1", ProviderID: "google", ProviderSubject: "google-sub", LinkedAt: now}
			id2 := &ProviderIdentity{UserID: "user-1", ProviderID: "github", ProviderSubject: "github-sub", LinkedAt: now}
			require.NoError(t, s.CreateProviderIdentity(ctx, id1))
			require.NoError(t, s.CreateProviderIdentity(ctx, id2))

			identities, err := s.GetUserProviderIdentities(ctx, "user-1")
			require.NoError(t, err)
			assert.Len(t, identities, 2)

			providers := make(map[string]bool)
			for _, id := range identities {
				providers[id.ProviderID] = true
				assert.Equal(t, "user-1", id.UserID)
			}
			assert.True(t, providers["google"])
			assert.True(t, providers["github"])
		})
	})

	t.Run("returns empty slice for user with no identities", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &User{ID: "lonely-user", CreatedAt: now, UpdatedAt: now}))

			identities, err := s.GetUserProviderIdentities(ctx, "lonely-user")
			require.NoError(t, err)
			assert.Empty(t, identities)
		})
	})

	t.Run("returns error for non-existent user", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			_, err := s.GetUserProviderIdentities(ctx, "non-existent")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})
}

// --- Input Validation Tests ---

func TestRedisStorage_InputValidation(t *testing.T) {
	t.Parallel()

	client := testClient()
	tests := []struct {
		name    string
		fn      func(context.Context, *RedisStorage) error
		wantErr error
	}{
		{"CreateAuthorizeCodeSession empty code", func(ctx context.Context, s *RedisStorage) error {
			return s.CreateAuthorizeCodeSession(ctx, "", newRedisTestRequester("r", client))
		}, fosite.ErrInvalidRequest},
		{"CreateAuthorizeCodeSession nil request", func(ctx context.Context, s *RedisStorage) error {
			return s.CreateAuthorizeCodeSession(ctx, "code", nil)
		}, fosite.ErrInvalidRequest},
		{"CreateAccessTokenSession empty signature", func(ctx context.Context, s *RedisStorage) error {
			return s.CreateAccessTokenSession(ctx, "", newRedisTestRequester("r", client))
		}, fosite.ErrInvalidRequest},
		{"CreateAccessTokenSession nil request", func(ctx context.Context, s *RedisStorage) error {
			return s.CreateAccessTokenSession(ctx, "sig", nil)
		}, fosite.ErrInvalidRequest},
		{"CreateRefreshTokenSession empty signature", func(ctx context.Context, s *RedisStorage) error {
			return s.CreateRefreshTokenSession(ctx, "", "a", newRedisTestRequester("r", client))
		}, fosite.ErrInvalidRequest},
		{"CreateRefreshTokenSession nil request", func(ctx context.Context, s *RedisStorage) error {
			return s.CreateRefreshTokenSession(ctx, "sig", "a", nil)
		}, fosite.ErrInvalidRequest},
		{"CreatePKCERequestSession empty signature", func(ctx context.Context, s *RedisStorage) error {
			return s.CreatePKCERequestSession(ctx, "", newRedisTestRequester("r", client))
		}, fosite.ErrInvalidRequest},
		{"CreatePKCERequestSession nil request", func(ctx context.Context, s *RedisStorage) error {
			return s.CreatePKCERequestSession(ctx, "sig", nil)
		}, fosite.ErrInvalidRequest},
		{"StoreUpstreamTokens empty sessionID", func(ctx context.Context, s *RedisStorage) error {
			return s.StoreUpstreamTokens(ctx, "", "provider-a", &UpstreamTokens{AccessToken: "t"})
		}, fosite.ErrInvalidRequest},
		{"StorePendingAuthorization empty state", func(ctx context.Context, s *RedisStorage) error {
			return s.StorePendingAuthorization(ctx, "", &PendingAuthorization{ClientID: "c"})
		}, fosite.ErrInvalidRequest},
		{"StorePendingAuthorization nil pending", func(ctx context.Context, s *RedisStorage) error {
			return s.StorePendingAuthorization(ctx, "state", nil)
		}, fosite.ErrInvalidRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
				err := tt.fn(ctx, s)
				require.Error(t, err)
				require.ErrorIs(t, err, tt.wantErr)
			})
		})
	}
}

func TestRedisStorage_UserInputValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		fn      func(context.Context, *RedisStorage) error
		wantErr error
	}{
		{"CreateUser nil user", func(ctx context.Context, s *RedisStorage) error {
			return s.CreateUser(ctx, nil)
		}, fosite.ErrInvalidRequest},
		{"CreateUser empty ID", func(ctx context.Context, s *RedisStorage) error {
			return s.CreateUser(ctx, &User{ID: ""})
		}, fosite.ErrInvalidRequest},
		{"CreateProviderIdentity nil identity", func(ctx context.Context, s *RedisStorage) error {
			return s.CreateProviderIdentity(ctx, nil)
		}, fosite.ErrInvalidRequest},
		{"CreateProviderIdentity empty user ID", func(ctx context.Context, s *RedisStorage) error {
			return s.CreateProviderIdentity(ctx, &ProviderIdentity{UserID: "", ProviderID: "google", ProviderSubject: "sub"})
		}, fosite.ErrInvalidRequest},
		{"CreateProviderIdentity empty provider ID", func(ctx context.Context, s *RedisStorage) error {
			return s.CreateProviderIdentity(ctx, &ProviderIdentity{UserID: "user-1", ProviderID: "", ProviderSubject: "sub"})
		}, fosite.ErrInvalidRequest},
		{"CreateProviderIdentity empty provider subject", func(ctx context.Context, s *RedisStorage) error {
			return s.CreateProviderIdentity(ctx, &ProviderIdentity{UserID: "user-1", ProviderID: "google", ProviderSubject: ""})
		}, fosite.ErrInvalidRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
				err := tt.fn(ctx, s)
				require.Error(t, err)
				require.ErrorIs(t, err, tt.wantErr)
			})
		})
	}
}

// --- TTL and Expiration Tests ---

func TestRedisStorage_TTLHandling(t *testing.T) {
	t.Parallel()

	t.Run("access tokens expire automatically", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			// Create request with short expiration
			request := newRedisTestRequesterWithExpiration("req-1", client, fosite.AccessToken, time.Now().Add(time.Second))
			require.NoError(t, s.CreateAccessTokenSession(ctx, "short-lived", request))

			// Should exist initially
			_, err := s.GetAccessTokenSession(ctx, "short-lived", nil)
			require.NoError(t, err)

			// Fast-forward time
			mr.FastForward(2 * time.Second)

			// Should be gone after TTL
			_, err = s.GetAccessTokenSession(ctx, "short-lived", nil)
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("pending authorizations expire automatically", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			pending := &PendingAuthorization{
				ClientID: "test", State: "state", BrowserBindingHash: "binding-hash", CreatedAt: time.Now(),
			}
			require.NoError(t, s.StorePendingAuthorization(ctx, "expire-me", pending))

			// Should exist initially
			_, err := s.LoadPendingAuthorization(ctx, "expire-me")
			require.NoError(t, err)

			// Fast-forward past default TTL (10 minutes)
			mr.FastForward(15 * time.Minute)

			// Should be gone after TTL
			_, err = s.LoadPendingAuthorization(ctx, "expire-me")
			requireRedisNotFoundError(t, err)
		})
	})

	t.Run("device requests expire automatically", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			device := &DeviceRequest{
				DeviceCode: "expire-device", UserCode: "EXPIRE-USER",
				ClientID: "test", Status: DeviceRequestStatusPending, CreatedAt: time.Now(),
			}
			require.NoError(t, s.StoreDeviceRequest(ctx, device))

			// Should exist initially, by both keys.
			_, err := s.LoadDeviceRequestByDeviceCode(ctx, "expire-device")
			require.NoError(t, err)
			_, err = s.LoadDeviceRequestByUserCode(ctx, "EXPIRE-USER")
			require.NoError(t, err)

			// Fast-forward past default TTL (10 minutes)
			mr.FastForward(15 * time.Minute)

			// Should be gone after TTL
			_, err = s.LoadDeviceRequestByDeviceCode(ctx, "expire-device")
			require.ErrorIs(t, err, ErrNotFound)
			_, err = s.LoadDeviceRequestByUserCode(ctx, "EXPIRE-USER")
			require.ErrorIs(t, err, ErrNotFound)
		})
	})
}

func TestRedisStorage_DeviceCode(t *testing.T) {
	t.Parallel()

	makeDevice := func(deviceCode, userCode string) *DeviceRequest {
		return &DeviceRequest{
			DeviceCode: deviceCode,
			UserCode:   userCode,
			ClientID:   "test-client",
			Scopes:     []string{"openid", "profile"},
			Audience:   []string{"https://api.example.com"},
			Status:     DeviceRequestStatusPending,
			Interval:   5 * time.Second,
			CreatedAt:  time.Now(),
		}
	}

	t.Run("store then load by device_code and by user_code", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			device := makeDevice("device-1", "USER-1")
			require.NoError(t, s.StoreDeviceRequest(ctx, device))

			byDeviceCode, err := s.LoadDeviceRequestByDeviceCode(ctx, "device-1")
			require.NoError(t, err)
			byUserCode, err := s.LoadDeviceRequestByUserCode(ctx, "USER-1")
			require.NoError(t, err)

			assert.Equal(t, byDeviceCode, byUserCode)
			assert.Equal(t, device.ClientID, byDeviceCode.ClientID)
			assert.Equal(t, device.Scopes, byDeviceCode.Scopes)
			assert.Equal(t, device.Audience, byDeviceCode.Audience)
			assert.Equal(t, device.Interval, byDeviceCode.Interval)
		})
	})

	t.Run("duplicate device code returns ErrAlreadyExists", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreDeviceRequest(ctx, makeDevice("device-dup", "USER-A")))
			err := s.StoreDeviceRequest(ctx, makeDevice("device-dup", "USER-B"))
			require.ErrorIs(t, err, ErrAlreadyExists)
		})
	})

	t.Run("duplicate user code returns ErrAlreadyExists", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreDeviceRequest(ctx, makeDevice("device-a", "USER-DUP")))
			err := s.StoreDeviceRequest(ctx, makeDevice("device-b", "USER-DUP"))
			require.ErrorIs(t, err, ErrAlreadyExists)
		})
	})

	t.Run("load unknown device code returns ErrNotFound", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			_, err := s.LoadDeviceRequestByDeviceCode(ctx, "non-existent")
			require.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("load unknown user code returns ErrNotFound", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			_, err := s.LoadDeviceRequestByUserCode(ctx, "NON-EXISTENT")
			require.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("mark authorized then denied fails with ErrInvalidState", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreDeviceRequest(ctx, makeDevice("device-auth", "USER-AUTH")))

			require.NoError(t, s.MarkDeviceRequestAuthorized(ctx, "device-auth", DeviceAuthorization{
				UserID: "user-1", UserName: "Alice", UserEmail: "alice@example.com", SessionID: "session-1",
				VerifiedUpstream: testVerifiedUpstream,
			}))

			retrieved, err := s.LoadDeviceRequestByDeviceCode(ctx, "device-auth")
			require.NoError(t, err)
			assert.Equal(t, DeviceRequestStatusAuthorized, retrieved.Status)
			assert.Equal(t, "user-1", retrieved.ResolvedUserID)
			assert.Equal(t, "Alice", retrieved.ResolvedUserName)
			assert.Equal(t, "alice@example.com", retrieved.ResolvedUserEmail)
			assert.Equal(t, "session-1", retrieved.SessionID)
			assert.Equal(t, testVerifiedUpstream, retrieved.VerifiedUpstream)

			err = s.MarkDeviceRequestAuthorized(ctx, "device-auth", DeviceAuthorization{
				UserID: "user-2", UserName: "Bob", UserEmail: "bob@example.com", SessionID: "session-2",
			})
			require.ErrorIs(t, err, ErrInvalidState)

			err = s.MarkDeviceRequestDenied(ctx, "device-auth")
			require.ErrorIs(t, err, ErrInvalidState)
		})
	})

	t.Run("mark denied then authorized fails with ErrInvalidState", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreDeviceRequest(ctx, makeDevice("device-deny", "USER-DENY")))

			require.NoError(t, s.MarkDeviceRequestDenied(ctx, "device-deny"))

			retrieved, err := s.LoadDeviceRequestByDeviceCode(ctx, "device-deny")
			require.NoError(t, err)
			assert.Equal(t, DeviceRequestStatusDenied, retrieved.Status)

			err = s.MarkDeviceRequestAuthorized(ctx, "device-deny", DeviceAuthorization{
				UserID: "user-1", UserName: "Alice", UserEmail: "alice@example.com", SessionID: "session-1",
			})
			require.ErrorIs(t, err, ErrInvalidState)
		})
	})

	t.Run("concurrent authorize and deny of the same device code: exactly one wins", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreDeviceRequest(ctx, makeDevice("device-auth-race", "USER-AUTH-RACE")))

			const attempts = 5
			var wg sync.WaitGroup
			results := make([]error, attempts)
			for i := range results {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					if idx%2 == 0 {
						results[idx] = s.MarkDeviceRequestAuthorized(ctx, "device-auth-race", DeviceAuthorization{
							UserID: "user-1", UserName: "Alice", UserEmail: "alice@example.com", SessionID: "session-1",
						})
					} else {
						results[idx] = s.MarkDeviceRequestDenied(ctx, "device-auth-race")
					}
				}(i)
			}

			done := make(chan struct{})
			go func() { wg.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("timeout waiting for concurrent authorize/deny to finish")
			}

			successes, conflicts := 0, 0
			for _, err := range results {
				switch {
				case err == nil:
					successes++
				case errors.Is(err, ErrInvalidState):
					conflicts++
				}
			}
			assert.Equal(t, 1, successes, "exactly one of the concurrent transitions must win")
			assert.Equal(t, attempts-1, conflicts)

			retrieved, err := s.LoadDeviceRequestByDeviceCode(ctx, "device-auth-race")
			require.NoError(t, err)
			assert.Contains(t, []DeviceRequestStatus{DeviceRequestStatusAuthorized, DeviceRequestStatusDenied}, retrieved.Status)
		})
	})

	t.Run("update last polled at preserves sub-second precision", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreDeviceRequest(ctx, makeDevice("device-poll", "USER-POLL")))

			polledAt := time.Now().Add(time.Second)
			require.NoError(t, s.UpdateDeviceRequestLastPolledAt(ctx, "device-poll", polledAt))

			retrieved, err := s.LoadDeviceRequestByDeviceCode(ctx, "device-poll")
			require.NoError(t, err)
			assert.True(t, polledAt.Equal(retrieved.LastPolledAt),
				"want %v, got %v -- Redis backend must not round LastPolledAt to whole seconds", polledAt, retrieved.LastPolledAt)
		})
	})

	t.Run("delete removes both primary and secondary index", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreDeviceRequest(ctx, makeDevice("device-del", "USER-DEL")))
			require.NoError(t, s.DeleteDeviceRequest(ctx, "device-del"))

			_, err := s.LoadDeviceRequestByDeviceCode(ctx, "device-del")
			require.ErrorIs(t, err, ErrNotFound)

			_, err = s.LoadDeviceRequestByUserCode(ctx, "USER-DEL")
			require.ErrorIs(t, err, ErrNotFound, "must not dangle after the device_code row is gone")
		})
	})

	t.Run("delete non-existent returns ErrNotFound", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			err := s.DeleteDeviceRequest(ctx, "non-existent")
			require.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("concurrent store with same user code: exactly one wins", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			var wg sync.WaitGroup
			results := make([]error, 2)
			for i := range results {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					results[idx] = s.StoreDeviceRequest(ctx, makeDevice(fmt.Sprintf("device-race-%d", idx), "USER-RACE"))
				}(i)
			}
			wg.Wait()

			successes, conflicts := 0, 0
			for _, err := range results {
				switch {
				case err == nil:
					successes++
				case errors.Is(err, ErrAlreadyExists):
					conflicts++
				}
			}
			assert.Equal(t, 1, successes)
			assert.Equal(t, 1, conflicts)
		})
	})

	t.Run("concurrent delete of the same device code: exactly one succeeds", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreDeviceRequest(ctx, makeDevice("device-del-race", "USER-DEL-RACE")))

			const attempts = 5
			var wg sync.WaitGroup
			results := make([]error, attempts)
			for i := range results {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					results[idx] = s.DeleteDeviceRequest(ctx, "device-del-race")
				}(i)
			}

			done := make(chan struct{})
			go func() { wg.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("timeout waiting for concurrent deletes to finish")
			}

			successes, notFound := 0, 0
			for _, err := range results {
				switch {
				case err == nil:
					successes++
				case errors.Is(err, ErrNotFound):
					notFound++
				}
			}
			assert.Equal(t, 1, successes, "device_code must be redeemable exactly once")
			assert.Equal(t, attempts-1, notFound)

			_, err := s.LoadDeviceRequestByDeviceCode(ctx, "device-del-race")
			require.ErrorIs(t, err, ErrNotFound)
			_, err = s.LoadDeviceRequestByUserCode(ctx, "USER-DEL-RACE")
			require.ErrorIs(t, err, ErrNotFound)
		})
	})
}

// --- Concurrent Access Tests ---

func TestRedisStorage_ConcurrentAccess(t *testing.T) {
	t.Parallel()

	t.Run("concurrent writes", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			var wg sync.WaitGroup
			for i := 0; i < 50; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					request := newRedisTestRequester(fmt.Sprintf("req-%d", idx), client)
					_ = s.CreateAccessTokenSession(ctx, fmt.Sprintf("token-%d", idx), request)
				}(i)
			}
			wg.Wait()
		})
	})

	t.Run("concurrent reads and writes", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			client := testClient()
			require.NoError(t, s.RegisterClient(ctx, client))

			// Preload some data
			for i := 0; i < 10; i++ {
				request := newRedisTestRequester(fmt.Sprintf("preload-%d", i), client)
				_ = s.CreateAccessTokenSession(ctx, fmt.Sprintf("preload-%d", i), request)
			}

			var wg sync.WaitGroup
			for i := 0; i < 50; i++ {
				wg.Add(2)
				go func(idx int) {
					defer wg.Done()
					request := newRedisTestRequester(fmt.Sprintf("req-%d", idx), client)
					_ = s.CreateAccessTokenSession(ctx, fmt.Sprintf("token-%d", idx), request)
				}(i)
				go func(idx int) {
					defer wg.Done()
					_, _ = s.GetAccessTokenSession(ctx, fmt.Sprintf("preload-%d", idx%10), nil)
				}(i)
			}
			wg.Wait()
		})
	})

	t.Run("concurrent client registration and lookup", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			var wg sync.WaitGroup
			numGoroutines := 25
			for i := 0; i < numGoroutines; i++ {
				wg.Add(2)
				go func(idx int) {
					defer wg.Done()
					_ = s.RegisterClient(ctx, &mockClient{id: fmt.Sprintf("client-%d", idx)})
				}(i)
				go func(idx int) {
					defer wg.Done()
					_, _ = s.GetClient(ctx, fmt.Sprintf("client-%d", idx))
				}(i)
			}
			wg.Wait()

			// Verify all clients exist
			for i := 0; i < numGoroutines; i++ {
				client, err := s.GetClient(ctx, fmt.Sprintf("client-%d", i))
				require.NoError(t, err, "client-%d should exist", i)
				assert.Equal(t, fmt.Sprintf("client-%d", i), client.GetID())
			}
		})
	})
}

// --- Interface Compliance Tests ---

func TestRedisStorage_ImplementsStorage(t *testing.T) {
	t.Parallel()
	var _ Storage = (*RedisStorage)(nil)
}

// --- Key Generation Tests ---

func TestDeriveKeyPrefix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		namespace string
		name      string
		expected  string
	}{
		{"default", "my-server", "thv:auth:{default:my-server}:"},
		{"prod", "auth-server", "thv:auth:{prod:auth-server}:"},
		{"", "test", "thv:auth:{:test}:"},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s/%s", tt.namespace, tt.name), func(t *testing.T) {
			t.Parallel()
			result := DeriveKeyPrefix(tt.namespace, tt.name)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestRedisKeyGeneration(t *testing.T) {
	t.Parallel()

	t.Run("redisKey", func(t *testing.T) {
		t.Parallel()
		result := redisKey("test:auth:", KeyTypeAccess, "sig-123")
		assert.Equal(t, "test:auth:access:sig-123", result)
	})

	t.Run("redisProviderKey", func(t *testing.T) {
		t.Parallel()
		result := redisProviderKey("test:auth:", "google", "sub-123")
		assert.Equal(t, "test:auth:provider:6:google:sub-123", result)
	})

	t.Run("redisSetKey", func(t *testing.T) {
		t.Parallel()
		result := redisSetKey("test:auth:", KeyTypeReqIDAccess, "req-123")
		assert.Equal(t, "test:auth:reqid:access:req-123", result)
	})

	t.Run("redisDCRKey", func(t *testing.T) {
		t.Parallel()
		result := redisDCRKey("test:auth:", DCRKey{
			Issuer:      "https://thv.example.com",
			UpstreamID:  "https://idp.example.com",
			RedirectURI: "https://thv.example.com/oauth/callback",
			ScopesHash:  "abc123",
		})
		// 23 = len("https://thv.example.com"), 23 = len("https://idp.example.com"),
		// 38 = len("https://thv.example.com/oauth/callback")
		assert.Equal(t,
			"test:auth:dcr:23:https://thv.example.com:23:https://idp.example.com:38:https://thv.example.com/oauth/callback:abc123",
			result)
	})

	t.Run("redisDCRKey with rotation key", func(t *testing.T) {
		t.Parallel()
		key := DCRKey{
			Issuer:      "https://thv.example.com",
			UpstreamID:  "https://idp.example.com",
			RedirectURI: "https://thv.example.com/oauth/callback",
			ScopesHash:  "abc123",
		}
		legacy := redisDCRKey("test:auth:", key)
		key.RotationKey = "2026-10"
		// A rotation key appends one length-prefixed segment after the scopes
		// hash; the empty value must keep producing the pre-rotation key so
		// rows written before the field existed stay reachable.
		assert.Equal(t, legacy+":7:2026-10", redisDCRKey("test:auth:", key))
	})
}

// TestRedisDCRKey_Distinct pins the colon-safe lookup contract: any pair of
// distinct DCRKey tuples must serialise to distinct Redis keys, even when one
// component contains the literal substring of another. This is the property
// the length-prefixed encoding exists to guarantee — a plain
// fmt.Sprintf("%s:%s:%s", ...) form would collide for these inputs.
func TestRedisDCRKey_Distinct(t *testing.T) {
	t.Parallel()

	mk := func(issuer, upstreamID, redirect, scopes string) DCRKey {
		return DCRKey{Issuer: issuer, UpstreamID: upstreamID, RedirectURI: redirect, ScopesHash: scopes}
	}

	tests := []struct {
		name string
		a, b DCRKey
	}{
		{
			name: "different issuer",
			a:    mk("https://idp-a.example.com", "https://up", "https://x/cb", "h1"),
			b:    mk("https://idp-b.example.com", "https://up", "https://x/cb", "h1"),
		},
		{
			// Two upstreams that share the consumer's issuer, redirect, and
			// scopes and differ only by upstream — the #5823 shape.
			name: "different upstream_id",
			a:    mk("https://idp.example.com", "https://up-a", "https://x/cb", "h1"),
			b:    mk("https://idp.example.com", "https://up-b", "https://x/cb", "h1"),
		},
		{
			name: "different redirect_uri",
			a:    mk("https://idp.example.com", "https://up", "https://x/cb", "h1"),
			b:    mk("https://idp.example.com", "https://up", "https://y/cb", "h1"),
		},
		{
			name: "different scopes hash",
			a:    mk("https://idp.example.com", "https://up", "https://x/cb", "h1"),
			b:    mk("https://idp.example.com", "https://up", "https://x/cb", "h2"),
		},
		{
			// Without length prefixing, ("ab", "cd") and ("a", "bcd") would
			// both yield ":ab:cd:" as the issuer/redirect segment after a
			// fmt.Sprintf collapse. The length prefix prevents that.
			name: "redirect_uri-issuer boundary collision (length-prefix property)",
			a:    mk("ab", "up", "cd", "h1"),
			b:    mk("a", "up", "bcd", "h1"),
		},
		{
			// UpstreamID legitimately contains colons and can abut the issuer
			// boundary; the length prefix keeps ("ab","cd") and ("a","bcd")
			// distinct across the issuer/upstream seam too.
			name: "issuer-upstream_id boundary collision (length-prefix property)",
			a:    mk("ab", "cd", "https://x/cb", "h1"),
			b:    mk("a", "bcd", "https://x/cb", "h1"),
		},
		{
			// UpstreamID also abuts RedirectURI; the length prefix must keep
			// ("ab","cd") and ("a","bcd") distinct across the second new seam
			// introduced by inserting UpstreamID between Issuer and RedirectURI.
			name: "upstream_id-redirect_uri boundary collision (length-prefix property)",
			a:    mk("https://idp.example.com", "ab", "cd", "h1"),
			b:    mk("https://idp.example.com", "a", "bcd", "h1"),
		},
		{
			// RedirectURI legitimately contains colons (e.g. ":443"). A plain
			// "%s:%s:%s" key would be ambiguous; the length prefix is not.
			name: "colons inside redirect_uri",
			a:    mk("https://idp.example.com", "https://up", "https://x.example.com:443/cb", "h1"),
			b:    mk("https://idp.example.com", "https://up", "https://x.example.com/cb:443", "h1"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ka := redisDCRKey("test:auth:", tc.a)
			kb := redisDCRKey("test:auth:", tc.b)
			assert.NotEqual(t, ka, kb, "distinct DCRKey tuples must produce distinct Redis keys")
		})
	}
}

// TestRedisDCRKey_Deterministic pins that the key helper is a pure function:
// the same DCRKey produces the same Redis key on every call, with no hidden
// state (e.g. accidental use of map iteration order).
func TestRedisDCRKey_Deterministic(t *testing.T) {
	t.Parallel()

	key := DCRKey{
		Issuer:      "https://idp.example.com",
		UpstreamID:  "https://upstream.example.com",
		RedirectURI: "https://thv.example.com/oauth/callback",
		ScopesHash:  ScopesHash([]string{"openid", "profile", "email"}),
	}

	first := redisDCRKey("test:auth:", key)
	for i := 0; i < 4; i++ {
		assert.Equal(t, first, redisDCRKey("test:auth:", key))
	}
}

// --- Health Check Tests ---

func TestRedisStorage_Health(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		err := s.Health(ctx)
		require.NoError(t, err)
	})
}

func TestRedisStorage_Health_ConnectionFailure(t *testing.T) {
	t.Parallel()

	storage := NewRedisStorageWithClient(newUnreachableRedisClient(t), "test:auth:")

	err := storage.Health(context.Background())
	require.Error(t, err)
}

// --- GetLatestUpstreamTokensForUser Tests ---

func TestRedisStorage_GetLatestUpstreamTokensForUser(t *testing.T) {
	t.Parallel()

	t.Run("no_match", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			_, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("one_match_returns_record", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-1",
				ExpiresAt:    time.Now().Add(time.Hour),
			}))

			got, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, "rt-1", got.RefreshToken)
		})
	})

	t.Run("multiple_sessions_pick_latest_expires_at", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			now := time.Now()
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-1h",
				ExpiresAt:    now.Add(time.Hour),
			}))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-2", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-2h",
				ExpiresAt:    now.Add(2 * time.Hour),
			}))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-3", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-3h",
				ExpiresAt:    now.Add(3 * time.Hour),
			}))

			got, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.NoError(t, err)
			assert.Equal(t, "rt-3h", got.RefreshToken)
		})
	})

	t.Run("different_user_not_matched", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// This case exits via the empty-SMEMBERS short-circuit (no user-upstream
			// index for the queried userID), not the per-row ProviderID filter. The
			// different_provider_not_matched case below exercises the row-level filter.
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "prov-X", &UpstreamTokens{
				ProviderID: "prov-X",
				UserID:     "user-B",
				ExpiresAt:  time.Now().Add(time.Hour),
			}))

			_, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("different_provider_not_matched", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "prov-Y", &UpstreamTokens{
				ProviderID: "prov-Y",
				UserID:     "user-A",
				ExpiresAt:  time.Now().Add(time.Hour),
			}))

			_, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("tolerate_access_token_expired", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// ExpiresAt is 1 minute in the past. TTL = time.Until(-1min) + DefaultRefreshTokenTTL
			// which is still large and positive, so Redis keeps the key.
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-expired-at",
				ExpiresAt:    time.Now().Add(-time.Minute),
			}))

			got, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, "rt-expired-at", got.RefreshToken)
		})
	})

	t.Run("zero_expires_at_wins_over_nonzero", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// Zero ExpiresAt is the no-expiry sentinel for providers like Slack and
			// GitHub OAuth Apps. Treated as "alive forever" — beats any finite expiry.
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-zero", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-zero",
				ExpiresAt:    time.Time{},
			}))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-nonzero", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-nonzero",
				ExpiresAt:    time.Now().Add(time.Hour),
			}))

			got, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.NoError(t, err)
			assert.Equal(t, "rt-zero", got.RefreshToken)
		})
	})

	t.Run("two_zero_expires_at_rows", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// Both rows have zero ExpiresAt. The winner is whichever is encountered
			// first during iteration — iteration order over Redis set members is
			// non-deterministic, so we assert only that one of them is returned.
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-zero-1", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-zero-1",
				ExpiresAt:    time.Time{},
			}))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-zero-2", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-zero-2",
				ExpiresAt:    time.Time{},
			}))

			got, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Contains(t, []string{"rt-zero-1", "rt-zero-2"}, got.RefreshToken)
		})
	})

	// foreign_owned_member_not_returned plants a readable row owned by another
	// user into user-A's index set. The index is keyed by user and every writer
	// files its row under its own UserID, so this cannot happen through the
	// public API — the check guards the decode step against an index that says
	// otherwise, since nothing else re-reads UserID off the row.
	t.Run("foreign_owned_member_not_returned", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			// Row belongs to user-B, written under its own session.
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-B", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-B",
				RefreshToken: "rt-user-B",
				ExpiresAt:    time.Now().Add(time.Hour),
			}))

			// Name user-B's row from user-A's index set.
			mr.SAdd(
				redisSetKey("test:auth:", KeyTypeUserUpstream, "user-A"),
				redisUpstreamKey("test:auth:", "session-B", "prov-X"),
			)

			_, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})

	// foreign_owned_member_does_not_win_selection is the case the plain
	// not-returned test above cannot catch: user-A owns a legitimate row, and the
	// foreign row expires later, so the ExpiresAt tie-breaker would select it if
	// ownership were not checked per row.
	t.Run("foreign_owned_member_does_not_win_selection", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-A", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-user-A",
				ExpiresAt:    time.Now().Add(time.Hour),
			}))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-B", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-B",
				RefreshToken: "rt-user-B",
				ExpiresAt:    time.Now().Add(24 * time.Hour),
			}))

			mr.SAdd(
				redisSetKey("test:auth:", KeyTypeUserUpstream, "user-A"),
				redisUpstreamKey("test:auth:", "session-B", "prov-X"),
			)

			got, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, "rt-user-A", got.RefreshToken,
				"the later-expiring foreign row must not win the selection")
		})
	})

	// stale_index_entry is Redis-specific: a SMEMBER entry pointing at a key that
	// was never written (simulating a TTL-evicted per-provider key). The real row
	// must still be returned; the dangling member must not cause an error.
	t.Run("stale_index_entry", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			// Store a real row for (user-A, prov-X).
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-real", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-real",
				ExpiresAt:    time.Now().Add(time.Hour),
			}))

			// Inject a dangling member directly into the user reverse-index set.
			// The key "test:auth:upstream:phantom-session:prov-X" was never written.
			setKey := redisSetKey("test:auth:", KeyTypeUserUpstream, "user-A")
			phantomKey := redisUpstreamKey("test:auth:", "phantom-session", "prov-X")
			mr.SAdd(setKey, phantomKey)

			got, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, "rt-real", got.RefreshToken)
		})
	})

	t.Run("returns_all_fields_round_trip", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			// Truncate to second precision: Redis stores time as int64 unix seconds.
			now := time.Now().Truncate(time.Second)
			fixture := UpstreamTokens{
				ProviderID:       "prov-X",
				AccessToken:      "access-tok",
				RefreshToken:     "refresh-tok",
				IDToken:          "id-tok",
				ExpiresAt:        now.Add(time.Hour),
				SessionExpiresAt: now.Add(2 * time.Hour),
				UserID:           "user-A",
				UpstreamSubject:  "sub-upstream",
				ClientID:         "client-1",
			}

			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-rt", "prov-X", &fixture))

			got, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.NoError(t, err)
			require.NotNil(t, got)
			require.Equal(t, fixture, *got)
		})
	})
}

// --- DCR Credentials Storage ---

// dcrFixtureKey returns a populated DCRKey for use in DCR tests.
func dcrFixtureKey() DCRKey {
	return DCRKey{
		Issuer:      "https://thv.example.com",
		UpstreamID:  "https://idp.example.com",
		RedirectURI: "https://thv.example.com/oauth/callback",
		ScopesHash:  ScopesHash([]string{"openid", "profile"}),
	}
}

// dcrCASFixture returns a valid DCRCredentials at key whose ClientSecret is
// secret, for the UpdateDCRCredentialsIfUnchanged tests on every backend.
func dcrCASFixture(key DCRKey, secret string) *DCRCredentials {
	return &DCRCredentials{
		Key:                   key,
		ClientID:              "client-" + secret,
		ClientSecret:          secret,
		AuthorizationEndpoint: "https://idp.example.com/auth",
		TokenEndpoint:         "https://idp.example.com/token",
	}
}

// dcrCASFieldMutations mutates exactly one persisted field of a
// DCRCredentials each, keyed by field name. Key is excluded: a mismatched key
// is rejected as invalid input before any compare. Time fields move by a full
// second so the change survives the Redis backend's one-second precision.
var dcrCASFieldMutations = map[string]func(*DCRCredentials){
	"ProviderName":            func(c *DCRCredentials) { c.ProviderName += "-changed" },
	"ClientID":                func(c *DCRCredentials) { c.ClientID += "-changed" },
	"ClientSecret":            func(c *DCRCredentials) { c.ClientSecret += "-changed" },
	"TokenEndpointAuthMethod": func(c *DCRCredentials) { c.TokenEndpointAuthMethod += "-changed" },
	"RegistrationAccessToken": func(c *DCRCredentials) { c.RegistrationAccessToken += "-changed" },
	"RegistrationClientURI":   func(c *DCRCredentials) { c.RegistrationClientURI += "-changed" },
	"AuthorizationEndpoint":   func(c *DCRCredentials) { c.AuthorizationEndpoint += "-changed" },
	"TokenEndpoint":           func(c *DCRCredentials) { c.TokenEndpoint += "-changed" },
	"CreatedAt":               func(c *DCRCredentials) { c.CreatedAt = c.CreatedAt.Add(time.Second) },
	"ClientSecretExpiresAt":   func(c *DCRCredentials) { c.ClientSecretExpiresAt = c.ClientSecretExpiresAt.Add(time.Second) },
}

// fullDCRCASFixture returns a DCRCredentials at key with every field
// populated, so each mutation in dcrCASFieldMutations changes a non-zero value.
func fullDCRCASFixture(key DCRKey) *DCRCredentials {
	c := dcrCASFixture(key, "original")
	c.ProviderName = "provider"
	c.TokenEndpointAuthMethod = "client_secret_basic"
	c.RegistrationAccessToken = "rat"
	c.RegistrationClientURI = "https://idp.example.com/register/client-original"
	c.CreatedAt = time.Unix(1_700_000_000, 0)
	c.ClientSecretExpiresAt = time.Now().Add(24 * time.Hour).Truncate(time.Second)
	return c
}

// runDCRCASPerFieldTest pins that every persisted field takes part in the
// UpdateDCRCredentialsIfUnchanged comparison: for each field, an expected that
// differs from the stored row in only that field is refused with
// ErrDCRCredentialsChanged and the row is left intact. newStore returns a
// fresh, empty store per subtest.
func runDCRCASPerFieldTest(t *testing.T, newStore func(t *testing.T) DCRCredentialStore) {
	t.Helper()

	// Every DCRCredentials field except Key must have a mutation, so a field
	// added later cannot silently escape the comparison.
	typ := reflect.TypeFor[DCRCredentials]()
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		if name == "Key" {
			continue
		}
		require.Containsf(t, dcrCASFieldMutations, name,
			"DCRCredentials.%s has no entry in dcrCASFieldMutations", name)
	}

	for name, mutate := range dcrCASFieldMutations {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			s := newStore(t)
			key := dcrFixtureKey()
			stored := fullDCRCASFixture(key)
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, stored)
			require.NoError(t, err)

			before, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)
			expected := cloneDCRCredentials(before)
			mutate(expected)

			_, err = s.UpdateDCRCredentialsIfUnchanged(ctx, dcrCASFixture(key, "replacement"), expected)
			require.ErrorIs(t, err, ErrDCRCredentialsChanged)

			after, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)
			assert.Equal(t, *before, *after, "a refused compare-and-set must not write")
		})
	}
}

// requireSingleDCRCASWinner asserts that of a set of racing
// UpdateDCRCredentialsIfUnchanged calls made against the same expected value,
// exactly one succeeded and every other one was refused with
// ErrDCRCredentialsChanged.
func requireSingleDCRCASWinner(t *testing.T, errs []error) {
	t.Helper()
	winners := 0
	for gid, e := range errs {
		if e == nil {
			winners++
			continue
		}
		require.ErrorIsf(t, e, ErrDCRCredentialsChanged,
			"a losing writer must be refused as changed (goroutine %d)", gid)
	}
	require.Equal(t, 1, winners, "exactly one racing compare-and-set must win")
}

func TestRedisStorage_DCRCredentials_RoundTrip(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		// Truncate to second precision: time fields are stored as int64 unix seconds.
		createdAt := time.Now().Truncate(time.Second)
		expiresAt := createdAt.Add(24 * time.Hour)

		creds := &DCRCredentials{
			Key:                     dcrFixtureKey(),
			ProviderName:            "atlassian",
			ClientID:                "client-abc",
			ClientSecret:            "secret-xyz",
			TokenEndpointAuthMethod: "client_secret_basic",
			RegistrationAccessToken: "rat-123",
			RegistrationClientURI:   "https://idp.example.com/register/client-abc",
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
		// Every field round-trips, including the embedded Key.
		assert.Equal(t, *creds, *got)
	})
}

// TestRedisStorage_DCRCredentials_FirstClaimWins pins the create-if-absent
// contract enforced by the Redis WATCH/MULTI claim: a second
// StoreDCRCredentialsIfAbsent for a key that already holds a value must NOT
// overwrite it. The loser gets back the winner's credentials as the
// authoritative value, and the stored row is unchanged. This is the fix for
// the concurrent-replica bug where two replicas racing a cache miss each
// independently register a distinct RFC 7591 client for the same key.
// TestRedisStorage_DCRCredentials_RotationKeyRoundTrip pins that
// DCRKey.RotationKey survives the stored JSON shape and addresses its own
// Redis row: the same tuple without the rotation key must miss.
func TestRedisStorage_DCRCredentials_RotationKeyRoundTrip(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		key := dcrFixtureKey()
		key.RotationKey = "2026-10"

		_, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "rotated-client",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		})
		require.NoError(t, err)

		got, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, key, got.Key, "RotationKey must round-trip through the stored row")
		assert.Equal(t, "rotated-client", got.ClientID)

		_, err = s.GetDCRCredentials(ctx, dcrFixtureKey())
		require.ErrorIs(t, err, ErrNotFound,
			"the tuple without the rotation key must address a different row")
	})
}

func TestRedisStorage_DCRCredentials_FirstClaimWins(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		key := dcrFixtureKey()
		mk := func(clientID string) *DCRCredentials {
			return &DCRCredentials{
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
		assert.Equal(t, "first", got.ClientID, "the stored row must be the first claim, not overwritten")
	})
}

// TestRedisStorage_DCRCredentials_ExpiredWinnerIsClaimable is the regression
// test for the fix to StoreDCRCredentialsIfAbsent's WATCH/MULTI claim: an
// existing row whose ClientSecretExpiresAt is already in the past must be
// treated as absent and overwritten, not handed back as if it were still the
// authoritative winner. This mirrors MemoryStorage's equivalent behaviour
// (see TestMemoryStorage_DCRCredentials_FirstClaimWins's expired-entry
// subtest) which the pre-fix Redis implementation diverged from: a SET NX
// claim against a live-but-expired key fails, and the pre-fix read-back path
// returned that stale row verbatim.
func TestRedisStorage_DCRCredentials_ExpiredWinnerIsClaimable(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
		key := dcrFixtureKey()
		past := time.Now().Add(-time.Hour).Truncate(time.Second)

		expired, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "expired-client",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
			ClientSecretExpiresAt: past,
		})
		require.NoError(t, err)
		assert.Equal(t, "expired-client", expired.ClientID)

		// The row was written with the bounded pastExpiryDCRTTL and would
		// self-evict almost immediately. Force a long TTL directly so the key
		// stays PRESENT in Redis while ClientSecretExpiresAt is still in the
		// past — otherwise the row would simply expire out of miniredis (which
		// deletes a key once its TTL reaches zero) and the claim below would
		// hit the "genuinely absent" branch instead of the "present but
		// expired" branch this test exists to exercise.
		mr.SetTTL(redisDCRKey(s.keyPrefix, key), time.Hour)

		fresh, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "fresh-client",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		})
		require.NoError(t, err)
		assert.Equal(t, "fresh-client", fresh.ClientID,
			"an expired existing row must be claimable, not returned as the authoritative winner")

		got, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, "fresh-client", got.ClientID, "the stored row must reflect the overwrite")
	})
}

// TestRedisStorage_DCRCredentials_LiveWinnerNotOverwritten pins the "present,
// not expired" branch of the WATCH/MULTI claim: a genuine, non-expired
// winner is returned as-is and the stored row is left untouched.
func TestRedisStorage_DCRCredentials_LiveWinnerNotOverwritten(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		key := dcrFixtureKey()
		future := time.Now().Add(24 * time.Hour).Truncate(time.Second)

		winner, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "live-client",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
			ClientSecretExpiresAt: future,
		})
		require.NoError(t, err)
		assert.Equal(t, "live-client", winner.ClientID)

		loser, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "challenger-client",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
			ClientSecretExpiresAt: future,
		})
		require.NoError(t, err)
		assert.Equal(t, "live-client", loser.ClientID,
			"a non-expired existing row must be returned as the winner, not overwritten")

		got, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, "live-client", got.ClientID, "the stored row must be unchanged")
	})
}

// TestRedisStorage_DCRCredentials_UpdateReplacesExisting pins the core
// UpdateDCRCredentialsIfPresent contract on the Redis backend: an existing row
// is rewritten in place inside the WATCH/MULTI transaction, the returned value
// reflects the rewrite, and a subsequent Get observes the new fields.
func TestRedisStorage_DCRCredentials_UpdateReplacesExisting(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		key := dcrFixtureKey()
		_, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "client-original",
			ClientSecret:          "secret-original",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		})
		require.NoError(t, err)

		updated := &DCRCredentials{
			Key:                     key,
			ClientID:                "client-original",
			ClientSecret:            "secret-rotated",
			TokenEndpointAuthMethod: "client_secret_basic",
			AuthorizationEndpoint:   "https://idp.example.com/auth",
			TokenEndpoint:           "https://idp.example.com/token",
		}
		got, err := s.UpdateDCRCredentialsIfPresent(ctx, updated)
		require.NoError(t, err)
		assert.Equal(t, *updated, *got, "the returned value must reflect the rewrite")

		reread, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, "secret-rotated", reread.ClientSecret, "the stored row must reflect the rewrite")
		assert.Equal(t, "client_secret_basic", reread.TokenEndpointAuthMethod)
	})
}

// TestRedisStorage_DCRCredentials_UpdateAbsentReturnsNotFound pins the
// never-create contract: updating a key with no existing row returns a wrapped
// ErrNotFound and writes nothing. Redis refuses the SET XX on a missing key and
// replies nil, which go-redis surfaces as redis.Nil, so an update racing a
// delete or TTL eviction fails loudly rather than silently re-creating the row.
func TestRedisStorage_DCRCredentials_UpdateAbsentReturnsNotFound(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		key := dcrFixtureKey()
		_, err := s.UpdateDCRCredentialsIfPresent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "client-abc",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		})
		requireRedisNotFoundError(t, err)

		// Nothing was created.
		_, getErr := s.GetDCRCredentials(ctx, key)
		requireRedisNotFoundError(t, getErr)
	})
}

// TestRedisStorage_DCRCredentials_UpdateExpiredPresentRow pins the deliberate
// asymmetry with StoreDCRCredentialsIfAbsent: presence is physical, not
// liveness. A row whose ClientSecretExpiresAt has passed but whose Redis key
// still exists is updatable. The seeded row's bounded pastExpiryDCRTTL would
// self-evict almost immediately, so the TTL is forced long to keep the key
// PRESENT while its ClientSecretExpiresAt is in the past — exercising the
// expired-but-present branch rather than the absent one.
func TestRedisStorage_DCRCredentials_UpdateExpiredPresentRow(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
		key := dcrFixtureKey()
		past := time.Now().Add(-time.Hour).Truncate(time.Second)

		_, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "client-abc",
			ClientSecret:          "secret-original",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
			ClientSecretExpiresAt: past,
		})
		require.NoError(t, err)
		mr.SetTTL(redisDCRKey(s.keyPrefix, key), time.Hour)

		got, err := s.UpdateDCRCredentialsIfPresent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "client-abc",
			ClientSecret:          "secret-rotated",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
			ClientSecretExpiresAt: past,
		})
		require.NoError(t, err, "an expired-but-present row must be updatable")
		assert.Equal(t, "secret-rotated", got.ClientSecret)

		reread, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, "secret-rotated", reread.ClientSecret)
	})
}

// TestRedisStorage_DCRCredentials_UpdateTTL pins that a successful update
// re-derives the row's Redis TTL from the incoming creds, identically to
// StoreDCRCredentialsIfAbsent: an update can extend, clear, or shorten the TTL.
func TestRedisStorage_DCRCredentials_UpdateTTL(t *testing.T) {
	t.Parallel()

	t.Run("update clears TTL when new expiry is zero", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			key := dcrFixtureKey()
			future := time.Now().Add(24 * time.Hour).Truncate(time.Second)
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
				Key:                   key,
				ClientID:              "client-abc",
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
				ClientSecretExpiresAt: future,
			})
			require.NoError(t, err)
			require.Greater(t, mr.TTL(redisDCRKey(s.keyPrefix, key)), time.Duration(0))

			_, err = s.UpdateDCRCredentialsIfPresent(ctx, &DCRCredentials{
				Key:                   key,
				ClientID:              "client-abc",
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
				// ClientSecretExpiresAt deliberately zero: the row becomes persistent.
			})
			require.NoError(t, err)
			assert.Equal(t, time.Duration(0), mr.TTL(redisDCRKey(s.keyPrefix, key)),
				"update with zero expiry must clear the row's TTL")
		})
	})

	t.Run("update sets TTL when new expiry is in the future", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			key := dcrFixtureKey()
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
				Key:                   key,
				ClientID:              "client-abc",
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
				// Stored persistent (no expiry).
			})
			require.NoError(t, err)
			require.Equal(t, time.Duration(0), mr.TTL(redisDCRKey(s.keyPrefix, key)))

			future := time.Now().Add(12 * time.Hour).Truncate(time.Second)
			_, err = s.UpdateDCRCredentialsIfPresent(ctx, &DCRCredentials{
				Key:                   key,
				ClientID:              "client-abc",
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
				ClientSecretExpiresAt: future,
			})
			require.NoError(t, err)
			ttl := mr.TTL(redisDCRKey(s.keyPrefix, key))
			assert.Greater(t, ttl, time.Duration(0), "update with future expiry must set a positive TTL")
			assert.LessOrEqual(t, ttl, 12*time.Hour)
		})
	})

	t.Run("update sets bounded pastExpiryDCRTTL when new expiry is in the past", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			key := dcrFixtureKey()
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
				Key:                   key,
				ClientID:              "client-abc",
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
				// Stored persistent (no expiry).
			})
			require.NoError(t, err)

			// Updating with an already-past expiry must derive the bounded
			// pastExpiryDCRTTL (not TTL=0, which would persist forever, and not
			// a negative time.Until value), mirroring the Store-side contract.
			past := time.Now().Add(-time.Hour).Truncate(time.Second)
			got, err := s.UpdateDCRCredentialsIfPresent(ctx, &DCRCredentials{
				Key:                   key,
				ClientID:              "client-abc",
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
				ClientSecretExpiresAt: past,
			})
			require.NoError(t, err)
			assert.Equal(t, past.Unix(), got.ClientSecretExpiresAt.Unix())
			assert.Equal(t, pastExpiryDCRTTL, mr.TTL(redisDCRKey(s.keyPrefix, key)),
				"past-expiry update must use the bounded pastExpiryDCRTTL, not TTL=0")
		})
	})
}

// TestRedisStorage_DCRCredentials_UpdateConnectionFailure exercises the generic
// (non-Nil) error branch of UpdateDCRCredentialsIfPresent: a connection failure
// mid-call must surface as a wrapped error, never as a spurious ErrNotFound or a
// silent success. Mirrors TestRedisStorage_Health_ConnectionFailure by using a
// client that cannot connect. (This branch is likewise untested for the sibling
// Store path; this closes the caller-visible gap for the update path.)
func TestRedisStorage_DCRCredentials_UpdateConnectionFailure(t *testing.T) {
	t.Parallel()

	// The SET round-trip must fail with a connection error rather than redis.Nil.
	s := NewRedisStorageWithClient(newUnreachableRedisClient(t), "test:auth:")

	_, err := s.UpdateDCRCredentialsIfPresent(context.Background(), &DCRCredentials{
		Key:                   dcrFixtureKey(),
		ClientID:              "client-abc",
		AuthorizationEndpoint: "https://idp.example.com/auth",
		TokenEndpoint:         "https://idp.example.com/token",
	})
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNotFound,
		"a connection failure must surface as a generic error, not a spurious not-found")
	assert.ErrorIs(t, err, errSimulatedConnectionFailure)
}

// TestRedisStorage_DCRCredentials_UpdateInvalidInputRejected pins that Update
// runs the same validateDCRCredentialsForStore gate as Store. The full
// per-field matrix is covered by
// TestRedisStorage_DCRCredentials_StoreInvalidInputRejected against the shared
// function; this only confirms Update is wired to it.
func TestRedisStorage_DCRCredentials_UpdateInvalidInputRejected(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		_, err := s.UpdateDCRCredentialsIfPresent(ctx, nil)
		require.Error(t, err)
		assert.ErrorIs(t, err, fosite.ErrInvalidRequest)
	})
}

// TestRedisStorage_DCRCredentials_UpdateCopyIsolatesCaller pins the
// defensive-copy-on-input contract for the Redis backend, mirroring the memory
// backend's equivalent: mutating the creds after a successful update must not
// reach the persisted row (the input is serialised before any write).
func TestRedisStorage_DCRCredentials_UpdateCopyIsolatesCaller(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		key := dcrFixtureKey()
		_, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "client-abc",
			ClientSecret:          "secret-original",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		})
		require.NoError(t, err)

		input := &DCRCredentials{
			Key:                   key,
			ClientID:              "client-abc",
			ClientSecret:          "secret-rotated",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		}
		_, err = s.UpdateDCRCredentialsIfPresent(ctx, input)
		require.NoError(t, err)

		input.ClientSecret = "mutated-after-update"
		got, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, "secret-rotated", got.ClientSecret,
			"caller mutation after Update must not reach persisted state")
	})
}

// TestRedisStorage_DCRCredentials_UpdateConcurrent pins the atomicity of the
// Update path under genuine concurrency. Unlike StoreDCRCredentialsIfAbsent —
// where only the first claimant writes and the losers take the read-only
// "return existing winner" branch — every UpdateDCRCredentialsIfPresent caller
// writes, so N concurrent updaters all target the same key.
//
// Because that write is a single SET XX evaluated atomically server-side, there
// is no read-check-write window to lose and no retry to exhaust. The contract
// under contention is correspondingly strict: every update against a present
// row succeeds, and the store converges on exactly one of the racing
// candidates — never a torn row, an absent row, or a spurious ErrNotFound.
func TestRedisStorage_DCRCredentials_UpdateConcurrent(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		const goroutines = 6
		key := dcrFixtureKey()

		_, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "client-abc",
			ClientSecret:          "secret-seed",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		})
		require.NoError(t, err)

		candidates := make(map[string]struct{}, goroutines)
		for g := 0; g < goroutines; g++ {
			candidates[fmt.Sprintf("secret-%d", g)] = struct{}{}
		}

		start := make(chan struct{})
		errs := make([]error, goroutines)
		var wg sync.WaitGroup
		wg.Add(goroutines)
		for g := 0; g < goroutines; g++ {
			gid := g
			go func() {
				defer wg.Done()
				<-start
				_, errs[gid] = s.UpdateDCRCredentialsIfPresent(ctx, &DCRCredentials{
					Key:                   key,
					ClientID:              "client-abc",
					ClientSecret:          fmt.Sprintf("secret-%d", gid),
					AuthorizationEndpoint: "https://idp.example.com/auth",
					TokenEndpoint:         "https://idp.example.com/token",
				})
			}()
		}
		close(start)

		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("timeout waiting for concurrent update goroutines")
		}

		for gid, e := range errs {
			require.NoErrorf(t, e,
				"every concurrent update against a present row must succeed (goroutine %d)", gid)
		}

		got, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err, "the row must remain present after concurrent updates")
		_, isCandidate := candidates[got.ClientSecret]
		assert.True(t, isCandidate,
			"the stored row must converge on one racing candidate, got %q", got.ClientSecret)
	})
}

// TestRedisStorage_DCRCredentials_UpdateIfUnchanged pins the
// UpdateDCRCredentialsIfUnchanged compare-and-set contract on the Redis
// backend, mirroring the memory backend's equivalent, plus the Redis-specific
// TTL and stored-precision behaviour.
func TestRedisStorage_DCRCredentials_UpdateIfUnchanged(t *testing.T) {
	t.Parallel()

	t.Run("unchanged row is overwritten", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			key := dcrFixtureKey()
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, dcrCASFixture(key, "original"))
			require.NoError(t, err)
			expected, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)

			replacement := dcrCASFixture(key, "replacement")
			got, err := s.UpdateDCRCredentialsIfUnchanged(ctx, replacement, expected)
			require.NoError(t, err)
			assert.Equal(t, *replacement, *got)

			reread, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)
			assert.Equal(t, *replacement, *reread)
		})
	})

	t.Run("changed row is refused and left intact", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			key := dcrFixtureKey()
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, dcrCASFixture(key, "original"))
			require.NoError(t, err)
			stale, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)

			// A concurrent writer replaces the row after the stale read.
			newer := dcrCASFixture(key, "newer")
			_, err = s.UpdateDCRCredentialsIfPresent(ctx, newer)
			require.NoError(t, err)

			_, err = s.UpdateDCRCredentialsIfUnchanged(ctx, dcrCASFixture(key, "stale-writer"), stale)
			require.ErrorIs(t, err, ErrDCRCredentialsChanged)

			reread, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)
			assert.Equal(t, *newer, *reread, "a refused compare-and-set must not write")
		})
	})

	t.Run("absent row returns not-found and does not create", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			key := dcrFixtureKey()
			_, err := s.UpdateDCRCredentialsIfUnchanged(ctx,
				dcrCASFixture(key, "replacement"), dcrCASFixture(key, "original"))
			requireRedisNotFoundError(t, err)

			_, getErr := s.GetDCRCredentials(ctx, key)
			requireRedisNotFoundError(t, getErr)
		})
	})

	t.Run("expected is compared at stored one-second precision", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			key := dcrFixtureKey()
			// A sub-second CreatedAt is truncated on the way in, so the caller's
			// own pre-store value must still match the stored row.
			stored := dcrCASFixture(key, "original")
			stored.CreatedAt = time.Unix(1_700_000_000, 123_456_789)
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, stored)
			require.NoError(t, err)

			_, err = s.UpdateDCRCredentialsIfUnchanged(ctx, dcrCASFixture(key, "replacement"), stored)
			require.NoError(t, err)
		})
	})

	t.Run("TTL follows UpdateDCRCredentialsIfPresent rules", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			key := dcrFixtureKey()
			redisKey := redisDCRKey(s.keyPrefix, key)
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, dcrCASFixture(key, "original"))
			require.NoError(t, err)
			require.Equal(t, time.Duration(0), mr.TTL(redisKey))

			// Future expiry sets a TTL.
			expected, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)
			expiring := dcrCASFixture(key, "expiring")
			expiring.ClientSecretExpiresAt = time.Now().Add(12 * time.Hour).Truncate(time.Second)
			_, err = s.UpdateDCRCredentialsIfUnchanged(ctx, expiring, expected)
			require.NoError(t, err)
			ttl := mr.TTL(redisKey)
			assert.Greater(t, ttl, time.Duration(0), "future expiry must set a positive TTL")
			assert.LessOrEqual(t, ttl, 12*time.Hour)

			// Zero expiry clears it again.
			expected, err = s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)
			_, err = s.UpdateDCRCredentialsIfUnchanged(ctx, dcrCASFixture(key, "persistent"), expected)
			require.NoError(t, err)
			assert.Equal(t, time.Duration(0), mr.TTL(redisKey), "zero expiry must clear the TTL")

			// Past expiry uses the bounded pastExpiryDCRTTL.
			expected, err = s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)
			expired := dcrCASFixture(key, "expired")
			expired.ClientSecretExpiresAt = time.Now().Add(-time.Hour).Truncate(time.Second)
			_, err = s.UpdateDCRCredentialsIfUnchanged(ctx, expired, expected)
			require.NoError(t, err)
			assert.Equal(t, pastExpiryDCRTTL, mr.TTL(redisKey))
		})
	})
}

// TestRedisStorage_DCRCredentials_UpdateIfUnchangedInvalidInput pins that the
// Redis backend runs the shared validateDCRCompareAndSet gate. The full matrix
// is covered by TestMemoryStorage_DCRCredentials_UpdateIfUnchangedInvalidInput
// against the same function; this only confirms the wiring.
func TestRedisStorage_DCRCredentials_UpdateIfUnchangedInvalidInput(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		_, err := s.UpdateDCRCredentialsIfUnchanged(ctx, dcrCASFixture(dcrFixtureKey(), "replacement"), nil)
		require.Error(t, err)
		assert.ErrorIs(t, err, fosite.ErrInvalidRequest)
	})
}

// TestRedisStorage_DCRCredentials_UpdateIfUnchangedConnectionFailure pins that
// a connection failure surfaces as a generic error, never as a spurious
// ErrNotFound or ErrDCRCredentialsChanged.
func TestRedisStorage_DCRCredentials_UpdateIfUnchangedConnectionFailure(t *testing.T) {
	t.Parallel()

	s := NewRedisStorageWithClient(newUnreachableRedisClient(t), "test:auth:")

	key := dcrFixtureKey()
	_, err := s.UpdateDCRCredentialsIfUnchanged(context.Background(),
		dcrCASFixture(key, "replacement"), dcrCASFixture(key, "original"))
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNotFound)
	assert.NotErrorIs(t, err, ErrDCRCredentialsChanged)
	assert.ErrorIs(t, err, errSimulatedConnectionFailure)
}

// TestRedisStorage_DCRCredentials_UpdateIfUnchangedConcurrent pins that the
// WATCH/MULTI compare and write are atomic: of N writers that all read the
// same row and race to replace it, exactly one wins, every other one is
// refused as changed, and the stored row is the winner's.
func TestRedisStorage_DCRCredentials_UpdateIfUnchangedConcurrent(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		const goroutines = 8
		key := dcrFixtureKey()
		_, err := s.StoreDCRCredentialsIfAbsent(ctx, dcrCASFixture(key, "original"))
		require.NoError(t, err)
		expected, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)

		start := make(chan struct{})
		errs := make([]error, goroutines)
		results := make([]*DCRCredentials, goroutines)
		var wg sync.WaitGroup
		for g := range goroutines {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				results[g], errs[g] = s.UpdateDCRCredentialsIfUnchanged(ctx,
					dcrCASFixture(key, fmt.Sprintf("secret-%d", g)), expected)
			}()
		}
		close(start)
		wg.Wait()

		requireSingleDCRCASWinner(t, errs)

		got, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		for g, e := range errs {
			if e == nil {
				assert.Equal(t, *results[g], *got, "the stored row must be the winner's")
			}
		}
	})
}

// TestRedisStorage_DCRCredentials_UpdateIfUnchangedPerField runs the shared
// per-field comparison test against the Redis backend.
func TestRedisStorage_DCRCredentials_UpdateIfUnchangedPerField(t *testing.T) {
	t.Parallel()
	runDCRCASPerFieldTest(t, func(t *testing.T) DCRCredentialStore {
		t.Helper()
		s, _ := newTestRedisStorage(t)
		t.Cleanup(func() { _ = s.Close() })
		return s
	})
}

// dcrCASInterferenceHook is a go-redis hook that, before each MULTI/EXEC
// pipeline, rewrites key with its current value through a separate client.
// The rewrite leaves the row's contents unchanged but invalidates the WATCH,
// so EXEC aborts with redis.TxFailedErr. It interferes with the first limit
// transactions only (limit < 0 means every one).
type dcrCASInterferenceHook struct {
	other *redis.Client
	key   string
	limit int64
	count atomic.Int64
}

func (*dcrCASInterferenceHook) DialHook(next redis.DialHook) redis.DialHook { return next }

func (*dcrCASInterferenceHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook { return next }

func (h *dcrCASInterferenceHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		if h.limit < 0 || h.count.Load() < h.limit {
			h.count.Add(1)
			val, err := h.other.Get(ctx, h.key).Result()
			if err != nil {
				return err
			}
			if err := h.other.SetArgs(ctx, h.key, val, redis.SetArgs{KeepTTL: true}).Err(); err != nil {
				return err
			}
		}
		return next(ctx, cmds)
	}
}

// newInterferedDCRCASStorage returns a Redis-backed store seeded with an
// "original" row at dcrFixtureKey, the value read back from it, and the
// interference hook installed on the store's client.
func newInterferedDCRCASStorage(t *testing.T, limit int64) (*RedisStorage, *DCRCredentials, *dcrCASInterferenceHook) {
	t.Helper()
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	other := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	s := NewRedisStorageWithClient(client, "test:auth:")
	t.Cleanup(func() {
		_ = s.Close()
		_ = other.Close()
	})

	ctx := context.Background()
	key := dcrFixtureKey()
	_, err := s.StoreDCRCredentialsIfAbsent(ctx, dcrCASFixture(key, "original"))
	require.NoError(t, err)
	expected, err := s.GetDCRCredentials(ctx, key)
	require.NoError(t, err)

	hook := &dcrCASInterferenceHook{other: other, key: redisDCRKey(s.keyPrefix, key), limit: limit}
	client.AddHook(hook)
	return s, expected, hook
}

// TestRedisStorage_DCRCredentials_UpdateIfUnchangedRetry pins the
// WATCH/MULTI retry loop: an aborted EXEC is retried and the retry succeeds
// when the row still matches, while an EXEC aborted on every attempt returns a
// generic error after maxDCRClaimRetries attempts and writes nothing.
func TestRedisStorage_DCRCredentials_UpdateIfUnchangedRetry(t *testing.T) {
	t.Parallel()

	t.Run("aborted EXEC is retried and succeeds", func(t *testing.T) {
		t.Parallel()
		s, expected, hook := newInterferedDCRCASStorage(t, 1)
		ctx := context.Background()

		replacement := dcrCASFixture(expected.Key, "replacement")
		_, err := s.UpdateDCRCredentialsIfUnchanged(ctx, replacement, expected)
		require.NoError(t, err)
		assert.Equal(t, int64(1), hook.count.Load(), "exactly one attempt must have been interfered with")

		got, err := s.GetDCRCredentials(ctx, expected.Key)
		require.NoError(t, err)
		assert.Equal(t, *replacement, *got)
	})

	t.Run("retry exhaustion returns a generic error and writes nothing", func(t *testing.T) {
		t.Parallel()
		s, expected, hook := newInterferedDCRCASStorage(t, -1)
		ctx := context.Background()

		_, err := s.UpdateDCRCredentialsIfUnchanged(ctx, dcrCASFixture(expected.Key, "replacement"), expected)
		require.Error(t, err)
		assert.ErrorIs(t, err, redis.TxFailedErr)
		assert.NotErrorIs(t, err, ErrDCRCredentialsChanged)
		assert.NotErrorIs(t, err, ErrNotFound)
		assert.Equal(t, int64(maxDCRClaimRetries), hook.count.Load())

		got, err := s.GetDCRCredentials(ctx, expected.Key)
		require.NoError(t, err)
		assert.Equal(t, *expected, *got, "an exhausted compare-and-set must not write")
	})
}

// TestRedisStorage_DCRCredentials_UpdateIfUnchangedStoredRowStates pins the
// two remaining stored-row branches: a corrupt row surfaces as a generic error
// and is left untouched, and a row whose ClientSecretExpiresAt has passed but
// whose key still exists is updatable (presence is physical, as for
// UpdateDCRCredentialsIfPresent).
func TestRedisStorage_DCRCredentials_UpdateIfUnchangedStoredRowStates(t *testing.T) {
	t.Parallel()

	t.Run("corrupt row returns a generic error", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			key := dcrFixtureKey()
			redisKey := redisDCRKey(s.keyPrefix, key)
			require.NoError(t, mr.Set(redisKey, "not-json"))

			_, err := s.UpdateDCRCredentialsIfUnchanged(ctx,
				dcrCASFixture(key, "replacement"), dcrCASFixture(key, "original"))
			require.Error(t, err)
			assert.NotErrorIs(t, err, ErrDCRCredentialsChanged)
			assert.NotErrorIs(t, err, ErrNotFound)

			raw, getErr := mr.Get(redisKey)
			require.NoError(t, getErr)
			assert.Equal(t, "not-json", raw, "a corrupt row must not be overwritten")
		})
	})

	t.Run("expired but present row is updatable", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			key := dcrFixtureKey()
			stored := dcrCASFixture(key, "original")
			stored.ClientSecretExpiresAt = time.Now().Add(-time.Hour).Truncate(time.Second)
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, stored)
			require.NoError(t, err)
			// Keep the key present past its bounded pastExpiryDCRTTL.
			mr.SetTTL(redisDCRKey(s.keyPrefix, key), time.Hour)

			expected, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)
			replacement := dcrCASFixture(key, "replacement")
			_, err = s.UpdateDCRCredentialsIfUnchanged(ctx, replacement, expected)
			require.NoError(t, err, "an expired-but-present row must be updatable")

			got, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)
			assert.Equal(t, *replacement, *got)
		})
	})
}

// TestRedisStorage_DCRCredentials_FirstClaimWins_Concurrent proves the
// create-if-absent race-safety property holds under genuine concurrency, not
// just the sequential shape of TestRedisStorage_DCRCredentials_FirstClaimWins:
// goroutines racing to claim the same, genuinely-absent key via the
// WATCH/MULTI transaction must produce exactly one winner, with every caller
// (including the losers) getting back that same winner's credentials.
func TestRedisStorage_DCRCredentials_FirstClaimWins_Concurrent(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		const goroutines = 8
		key := dcrFixtureKey()

		start := make(chan struct{})
		results := make([]*DCRCredentials, goroutines)
		errs := make([]error, goroutines)

		var wg sync.WaitGroup
		wg.Add(goroutines)
		for g := 0; g < goroutines; g++ {
			gid := g
			go func() {
				defer wg.Done()
				<-start
				results[gid], errs[gid] = s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
					Key:                   key,
					ClientID:              fmt.Sprintf("client-%d", gid),
					AuthorizationEndpoint: "https://idp.example.com/auth",
					TokenEndpoint:         "https://idp.example.com/token",
				})
			}()
		}
		close(start)

		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("timeout waiting for concurrent claim goroutines")
		}

		winner := ""
		for i, err := range errs {
			require.NoError(t, err)
			require.NotNil(t, results[i])
			if winner == "" {
				winner = results[i].ClientID
			}
			assert.Equal(t, winner, results[i].ClientID,
				"every caller must observe the same winner's credentials")
		}

		got, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, winner, got.ClientID, "the stored row must be the agreed-upon winner")
	})
}

// TestRedisStorage_DCRCredentials_ExpiredVsExpiredConverges pins the
// contention-avoidance guard in dcrClaimOrReturnWinner: when the existing row
// is expired AND the incoming credentials being claimed are ALSO already
// expired (the startup-reconciliation case where many replicas independently
// re-resolve a dead upstream registration), concurrent claimants must not
// churn the write and exhaust maxDCRClaimRetries. They should all converge on
// returning the stable, still-expired existing row without error.
func TestRedisStorage_DCRCredentials_ExpiredVsExpiredConverges(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
		const goroutines = 8
		key := dcrFixtureKey()
		past := time.Now().Add(-time.Hour).Truncate(time.Second)

		seeded, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "seed-client",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
			ClientSecretExpiresAt: past,
		})
		require.NoError(t, err)
		assert.Equal(t, "seed-client", seeded.ClientID)

		// Keep the seeded row PRESENT in Redis (see
		// TestRedisStorage_DCRCredentials_ExpiredWinnerIsClaimable for why
		// FastForward is the wrong tool here) while its ClientSecretExpiresAt
		// stays in the past.
		mr.SetTTL(redisDCRKey(s.keyPrefix, key), time.Hour)

		start := make(chan struct{})
		results := make([]*DCRCredentials, goroutines)
		errs := make([]error, goroutines)

		var wg sync.WaitGroup
		wg.Add(goroutines)
		for g := 0; g < goroutines; g++ {
			gid := g
			go func() {
				defer wg.Done()
				<-start
				results[gid], errs[gid] = s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
					Key:                   key,
					ClientID:              fmt.Sprintf("stale-client-%d", gid),
					AuthorizationEndpoint: "https://idp.example.com/auth",
					TokenEndpoint:         "https://idp.example.com/token",
					ClientSecretExpiresAt: past,
				})
			}()
		}
		close(start)

		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("timeout waiting for concurrent expired-vs-expired claim goroutines")
		}

		for i, err := range errs {
			require.NoError(t, err, "an expired-vs-expired claim must not exhaust maxDCRClaimRetries")
			require.NotNil(t, results[i])
			assert.Equal(t, "seed-client", results[i].ClientID,
				"every caller must converge on the stable existing row, not churn a write")
		}

		got, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, "seed-client", got.ClientID, "the stored row must be unchanged")
	})
}

func TestRedisStorage_DCRCredentials_NotFound(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		key  DCRKey
	}{
		{
			name: "populated key with no stored entry",
			key:  dcrFixtureKey(),
		},
		// Unpopulated keys cannot match any stored row (Store rejects them),
		// so a Get against one is a normal miss — not a separate error class.
		// This pins consistency with MemoryStorage.GetDCRCredentials.
		{
			name: "empty issuer",
			key:  DCRKey{Issuer: "", RedirectURI: "https://x/cb"},
		},
		{
			name: "empty redirect_uri",
			key:  DCRKey{Issuer: "https://idp.example.com", RedirectURI: ""},
		},
		{
			name: "empty scopes_hash",
			key:  DCRKey{Issuer: "https://idp.example.com", RedirectURI: "https://x/cb", ScopesHash: ""},
		},
		{
			name: "fully empty key",
			key:  DCRKey{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
				_, err := s.GetDCRCredentials(ctx, tc.key)
				requireRedisNotFoundError(t, err)
			})
		})
	}
}

func TestRedisStorage_DCRCredentials_DistinctKeysCoexist(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		mkKey := func(issuer, upstreamID, redirect string, scopes []string) DCRKey {
			return DCRKey{Issuer: issuer, UpstreamID: upstreamID, RedirectURI: redirect, ScopesHash: ScopesHash(scopes)}
		}
		mk := func(key DCRKey, clientID string) *DCRCredentials {
			return &DCRCredentials{
				Key:                   key,
				ClientID:              clientID,
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
			}
		}
		entries := []*DCRCredentials{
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

// TestRedisStorage_DCRCredentials_StoreInvalidInputRejected mirrors
// TestMemoryStorage_DCRCredentials_StoreInvalidInputRejected: every input
// rejected by validateDCRCredentialsForStore must produce
// fosite.ErrInvalidRequest and leave no row behind in Redis.
func TestRedisStorage_DCRCredentials_StoreInvalidInputRejected(t *testing.T) {
	t.Parallel()

	// validCreds returns a fully-populated DCRCredentials that subtests
	// mutate to isolate a single missing field. Keeping every other field
	// valid ensures the assertion proves which field was rejected.
	validCreds := func() *DCRCredentials {
		return &DCRCredentials{
			Key: DCRKey{
				Issuer:      "https://idp.example.com",
				UpstreamID:  "https://upstream.example.com",
				RedirectURI: "https://x/cb",
				ScopesHash:  ScopesHash([]string{"openid"}),
			},
			ClientID:              "abc",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		}
	}

	tests := []struct {
		name    string
		mutator func(*DCRCredentials) *DCRCredentials
	}{
		{
			name:    "nil creds",
			mutator: func(*DCRCredentials) *DCRCredentials { return nil },
		},
		{
			name: "empty issuer",
			mutator: func(c *DCRCredentials) *DCRCredentials {
				c.Key.Issuer = ""
				return c
			},
		},
		{
			name: "empty upstream_id",
			mutator: func(c *DCRCredentials) *DCRCredentials {
				c.Key.UpstreamID = ""
				return c
			},
		},
		{
			name: "empty redirect_uri",
			mutator: func(c *DCRCredentials) *DCRCredentials {
				c.Key.RedirectURI = ""
				return c
			},
		},
		{
			name: "empty scopes_hash",
			mutator: func(c *DCRCredentials) *DCRCredentials {
				c.Key.ScopesHash = ""
				return c
			},
		},
		{
			name: "empty client_id",
			mutator: func(c *DCRCredentials) *DCRCredentials {
				c.ClientID = ""
				return c
			},
		},
		{
			name: "empty authorization_endpoint",
			mutator: func(c *DCRCredentials) *DCRCredentials {
				c.AuthorizationEndpoint = ""
				return c
			},
		},
		{
			name: "empty token_endpoint",
			mutator: func(c *DCRCredentials) *DCRCredentials {
				c.TokenEndpoint = ""
				return c
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
				_, err := s.StoreDCRCredentialsIfAbsent(ctx, tc.mutator(validCreds()))
				assert.ErrorIs(t, err, fosite.ErrInvalidRequest)
				// Pin the fail-loud contract: a rejected Store must not leave
				// any row behind, even under a partially-populated key. This
				// mirrors MemoryStorage's `s.Stats().DCRCredentials == 0` guard
				// (see TestMemoryStorage_DCRCredentials_StoreInvalidInputRejected).
				assert.Empty(t, mr.Keys(), "rejected Store must not leave any DCR row behind")
			})
		})
	}
}

// TestRedisStorage_DCRCredentials_GetReturnsDefensiveCopy pins the
// defensive-copy contract: mutating a returned value must not be visible to
// subsequent reads. The Redis backend gets this for free from JSON
// deserialisation, but the test pins the contract so a future change (e.g.
// caching) cannot silently break it.
func TestRedisStorage_DCRCredentials_GetReturnsDefensiveCopy(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		key := dcrFixtureKey()
		_, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "orig",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		})
		require.NoError(t, err)

		got, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		got.ClientID = "mutated"

		refetched, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, "orig", refetched.ClientID)
	})
}

// TestRedisStorage_DCRCredentials_TTL pins the RFC 7591 §3.2.1
// client_secret_expires_at semantics:
//   - When ClientSecretExpiresAt is non-zero, the Redis row carries a TTL
//     so it evicts before the upstream rejects the secret.
//   - When ClientSecretExpiresAt is zero ("never"), the row is persistent
//     (Redis TTL of -1).
//   - When ClientSecretExpiresAt is in the past at write time, the row
//     is written with the bounded `pastExpiryDCRTTL` (1 second) so an
//     already-expired secret self-evicts almost immediately rather than
//     persisting forever (see StoreDCRCredentialsIfAbsent docstring).
func TestRedisStorage_DCRCredentials_TTL(t *testing.T) {
	t.Parallel()

	t.Run("non-zero expiry sets a TTL", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			key := dcrFixtureKey()
			expires := time.Now().Add(24 * time.Hour).Truncate(time.Second)
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
				Key:                   key,
				ClientID:              "client-with-expiry",
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
				ClientSecretExpiresAt: expires,
			})
			require.NoError(t, err)

			ttl := mr.TTL(redisDCRKey("test:auth:", key))
			assert.Greater(t, ttl, time.Duration(0), "TTL should be positive when ClientSecretExpiresAt is in the future")
			// Allow some slack for elapsed time between Set and TTL read.
			assert.LessOrEqual(t, ttl, 24*time.Hour)
		})
	})

	t.Run("zero expiry means no TTL", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			key := dcrFixtureKey()
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
				Key:                   key,
				ClientID:              "client-no-expiry",
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
				// ClientSecretExpiresAt deliberately zero.
			})
			require.NoError(t, err)

			// miniredis returns 0 (not -1) for "no TTL"; the integration test
			// asserts the real Redis -1 behaviour separately.
			assert.Equal(t, time.Duration(0), mr.TTL(redisDCRKey("test:auth:", key)),
				"row should be persistent when ClientSecretExpiresAt is zero")
		})
	})

	t.Run("past expiry uses bounded TTL", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			key := dcrFixtureKey()
			past := time.Now().Add(-time.Hour).Truncate(time.Second)
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
				Key:                   key,
				ClientID:              "client-past-expiry",
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
				ClientSecretExpiresAt: past,
			})
			require.NoError(t, err)

			// Pin the bounded-TTL contract for past-expiry writes:
			// the row exists immediately after the write (so a resolver that
			// re-reads can observe the expiry timestamp and re-register), the
			// stored ClientSecretExpiresAt round-trips, and the TTL is exactly
			// pastExpiryDCRTTL — not 0 (which would persist forever) and not
			// the negative time.Until() value.
			got, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)
			assert.Equal(t, past.Unix(), got.ClientSecretExpiresAt.Unix())
			assert.Equal(t, pastExpiryDCRTTL, mr.TTL(redisDCRKey("test:auth:", key)),
				"past-expiry write must use the bounded pastExpiryDCRTTL, not TTL=0")
		})
	})
}

// TestRedisStorage_DCRCredentials_ConcurrentAccess pins race-freedom of
// concurrent Put/Get under -race. Mirrors the Memory baseline by exercising
// both an overlapping keyspace (every goroutine hammers the same key, so
// reads can observe any goroutine's last write) and a disjoint keyspace
// (per-goroutine key, so each goroutine's Get must always hit). With go
// test -race this catches a future change that drops the lock or returns
// an internal pointer instead of a defensive copy.
//
// Errors from spawned goroutines are reported via an atomic counter checked
// from the test goroutine after wg.Wait() — calling require.NoError /
// FailNow from a goroutine other than the one running the test function
// is undefined behaviour per the testing.T docs.
func TestRedisStorage_DCRCredentials_ConcurrentAccess(t *testing.T) {
	t.Parallel()

	t.Run("overlapping_key", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			runDCRConcurrentAccess(ctx, t, s, dcrConcurrentOverlappingKey, 10*time.Second)
		})
	})

	t.Run("disjoint_keys", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
			runDCRConcurrentAccess(ctx, t, s, dcrConcurrentDisjointKeys, 10*time.Second)
		})
	})
}

// dcrConcurrentMode selects the keyspace strategy used by
// runDCRConcurrentAccess. Two strategies — overlapping (every goroutine
// writes/reads the same key) and disjoint (each goroutine has its own key) —
// mirror the Memory baseline rationale at
// TestMemoryStorage_DCRCredentials_ConcurrentAccess.
type dcrConcurrentMode int

const (
	dcrConcurrentOverlappingKey dcrConcurrentMode = iota
	dcrConcurrentDisjointKeys
)

// runDCRConcurrentAccess fans out goroutines doing alternating
// StoreDCRCredentialsIfAbsent / GetDCRCredentials and asserts no Store errored and,
// when the keyspace is disjoint, that every Get hit. Shared between the
// unit-test (miniredis) and integration-test (real Redis) suites — the
// integration suite passes a longer deadline.
func runDCRConcurrentAccess(
	ctx context.Context,
	t *testing.T,
	s *RedisStorage,
	mode dcrConcurrentMode,
	deadline time.Duration,
) {
	t.Helper()

	const (
		goroutines = 8
		iterations = 16
	)

	keyFor := func(gid, _ int) DCRKey {
		switch mode {
		case dcrConcurrentOverlappingKey:
			return dcrFixtureKey()
		case dcrConcurrentDisjointKeys:
			return DCRKey{
				Issuer:      fmt.Sprintf("https://idp-%d.example.com", gid),
				UpstreamID:  "https://upstream.example.com",
				RedirectURI: "https://x/cb",
				ScopesHash:  ScopesHash([]string{"openid"}),
			}
		}
		t.Fatalf("unknown dcrConcurrentMode %d", mode)
		return DCRKey{}
	}

	mkCreds := func(key DCRKey, gid, i int) *DCRCredentials {
		return &DCRCredentials{
			Key:                   key,
			ClientID:              fmt.Sprintf("client-%d-%d", gid, i),
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		}
	}

	var (
		storeErrCount int32
		getErrCount   int32
	)
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		gid := g
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				key := keyFor(gid, i)
				if _, err := s.StoreDCRCredentialsIfAbsent(ctx, mkCreds(key, gid, i)); err != nil {
					atomic.AddInt32(&storeErrCount, 1)
					continue
				}
				if _, err := s.GetDCRCredentials(ctx, key); err != nil {
					// In the disjoint keyspace, every goroutine just wrote its own
					// key; a miss is a real error. In the overlapping keyspace,
					// every write after the first is a no-op under first-claim-wins
					// semantics (StoreDCRCredentialsIfAbsent), so a miss there could
					// only mean the key evicted via a TTL — none of these credentials
					// use one — so a miss there is also an error to track.
					atomic.AddInt32(&getErrCount, 1)
				}
			}
		}()
	}

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(deadline):
		t.Fatal("timeout waiting for concurrent DCR access goroutines")
	}

	assert.Zero(t, atomic.LoadInt32(&storeErrCount), "no concurrent Store should have errored")
	assert.Zero(t, atomic.LoadInt32(&getErrCount), "no concurrent Get should have errored")
}

// captureWarnLogs swaps in a buffered slog handler at warn level for the
// duration of the test and returns the captured output. Process-global, not
// safe for t.Parallel().
func captureWarnLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	handler := slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})
	orig := slog.Default()
	slog.SetDefault(slog.New(handler))
	t.Cleanup(func() { slog.SetDefault(orig) })
	return &buf
}

// assertForeignDropWarn checks that the warn log emitted for a filtered
// CROSSSLOT-defending op names the operation, the dropped member, and the
// expected key prefix.
func assertForeignDropWarn(t *testing.T, out, operation, member, prefix string) {
	t.Helper()
	assert.Contains(t, out, "dropping foreign index member to prevent CROSSSLOT",
		"expected warn log emitted by %s; got: %s", operation, out)
	assert.Contains(t, out, member, "warn log should name the dropped member")
	assert.Contains(t, out, operation, "warn log should name the operation")
	assert.Contains(t, out, strings.TrimSuffix(prefix, ":"),
		"warn log should reference the expected prefix")
}

// TestForeignMembersFilteredFromIndexOps verifies that the three multi-key
// SMEMBERS-fed operations (GetAllUpstreamTokens, DeleteUpstreamTokens,
// GetLatestUpstreamTokensForUser) drop foreign members before MGet/Del so a
// stray un-prefixed entry in an index set cannot escalate into a CROSSSLOT
// failure on Redis Cluster, and emit a warn log naming the dropped member.
//
// This test uses slog.SetDefault (process-global) and therefore does not run
// in parallel.
func TestForeignMembersFilteredFromIndexOps(t *testing.T) { //nolint:paralleltest // captures slog default
	storage, mr := newTestRedisStorage(t)
	t.Cleanup(func() {
		_ = storage.Close()
		mr.Close()
	})
	ctx := context.Background()

	tokens := &UpstreamTokens{
		ProviderID:   "github",
		AccessToken:  "real-access",
		RefreshToken: "real-refresh",
		UserID:       "user-A",
		ExpiresAt:    time.Now().Add(time.Hour),
	}
	require.NoError(t, storage.StoreUpstreamTokens(ctx, "session-X", "github", tokens))

	sessionIdxKey := redisSetKey(storage.keyPrefix, KeyTypeUpstreamIdx, "session-X")
	userIdxKey := redisSetKey(storage.keyPrefix, KeyTypeUserUpstream, "user-A")
	const foreignMember = "other-tenant:auth:{ns:other}:upstream:s:p"
	mr.SAdd(sessionIdxKey, foreignMember)
	mr.SAdd(userIdxKey, foreignMember)

	t.Run("GetAllUpstreamTokens", func(t *testing.T) {
		buf := captureWarnLogs(t)
		got, err := storage.GetAllUpstreamTokens(ctx, "session-X")
		require.NoError(t, err)
		require.Len(t, got, 1)
		require.Contains(t, got, "github")
		assert.Equal(t, "real-access", got["github"].AccessToken)
		assertForeignDropWarn(t, buf.String(), "GetAllUpstreamTokens", foreignMember, storage.keyPrefix)
	})

	t.Run("GetLatestUpstreamTokensForUser", func(t *testing.T) {
		buf := captureWarnLogs(t)
		got, err := storage.GetLatestUpstreamTokensForUser(ctx, "user-A", "github")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, "real-refresh", got.RefreshToken)
		assertForeignDropWarn(t, buf.String(), "GetLatestUpstreamTokensForUser", foreignMember, storage.keyPrefix)
	})

	// DeleteUpstreamTokens runs last because it removes the index set.
	t.Run("DeleteUpstreamTokens", func(t *testing.T) {
		buf := captureWarnLogs(t)
		require.NoError(t, storage.DeleteUpstreamTokens(ctx, "session-X"))
		assertForeignDropWarn(t, buf.String(), "DeleteUpstreamTokens", foreignMember, storage.keyPrefix)
	})
}

func TestFilterIndexMembersByPrefix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		prefix      string
		members     []string
		wantKept    []string
		wantDropped []string
	}{
		{
			name:        "all members share prefix",
			prefix:      "thv:auth:{ns:name}:",
			members:     []string{"thv:auth:{ns:name}:upstream:s1:p1", "thv:auth:{ns:name}:upstream:s1:p2"},
			wantKept:    []string{"thv:auth:{ns:name}:upstream:s1:p1", "thv:auth:{ns:name}:upstream:s1:p2"},
			wantDropped: nil,
		},
		{
			name:        "stray un-prefixed member is dropped",
			prefix:      "thv:auth:{ns:name}:",
			members:     []string{"thv:auth:{ns:name}:upstream:s1:p1", "legacy-key", "thv:auth:{ns:name}:upstream:s1:p2"},
			wantKept:    []string{"thv:auth:{ns:name}:upstream:s1:p1", "thv:auth:{ns:name}:upstream:s1:p2"},
			wantDropped: []string{"legacy-key"},
		},
		{
			name:        "different-tenant member is dropped",
			prefix:      "thv:auth:{ns-a:srv}:",
			members:     []string{"thv:auth:{ns-a:srv}:upstream:s1:p1", "thv:auth:{ns-b:srv}:upstream:s1:p1"},
			wantKept:    []string{"thv:auth:{ns-a:srv}:upstream:s1:p1"},
			wantDropped: []string{"thv:auth:{ns-b:srv}:upstream:s1:p1"},
		},
		{
			name:        "empty input",
			prefix:      "thv:auth:{ns:name}:",
			members:     nil,
			wantKept:    nil,
			wantDropped: nil,
		},
		{
			name:        "all members dropped",
			prefix:      "thv:auth:{ns:name}:",
			members:     []string{"foo", "bar"},
			wantKept:    nil,
			wantDropped: []string{"foo", "bar"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			kept, dropped := filterIndexMembersByPrefix(tc.prefix, tc.members)
			assert.Equal(t, tc.wantKept, kept, "kept slice mismatch")
			assert.Equal(t, tc.wantDropped, dropped, "dropped slice mismatch")
		})
	}
}

// afterFirstGetHook runs a competing write straight after the first GET of
// key, while ReconcileConfiguredClient's WATCH is open, so the transaction's
// EXEC aborts and the method has to retry.
type afterFirstGetHook struct {
	mr     *miniredis.Miniredis
	key    string
	value  []byte
	fired  atomic.Bool
	setErr atomic.Value
}

func (*afterFirstGetHook) DialHook(next redis.DialHook) redis.DialHook { return next }

func (h *afterFirstGetHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		err := next(ctx, cmd)
		if args := cmd.Args(); cmd.Name() == "get" && len(args) > 1 && args[1] == h.key &&
			h.fired.CompareAndSwap(false, true) {
			if setErr := h.mr.Set(h.key, string(h.value)); setErr != nil {
				h.setErr.Store(setErr)
			}
		}
		return err
	}
}

func (*afterFirstGetHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func (h *afterFirstGetHook) requireFired(t *testing.T) {
	t.Helper()
	require.True(t, h.fired.Load(), "the competing write must have run during the WATCH")
	require.Nil(t, h.setErr.Load())
}

func marshalStoredClient(t *testing.T, c fosite.Client) []byte {
	t.Helper()
	data, err := json.Marshal(buildStoredClient(c))
	require.NoError(t, err)
	return data
}

func TestRedisStorage_ReconcileConfiguredClient_RedisSpecific(t *testing.T) {
	t.Parallel()

	id := reconcileTestClientID
	audience := []string{"https://mcp.example"}
	key := func(s *RedisStorage) string { return redisKey(s.keyPrefix, KeyTypeClient, id) }
	legacyRow := func(t *testing.T, public bool) string {
		t.Helper()
		row := map[string]any{
			"id": id, "grant_types": []string{oauthproto.GrantTypeTokenExchange},
			"scopes": []string{"a"}, "audience": audience, "public": public,
		}
		data, err := json.Marshal(row)
		require.NoError(t, err)
		return string(data)
	}

	t.Run("replace clears the TTL and removes the ID from the DCR cap index", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, s.ReconcileConfiguredClient(ctx, testDelegateClient(t, id, "s", []string{"a"}, audience)))
			mr.SetTTL(key(s), time.Hour)
			_, err := mr.ZAdd(s.dcrClientIndexKey(), 1, id)
			require.NoError(t, err)

			require.NoError(t, s.ReconcileConfiguredClient(ctx, testDelegateClient(t, id, "s", []string{"a", "b"}, audience)))

			assert.Equal(t, time.Duration(0), mr.TTL(key(s)))
			members, err := mr.ZMembers(s.dcrClientIndexKey())
			if err != nil {
				assert.ErrorIs(t, err, miniredis.ErrKeyNotFound)
			}
			assert.NotContains(t, members, id)
		})
	})

	t.Run("legacy delegate row without reserved or identity keys is replaced", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, mr.Set(key(s), legacyRow(t, false)))

			require.NoError(t, s.ReconcileConfiguredClient(ctx, testDelegateClient(t, id, "s", []string{"a", "b"}, audience)))

			got, err := s.GetClient(ctx, id)
			require.NoError(t, err)
			assert.ElementsMatch(t, []string{"a", "b"}, []string(got.GetScopes()))
		})
	})

	t.Run("legacy public row with a TTL and no DCR marker is refused as DCR-issued", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, mr.Set(key(s), legacyRow(t, true)))
			mr.SetTTL(key(s), time.Hour)

			err := s.ReconcileConfiguredClient(ctx, testDelegateClient(t, id, "s", []string{"a"}, audience))

			require.ErrorIs(t, err, ErrAlreadyExists)
			assert.Contains(t, err.Error(), "DCR-issued")
		})
	})

	t.Run("placeholder with an empty identity persists Reserved and is refused against a delegate", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, s.ReconcileConfiguredClient(ctx, testPlaceholder(t, id, "", []string{"a"}, nil)))

			raw, err := mr.Get(key(s))
			require.NoError(t, err)
			var persisted storedClient
			require.NoError(t, json.Unmarshal([]byte(raw), &persisted))
			assert.True(t, persisted.Reserved)
			assert.Empty(t, persisted.IdentityFingerprint)

			err = s.ReconcileConfiguredClient(ctx, testDelegateClient(t, id, "s", []string{"a"}, audience))
			require.ErrorIs(t, err, ErrAlreadyExists)
			assert.Contains(t, err.Error(), "stored row is a SPIFFE-reserved placeholder")
		})
	})

	t.Run("WATCH abort on the replace path is retried and re-evaluates the kind", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, s.ReconcileConfiguredClient(ctx, testDelegateClient(t, id, "s", []string{"a"}, audience)))
			hook := &afterFirstGetHook{mr: mr, key: key(s), value: marshalStoredClient(t, testPlaceholder(t, id, "id-a", []string{"a"}, nil))}
			s.client.AddHook(hook)

			err := s.ReconcileConfiguredClient(ctx, testDelegateClient(t, id, "s", []string{"a", "b"}, audience))

			hook.requireFired(t)
			require.ErrorIs(t, err, ErrAlreadyExists)
			assert.Contains(t, err.Error(), "stored row is a SPIFFE-reserved placeholder")
			got, getErr := s.GetClient(ctx, id)
			require.NoError(t, getErr)
			assert.True(t, isReservedPlaceholder(got), "the competing placeholder must survive")
		})
	})
}

// TestRedisStorage_ReconcileConfiguredClient_WarnsOnceAcrossWatchRetry does
// not run in parallel: it swaps the global slog default.
func TestRedisStorage_ReconcileConfiguredClient_WarnsOnceAcrossWatchRetry(t *testing.T) {
	id := reconcileTestClientID
	audience := []string{"https://mcp.example"}
	s, mr := newTestRedisStorage(t)
	t.Cleanup(func() { _ = s.Close() })

	require.NoError(t, s.ReconcileConfiguredClient(t.Context(), testDelegateClient(t, id, "s", []string{"a"}, audience)))
	hook := &afterFirstGetHook{
		mr: mr, key: redisKey(s.keyPrefix, KeyTypeClient, id),
		value: marshalStoredClient(t, testDelegateClient(t, id, "s", []string{"a", "c"}, audience)),
	}
	s.client.AddHook(hook)
	logs := captureSlog(t)

	require.NoError(t, s.ReconcileConfiguredClient(t.Context(), testDelegateClient(t, id, "s", []string{"a", "b"}, audience)))

	hook.requireFired(t)
	warns := logs.warnsFor(id)
	require.Len(t, warns, 1, "the aborted first attempt must not log")
	assert.Equal(t, []string{"a", "c"}, warns[0]["old_scopes"], "the WARN reports the row the winning attempt replaced")
	assert.Equal(t, []string{"a", "b"}, warns[0]["new_scopes"])
}

func TestRedisStorage_UserIdentityContract(t *testing.T) {
	t.Parallel()
	runUserIdentityStorageContract(t, func(t *testing.T) UserStorage {
		t.Helper()
		s, _ := newTestRedisStorage(t)
		t.Cleanup(func() { _ = s.Close() })
		return s
	})
}

func TestRedisStorage_CreateProviderIdentity_FailedUserSetWriteLeavesNoLink(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, mr := newTestRedisStorage(t)

	now := time.Now()
	require.NoError(t, s.CreateUser(ctx, &User{ID: "user-1", CreatedAt: now, UpdatedAt: now}))

	// A string at the user's provider-set key makes SADD fail with WRONGTYPE.
	require.NoError(t, mr.Set(redisSetKey(s.keyPrefix, KeyTypeUserProviders, "user-1"), "not-a-set"))

	err := s.CreateProviderIdentity(ctx, contractIdentity("user-1", "provider-a", "subject-1"))
	require.Error(t, err)

	_, err = s.GetProviderIdentity(ctx, "provider-a", "subject-1")
	assert.True(t, errors.Is(err, ErrNotFound), "got %v", err)

	// The identity can be linked once the set is healthy again.
	mr.Del(redisSetKey(s.keyPrefix, KeyTypeUserProviders, "user-1"))
	require.NoError(t, s.CreateProviderIdentity(ctx, contractIdentity("user-1", "provider-a", "subject-1")))
}

func TestRedisStorage_ProviderIdentity_LegacyJSONDecodesUnstamped(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, mr := newTestRedisStorage(t)

	// Old-format JSON without "issuer" or "subject_claim" members.
	raw := `{"user_id":"user-legacy","provider_id":"default","provider_subject":"sub-1","linked_at":1700000000,"last_used_at":1700000100}`
	key := redisProviderKey(s.keyPrefix, "default", "sub-1")
	require.NoError(t, mr.Set(key, raw))

	got, err := s.GetProviderIdentity(ctx, "default", "sub-1")
	require.NoError(t, err)
	assert.Equal(t, "user-legacy", got.UserID)
	assert.True(t, got.IsUnstamped())
	assert.Empty(t, got.Issuer)
	assert.Empty(t, got.SubjectClaim)
}

func TestRedisStorage_CompareAndSwapProviderIdentity_WrongTypeSetFailsBeforeAnyWrite(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, mr := newTestRedisStorage(t)

	now := time.Now()
	require.NoError(t, s.CreateUser(ctx, &User{ID: "user-old", CreatedAt: now, UpdatedAt: now}))
	require.NoError(t, s.CreateUser(ctx, &User{ID: "user-new", CreatedAt: now, UpdatedAt: now}))

	oldID := &ProviderIdentity{
		UserID: "user-old", ProviderID: "provider-a", ProviderSubject: "subject-1",
		Issuer: "https://old.example.com", SubjectClaim: "sub",
		LinkedAt: now, LastUsedAt: now,
	}
	require.NoError(t, s.CreateProviderIdentity(ctx, oldID))

	// Corrupt the new user's provider set with a non-set key so WRONGTYPE fires.
	require.NoError(t, mr.Set(redisSetKey(s.keyPrefix, KeyTypeUserProviders, "user-new"), "not-a-set"))

	newID := &ProviderIdentity{
		UserID: "user-new", ProviderID: "provider-a", ProviderSubject: "subject-1",
		Issuer: "https://new.example.com", SubjectClaim: "oid",
		LinkedAt: now, LastUsedAt: now,
	}
	err := s.CompareAndSwapProviderIdentity(ctx, oldID, newID)
	require.Error(t, err)

	// Existing row must remain intact, not deleted.
	got, err := s.GetProviderIdentity(ctx, "provider-a", "subject-1")
	require.NoError(t, err)
	assert.Equal(t, "user-old", got.UserID)
	assert.Equal(t, "https://old.example.com", got.Issuer)
	assert.Equal(t, "sub", got.SubjectClaim)
}

func TestRedisStorage_CompareAndSwapProviderIdentity_CorruptJSONFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, mr := newTestRedisStorage(t)

	now := time.Now()
	require.NoError(t, s.CreateUser(ctx, &User{ID: "user-new", CreatedAt: now, UpdatedAt: now}))
	key := redisProviderKey(s.keyPrefix, "provider-a", "subject-1")
	require.NoError(t, mr.Set(key, "{not-valid-json"))

	exp := &ProviderIdentity{UserID: "user-old", ProviderID: "provider-a", ProviderSubject: "subject-1"}
	rep := &ProviderIdentity{
		UserID: "user-new", ProviderID: "provider-a", ProviderSubject: "subject-1",
		Issuer: "https://new.example.com", SubjectClaim: "sub",
	}
	err := s.CompareAndSwapProviderIdentity(ctx, exp, rep)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrProviderIdentityChanged)
	assert.NotErrorIs(t, err, ErrNotFound)

	// Non-string issuer field must also fail closed as corrupt JSON, not coerce to "".
	require.NoError(t, mr.Set(key, `{"user_id":"user-old","provider_id":"provider-a","provider_subject":"subject-1","issuer":123}`))
	err = s.CompareAndSwapProviderIdentity(ctx, exp, rep)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrProviderIdentityChanged)
	assert.NotErrorIs(t, err, ErrNotFound)
}

func TestRedisStorage_StaleReverseIndexEntryDoesNotLeakOrDeleteNewOwner(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, mr := newTestRedisStorage(t)

	now := time.Now()
	require.NoError(t, s.CreateUser(ctx, &User{ID: "user-old", CreatedAt: now, UpdatedAt: now}))
	require.NoError(t, s.CreateUser(ctx, &User{ID: "user-new", CreatedAt: now, UpdatedAt: now}))
	require.NoError(t, s.CreateProviderIdentity(ctx, &ProviderIdentity{
		UserID: "user-new", ProviderID: "provider-a", ProviderSubject: "subject-1",
		Issuer: "https://new.example.com", SubjectClaim: "sub", LinkedAt: now, LastUsedAt: now,
	}))

	// Simulate a stale reverse-index entry left in user-old's set pointing at user-new's key.
	providerKey := redisProviderKey(s.keyPrefix, "provider-a", "subject-1")
	_, err := mr.SAdd(redisSetKey(s.keyPrefix, KeyTypeUserProviders, "user-old"), providerKey)
	require.NoError(t, err)

	// GetUserProviderIdentities(user-old) must skip the entry owned by user-new.
	oldLinks, err := s.GetUserProviderIdentities(ctx, "user-old")
	require.NoError(t, err)
	assert.Empty(t, oldLinks)

	// DeleteUser(user-old) must not delete user-new's live provider identity.
	require.NoError(t, s.DeleteUser(ctx, "user-old"))
	got, err := s.GetProviderIdentity(ctx, "provider-a", "subject-1")
	require.NoError(t, err)
	assert.Equal(t, "user-new", got.UserID)
}

func TestRedisStorage_CompareAndSwapProviderIdentity_MovesReverseIndexEntry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, mr := newTestRedisStorage(t)

	now := time.Now()
	require.NoError(t, s.CreateUser(ctx, &User{ID: "user-old", CreatedAt: now, UpdatedAt: now}))
	require.NoError(t, s.CreateUser(ctx, &User{ID: "user-new", CreatedAt: now, UpdatedAt: now}))
	oldID := &ProviderIdentity{
		UserID: "user-old", ProviderID: "provider-a", ProviderSubject: "subject-1",
		Issuer: "https://old.example.com", SubjectClaim: "sub", LinkedAt: now, LastUsedAt: now,
	}
	require.NoError(t, s.CreateProviderIdentity(ctx, oldID))
	newID := &ProviderIdentity{
		UserID: "user-new", ProviderID: "provider-a", ProviderSubject: "subject-1",
		Issuer: "https://new.example.com", SubjectClaim: "sub", LinkedAt: now, LastUsedAt: now,
	}
	require.NoError(t, s.CompareAndSwapProviderIdentity(ctx, oldID, newID))

	providerKey := redisProviderKey(s.keyPrefix, "provider-a", "subject-1")
	assert.False(t, setHas(mr, redisSetKey(s.keyPrefix, KeyTypeUserProviders, "user-old"), providerKey),
		"the replaced user's reverse index must no longer list the link")
	assert.True(t, setHas(mr, redisSetKey(s.keyPrefix, KeyTypeUserProviders, "user-new"), providerKey))
}

func TestRedisStorage_DeleteUser_DeletesUndecodableOwnRow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, mr := newTestRedisStorage(t)

	now := time.Now()
	require.NoError(t, s.CreateUser(ctx, &User{ID: "user-1", CreatedAt: now, UpdatedAt: now}))
	require.NoError(t, s.CreateProviderIdentity(ctx, &ProviderIdentity{
		UserID: "user-1", ProviderID: "provider-a", ProviderSubject: "subject-1", LinkedAt: now, LastUsedAt: now,
	}))
	key := redisProviderKey(s.keyPrefix, "provider-a", "subject-1")
	require.NoError(t, mr.Set(key, "{not-valid-json"))

	require.NoError(t, s.DeleteUser(ctx, "user-1"))

	assert.False(t, mr.Exists(key), "a row the deleting user's own index lists must not outlive it, even when corrupt")
}

func TestRedisStorage_MigrateLegacyUpstreamData_PreservesBindingFields(t *testing.T) {
	withRedisStorage(t, func(ctx context.Context, s *RedisStorage, _ *miniredis.Miniredis) {
		now := time.Now()
		require.NoError(t, s.CreateUser(ctx, &User{ID: "user-migrate-bound", CreatedAt: now, UpdatedAt: now}))

		legacyIdentity := &ProviderIdentity{
			UserID: "user-migrate-bound", ProviderID: "oidc", ProviderSubject: "sub-bound",
			Issuer: "https://idp.example.com", SubjectClaim: "oid",
			LinkedAt: now, LastUsedAt: now,
		}
		require.NoError(t, s.CreateProviderIdentity(ctx, legacyIdentity))

		require.NoError(t, s.MigrateLegacyUpstreamData(ctx, "my-upstream", "oidc"))

		migrated, err := s.GetProviderIdentity(ctx, "my-upstream", "sub-bound")
		require.NoError(t, err)
		assert.Equal(t, "https://idp.example.com", migrated.Issuer)
		assert.Equal(t, "oid", migrated.SubjectClaim)
	})
}

// setHas reports set membership, treating a missing set as empty.
func setHas(mr *miniredis.Miniredis, key, member string) bool {
	ok, err := mr.IsMember(key, member)
	return err == nil && ok
}

// upstreamRowInvariant reports whether the row exists, is in the session
// index and is in the user set; the three must always agree.
func upstreamRowInvariant(s *RedisStorage, mr *miniredis.Miniredis, userID string) (row, idx, user bool) {
	key := redisUpstreamKey(s.keyPrefix, "session-1", "provider-a")
	return mr.Exists(key),
		setHas(mr, redisSetKey(s.keyPrefix, KeyTypeUpstreamIdx, "session-1"), key),
		setHas(mr, redisSetKey(s.keyPrefix, KeyTypeUserUpstream, userID), key)
}

func TestRedisStorage_DeleteUpstreamTokensForProvider_Atomic(t *testing.T) {
	t.Parallel()

	userTokens := func(userID string) *UpstreamTokens {
		return &UpstreamTokens{
			ProviderID: "provider-a", AccessToken: "a", RefreshToken: "r",
			UserID: userID, ExpiresAt: time.Now().Add(time.Hour),
		}
	}

	t.Run("removes the member from both index sets", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-a", userTokens("user-1")))
			row, idx, user := upstreamRowInvariant(s, mr, "user-1")
			require.True(t, row && idx && user)

			require.NoError(t, s.DeleteUpstreamTokensForProvider(ctx, "session-1", "provider-a"))

			row, idx, user = upstreamRowInvariant(s, mr, "user-1")
			assert.False(t, row)
			assert.False(t, idx)
			assert.False(t, user)
		})
	})

	t.Run("delete then store keeps the invariant", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-a", userTokens("user-1")))
			require.NoError(t, s.DeleteUpstreamTokensForProvider(ctx, "session-1", "provider-a"))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-a", userTokens("user-1")))
			row, idx, user := upstreamRowInvariant(s, mr, "user-1")
			assert.True(t, row)
			assert.True(t, idx)
			assert.True(t, user)
		})
	})

	t.Run("rows without a usable user ID are removed without error", func(t *testing.T) {
		rows := map[string]string{
			"nullMarker placeholder": nullMarker,
			"empty user_id":          `{"provider_id":"provider-a","user_id":""}`,
			"null user_id":           `{"provider_id":"provider-a","user_id":null}`,
			"missing user_id":        `{"provider_id":"provider-a"}`,
			"not JSON":               `not-json{`,
			"JSON scalar":            `42`,
		}
		for name, raw := range rows {
			t.Run(name, func(t *testing.T) {
				withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
					key := redisUpstreamKey(s.keyPrefix, "session-1", "provider-a")
					idxKey := redisSetKey(s.keyPrefix, KeyTypeUpstreamIdx, "session-1")
					require.NoError(t, s.client.Set(ctx, key, raw, time.Hour).Err())
					require.NoError(t, s.client.SAdd(ctx, idxKey, key).Err())
					userSetKey := redisSetKey(s.keyPrefix, KeyTypeUserUpstream, "some-user")
					require.NoError(t, s.client.SAdd(ctx, userSetKey, key).Err())

					require.NoError(t, s.DeleteUpstreamTokensForProvider(ctx, "session-1", "provider-a"))

					assert.False(t, mr.Exists(key))
					assert.False(t, setHas(mr, idxKey, key))
					assert.True(t, setHas(mr, userSetKey, key), "user set removal must be skipped without a usable user_id")
				})
			})
		}
	})

	t.Run("wrong-type index key fails the call and changes nothing", func(t *testing.T) {
		cases := map[string]func(s *RedisStorage) string{
			"session index": func(s *RedisStorage) string { return redisSetKey(s.keyPrefix, KeyTypeUpstreamIdx, "session-1") },
			"user set":      func(s *RedisStorage) string { return redisSetKey(s.keyPrefix, KeyTypeUserUpstream, "user-1") },
		}
		for name, badKeyOf := range cases {
			t.Run(name, func(t *testing.T) {
				withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
					key := redisUpstreamKey(s.keyPrefix, "session-1", "provider-a")
					idxKey := redisSetKey(s.keyPrefix, KeyTypeUpstreamIdx, "session-1")
					userSetKey := redisSetKey(s.keyPrefix, KeyTypeUserUpstream, "user-1")
					badKey := badKeyOf(s)

					require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-a", userTokens("user-1")))
					require.NoError(t, s.client.Set(ctx, badKey, "not-a-set", 0).Err())

					err := s.DeleteUpstreamTokensForProvider(ctx, "session-1", "provider-a")
					require.Error(t, err)
					assert.Contains(t, err.Error(), "WRONGTYPE")

					assert.True(t, mr.Exists(key), "row must survive a failed delete")
					if badKey != idxKey {
						assert.True(t, setHas(mr, idxKey, key))
					}
					if badKey != userSetKey {
						assert.True(t, setHas(mr, userSetKey, key))
					}

					// Repair the index, then the retry removes everything.
					mr.Del(badKey)
					require.NoError(t, s.client.SAdd(ctx, badKey, key).Err())

					require.NoError(t, s.DeleteUpstreamTokensForProvider(ctx, "session-1", "provider-a"))
					row, idx, user := upstreamRowInvariant(s, mr, "user-1")
					assert.False(t, row)
					assert.False(t, idx)
					assert.False(t, user)
				})
			})
		}
	})

	// A non-atomic delete reads or removes the row with a standalone command,
	// leaving a window in which a concurrent store under a different owner
	// lands before the index cleanup. The hook stores the row as user-2 right
	// after any standalone command naming the row; with a single Lua script
	// the key only appears inside EVAL/EVALSHA, so the hook must never fire.
	// The fired count is the regression guard; the invariant checks only
	// confirm the final state is consistent.
	t.Run("delete sends no standalone command on the row", func(t *testing.T) {
		withRedisStorage(t, func(ctx context.Context, s *RedisStorage, mr *miniredis.Miniredis) {
			other := NewRedisStorageWithClient(redis.NewClient(&redis.Options{Addr: mr.Addr()}), "test:auth:")
			t.Cleanup(func() { _ = other.Close() })

			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-a", userTokens("user-1")))

			hook := &storeAfterRowCommandHook{
				key: redisUpstreamKey(s.keyPrefix, "session-1", "provider-a"),
				store: func() error {
					return other.StoreUpstreamTokens(context.Background(), "session-1", "provider-a", userTokens("user-2"))
				},
			}
			s.client.AddHook(hook)

			require.NoError(t, s.DeleteUpstreamTokensForProvider(ctx, "session-1", "provider-a"))

			row, idx, user2 := upstreamRowInvariant(s, mr, "user-2")
			_, _, user1 := upstreamRowInvariant(s, mr, "user-1")
			assert.Equal(t, row, idx, "row exists=%v but session index member=%v", row, idx)
			assert.Equal(t, row, user2, "row exists=%v but user-2 set member=%v", row, user2)
			assert.False(t, user1, "user-1 set must not reference the row")
			assert.Zero(t, hook.fired.Load(), "delete must be a single script, not a standalone command on the row")
		})
	})
}

// storeAfterRowCommandHook runs store once, right after any standalone
// command naming key completes. Script invocations are excluded: the key
// appears in their KEYS list but they are a single atomic step.
type storeAfterRowCommandHook struct {
	key   string
	store func() error
	fired atomic.Int32
}

func (*storeAfterRowCommandHook) DialHook(next redis.DialHook) redis.DialHook { return next }

func (h *storeAfterRowCommandHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		err := next(ctx, cmd)
		args := cmd.Args()
		if h.touchesRow(args) && h.fired.CompareAndSwap(0, 1) {
			if storeErr := h.store(); storeErr != nil {
				return storeErr
			}
		}
		return err
	}
}

func (*storeAfterRowCommandHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func (h *storeAfterRowCommandHook) touchesRow(args []any) bool {
	if len(args) < 2 {
		return false
	}
	switch strings.ToLower(fmt.Sprint(args[0])) {
	case "eval", "evalsha", "eval_ro", "evalsha_ro", "script":
		return false
	}
	for _, a := range args[1:] {
		if a == h.key {
			return true
		}
	}
	return false
}
