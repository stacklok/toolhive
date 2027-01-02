// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package redisstore

import (
	"bytes"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver/storage"
)

// TestConvertRedisRunConfig covers the conversion steps: nil
// guard and ACL credential resolution. Connection-mode topology validation is
// owned by the shared toolhive-core redis package and exercised in its tests.
func TestConvertRedisRunConfig(t *testing.T) {
	t.Parallel()

	t.Run("nil config returns error", func(t *testing.T) {
		t.Parallel()
		_, err := ConvertRedisRunConfig(nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "redis config is required")
	})

	t.Run("nil ACL user config resolves to no-auth", func(t *testing.T) {
		t.Parallel()
		cfg, err := ConvertRedisRunConfig(&storage.RedisRunConfig{
			Addr:      "redis.example.com:6379",
			KeyPrefix: "test:",
			// No ACLUserConfig: a no-auth connection to an unauthenticated Redis.
		})
		require.NoError(t, err)
		assert.Empty(t, cfg.Username)
		assert.Empty(t, cfg.Password)
	})

	t.Run("unset username env var returns error", func(t *testing.T) {
		t.Parallel()
		_, err := ConvertRedisRunConfig(&storage.RedisRunConfig{
			KeyPrefix: "test:",
			SentinelConfig: &storage.SentinelRunConfig{
				MasterName:    "mymaster",
				SentinelAddrs: []string{"localhost:26379"},
			},
			ACLUserConfig: &storage.ACLUserRunConfig{
				UsernameEnvVar: "NONEXISTENT_REDIS_USER_VAR_12345",
				PasswordEnvVar: "NONEXISTENT_REDIS_PASS_VAR_12345",
			},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to resolve Redis username")
	})

	t.Run("aclUser auth type with nil ACL config returns error", func(t *testing.T) {
		t.Parallel()
		// AuthType declares authenticated intent; a nil ACLUserConfig alongside
		// it is a misconfiguration, not a no-auth request, and must fail loudly
		// rather than silently downgrade to unauthenticated.
		_, err := ConvertRedisRunConfig(&storage.RedisRunConfig{
			Addr:      "redis.example.com:6379",
			KeyPrefix: "test:",
			AuthType:  storage.AuthTypeACLUser,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "requires acl_user_config")
	})

	t.Run("populated ACL config with unset password env var returns actionable error", func(t *testing.T) {
		t.Parallel()
		// A populated block with no password_env_var must return the same
		// actionable guidance as the empty-resolved-password case, not
		// resolveEnvVar's generic "environment variable name is empty".
		_, err := ConvertRedisRunConfig(&storage.RedisRunConfig{
			Addr:      "redis.example.com:6379",
			KeyPrefix: "test:",
			ACLUserConfig: &storage.ACLUserRunConfig{
				PasswordEnvVar: "", // populated block, but no password source
			},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no password_env_var")
		assert.Contains(t, err.Error(), "omit acl_user_config for a no-auth connection")
	})
}

// TestConvertRedisRunConfig_WithEnvVars tests ConvertRedisRunConfig with environment variables.
// These subtests use t.Setenv which is incompatible with t.Parallel.
func TestConvertRedisRunConfig_WithEnvVars(t *testing.T) {
	t.Run("valid config with env vars resolves correctly", func(t *testing.T) {
		t.Setenv("TEST_REDIS_USER_CONV", "myuser")
		t.Setenv("TEST_REDIS_PASS_CONV", "mypass")

		cfg, err := ConvertRedisRunConfig(&storage.RedisRunConfig{
			KeyPrefix: "thv:auth:ns:name:",
			SentinelConfig: &storage.SentinelRunConfig{
				MasterName:    "mymaster",
				SentinelAddrs: []string{"10.0.0.1:26379", "10.0.0.2:26379"},
				DB:            3,
			},
			ACLUserConfig: &storage.ACLUserRunConfig{
				UsernameEnvVar: "TEST_REDIS_USER_CONV",
				PasswordEnvVar: "TEST_REDIS_PASS_CONV",
			},
			DialTimeout:  "10s",
			ReadTimeout:  "5s",
			WriteTimeout: "3s",
		})
		require.NoError(t, err)

		require.NotNil(t, cfg.SentinelConfig)
		assert.Equal(t, "mymaster", cfg.SentinelConfig.MasterName)
		assert.Equal(t, []string{"10.0.0.1:26379", "10.0.0.2:26379"}, cfg.SentinelConfig.SentinelAddrs)
		assert.Equal(t, 3, cfg.DB)
		assert.Equal(t, "myuser", cfg.Username)
		assert.Equal(t, "mypass", cfg.Password)
		assert.Nil(t, cfg.DynamicAuth, "aclUser configs must not set dynamic auth")
		assert.Equal(t, 10*time.Second, cfg.DialTimeout)
		assert.Equal(t, 5*time.Second, cfg.ReadTimeout)
		assert.Equal(t, 3*time.Second, cfg.WriteTimeout)
	})

	t.Run("invalid timeout duration returns error", func(t *testing.T) {
		t.Setenv("TEST_REDIS_USER_TO", "myuser")
		t.Setenv("TEST_REDIS_PASS_TO", "mypass")

		_, err := ConvertRedisRunConfig(&storage.RedisRunConfig{
			KeyPrefix: "test:",
			SentinelConfig: &storage.SentinelRunConfig{
				MasterName:    "mymaster",
				SentinelAddrs: []string{"localhost:26379"},
			},
			ACLUserConfig: &storage.ACLUserRunConfig{
				UsernameEnvVar: "TEST_REDIS_USER_TO",
				PasswordEnvVar: "TEST_REDIS_PASS_TO",
			},
			DialTimeout: "not-a-duration",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid dial timeout")
	})

	t.Run("zero timeouts use defaults from RedisConfig", func(t *testing.T) {
		t.Setenv("TEST_REDIS_USER_ZT", "myuser")
		t.Setenv("TEST_REDIS_PASS_ZT", "mypass")

		cfg, err := ConvertRedisRunConfig(&storage.RedisRunConfig{
			KeyPrefix: "test:",
			SentinelConfig: &storage.SentinelRunConfig{
				MasterName:    "mymaster",
				SentinelAddrs: []string{"localhost:26379"},
			},
			ACLUserConfig: &storage.ACLUserRunConfig{
				UsernameEnvVar: "TEST_REDIS_USER_ZT",
				PasswordEnvVar: "TEST_REDIS_PASS_ZT",
			},
			// No timeouts set — should remain zero, defaults applied by NewRedisStorage
		})
		require.NoError(t, err)
		assert.Zero(t, cfg.DialTimeout)
		assert.Zero(t, cfg.ReadTimeout)
		assert.Zero(t, cfg.WriteTimeout)
	})

	t.Run("standalone addr, no sentinel config", func(t *testing.T) {
		t.Setenv("TOOLHIVE_AUTH_SERVER_REDIS_USERNAME", "user")
		t.Setenv("TOOLHIVE_AUTH_SERVER_REDIS_PASSWORD", "pass")
		cfg, err := ConvertRedisRunConfig(&storage.RedisRunConfig{
			Addr: "redis.example.com:6379",
			ACLUserConfig: &storage.ACLUserRunConfig{
				UsernameEnvVar: "TOOLHIVE_AUTH_SERVER_REDIS_USERNAME",
				PasswordEnvVar: "TOOLHIVE_AUTH_SERVER_REDIS_PASSWORD",
			},
			KeyPrefix: "thv:auth:ns:name:",
		})
		require.NoError(t, err)
		assert.Equal(t, "redis.example.com:6379", cfg.Addr)
		assert.Nil(t, cfg.SentinelConfig)
	})

	t.Run("empty UsernameEnvVar uses legacy password-only auth", func(t *testing.T) {
		t.Setenv("TEST_REDIS_PASS_LEGACY", "mypass")

		cfg, err := ConvertRedisRunConfig(&storage.RedisRunConfig{
			Addr:      "memorystore.example.com:6379",
			KeyPrefix: "thv:auth:ns:name:",
			ACLUserConfig: &storage.ACLUserRunConfig{
				UsernameEnvVar: "", // omitted: triggers legacy AUTH <password>
				PasswordEnvVar: "TEST_REDIS_PASS_LEGACY",
			},
		})
		require.NoError(t, err)
		assert.Empty(t, cfg.Username)
		assert.Equal(t, "mypass", cfg.Password)
	})

	t.Run("populated ACL config with empty-resolved password returns error", func(t *testing.T) {
		// Env var is set but empty: a populated ACL block that resolves to no
		// password is a misconfiguration (mis-keyed / unsynced secret), not a
		// request for no-auth, and must not silently downgrade to unauthenticated.
		t.Setenv("TEST_REDIS_PASS_EMPTY", "")

		_, err := ConvertRedisRunConfig(&storage.RedisRunConfig{
			Addr:      "redis.example.com:6379",
			KeyPrefix: "thv:auth:ns:name:",
			ACLUserConfig: &storage.ACLUserRunConfig{
				UsernameEnvVar: "", // no username; only the password path matters here
				PasswordEnvVar: "TEST_REDIS_PASS_EMPTY",
			},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "password is empty for a populated ACL user config")
	})

	t.Run("cluster mode resolves correctly", func(t *testing.T) {
		t.Setenv("TEST_REDIS_USER_CLUSTER", "clusteruser")
		t.Setenv("TEST_REDIS_PASS_CLUSTER", "clusterpass")

		cfg, err := ConvertRedisRunConfig(&storage.RedisRunConfig{
			Addr:        "discovery.example.com:6379",
			ClusterMode: true,
			ACLUserConfig: &storage.ACLUserRunConfig{
				UsernameEnvVar: "TEST_REDIS_USER_CLUSTER",
				PasswordEnvVar: "TEST_REDIS_PASS_CLUSTER",
			},
			KeyPrefix: "thv:auth:ns:name:",
		})
		require.NoError(t, err)
		assert.Equal(t, "discovery.example.com:6379", cfg.Addr)
		assert.True(t, cfg.ClusterMode)
		assert.Nil(t, cfg.SentinelConfig)
		assert.Equal(t, "clusteruser", cfg.Username)
		assert.Equal(t, "clusterpass", cfg.Password)
	})
	t.Run("Sentinel auth resolves separately from data-node credentials", func(t *testing.T) {
		t.Setenv("TEST_REDIS_PASS_DATA", "datapass")
		t.Setenv("TEST_REDIS_SENTINEL_USER", "sentineluser")
		t.Setenv("TEST_REDIS_SENTINEL_PASS", "sentinelpass")

		cfg, err := convertRedisRunConfig(&storage.RedisRunConfig{
			KeyPrefix: "thv:auth:ns:name:",
			SentinelConfig: &storage.SentinelRunConfig{
				MasterName:    "mymaster",
				SentinelAddrs: []string{"10.0.0.1:26379"},
				SentinelAuth: &storage.ACLUserRunConfig{
					UsernameEnvVar: "TEST_REDIS_SENTINEL_USER",
					PasswordEnvVar: "TEST_REDIS_SENTINEL_PASS",
				},
			},
			ACLUserConfig: &storage.ACLUserRunConfig{PasswordEnvVar: "TEST_REDIS_PASS_DATA"},
		})
		require.NoError(t, err)
		require.NotNil(t, cfg.SentinelConfig)
		assert.Equal(t, "sentineluser", cfg.SentinelConfig.Username)
		assert.Equal(t, "sentinelpass", cfg.SentinelConfig.Password)
		assert.Empty(t, cfg.Username)
		assert.Equal(t, "datapass", cfg.Password)
	})

	t.Run("populated Sentinel auth with empty-resolved password returns error", func(t *testing.T) {
		t.Setenv("TEST_REDIS_PASS_DATA_S", "datapass")
		t.Setenv("TEST_REDIS_SENTINEL_PASS_EMPTY", "")

		_, err := convertRedisRunConfig(&storage.RedisRunConfig{
			KeyPrefix: "thv:auth:ns:name:",
			SentinelConfig: &storage.SentinelRunConfig{
				MasterName:    "mymaster",
				SentinelAddrs: []string{"10.0.0.1:26379"},
				SentinelAuth:  &storage.ACLUserRunConfig{PasswordEnvVar: "TEST_REDIS_SENTINEL_PASS_EMPTY"},
			},
			ACLUserConfig: &storage.ACLUserRunConfig{PasswordEnvVar: "TEST_REDIS_PASS_DATA_S"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "password is empty for a populated Sentinel auth config")
		assert.Contains(t, err.Error(), "omit sentinel_config.sentinel_auth")
	})

	t.Run("populated Sentinel auth without password_env_var returns error", func(t *testing.T) {
		t.Setenv("TEST_REDIS_PASS_DATA_N", "datapass")

		_, err := convertRedisRunConfig(&storage.RedisRunConfig{
			KeyPrefix: "thv:auth:ns:name:",
			SentinelConfig: &storage.SentinelRunConfig{
				MasterName:    "mymaster",
				SentinelAddrs: []string{"10.0.0.1:26379"},
				SentinelAuth:  &storage.ACLUserRunConfig{},
			},
			ACLUserConfig: &storage.ACLUserRunConfig{PasswordEnvVar: "TEST_REDIS_PASS_DATA_N"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "populated Sentinel auth config has no password_env_var")
		assert.Contains(t, err.Error(), "omit sentinel_config.sentinel_auth")
	})

	t.Run("no Sentinel auth leaves Sentinel credentials empty", func(t *testing.T) {
		t.Setenv("TEST_REDIS_PASS_DATA_0", "datapass")

		cfg, err := convertRedisRunConfig(&storage.RedisRunConfig{
			KeyPrefix: "thv:auth:ns:name:",
			SentinelConfig: &storage.SentinelRunConfig{
				MasterName:    "mymaster",
				SentinelAddrs: []string{"10.0.0.1:26379"},
			},
			ACLUserConfig: &storage.ACLUserRunConfig{PasswordEnvVar: "TEST_REDIS_PASS_DATA_0"},
		})
		require.NoError(t, err)
		require.NotNil(t, cfg.SentinelConfig)
		assert.Empty(t, cfg.SentinelConfig.Username)
		assert.Empty(t, cfg.SentinelConfig.Password)
		assert.Equal(t, "datapass", cfg.Password)
	})
}

// TestConvertRedisRunConfig_NoAuthWarns asserts a no-auth resolution (nil
// ACLUserConfig) emits exactly one startup WARN naming the store, while an
// authenticated resolution emits none. It swaps the process-global slog default,
// so it is not parallel.
//
//nolint:paralleltest // mutates the package-global slog.Default()
func TestConvertRedisRunConfig_NoAuthWarns(t *testing.T) {
	t.Run("no-auth emits one WARN naming the store", func(t *testing.T) {
		var buf syncBuffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
		t.Cleanup(func() { slog.SetDefault(previous) })

		_, err := ConvertRedisRunConfig(&storage.RedisRunConfig{
			Addr:      "redis.example.com:6379",
			KeyPrefix: "thv:auth:ns:name:",
		})
		require.NoError(t, err)

		logged := buf.String()
		// Count the distinctive message rather than the generic level=WARN
		// token, so an unrelated WARN captured by the process-global default
		// cannot skew the assertion.
		assert.Equal(t, 1, strings.Count(logged, "without authentication"))
		assert.Contains(t, logged, "redis.example.com:6379")
	})

	t.Run("no-auth WARN names the Sentinel master in Sentinel mode", func(t *testing.T) {
		var buf syncBuffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
		t.Cleanup(func() { slog.SetDefault(previous) })

		// Sentinel mode leaves Addr empty, so redisStoreName must fall back to
		// the master name for the store identifier in the WARN.
		_, err := ConvertRedisRunConfig(&storage.RedisRunConfig{
			KeyPrefix: "thv:auth:ns:name:",
			SentinelConfig: &storage.SentinelRunConfig{
				MasterName:    "mymaster",
				SentinelAddrs: []string{"localhost:26379"},
			},
		})
		require.NoError(t, err)

		logged := buf.String()
		assert.Equal(t, 1, strings.Count(logged, "without authentication"))
		assert.Contains(t, logged, "sentinel:mymaster")
	})

	t.Run("authenticated resolution emits no WARN", func(t *testing.T) {
		t.Setenv("TEST_REDIS_PASS_WARN", "mypass")

		var buf syncBuffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
		t.Cleanup(func() { slog.SetDefault(previous) })

		_, err := ConvertRedisRunConfig(&storage.RedisRunConfig{
			Addr:      "redis.example.com:6379",
			KeyPrefix: "thv:auth:ns:name:",
			ACLUserConfig: &storage.ACLUserRunConfig{
				PasswordEnvVar: "TEST_REDIS_PASS_WARN",
			},
		})
		require.NoError(t, err)
		assert.Equal(t, 0, strings.Count(buf.String(), "without authentication"))
	})
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestConvertRedisRunConfig_AzureEntra covers the azureEntra auth type. Azure
// Managed Redis cannot run in CI, so conversion and validation are what is
// verified; the credential provider itself is tested in toolhive-core.
func TestConvertRedisRunConfig_AzureEntra(t *testing.T) {
	t.Parallel()

	base := func() *storage.RedisRunConfig {
		return &storage.RedisRunConfig{
			Addr:      "example.redis.azure.net:10000",
			KeyPrefix: "test:",
			AuthType:  storage.AuthTypeAzureEntra,
			TLS:       &storage.RedisTLSRunConfig{},
		}
	}

	t.Run("sets dynamic auth and no static password", func(t *testing.T) {
		t.Parallel()
		cfg, err := ConvertRedisRunConfig(base())
		require.NoError(t, err)
		require.NotNil(t, cfg.DynamicAuth)
		assert.NotNil(t, cfg.DynamicAuth.CredentialsProviderContext)
		assert.Empty(t, cfg.Password)
		assert.Empty(t, cfg.Username)
		assert.NotNil(t, cfg.TLS)
	})

	t.Run("accepts a username override", func(t *testing.T) {
		t.Parallel()
		rc := base()
		rc.AzureEntraConfig = &storage.AzureEntraRunConfig{Username: "my-oid"}
		cfg, err := ConvertRedisRunConfig(rc)
		require.NoError(t, err)
		assert.NotNil(t, cfg.DynamicAuth)
	})

	t.Run("rejects acl_user_config", func(t *testing.T) {
		t.Parallel()
		rc := base()
		rc.ACLUserConfig = &storage.ACLUserRunConfig{PasswordEnvVar: "X"}
		_, err := ConvertRedisRunConfig(rc)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "acl_user_config")
	})

	t.Run("rejects missing tls", func(t *testing.T) {
		t.Parallel()
		rc := base()
		rc.TLS = nil
		_, err := ConvertRedisRunConfig(rc)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "tls")
	})

	t.Run("rejects azure_entra_config without the auth type", func(t *testing.T) {
		t.Parallel()
		rc := base()
		rc.AuthType = ""
		rc.AzureEntraConfig = &storage.AzureEntraRunConfig{}
		_, err := ConvertRedisRunConfig(rc)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "azure_entra_config")
	})

	t.Run("rejects an unknown auth_type instead of connecting without auth", func(t *testing.T) {
		t.Parallel()
		for _, authType := range []string{"azureentra", "AzureEntra", "bogus"} {
			rc := base()
			rc.AuthType = authType
			_, err := ConvertRedisRunConfig(rc)
			require.Error(t, err, authType)
			assert.Contains(t, err.Error(), "auth_type")
		}
	})

	t.Run("no-auth config carries no dynamic auth", func(t *testing.T) {
		t.Parallel()
		cfg, err := ConvertRedisRunConfig(&storage.RedisRunConfig{Addr: "r:6379", KeyPrefix: "t:"})
		require.NoError(t, err)
		assert.Nil(t, cfg.DynamicAuth)
	})
}
