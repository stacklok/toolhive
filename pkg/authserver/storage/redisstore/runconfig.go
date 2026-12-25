// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package redisstore

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/stacklok/toolhive-core/redisconn"
	"github.com/stacklok/toolhive-core/redisconn/azure"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/redisconfig"
	"github.com/stacklok/toolhive/pkg/redisconfig/tlsload"
)

func init() {
	storage.RegisterRedisStorageFactory(newFromRunConfig)
}

func newFromRunConfig(ctx context.Context, rc *storage.RedisRunConfig, maxDCRClients int) (storage.Storage, error) {
	redisCfg, err := ConvertRedisRunConfig(rc)
	if err != nil {
		return nil, fmt.Errorf("invalid Redis config: %w", err)
	}
	return NewRedisStorage(ctx, redisCfg, rc.KeyPrefix, WithRedisMaxDCRClients(maxDCRClients))
}

// ConvertRedisRunConfig converts a serializable RedisRunConfig to a runtime
// redisconn.Config. It is exported so embedders that build their own client
// pick up every supported auth type without copying the conversion. It
// resolves ACL credentials from environment variables and
// parses duration strings. Connection-mode topology and defaulting are handled
// by the shared toolhive-core redisconn package when the client is constructed.
//
// An ACL config is not required: a nil rc.ACLUserConfig produces a no-auth
// connection (for a Redis/Valkey instance running without authentication) and
// emits one startup WARN naming the store, unless auth_type is azureEntra, which
// authenticates with an Entra token instead of ACL credentials. A populated ACL config whose
// password resolves to empty is still rejected — see convertRedisACLConfig.
func ConvertRedisRunConfig(rc *storage.RedisRunConfig) (redisconn.Config, error) {
	if rc == nil {
		return redisconn.Config{}, fmt.Errorf("redis config is required when storage type is redis")
	}

	if err := validateRedisAuthType(rc); err != nil {
		return redisconn.Config{}, err
	}

	cfg := redisconn.Config{
		Addr:        rc.Addr,
		ClusterMode: rc.ClusterMode,
	}

	if rc.SentinelConfig != nil {
		sentinelAuth, err := convertRedisACLConfig(
			rc.SentinelConfig.SentinelAuth, "Sentinel auth config", "sentinel_config.sentinel_auth")
		if err != nil {
			return redisconn.Config{}, fmt.Errorf("failed to resolve Sentinel credentials: %w", err)
		}
		cfg.SentinelConfig = &redisconn.SentinelConfig{
			MasterName:    rc.SentinelConfig.MasterName,
			SentinelAddrs: rc.SentinelConfig.SentinelAddrs,
			Username:      sentinelAuth.username,
			Password:      sentinelAuth.password,
		}
		cfg.DB = rc.SentinelConfig.DB
	}

	acl, err := convertRedisACLConfig(rc.ACLUserConfig, "ACL user config", "acl_user_config")
	if err != nil {
		return redisconn.Config{}, fmt.Errorf("failed to convert ACL config: %w", err)
	}
	cfg.Username = acl.username
	cfg.Password = acl.password

	if err := applyRedisTimeouts(rc, &cfg); err != nil {
		return redisconn.Config{}, fmt.Errorf("failed to apply redis timeouts: %w", err)
	}

	tlsCfg, err := convertRedisTLSRunConfig(rc.TLS)
	if err != nil {
		return redisconn.Config{}, fmt.Errorf("master TLS config: %w", err)
	}
	cfg.TLS = tlsCfg

	if rc.AuthType == storage.AuthTypeAzureEntra {
		cfg.DynamicAuth, err = convertAzureEntraConfig(rc.AzureEntraConfig)
		if err != nil {
			return redisconn.Config{}, err
		}
	}

	// SentinelTLS only applies in Sentinel mode
	if rc.SentinelConfig != nil {
		sentinelTLSCfg, err := convertRedisTLSRunConfig(rc.SentinelTLS)
		if err != nil {
			return redisconn.Config{}, fmt.Errorf("sentinel TLS config: %w", err)
		}
		cfg.SentinelTLS = sentinelTLSCfg
	}

	// A nil ACL config with no azureEntra auth type resolves to a no-auth
	// connection (azureEntra authenticates through cfg.DynamicAuth). Emit exactly one
	// startup WARN naming the store so an unintended downgrade (e.g. a caller
	// that constructed a RedisRunConfig without an ACL config) is visible in
	// logs rather than silent. Logged only after the fallible timeout/TLS steps
	// succeed, so the message describes a config that will actually be used to
	// connect. A populated-but-empty config already returned an error in
	// convertRedisACLConfig, so reaching here without credentials means no
	// credential was intended.
	if rc.ACLUserConfig == nil && rc.AuthType != storage.AuthTypeAzureEntra {
		slog.Warn("Redis storage connecting without authentication (no acl_user_config configured)",
			"store", redisStoreName(rc), "key_prefix", rc.KeyPrefix)
	}

	return cfg, nil
}

// validateRedisAuthType rejects unknown auth types and combinations that
// conflict with the selected one. Each error names the offending field.
//
// AuthType declares authenticated intent. If it selects ACL-user auth, a nil
// ACLUserConfig is a misconfiguration, not a no-auth request: fail loudly
// rather than silently downgrading to an unauthenticated connection. An empty
// AuthType with a nil ACLUserConfig remains a valid no-auth config.
func validateRedisAuthType(rc *storage.RedisRunConfig) error {
	switch rc.AuthType {
	case "", storage.AuthTypeACLUser, storage.AuthTypeAzureEntra:
	default:
		return fmt.Errorf("unsupported auth_type %q: must be empty, %q or %q",
			rc.AuthType, storage.AuthTypeACLUser, storage.AuthTypeAzureEntra)
	}
	if rc.AuthType == storage.AuthTypeACLUser && rc.ACLUserConfig == nil {
		return fmt.Errorf("auth_type %q requires acl_user_config; omit auth_type for a no-auth connection", rc.AuthType)
	}
	if rc.AuthType != storage.AuthTypeAzureEntra {
		if rc.AzureEntraConfig != nil {
			return fmt.Errorf("azure_entra_config requires auth_type %q", storage.AuthTypeAzureEntra)
		}
		return nil
	}
	if rc.ACLUserConfig != nil {
		return fmt.Errorf("auth_type %q cannot be combined with acl_user_config", rc.AuthType)
	}
	if rc.TLS == nil {
		return fmt.Errorf("auth_type %q requires tls to be configured: Azure Managed Redis requires TLS for Entra ID auth",
			rc.AuthType)
	}
	return nil
}

// convertAzureEntraConfig builds the dynamic credentials provider for Azure
// Entra ID. Credential resolution is lazy, so this does not contact Azure.
func convertAzureEntraConfig(rc *storage.AzureEntraRunConfig) (*redisconn.DynamicAuth, error) {
	var acfg azure.Config
	if rc != nil {
		acfg.Username = rc.Username
	}
	auth, err := azure.NewDynamicAuth(acfg)
	if err != nil {
		return nil, fmt.Errorf("failed to configure Azure Entra ID auth: %w", err)
	}
	return auth, nil
}

// redisACLCredentials carries resolved Redis ACL credentials between
// convertRedisACLConfig and its caller. Named fields prevent positional
// swaps of two same-typed strings at the call site.
type redisACLCredentials struct {
	username string
	password string
}

// convertRedisACLConfig resolves ACL user credentials from environment variables.
//
// A nil rc is a valid no-auth configuration: it returns empty credentials with
// no error, and go-redis then connects without AUTH. The split between no-auth
// and misconfiguration is on presence of the config block, not on whether the
// resolved password happens to be empty — a populated block whose PasswordEnvVar
// resolves to empty is a misconfiguration (mis-keyed secret, wrong-namespace
// secret, unsynced external-secrets store) and is rejected, because silently
// booting unauthenticated against a store holding sensitive rows (OAuth clients,
// DCR registrations, session data) would be a downgrade, not a choice.
//
// label and key name the run-config block in error messages (for example
// "ACL user config" and acl_user_config), so the operator knows which block
// to fix.
//
// When UsernameEnvVar is empty, no username is resolved; go-redis then sends
// HELLO with "default" as the username (or falls back to legacy AUTH <password>
// for servers that do not support HELLO). This is required for managed Redis
// tiers without ACL users (e.g. GCP Memorystore Basic/Standard HA, Azure Cache
// for Redis).
func convertRedisACLConfig(rc *storage.ACLUserRunConfig, label, key string) (redisACLCredentials, error) {
	if rc == nil {
		return redisACLCredentials{}, nil
	}
	var username string
	if rc.UsernameEnvVar != "" {
		var err error
		username, err = resolveEnvVar(rc.UsernameEnvVar)
		if err != nil {
			return redisACLCredentials{}, fmt.Errorf("failed to resolve Redis username: %w", err)
		}
	}
	// A populated ACL config with no password_env_var is a misconfiguration.
	// Guard it explicitly so the message matches the empty-resolved-password
	// case below, rather than resolveEnvVar's generic "name is empty" error.
	if rc.PasswordEnvVar == "" {
		return redisACLCredentials{}, fmt.Errorf(
			"populated %s has no password_env_var; omit %s for a no-auth connection", label, key)
	}
	password, err := resolveEnvVar(rc.PasswordEnvVar)
	if err != nil {
		return redisACLCredentials{}, fmt.Errorf("failed to resolve Redis password: %w", err)
	}
	// A populated ACL config that resolves to an empty password is a
	// misconfiguration, not a request for no-auth. Fail loudly rather than
	// downgrading silently; omit acl_user_config entirely for a no-auth
	// connection.
	if password == "" {
		return redisACLCredentials{}, fmt.Errorf(
			"resolved Redis password is empty for a populated %s; omit %s for a no-auth connection", label, key)
	}
	return redisACLCredentials{username: username, password: password}, nil
}

// redisStoreName produces a human-readable identifier for the Redis store a
// config points at, for use in startup logs. It prefers the Sentinel master
// name when Sentinel mode is configured (Addr is empty in that mode) and
// otherwise returns the standalone/cluster address.
func redisStoreName(rc *storage.RedisRunConfig) string {
	if rc.SentinelConfig != nil {
		return "sentinel:" + rc.SentinelConfig.MasterName
	}
	return rc.Addr
}

// applyRedisTimeouts parses and applies optional timeout duration strings to cfg.
func applyRedisTimeouts(rc *storage.RedisRunConfig, cfg *redisconn.Config) error {
	if rc.DialTimeout != "" {
		d, err := time.ParseDuration(rc.DialTimeout)
		if err != nil {
			return fmt.Errorf("invalid dial timeout: %w", err)
		}
		cfg.DialTimeout = d
	}
	if rc.ReadTimeout != "" {
		d, err := time.ParseDuration(rc.ReadTimeout)
		if err != nil {
			return fmt.Errorf("invalid read timeout: %w", err)
		}
		cfg.ReadTimeout = d
	}
	if rc.WriteTimeout != "" {
		d, err := time.ParseDuration(rc.WriteTimeout)
		if err != nil {
			return fmt.Errorf("invalid write timeout: %w", err)
		}
		cfg.WriteTimeout = d
	}
	return nil
}

// convertRedisTLSRunConfig converts a RedisTLSRunConfig to a runtime
// redisconn.TLSConfig. A configured CA certificate file must be readable and
// contain valid certificates; errors never fall back to system roots.
func convertRedisTLSRunConfig(rc *storage.RedisTLSRunConfig) (*redisconn.TLSConfig, error) {
	if rc == nil {
		return nil, nil
	}
	// Preserve the auth server's existing snake_case serialization while sharing
	// CA loading and validation with the session storage configuration.
	return tlsload.Load(&redisconfig.TLSConfig{
		InsecureSkipVerify: rc.InsecureSkipVerify,
		CACertFile:         rc.CACertFile,
	})
}

// resolveEnvVar reads a value from the named environment variable.
// An empty value is returned without error — empty credentials are valid for
// unauthenticated backends (e.g. a no-auth Redis where the operator injects a
// blank password from a Kubernetes Secret).
func resolveEnvVar(envVar string) (string, error) {
	if envVar == "" {
		return "", fmt.Errorf("environment variable name is empty")
	}
	value, ok := os.LookupEnv(envVar)
	if !ok {
		return "", fmt.Errorf("environment variable %q is not set", envVar)
	}
	return value, nil
}
