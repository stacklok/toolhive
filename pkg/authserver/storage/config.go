// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package storage

import "time"

// Type defines the type of storage backend.
type Type string

const (
	// TypeMemory uses in-memory storage (default).
	TypeMemory Type = "memory"

	// TypeRedis uses Redis-backed storage for distributed deployments.
	TypeRedis Type = "redis"

	// AuthTypeACLUser is the Redis ACL user authentication type
	// (static username and password read from environment variables).
	AuthTypeACLUser = "aclUser"

	// AuthTypeAzureEntra is the Azure Entra ID authentication type for Azure
	// Managed Redis. Credentials are short-lived Entra tokens obtained through
	// workload identity (DefaultAzureCredential); no password is configured.
	AuthTypeAzureEntra = "azureEntra"

	// DefaultCleanupInterval is how often the background cleanup runs.
	DefaultCleanupInterval = 5 * time.Minute

	// DefaultAccessTokenTTL is the default TTL for access tokens when not extractable from session.
	DefaultAccessTokenTTL = 1 * time.Hour

	// DefaultRefreshTokenTTL is the default TTL for refresh tokens when not extractable from session.
	DefaultRefreshTokenTTL = 30 * 24 * time.Hour // 30 days

	// DefaultAuthCodeTTL is the default TTL for authorization codes (RFC 6749 recommendation).
	DefaultAuthCodeTTL = 10 * time.Minute

	// DefaultInvalidatedCodeTTL is how long invalidated codes are kept for replay detection.
	DefaultInvalidatedCodeTTL = 30 * time.Minute

	// DefaultPKCETTL is the default TTL for PKCE requests (same as auth codes).
	DefaultPKCETTL = 10 * time.Minute

	// DefaultDCRClientTTL is the TTL for dynamically registered (DCR-issued)
	// clients, public and confidential alike, once they have been used. This
	// prevents unbounded growth from DCR. Only clients carrying the
	// registration.DCRIssued marker expire; pre-provisioned confidential
	// clients are stored without a TTL. RenewClientTTL sets it on every
	// successful token exchange.
	// It is also the age bound of the CIMD persisted-row fallback on
	// /oauth/token: CIMD rows are not renewed on token success
	// (CIMDStorageDecorator.RenewClientTTL), so changing it changes that bound.
	DefaultDCRClientTTL = 30 * 24 * time.Hour // 30 days

	// DefaultUnusedDCRClientTTL is the TTL a client gets when /oauth/register
	// creates it. /oauth/register is unauthenticated, so a client that is
	// never used for a token exchange expires after this window instead of
	// DefaultDCRClientTTL. The first successful token exchange raises the TTL
	// to DefaultDCRClientTTL through RenewClientTTL.
	DefaultUnusedDCRClientTTL = 24 * time.Hour

	// DefaultMaxDCRClients is the default cap on live clients created by
	// /oauth/register, on both backends. Only clients counted by
	// CountsTowardDCRCap are counted: operator-configured and CIMD clients
	// never are. Clients register once and reuse their client_id, so the cap
	// sits far above any legitimate count. Zero means unlimited.
	DefaultMaxDCRClients = 10000
)

// RunConfig is the serializable storage configuration for RunConfig.
// This is used when the config needs to be passed across process boundaries
// (e.g., in Kubernetes operator).
type RunConfig struct {
	// Type specifies the storage backend type. Defaults to "memory".
	Type string `json:"type,omitempty" yaml:"type,omitempty"`

	// RedisConfig is the Redis-specific configuration when Type is "redis".
	RedisConfig *RedisRunConfig `json:"redis_config,omitempty" yaml:"redis_config,omitempty"`

	// MaxDCRClients caps the number of live clients created by
	// /oauth/register. At the cap, registration fails with HTTP 503 until a
	// client expires; no existing client is evicted. If omitted, defaults to
	// 10000; 0 means unlimited, and a negative value is rejected. On Redis the
	// count is shared by every replica.
	//
	// Sizing: a client never used for a token exchange lives 24 hours, so a
	// caller registering at the full rate keeps up to rate x replicas x 86400
	// unused clients alive. At the default rate of 1/s that is about 86400 per
	// replica: one replica fills the default cap in about 2.8 hours, and new
	// registrations then get 503 for up to 24 hours after the traffic stops.
	// A client promoted by a token exchange holds its slot for 30 days. The
	// operator sets it from the embedded auth server's storage.maxDCRClients.
	MaxDCRClients *int `json:"max_dcr_clients,omitempty" yaml:"max_dcr_clients,omitempty"`
}

// RedisRunConfig is the serializable Redis configuration for RunConfig.
// Exactly one of Addr (standalone/cluster) or SentinelConfig must be set.
// Set ClusterMode to true when Addr points to a Redis Cluster discovery endpoint.
type RedisRunConfig struct {
	// Addr is the Redis server address (host:port). Required for standalone and cluster modes.
	// Mutually exclusive with SentinelConfig.
	Addr string `json:"addr,omitempty" yaml:"addr,omitempty"`

	// ClusterMode enables the Redis Cluster protocol. Requires Addr to be set.
	ClusterMode bool `json:"cluster_mode,omitempty" yaml:"cluster_mode,omitempty"`

	// SentinelConfig contains Sentinel-specific configuration.
	// Mutually exclusive with Addr.
	SentinelConfig *SentinelRunConfig `json:"sentinel_config,omitempty" yaml:"sentinel_config,omitempty"`

	// AuthType selects the Redis authentication mode: "aclUser" (static
	// credentials) or "azureEntra" (Azure Managed Redis with an Entra
	// identity). Leave it empty, with a nil ACLUserConfig, for a
	// no-auth connection to a Redis/Valkey instance that has no authentication
	// configured. Setting AuthType to "aclUser" declares authenticated intent:
	// the conversion rejects that pairing with a nil ACLUserConfig rather than
	// downgrading to no-auth. Setting it to "azureEntra" authenticates with an
	// Entra token and needs no ACLUserConfig. Any other value is rejected.
	// With an empty AuthType, presence of ACLUserConfig is what enables
	// authentication.
	AuthType string `json:"auth_type" yaml:"auth_type"`

	// ACLUserConfig contains ACL user authentication configuration.
	// A nil value is a valid no-auth configuration: the store connects without
	// credentials. A populated block whose password resolves to empty is a
	// misconfiguration (mis-keyed or unsynced secret) and is rejected rather
	// than silently downgraded to an unauthenticated connection.
	ACLUserConfig *ACLUserRunConfig `json:"acl_user_config,omitempty" yaml:"acl_user_config,omitempty"`

	// AzureEntraConfig optionally tunes Azure Entra ID authentication. It is
	// only valid when AuthType is "azureEntra"; a nil value uses the defaults.
	// Azure Entra ID authentication requires TLS and excludes ACLUserConfig.
	AzureEntraConfig *AzureEntraRunConfig `json:"azure_entra_config,omitempty" yaml:"azure_entra_config,omitempty"`

	// KeyPrefix for multi-tenancy, typically "thv:auth:{ns}:{name}:".
	KeyPrefix string `json:"key_prefix" yaml:"key_prefix"`

	// DialTimeout is the timeout for establishing connections (e.g., "5s").
	DialTimeout string `json:"dial_timeout,omitempty" yaml:"dial_timeout,omitempty"`

	// ReadTimeout is the timeout for read operations (e.g., "3s").
	ReadTimeout string `json:"read_timeout,omitempty" yaml:"read_timeout,omitempty"`

	// WriteTimeout is the timeout for write operations (e.g., "3s").
	WriteTimeout string `json:"write_timeout,omitempty" yaml:"write_timeout,omitempty"`

	// TLS configures TLS for Redis/Valkey master or cluster node connections.
	TLS *RedisTLSRunConfig `json:"tls,omitempty" yaml:"tls,omitempty"`

	// SentinelTLS configures TLS for Sentinel connections. Only applies when SentinelConfig is set.
	SentinelTLS *RedisTLSRunConfig `json:"sentinel_tls,omitempty" yaml:"sentinel_tls,omitempty"`
}

// SentinelRunConfig contains Redis Sentinel configuration.
type SentinelRunConfig struct {
	// MasterName is the name of the Redis Sentinel master.
	MasterName string `json:"master_name" yaml:"master_name"`

	// SentinelAddrs is the list of Sentinel addresses (host:port).
	SentinelAddrs []string `json:"sentinel_addrs" yaml:"sentinel_addrs"`

	// DB is the Redis database number (default: 0).
	DB int `json:"db,omitempty" yaml:"db,omitempty"`

	// SentinelAuth names the environment variables holding the static
	// credentials for Sentinel connections. Nil means Sentinel connections do
	// not authenticate.
	SentinelAuth *ACLUserRunConfig `json:"sentinel_auth,omitempty" yaml:"sentinel_auth,omitempty"`
}

// RedisTLSRunConfig holds TLS configuration for Redis connections.
// Presence of this struct enables TLS for the connection type.
type RedisTLSRunConfig struct {
	// InsecureSkipVerify skips certificate verification.
	InsecureSkipVerify bool `json:"insecure_skip_verify,omitempty" yaml:"insecure_skip_verify,omitempty"`

	// CACertFile is the path to a PEM-encoded CA certificate file.
	CACertFile string `json:"ca_cert_file,omitempty" yaml:"ca_cert_file,omitempty"`
}

// ACLUserRunConfig contains Redis ACL user authentication configuration.
// Credentials are read from environment variables for security.
type ACLUserRunConfig struct {
	// UsernameEnvVar is the environment variable containing the Redis username.
	UsernameEnvVar string `json:"username_env_var" yaml:"username_env_var"`

	// PasswordEnvVar is the environment variable containing the Redis password.
	PasswordEnvVar string `json:"password_env_var" yaml:"password_env_var"`
}

// AzureEntraRunConfig contains optional Azure Entra ID authentication settings
// for Azure Managed Redis. The credential is resolved through the Azure SDK's
// default credential chain (workload identity, managed identity, and so on).
type AzureEntraRunConfig struct {
	// Username overrides the Redis username. When empty it defaults to the
	// object ID (oid claim) of the identity the token was issued to.
	Username string `json:"username,omitempty" yaml:"username,omitempty"`
}
