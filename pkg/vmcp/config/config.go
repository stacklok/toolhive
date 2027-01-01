// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package config provides the configuration model for Virtual MCP Server.
//
// This package defines a platform-agnostic configuration model that works
// for both CLI (YAML) and Kubernetes (CRD) deployments. Platform-specific
// adapters transform their native formats into this unified model.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/stacklok/toolhive/pkg/audit"
	thvjson "github.com/stacklok/toolhive/pkg/json"
	"github.com/stacklok/toolhive/pkg/mcp/instructions"
	ratelimittypes "github.com/stacklok/toolhive/pkg/ratelimit/types"
	"github.com/stacklok/toolhive/pkg/redisconfig"
	"github.com/stacklok/toolhive/pkg/telemetry"
	"github.com/stacklok/toolhive/pkg/vmcp"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
)

// RedisPasswordEnvVar is the environment variable name for the Redis session storage password.
// The operator injects this as a SecretKeyRef when sessionStorage.provider is "redis"
// and passwordRef is set. The vMCP process reads this at startup to authenticate to Redis.
// #nosec G101 -- This is an environment variable name, not a hardcoded credential
const RedisPasswordEnvVar = "THV_SESSION_REDIS_PASSWORD"

// DefaultSessionKeyPrefix is the Redis key prefix of vMCP session records
// when SessionStorageConfig.KeyPrefix is empty.
const DefaultSessionKeyPrefix = "thv:vmcp:session:"

// Transport type constants for static backend configuration.
// These define the allowed network transport protocols for vMCP backends in static mode.
const (
	// TransportSSE is the Server-Sent Events transport protocol.
	TransportSSE = "sse"
	// TransportStreamableHTTP is the streamable HTTP transport protocol.
	TransportStreamableHTTP = "streamable-http"
)

// StaticModeAllowedTransports lists all transport types allowed for static backend configuration.
// This must be kept in sync with the CRD enum validation in StaticBackendConfig.Transport.
var StaticModeAllowedTransports = []string{TransportSSE, TransportStreamableHTTP}

// Duration is a wrapper around time.Duration that marshals/unmarshals as a duration string.
// This ensures duration values are serialized as "30s", "1m", etc. instead of nanosecond integers.
// +gendoc
// +kubebuilder:validation:Type=string
// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`
// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="must be a valid duration"
type Duration time.Duration

// MarshalJSON implements json.Marshaler.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// UnmarshalJSON implements json.Unmarshaler.
func (d *Duration) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	dur, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration: %w", err)
	}
	*d = Duration(dur)
	return nil
}

// MarshalYAML implements yaml.Marshaler.
func (d Duration) MarshalYAML() (interface{}, error) {
	return time.Duration(d).String(), nil
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var s string
	if err := unmarshal(&s); err != nil {
		return err
	}
	dur, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration: %w", err)
	}
	*d = Duration(dur)
	return nil
}

// Config is the unified configuration model for Virtual MCP Server.
// This is platform-agnostic and used by both CLI and Kubernetes deployments.
//
// Platform-specific adapters (CLI YAML loader, Kubernetes CRD converter)
// transform their native formats into this model.
// +kubebuilder:object:generate=true
// +kubebuilder:pruning:PreserveUnknownFields
// +kubebuilder:validation:Type=object
// +gendoc
type Config struct {
	// Name is the virtual MCP server name.
	// +optional
	Name string `json:"name,omitempty" yaml:"name,omitempty"`

	// Group references an existing MCPGroup that defines backend workloads.
	// In standalone CLI mode, this is set from the YAML config file.
	// In Kubernetes, the operator populates this from spec.groupRef during conversion.
	// +optional
	Group string `json:"groupRef,omitempty" yaml:"groupRef,omitempty"`

	// Backends defines pre-configured backend servers for static mode.
	// When OutgoingAuth.Source is "inline", this field contains the full list of backend
	// servers with their URLs and transport types, eliminating the need for K8s API access.
	// When OutgoingAuth.Source is "discovered", this field is empty and backends are
	// discovered at runtime via Kubernetes API.
	// +optional
	Backends []StaticBackendConfig `json:"backends,omitempty" yaml:"backends,omitempty"`

	// IncomingAuth configures how clients authenticate to the virtual MCP server.
	// When using the Kubernetes operator, this is populated by the converter from
	// VirtualMCPServerSpec.IncomingAuth and any values set here will be superseded.
	// +optional
	IncomingAuth *IncomingAuthConfig `json:"incomingAuth,omitempty" yaml:"incomingAuth,omitempty"`

	// OutgoingAuth configures how the virtual MCP server authenticates to backends.
	// When using the Kubernetes operator, this is populated by the converter from
	// VirtualMCPServerSpec.OutgoingAuth and any values set here will be superseded.
	// See VirtualMCPServerSpec.OutgoingAuth for supported MCPExternalAuthConfig types.
	// +optional
	OutgoingAuth *OutgoingAuthConfig `json:"outgoingAuth,omitempty" yaml:"outgoingAuth,omitempty"`

	// Aggregation defines tool aggregation and conflict resolution strategies.
	// Supports ToolConfigRef for Kubernetes-native MCPToolConfig resource references.
	// +optional
	Aggregation *AggregationConfig `json:"aggregation,omitempty" yaml:"aggregation,omitempty"`

	// CompositeTools defines inline composite tool workflows.
	// Full workflow definitions are embedded in the configuration.
	// For Kubernetes, complex workflows can also reference VirtualMCPCompositeToolDefinition CRDs.
	// +optional
	CompositeTools []CompositeToolConfig `json:"compositeTools,omitempty" yaml:"compositeTools,omitempty"`

	// CompositeToolRefs references VirtualMCPCompositeToolDefinition resources
	// for complex, reusable workflows. Only applicable when running in Kubernetes.
	// Referenced resources must be in the same namespace as the VirtualMCPServer.
	// +optional
	CompositeToolRefs []CompositeToolRef `json:"compositeToolRefs,omitempty" yaml:"compositeToolRefs,omitempty"`

	// Operational configures operational settings.
	Operational *OperationalConfig `json:"operational,omitempty" yaml:"operational,omitempty"`

	// Metadata stores additional configuration metadata.
	Metadata map[string]string `json:"metadata,omitempty" yaml:"metadata,omitempty"`

	// Telemetry configures OpenTelemetry-based observability for the Virtual MCP server
	// including distributed tracing, OTLP metrics export, and Prometheus metrics endpoint.
	// Deprecated (Kubernetes operator only): When deploying via the operator, use
	// VirtualMCPServer.spec.telemetryConfigRef to reference a shared MCPTelemetryConfig
	// resource instead. This field remains valid for standalone (non-operator) deployments.
	// +optional
	Telemetry *telemetry.Config `json:"telemetry,omitempty" yaml:"telemetry,omitempty"`

	// Audit configures audit logging for the Virtual MCP server.
	// When present, audit logs include MCP protocol operations.
	// See audit.Config for available configuration options.
	// +optional
	Audit *audit.Config `json:"audit,omitempty" yaml:"audit,omitempty"`

	// Optimizer configures the MCP optimizer for context optimization on large toolsets.
	// When enabled, vMCP exposes only find_tool and call_tool operations to clients
	// instead of all backend tools directly. This reduces token usage by allowing
	// LLMs to discover relevant tools on demand rather than receiving all tool definitions.
	// Enabling the optimizer currently pins this instance to MCP 2025-11-25: the
	// find_tool/call_tool meta-tools are session-scoped, so Modern-capable (2026-07-28)
	// clients are negotiated down to the Legacy revision (see
	// pkg/vmcp/server/modern_gate.go; Modern parity is tracked in stacklok/toolhive#6089).
	// +optional
	Optimizer *OptimizerConfig `json:"optimizer,omitempty" yaml:"optimizer,omitempty"`

	// CodeMode configures vMCP code mode: server-side execution of Starlark scripts that
	// orchestrate multiple backend tool calls in a single request via the execute_tool_script
	// virtual tool. When enabled, execute_tool_script is advertised alongside the backend
	// tools; a script's inner tool calls are authorized individually, so a script can only
	// reach tools the caller is already permitted to use. Disabled by default.
	// +optional
	CodeMode *CodeModeConfig `json:"codeMode,omitempty" yaml:"codeMode,omitempty"`

	// SessionStorage configures session storage for stateful horizontal scaling.
	// When provider is "redis", the operator injects Redis connection parameters
	// (address, db, keyPrefix) here. The Redis password is provided separately via
	// the THV_SESSION_REDIS_PASSWORD environment variable.
	// +optional
	SessionStorage *SessionStorageConfig `json:"sessionStorage,omitempty" yaml:"sessionStorage,omitempty"`

	// RateLimiting defines rate limiting configuration for the Virtual MCP server.
	// Requires Redis session storage to be configured for distributed rate limiting.
	// +optional
	RateLimiting *ratelimittypes.RateLimitConfig `json:"rateLimiting,omitempty" yaml:"rateLimiting,omitempty"`

	// PassthroughHeaders is an allowlist of incoming client request header names
	// forwarded verbatim to all backends. Captured per request at the vMCP
	// incoming edge by headerforward.CaptureMiddleware: tool calls, resource
	// reads and prompt gets carry the values from the request that triggered
	// them, and a header absent on that request is not forwarded. Session-scoped
	// work (the session's backend connections, its advertised capability list,
	// and background capability resyncs) uses the values from the request that
	// created the session. Names must not be in the restricted set (Host,
	// hop-by-hop, X-Forwarded-*, etc.).
	// +optional
	// +listType=atomic
	PassthroughHeaders []string `json:"passthroughHeaders,omitempty" yaml:"passthroughHeaders,omitempty"`

	// Instructions sets the instructions clients receive in the result of a
	// successful initialize or server/discover request: vMCP combines it with
	// any instructions it produces, as mode says. A VirtualMCPServer sets
	// either spec.instructions or this field, not both.
	// +optional
	Instructions *instructions.Config `json:"instructions,omitempty" yaml:"instructions,omitempty"`

	// AllowCredentialHeaderPassthrough opts in to listing Authorization and Cookie
	// in PassthroughHeaders. Defaults to false, which rejects them at startup.
	//
	// A forwarded header reaches every backend whose outgoing auth strategy does
	// not set that same header. A header_injection backend that sets X-API-Key
	// still receives the caller's Authorization, and Cookie reaches every backend
	// because no strategy sets it.
	//
	// Only enable it when a trusted upstream mints per-backend, audience-scoped
	// credentials: vMCP cannot check that the caller's token was ever intended for
	// the backends it reaches.
	// +optional
	AllowCredentialHeaderPassthrough bool `json:"allowCredentialHeaderPassthrough,omitempty" yaml:"allowCredentialHeaderPassthrough,omitempty"` //nolint:lll
}

// IncomingAuthConfig configures client authentication to the virtual MCP server.
//
// Note: When using the Kubernetes operator (VirtualMCPServer CRD), the
// VirtualMCPServerSpec.IncomingAuth field is the authoritative source for
// authentication configuration. The operator's converter will resolve the CRD's
// IncomingAuth (which supports Kubernetes-native references like SecretKeyRef,
// ConfigMapRef, etc.) and populate this IncomingAuthConfig with the resolved values.
// Any values set here directly will be superseded by the CRD configuration.
//
// +kubebuilder:object:generate=true
// +gendoc
type IncomingAuthConfig struct {
	// Type is the auth type: "oidc", "local", "anonymous"
	Type string `json:"type" yaml:"type"`

	// OIDC contains OIDC configuration (when Type = "oidc").
	OIDC *OIDCConfig `json:"oidc,omitempty" yaml:"oidc,omitempty"`

	// Authz contains authorization configuration (optional).
	Authz *AuthzConfig `json:"authz,omitempty" yaml:"authz,omitempty"`

	// ScopeAuthorization requires incoming OAuth scopes for selected advertised tools.
	// Omitted leaves scope authorization disabled. Requires OIDC authentication.
	// +optional
	ScopeAuthorization *ScopeAuthorizationConfig `json:"scopeAuthorization,omitempty" yaml:"scopeAuthorization,omitempty"`
}

// ScopeAuthorizationConfig combines the incoming scope policy and refusal encoding.
// +kubebuilder:object:generate=true
// +gendoc
type ScopeAuthorizationConfig struct {
	vmcp.ScopeAuthorizationConfig `json:",omitempty" yaml:",inline"`

	// ResponseMode is http (default HTTP 403), tool-result, or auto.
	// Auto uses tool results only for exact configured client name/version pairs.
	// +kubebuilder:validation:Enum=http;tool-result;auto
	// +optional
	ResponseMode string `json:"responseMode,omitempty" yaml:"responseMode,omitempty"`

	// ToolResultClients lists client releases verified to support tool-result challenges.
	// Unknown or missing client information falls back to HTTP 403 in auto mode.
	// +kubebuilder:validation:MaxItems=64
	// +listType=map
	// +listMapKey=name
	// +listMapKey=version
	// +optional
	ToolResultClients []ScopeClientProfile `json:"toolResultClients,omitempty" yaml:"toolResultClients,omitempty"`
}

// ScopeClientProfile selects refusal encoding only; it never grants authorization.
// +kubebuilder:object:generate=true
// +gendoc
type ScopeClientProfile struct {
	// Name is the exact clientInfo.name value of a verified client release.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`[^\s\x0b\x85\p{Z}]`
	// +required
	Name string `json:"name" yaml:"name"`
	// Version is the exact clientInfo.version value of a verified client release.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`[^\s\x0b\x85\p{Z}]`
	// +required
	Version string `json:"version" yaml:"version"`
}

// OIDCConfig configures OpenID Connect authentication.
// +kubebuilder:object:generate=true
// +gendoc
type OIDCConfig struct {
	// Issuer is the OIDC issuer URL.
	// +kubebuilder:validation:Pattern=`^https?://`
	Issuer string `json:"issuer" yaml:"issuer"`

	// ClientID is the OAuth client ID.
	ClientID string `json:"clientId" yaml:"clientId"`

	// ClientSecretEnv is the name of the environment variable containing the client secret.
	// This is the secure way to reference secrets - the actual secret value is never stored
	// in configuration files, only the environment variable name.
	// The secret value will be resolved from this environment variable at runtime.
	ClientSecretEnv string `json:"clientSecretEnv,omitempty" yaml:"clientSecretEnv,omitempty"`

	// Audience is the required token audience.
	Audience string `json:"audience" yaml:"audience"`

	// RequiredSubject, when set, requires the token's "sub" claim to equal this value exactly.
	// Tokens with a missing or empty "sub" claim are rejected.
	// If RequiredSubjectPrefix is also set, both checks must pass.
	// +optional
	RequiredSubject string `json:"requiredSubject,omitempty" yaml:"requiredSubject,omitempty"`

	// RequiredSubjectPrefix, when set, requires the token's "sub" claim to start with this value.
	// Tokens with a missing or empty "sub" claim are rejected.
	// If RequiredSubject is also set, both checks must pass.
	// +optional
	RequiredSubjectPrefix string `json:"requiredSubjectPrefix,omitempty" yaml:"requiredSubjectPrefix,omitempty"`

	// Resource is the OAuth 2.0 resource indicator (RFC 8707).
	// Used in WWW-Authenticate header and OAuth discovery metadata (RFC 9728).
	// ScopeAuthorization requires an explicit canonical HTTP(S) gateway URL here.
	Resource string `json:"resource,omitempty" yaml:"resource,omitempty"`

	// JWKSURL is the explicit JWKS endpoint URL.
	// When set, skips OIDC discovery and fetches the JWKS directly from this URL.
	// This is useful when the OIDC issuer does not serve a /.well-known/openid-configuration.
	// +optional
	JWKSURL string `json:"jwksUrl,omitempty" yaml:"jwksUrl,omitempty"`

	// IntrospectionURL is the token introspection endpoint URL (RFC 7662).
	// When set, enables token introspection for opaque (non-JWT) tokens.
	// +optional
	IntrospectionURL string `json:"introspectionUrl,omitempty" yaml:"introspectionUrl,omitempty"`

	// Scopes are the required OAuth scopes.
	Scopes []string `json:"scopes,omitempty" yaml:"scopes,omitempty"`

	// TokenHeader is the request header to read the token from when behind an
	// identity-aware proxy, e.g. "Cf-Access-Jwt-Assertion". If empty, defaults to
	// "Authorization: Bearer". Requires audience.
	// +optional
	TokenHeader string `json:"tokenHeader,omitempty" yaml:"tokenHeader,omitempty"`

	// ProtectedResourceAllowPrivateIP allows protected resource endpoint on private IP addresses
	// Use with caution - only enable for trusted internal IDPs or testing
	ProtectedResourceAllowPrivateIP bool `json:"protectedResourceAllowPrivateIp,omitempty" yaml:"protectedResourceAllowPrivateIp,omitempty"` //nolint:lll

	// JwksAllowPrivateIP allows OIDC discovery and JWKS fetches to private IP addresses.
	// Enable when the embedded auth server runs on a loopback address and
	// the OIDC middleware needs to fetch its JWKS from that address.
	// Use with caution - only enable for trusted internal IDPs or testing.
	JwksAllowPrivateIP bool `json:"jwksAllowPrivateIp,omitempty" yaml:"jwksAllowPrivateIp,omitempty"`

	// InsecureAllowHTTP allows HTTP (non-HTTPS) OIDC issuers for development/testing
	// WARNING: This is insecure and should NEVER be used in production
	InsecureAllowHTTP bool `json:"insecureAllowHttp,omitempty" yaml:"insecureAllowHttp,omitempty"`

	// CABundlePath is the absolute file path to a PEM-encoded CA certificate bundle
	// used when the OIDC middleware performs HTTPS requests to the issuer
	// (OIDC discovery, JWKS fetch, token introspection). When set, the CA bundle
	// at this path is added to the trust store used for verifying the issuer's
	// TLS certificate. Typically populated by the Kubernetes operator from
	// MCPOIDCConfig.spec.inline.caBundleRef (ConfigMap) or from the in-cluster
	// service-account CA when using Kubernetes service-account auth.
	// +optional
	CABundlePath string `json:"caBundlePath,omitempty" yaml:"caBundlePath,omitempty"`

	// JWKSAuthTokenPath is the absolute file path to a bearer token that the
	// OIDC middleware sends with OIDC discovery and JWKS requests to the issuer.
	// Needed when the issuer requires authentication for those endpoints, such
	// as the Kubernetes API server. Typically populated by the Kubernetes
	// operator from MCPOIDCConfig.spec.inline.jwksAuthTokenPath or with the
	// pod's service-account token when using Kubernetes service-account auth.
	// +optional
	JWKSAuthTokenPath string `json:"jwksAuthTokenPath,omitempty" yaml:"jwksAuthTokenPath,omitempty"`
}

// AuthzConfig configures authorization.
// +kubebuilder:object:generate=true
// +gendoc
type AuthzConfig struct {
	// Type is the authz type: "cedar", "none"
	Type string `json:"type" yaml:"type"`

	// Policies contains Cedar policy definitions (when Type = "cedar").
	Policies []string `json:"policies,omitempty" yaml:"policies,omitempty"`

	// EntitiesJSON is a JSON string representing Cedar entities. Required for
	// enterprise policies that rely on transitive relationships (e.g.
	// `ClaimGroup → PlatformRole`) — without it the Cedar authorizer is
	// constructed with an empty entity store and `in` checks against absent
	// entities silently evaluate to false. Defaults to "[]" when empty.
	// +optional
	EntitiesJSON string `json:"entitiesJson,omitempty" yaml:"entitiesJson,omitempty"`

	// PrimaryUpstreamProvider names the upstream IDP provider whose access
	// token should be used as the source of JWT claims for Cedar evaluation.
	// When empty, claims from the ToolHive-issued token are used.
	// Must match an upstream provider name configured in the embedded auth server
	// (e.g. "default", "github"). Only relevant when the embedded auth server is active.
	// +optional
	PrimaryUpstreamProvider string `json:"primaryUpstreamProvider,omitempty" yaml:"primaryUpstreamProvider,omitempty"`

	// GroupClaimName is the JWT claim key that contains group membership for
	// the principal. When set, takes priority over the well-known defaults
	// ("groups", "roles", "cognito:groups"). Use this for IDPs that place
	// groups under a URI-style claim (e.g. "https://example.com/groups").
	// When empty, only the well-known claim names are checked.
	// +optional
	GroupClaimName string `json:"groupClaimName,omitempty" yaml:"groupClaimName,omitempty"`

	// RoleClaimName is the JWT claim key that contains role membership for the
	// principal. When set, the claim is extracted separately from GroupClaimName
	// and both are mapped to the configured group entity type. When empty, no
	// role extraction is performed.
	// +optional
	RoleClaimName string `json:"roleClaimName,omitempty" yaml:"roleClaimName,omitempty"`

	// GroupEntityType is the Cedar entity type name used for principal parent
	// UIDs synthesised from JWT group/role claims. Defaults to "THVGroup" when
	// empty. Must match the entity type used in EntitiesJSON for transitive
	// `in` checks to resolve. Namespaced names (`Foo::Bar`) are not yet supported.
	// +optional
	GroupEntityType string `json:"groupEntityType,omitempty" yaml:"groupEntityType,omitempty"`

	// MultiValuedClaims lists JWT claim names (bare, e.g. "scp" or "scope")
	// whose value is exposed to Cedar in two normalized forms: "claim_<name>"
	// as a space-delimited string and "claimset_<name>" as a Cedar Set of the
	// claim's elements. Only list claims whose elements never contain spaces,
	// such as OAuth scopes; do not list group or role claims, because a string
	// value is split on spaces. See cedar.ConfigOptions.MultiValuedClaims.
	// +optional
	// +listType=atomic
	MultiValuedClaims []string `json:"multiValuedClaims,omitempty" yaml:"multiValuedClaims,omitempty"`
}

// StaticBackendConfig defines a pre-configured backend server for static mode.
// This allows vMCP to operate without Kubernetes API access by embedding all backend
// information directly in the configuration.
// +gendoc
// +kubebuilder:object:generate=true
type StaticBackendConfig struct {
	// Name is the backend identifier.
	// Must match the backend name from the MCPGroup for auth config resolution.
	// +kubebuilder:validation:Required
	Name string `json:"name" yaml:"name"`

	// URL is the backend's MCP server base URL.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Pattern=`^https?://`
	URL string `json:"url" yaml:"url"`

	// Transport is the MCP transport protocol: "sse" or "streamable-http"
	// Only network transports supported by vMCP client are allowed.
	// +kubebuilder:validation:Enum=sse;streamable-http
	// +kubebuilder:validation:Required
	Transport string `json:"transport" yaml:"transport"`

	// Type is the backend workload type: "entry" for MCPServerEntry backends, or empty
	// for container/proxy backends. Entry backends connect directly to remote MCP servers.
	// +kubebuilder:validation:Enum=entry;""
	// +optional
	Type string `json:"type,omitempty" yaml:"type,omitempty"`

	// CABundlePath is the file path to a custom CA certificate bundle for TLS verification.
	// Only valid when Type is "entry". The operator mounts CA bundles at
	// /etc/toolhive/ca-bundles/<name>/ca.crt.
	// +optional
	CABundlePath string `json:"caBundlePath,omitempty" yaml:"caBundlePath,omitempty"`

	// Metadata is a custom key-value map for storing additional backend information
	// such as labels, tags, or other arbitrary data (e.g., "env": "prod", "region": "us-east-1").
	// This is NOT Kubernetes ObjectMeta - it's a simple string map for user-defined metadata.
	// Reserved keys: "group" is automatically set by vMCP and any user-provided value will be overridden.
	// +optional
	Metadata map[string]string `json:"metadata,omitempty" yaml:"metadata,omitempty"`
}

// OutgoingAuthConfig configures backend authentication.
//
// Note: When using the Kubernetes operator (VirtualMCPServer CRD), the
// VirtualMCPServerSpec.OutgoingAuth field is the authoritative source for
// backend authentication configuration. The operator's converter will resolve
// the CRD's OutgoingAuth (which supports Kubernetes-native references like
// SecretKeyRef, ConfigMapRef, etc.) and populate this OutgoingAuthConfig with
// the resolved values. Any values set here directly will be superseded by the
// CRD configuration.
//
// +kubebuilder:object:generate=true
// +gendoc
type OutgoingAuthConfig struct {
	// Source defines how to discover backend auth: "inline", "discovered"
	// - inline: Explicit configuration in OutgoingAuth
	// - discovered: Auto-discover from backend MCPServer, MCPRemoteProxy, and
	//   MCPServerEntry externalAuthConfigRef fields (Kubernetes only)
	Source string `json:"source" yaml:"source"`

	// Default is the default auth strategy for backends without explicit config.
	Default *authtypes.BackendAuthStrategy `json:"default,omitempty" yaml:"default,omitempty"`

	// Backends contains per-backend auth configuration. An entry overrides the
	// auth a backend's workload references in every source mode. With source
	// "discovered", an entry of type "discovered" instead keeps the workload's own
	// auth, and the backend is unauthenticated when the workload references none.
	Backends map[string]*authtypes.BackendAuthStrategy `json:"backends,omitempty" yaml:"backends,omitempty"`
}

// ResolveForBackend returns the auth strategy for a given backend ID.
// It checks for backend-specific config first, then falls back to default.
// Returns nil if no authentication is configured.
//
// A backend entry of type authtypes.StrategyTypeDiscovered is a marker, not a
// strategy, so it is never returned: ApplyToBackend resolves it against the
// backend's discovered auth instead.
func (c *OutgoingAuthConfig) ResolveForBackend(backendID string) *authtypes.BackendAuthStrategy {
	if c == nil {
		return nil
	}

	// Check for backend-specific configuration
	if strategy, exists := c.Backends[backendID]; exists && strategy != nil &&
		strategy.Type != authtypes.StrategyTypeDiscovered {
		return strategy
	}

	// Fall back to default configuration
	if c.Default != nil {
		return c.Default
	}

	// No authentication configured
	return nil
}

// ApplyToBackend applies this outgoing auth configuration to a backend, choosing
// between the backend's own discovered auth and config-based auth. It is the single
// implementation shared by startup discovery (pkg/vmcp/aggregator) and the Kubernetes
// backend watcher's reconciler (pkg/vmcp/k8s), so both paths resolve auth identically.
//
// Auth resolution logic:
//   - "discovered" mode, in order:
//     1. an explicit Backends[backendName] entry wins over any discovered auth, so
//     an administrator can narrow or replace the credential a workload references;
//     the discovered AuthConfigRef is cleared because it no longer describes the
//     auth in use
//     2. otherwise the backend keeps the auth discovered from its workload, if any;
//     a Backends entry of type "discovered" asks for exactly this
//     3. a "discovered" entry on a workload that references no auth leaves the
//     backend unauthenticated rather than inheriting Default
//     4. otherwise Default applies, then no auth
//   - "inline" mode (or ""): always use config-based auth, ignore discovered auth
//   - unknown mode: default to config-based auth for safety
//
// A nil receiver is a no-op: the backend keeps whatever auth it already carries.
func (c *OutgoingAuthConfig) ApplyToBackend(backend *vmcp.Backend, backendName string) {
	if c == nil {
		return
	}

	switch c.Source {
	case "discovered":
		c.applyDiscoveredToBackend(backend, backendName)
	case "inline", "":
		// For inline mode or empty source, always use config-based auth
		// Ignore any discovered auth from backends
		c.applyConfiguredToBackend(backend, backendName)
	default:
		// Unknown source mode - default to config-based auth for safety
		slog.Warn("unknown auth source mode, defaulting to config-based auth", "source", c.Source)
		c.applyConfiguredToBackend(backend, backendName)
	}
}

// applyDiscoveredToBackend implements the "discovered" branch of ApplyToBackend.
func (c *OutgoingAuthConfig) applyDiscoveredToBackend(backend *vmcp.Backend, backendName string) {
	entry, hasEntry := c.Backends[backendName]
	hasEntry = hasEntry && entry != nil
	defersToWorkload := hasEntry && entry.Type == authtypes.StrategyTypeDiscovered

	switch {
	case hasEntry && !defersToWorkload:
		backend.AuthConfig = entry
		backend.AuthConfigRef = ""
		slog.Debug("backend using per-backend auth strategy from config",
			"backend", backendName, "strategy", entry.Type)
	case backend.AuthConfig != nil:
		slog.Debug("backend using discovered auth strategy",
			"backend", backendName, "strategy", backend.AuthConfig.Type)
	case defersToWorkload:
		backend.AuthConfig = &authtypes.BackendAuthStrategy{Type: authtypes.StrategyTypeUnauthenticated}
		slog.Debug("backend defers to workload auth but its workload references none",
			"backend", backendName)
	default:
		c.applyConfiguredToBackend(backend, backendName)
	}
}

// applyConfiguredToBackend sets the backend's auth from config (the backend
// entry, then Default). It leaves the backend untouched when neither is set.
// Replacing the auth also clears AuthConfigRef, which names the workload's
// MCPExternalAuthConfig and would otherwise misreport the auth in use.
func (c *OutgoingAuthConfig) applyConfiguredToBackend(backend *vmcp.Backend, backendName string) {
	if authConfig := c.ResolveForBackend(backendName); authConfig != nil {
		backend.AuthConfig = authConfig
		backend.AuthConfigRef = ""
		slog.Debug("backend configured with auth strategy from config", "backend", backendName, "strategy", authConfig.Type)
	}
}

// AggregationConfig defines tool aggregation, filtering, and conflict resolution strategies.
//
// Tool Visibility vs Routing:
//   - ExcludeAllTools, DefaultToolVisibility, per-workload ExcludeAll, and Filter control
//     which tools are advertised to MCP clients (visible in tools/list responses).
//   - ALL backend tools remain available in the internal routing table, allowing
//     composite tools to call hidden backend tools.
//   - This enables curated experiences where raw backend tools are hidden from
//     MCP clients but accessible through composite tool workflows.
//
// +kubebuilder:object:generate=true
// +gendoc
type AggregationConfig struct {
	// ConflictResolution defines the strategy for resolving tool name conflicts.
	// - prefix: Automatically prefix tool names with workload identifier
	// - priority: Highest-priority workload wins only if all conflicting workloads
	//   are listed; otherwise all candidates are dropped (see PriorityOrder)
	// - manual: Explicitly define overrides for all conflicts
	// +kubebuilder:validation:Enum=prefix;priority;manual
	// +kubebuilder:default=prefix
	// +optional
	ConflictResolution vmcp.ConflictResolutionStrategy `json:"conflictResolution" yaml:"conflictResolution"`

	// ConflictResolutionConfig provides configuration for the chosen strategy.
	// +optional
	ConflictResolutionConfig *ConflictResolutionConfig `json:"conflictResolutionConfig,omitempty" yaml:"conflictResolutionConfig,omitempty"` //nolint:lll

	// Tools defines per-workload tool filtering and overrides.
	// +optional
	Tools []*WorkloadToolConfig `json:"tools,omitempty" yaml:"tools,omitempty"`

	// ExcludeAllTools hides all backend tools from MCP clients when true.
	// Hidden tools are NOT advertised in tools/list responses, but they ARE
	// available in the routing table for composite tools to use.
	// This enables the use case where you want to hide raw backend tools from
	// direct client access while exposing curated composite tool workflows.
	// +optional
	ExcludeAllTools bool `json:"excludeAllTools,omitempty" yaml:"excludeAllTools,omitempty"`

	// NOTE (maintainers, not rendered into the CRD reference): there is
	// deliberately no kubebuilder default on DefaultToolVisibility. "" already
	// behaves as allow everywhere that reads this field, so defaulting would change
	// only the serialized bytes — and apiextensions applies structural defaults on
	// decode, so every existing VirtualMCPServer would come back with the field set,
	// changing config.yaml, its ConfigMap checksum, and the pod template that stamps
	// it. That restarts every vMCP deployment once for a no-op field.

	// DefaultToolVisibility controls whether a backend with NO entry in Tools has its
	// tools advertised to MCP clients.
	//   - allow (default): every tool from an unlisted backend is advertised, so
	//     adding a workload to the group exposes it without further configuration.
	//   - deny: an unlisted backend contributes no tools, so only backends named in
	//     Tools are advertised. Use this when the set of exposed tools must be
	//     enumerated deliberately rather than inherited from group membership.
	//
	// A backend that DOES have a Tools entry is unaffected by this setting: the
	// entry opts it in, and ExcludeAll/Filter on that entry decide the rest. Like
	// every other visibility setting here, this controls advertising only — hidden
	// tools remain in the routing table for composite tools (see the type doc).
	//
	// This gates TOOLS only. An unlisted backend's resources, resource templates,
	// and prompts are still advertised under deny; mergeResources/mergePrompts have
	// no equivalent check.
	// +kubebuilder:validation:Enum=allow;deny
	// +optional
	DefaultToolVisibility DefaultToolVisibility `json:"defaultToolVisibility,omitempty" yaml:"defaultToolVisibility,omitempty"`
}

// DefaultToolVisibility names the advertising default applied to backends with no
// per-workload Tools entry. The zero value is "" (unset), which behaves as
// DefaultToolVisibilityAllow so existing configs keep today's behavior.
// +gendoc
type DefaultToolVisibility string

const (
	// DefaultToolVisibilityAllow advertises every tool from a backend with no Tools
	// entry. This is the default and matches pre-DefaultToolVisibility behavior.
	DefaultToolVisibilityAllow DefaultToolVisibility = "allow"

	// DefaultToolVisibilityDeny advertises no tools from a backend with no Tools entry.
	DefaultToolVisibilityDeny DefaultToolVisibility = "deny"
)

// ConflictResolutionConfig provides configuration for conflict resolution strategies.
// +kubebuilder:object:generate=true
// +gendoc
type ConflictResolutionConfig struct {
	// PrefixFormat defines the prefix format for the "prefix" tool strategy
	// and for backend-prefixed prompt names (the default for every prompt;
	// under the "priority" strategy, backends listed in priorityOrder keep
	// their own prompt names).
	// Supports placeholders: {workload}, {workload}_, {workload}.
	// +kubebuilder:default="{workload}_"
	// +optional
	PrefixFormat string `json:"prefixFormat,omitempty" yaml:"prefixFormat,omitempty"`

	// PriorityOrder defines the workload priority order for the "priority" strategy
	// (first has highest priority). It is not an allowlist: unique tools remain
	// unchanged, including those from unlisted workloads. If all workloads in a
	// tool-name collision are listed, the highest-priority one wins and losers
	// are dropped. If any conflicting workload is unlisted, all candidates in that
	// collision are dropped from advertising and routing, with no prefix fallback,
	// and the collision is logged at ERROR.
	// Separately, listed workloads keep their own prompt names (unlisted workloads'
	// prompts stay backend-prefixed).
	// +optional
	PriorityOrder []string `json:"priorityOrder,omitempty" yaml:"priorityOrder,omitempty"`
}

// WorkloadToolConfig defines tool filtering and overrides for a specific workload.
// +kubebuilder:object:generate=true
// +gendoc
type WorkloadToolConfig struct {
	// Workload is the name of the backend MCPServer workload.
	// +kubebuilder:validation:Required
	Workload string `json:"workload" yaml:"workload"`

	// ToolConfigRef references an MCPToolConfig resource for tool filtering and renaming.
	// The referenced values fill the gaps: toolsFilter is used when Filter is empty,
	// and toolsOverride applies only to tools without an inline override.
	// Only used when running in Kubernetes with the operator.
	// +optional
	ToolConfigRef *ToolConfigRef `json:"toolConfigRef,omitempty" yaml:"toolConfigRef,omitempty"`

	// Filter is an allow-list of tool names to advertise to MCP clients.
	// Tools NOT in this list are hidden from clients (not in tools/list response)
	// but remain available in the routing table for composite tools to use.
	// This enables selective exposure of backend tools while allowing composite
	// workflows to orchestrate all backend capabilities.
	// When ToolConfigRef is set and Filter is empty, the referenced toolsFilter is used.
	// +optional
	Filter []string `json:"filter,omitempty" yaml:"filter,omitempty"`

	// Overrides is an inline map of tool overrides for renaming and description changes.
	// Overrides are applied to tools before conflict resolution and affect both
	// advertising and routing (the overridden name is used everywhere).
	// When ToolConfigRef is set, the referenced toolsOverride fills tools
	// without an inline override.
	// +optional
	Overrides map[string]*ToolOverride `json:"overrides,omitempty" yaml:"overrides,omitempty"`

	// ExcludeAll hides all tools from this workload from MCP clients when true.
	// Hidden tools are NOT advertised in tools/list responses, but they ARE
	// available in the routing table for composite tools to use.
	// This enables the use case where you want to hide raw backend tools from
	// direct client access while exposing curated composite tool workflows.
	// +optional
	ExcludeAll bool `json:"excludeAll,omitempty" yaml:"excludeAll,omitempty"`
}

// ToolConfigRef references an MCPToolConfig resource for tool filtering and renaming.
// Only used when running in Kubernetes with the operator.
// +kubebuilder:object:generate=true
// +gendoc
type ToolConfigRef struct {
	// Name is the name of the MCPToolConfig resource in the same namespace.
	// +kubebuilder:validation:Required
	Name string `json:"name" yaml:"name"`
}

// ToolAnnotationsOverride defines overrides for tool annotation fields.
// All fields use pointers so nil means "don't override" while zero values
// (empty string, false) mean "explicitly set to this value."
// +kubebuilder:object:generate=true
// +gendoc
type ToolAnnotationsOverride struct {
	// Title sets the human-readable title annotation.
	// For tool overrides this replaces the backend value; for composite tools
	// it is an explicit declaration merged over the derived safety floor.
	// +optional
	Title *string `json:"title,omitempty" yaml:"title,omitempty"`

	// ReadOnlyHint sets the read-only hint annotation.
	// For tool overrides this replaces the backend value; for composite tools
	// it is an explicit declaration merged over the derived safety floor.
	// +optional
	ReadOnlyHint *bool `json:"readOnlyHint,omitempty" yaml:"readOnlyHint,omitempty"`

	// DestructiveHint sets the destructive hint annotation.
	// For tool overrides this replaces the backend value; for composite tools
	// it is an explicit declaration merged over the derived safety floor.
	// +optional
	DestructiveHint *bool `json:"destructiveHint,omitempty" yaml:"destructiveHint,omitempty"`

	// IdempotentHint sets the idempotent hint annotation.
	// For tool overrides this replaces the backend value; for composite tools
	// it is an explicit declaration merged over the derived safety floor.
	// +optional
	IdempotentHint *bool `json:"idempotentHint,omitempty" yaml:"idempotentHint,omitempty"`

	// OpenWorldHint sets the open-world hint annotation.
	// For tool overrides this replaces the backend value; for composite tools
	// it is an explicit declaration merged over the derived safety floor.
	// +optional
	OpenWorldHint *bool `json:"openWorldHint,omitempty" yaml:"openWorldHint,omitempty"`
}

// ToolOverride defines tool name, description, and annotation overrides.
// +kubebuilder:object:generate=true
// +gendoc
type ToolOverride struct {
	// Name is the new tool name (for renaming).
	// +optional
	Name string `json:"name,omitempty" yaml:"name,omitempty"`

	// Description is the new tool description.
	// +optional
	Description string `json:"description,omitempty" yaml:"description,omitempty"`

	// Annotations overrides specific tool annotation fields.
	// Only specified fields are overridden; others pass through from the backend.
	// +optional
	Annotations *ToolAnnotationsOverride `json:"annotations,omitempty" yaml:"annotations,omitempty"`
}

// OperationalConfig contains operational settings.
// OperationalConfig defines operational settings like timeouts and health checks.
// +kubebuilder:object:generate=true
// +gendoc
type OperationalConfig struct {
	// LogLevel sets the logging level for the Virtual MCP server.
	// The only valid value is "debug" to enable debug logging.
	// When omitted or empty, the server uses info level logging.
	// +kubebuilder:validation:Enum=debug
	// +optional
	LogLevel string `json:"logLevel,omitempty" yaml:"logLevel,omitempty"`

	// Timeouts configures timeout settings.
	// +optional
	Timeouts *TimeoutConfig `json:"timeouts,omitempty" yaml:"timeouts,omitempty"`

	// FailureHandling configures failure handling behavior.
	// +optional
	FailureHandling *FailureHandlingConfig `json:"failureHandling,omitempty" yaml:"failureHandling,omitempty"`

	// ListChanged configures live list_changed propagation from backends.
	// +optional
	ListChanged *ListChangedConfig `json:"listChanged,omitempty" yaml:"listChanged,omitempty"`
}

// ListChangedConfig configures which backends vMCP subscribes to for
// list_changed notifications.
//
// Subscribing opens a standalone notification stream to the backend during
// session initialization. A backend that accepts that subscribe and then never
// services it stalls the handshake until the init deadline, and clients with
// their own connect timeout give up first. Excluding such a backend costs it
// live propagation only: its tools are still aggregated and callable, and they
// refresh on the next session.
// +kubebuilder:object:generate=true
// +gendoc
type ListChangedConfig struct {
	// Enabled turns propagation on or off for every backend. Defaults to true.
	// +optional
	Enabled *bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`

	// DisabledWorkloads names backends to exclude while leaving the rest
	// subscribed. Prefer this over Enabled when a single backend misbehaves.
	// +optional
	// +listType=set
	DisabledWorkloads []string `json:"disabledWorkloads,omitempty" yaml:"disabledWorkloads,omitempty"`
}

// TimeoutConfig configures timeout settings.
// +kubebuilder:object:generate=true
// +kubebuilder:validation:XValidation:rule="!has(self.backendInit) || !has(self.sessionInit) || duration(self.sessionInit) == duration('0s') || duration(self.backendInit) <= duration(self.sessionInit)",message="sessionInit must not be shorter than backendInit"
// +gendoc
//
//nolint:lll // CEL validation rules exceed line length limit
type TimeoutConfig struct {
	// Default is the default timeout for backend requests.
	// +kubebuilder:default="30s"
	// +optional
	Default Duration `json:"default,omitempty" yaml:"default,omitempty"`

	// PerWorkload defines per-workload timeout overrides.
	// +optional
	PerWorkload map[string]Duration `json:"perWorkload,omitempty" yaml:"perWorkload,omitempty"`

	// BackendInit caps how long session initialization waits for a single
	// backend to connect and hand back its capabilities. Unlike Default, which
	// only ever extends that deadline, an explicit BackendInit is authoritative:
	// it bounds session init even when a workload's request timeout is longer.
	//
	// Leave it unset unless a backend can stall the handshake. It exists for
	// backends that neither answer nor fail promptly: a stateless MCP server
	// that requires per-user auth cannot be classified by the unauthenticated
	// health probe, so vMCP opens the persistent connection its Modern skip
	// path would otherwise avoid, and that connection can hang until the
	// deadline. Clients with their own connect timeout give up first, and
	// because they never complete a call, the revision cache never warms and
	// the next session repeats it. A few seconds here lets session init fail
	// fast, which partialFailureMode: best_effort turns into a usable session.
	// +optional
	BackendInit Duration `json:"backendInit,omitempty" yaml:"backendInit,omitempty"`

	// SessionInit caps the whole backend fan-out when a session is created or
	// restored. BackendInit bounds each backend on its own, but backends are
	// initialised a limited number at a time, so with many stalling backends
	// they queue and the total exceeds BackendInit. Unset or zero means no
	// overall cap, the default.
	//
	// It is best-effort: backends that have not finished when it expires are
	// omitted from that session. On restore, an omitted backend is dropped from
	// the stored session's backend list and is not reconnected for that session.
	// It bounds only backend connection and initialization, not the capability
	// aggregation that runs afterwards during session registration, and it is a
	// soft bound that relies on backend connectors honouring context
	// cancellation. Restore already has its own fixed cap (15s), so a longer
	// value has no effect there. When both are set, it must not be shorter
	// than BackendInit.
	// +optional
	SessionInit Duration `json:"sessionInit,omitempty" yaml:"sessionInit,omitempty"`
}

// FailureHandlingConfig configures failure handling behavior.
// +kubebuilder:object:generate=true
// +gendoc
type FailureHandlingConfig struct {
	// HealthCheckInterval is the interval between health checks.
	// +kubebuilder:default="30s"
	// +optional
	HealthCheckInterval Duration `json:"healthCheckInterval,omitempty" yaml:"healthCheckInterval,omitempty"`

	// UnhealthyThreshold is the number of consecutive failures before marking unhealthy.
	// +kubebuilder:default=3
	// +optional
	UnhealthyThreshold int `json:"unhealthyThreshold,omitempty" yaml:"unhealthyThreshold,omitempty"`

	// HealthCheckTimeout is the maximum duration for a single health check operation.
	// Should be less than HealthCheckInterval to prevent checks from queuing up.
	// +kubebuilder:default="10s"
	// +optional
	HealthCheckTimeout Duration `json:"healthCheckTimeout,omitempty" yaml:"healthCheckTimeout,omitempty"`

	// StatusReportingInterval is the interval for reporting status updates to Kubernetes.
	// This controls how often the vMCP runtime reports backend health and phase changes.
	// Lower values provide faster status updates but increase API server load.
	// +kubebuilder:default="30s"
	// +optional
	StatusReportingInterval Duration `json:"statusReportingInterval,omitempty" yaml:"statusReportingInterval,omitempty"`

	// PartialFailureMode defines behavior when some backends are unavailable.
	// - fail: Fail entire request if any backend is unavailable
	// - best_effort: Continue with available backends
	// +kubebuilder:validation:Enum=fail;best_effort
	// +kubebuilder:default=fail
	// +optional
	PartialFailureMode string `json:"partialFailureMode,omitempty" yaml:"partialFailureMode,omitempty"`

	// CircuitBreaker configures circuit breaker behavior.
	// +optional
	CircuitBreaker *CircuitBreakerConfig `json:"circuitBreaker,omitempty" yaml:"circuitBreaker,omitempty"`
}

// CircuitBreakerConfig configures circuit breaker behavior.
// +kubebuilder:object:generate=true
// +gendoc
type CircuitBreakerConfig struct {
	// Enabled controls whether circuit breaker is enabled.
	// +kubebuilder:default=false
	// +optional
	Enabled bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`

	// FailureThreshold is the number of failures before opening the circuit.
	// Must be >= 1.
	// +kubebuilder:default=5
	// +kubebuilder:validation:Minimum=1
	// +optional
	FailureThreshold int `json:"failureThreshold,omitempty" yaml:"failureThreshold,omitempty"`

	// Timeout is the duration to wait before attempting to close the circuit.
	// Must be >= 1s to prevent thrashing.
	// +kubebuilder:default="60s"
	// +kubebuilder:validation:XValidation:rule="self == '' || duration(self) >= duration('1s')",message="timeout must be >= 1s"
	// +optional
	Timeout Duration `json:"timeout,omitempty" yaml:"timeout,omitempty"`
}

// CompositeToolConfig defines a composite tool workflow.
// This matches the YAML structure from the proposal (lines 173-255).
// +kubebuilder:object:generate=true
// +gendoc
type CompositeToolConfig struct {
	// Name is the workflow name (unique identifier).
	Name string `json:"name" yaml:"name"`

	// Description describes what the workflow does.
	Description string `json:"description,omitempty" yaml:"description,omitempty"`

	// Parameters defines input parameter schema in JSON Schema format.
	// Should be a JSON Schema object with "type": "object" and "properties".
	// Example:
	//   {
	//     "type": "object",
	//     "properties": {
	//       "param1": {"type": "string", "default": "value"},
	//       "param2": {"type": "integer"}
	//     },
	//     "required": ["param2"]
	//   }
	//
	// We use json.Map rather than a typed struct because JSON Schema is highly
	// flexible with many optional fields (default, enum, minimum, maximum, pattern,
	// items, additionalProperties, oneOf, anyOf, allOf, etc.). Using json.Map
	// allows full JSON Schema compatibility without needing to define every possible
	// field, and matches how the MCP SDK handles inputSchema.
	// +optional
	Parameters thvjson.Map `json:"parameters,omitempty" yaml:"parameters,omitempty"`

	// Timeout is the maximum workflow execution time.
	Timeout Duration `json:"timeout,omitempty" yaml:"timeout,omitempty"`

	// Steps are the workflow steps to execute.
	Steps []WorkflowStepConfig `json:"steps" yaml:"steps"`

	// Output defines the structured output schema for this workflow.
	// If not specified, the workflow returns the last step's output (backward compatible).
	// +optional
	Output *OutputConfig `json:"output,omitempty" yaml:"output,omitempty"`

	// Annotations declares MCP tool annotations for the composite tool.
	//
	// Annotation derivation runs at ADVERTISE TIME (when tools/list is served
	// and the backend tools are aggregated), not at CRD admission — thv vmcp
	// validate does NOT check annotation contradictions. The derived floor is
	// fail-closed: when the workflow has one or more tool steps the floor is
	// always non-nil, and any step whose annotations are nil/unknown taints the
	// floor conservatively (readOnly=false, destructive=true, openWorld=true).
	// A workflow with no tool steps (e.g. only elicitation) has no floor.
	//
	// When nil, annotations are derived from the annotations of the backend tools
	// referenced by the workflow's steps (e.g. readOnlyHint is true only when every
	// step tool is read-only). When set, the values are an explicit author
	// declaration merged over the derived floor — subject to a safety-floor
	// guardrail that drops the composite tool (with a warning naming the offending
	// step tools) if an explicit hint would make the tool look safer than its
	// steps allow.
	// +optional
	Annotations *ToolAnnotationsOverride `json:"annotations,omitempty" yaml:"annotations,omitempty"`
}

// CompositeToolRef defines a reference to a VirtualMCPCompositeToolDefinition resource.
// The referenced resource must be in the same namespace as the VirtualMCPServer.
// +kubebuilder:object:generate=true
// +gendoc
type CompositeToolRef struct {
	// Name is the name of the VirtualMCPCompositeToolDefinition resource in the same namespace.
	// +kubebuilder:validation:Required
	Name string `json:"name" yaml:"name"`
}

// WorkflowStepConfig defines a single workflow step.
// This matches the proposal's step configuration (lines 180-255).
// +kubebuilder:object:generate=true
// +gendoc
type WorkflowStepConfig struct {
	// ID is the unique identifier for this step.
	// +kubebuilder:validation:Required
	ID string `json:"id" yaml:"id"`

	// Type is the step type (tool, elicitation, etc.)
	// +kubebuilder:validation:Enum=tool;elicitation;forEach
	// +kubebuilder:default=tool
	// +optional
	Type string `json:"type,omitempty" yaml:"type,omitempty"`

	// Tool is the tool to call (format: "workload.tool_name")
	// Only used when Type is "tool"
	// +optional
	Tool string `json:"tool,omitempty" yaml:"tool,omitempty"`

	// Arguments is a map of argument values with template expansion support.
	// Supports Go template syntax with .params and .steps for string values.
	// Non-string values (integers, booleans, arrays, objects) are passed as-is.
	// Note: the templating is only supported on the first level of the key-value pairs.
	// +optional
	// +kubebuilder:pruning:PreserveUnknownFields
	// +kubebuilder:validation:Type=object
	Arguments thvjson.Map `json:"arguments,omitempty" yaml:"arguments,omitempty"`

	// Condition is a template expression that determines if the step should execute
	// +optional
	Condition string `json:"condition,omitempty" yaml:"condition,omitempty"`

	// DependsOn lists step IDs that must complete before this step
	// +optional
	DependsOn []string `json:"dependsOn,omitempty" yaml:"dependsOn,omitempty"`

	// OnError defines error handling behavior
	// +optional
	OnError *StepErrorHandling `json:"onError,omitempty" yaml:"onError,omitempty"`

	// Message is the elicitation message
	// Only used when Type is "elicitation"
	// +optional
	Message string `json:"message,omitempty" yaml:"message,omitempty"`

	// Schema defines the expected response schema for elicitation
	// +optional
	// +kubebuilder:pruning:PreserveUnknownFields
	// +kubebuilder:validation:Type=object
	Schema thvjson.Map `json:"schema,omitempty" yaml:"schema,omitempty"`

	// Timeout is the maximum execution time for this step
	// +optional
	Timeout Duration `json:"timeout,omitempty" yaml:"timeout,omitempty"`

	// OnDecline defines the action to take when the user explicitly declines the elicitation
	// Only used when Type is "elicitation"
	// +optional
	OnDecline *ElicitationResponseConfig `json:"onDecline,omitempty" yaml:"onDecline,omitempty"`

	// OnCancel defines the action to take when the user cancels/dismisses the elicitation
	// Only used when Type is "elicitation"
	// +optional
	OnCancel *ElicitationResponseConfig `json:"onCancel,omitempty" yaml:"onCancel,omitempty"`

	// DefaultResults provides fallback output values when this step is skipped
	// (due to condition evaluating to false) or fails (when onError.action is "continue").
	// Each key corresponds to an output field name referenced by downstream steps.
	// Required if the step may be skipped AND downstream steps reference this step's output.
	// +optional
	// +kubebuilder:pruning:PreserveUnknownFields
	// +kubebuilder:validation:Type=object
	DefaultResults thvjson.Map `json:"defaultResults,omitempty" yaml:"defaultResults,omitempty"`

	// Collection is a Go template expression that resolves to a JSON array or a slice.
	// Only used when Type is "forEach".
	// +optional
	Collection string `json:"collection,omitempty" yaml:"collection,omitempty"`

	// ItemVar is the variable name used to reference the current item in forEach templates.
	// Defaults to "item" if not specified.
	// Only used when Type is "forEach".
	// +optional
	ItemVar string `json:"itemVar,omitempty" yaml:"itemVar,omitempty"`

	// MaxParallel limits the number of concurrent iterations in a forEach step.
	// Defaults to the DAG executor's maxParallel (10).
	// Only used when Type is "forEach".
	// +optional
	MaxParallel int `json:"maxParallel,omitempty" yaml:"maxParallel,omitempty"`

	// MaxIterations limits the number of items that can be iterated over.
	// Defaults to 100, hard cap at 1000.
	// Only used when Type is "forEach".
	// +optional
	MaxIterations int `json:"maxIterations,omitempty" yaml:"maxIterations,omitempty"`

	// InnerStep defines the tool step to execute for each item in the collection.
	// Only used when Type is "forEach".
	// +optional
	InnerStep *ForEachInnerStepConfig `json:"step,omitempty" yaml:"step,omitempty"`
}

// ForEachInnerStepConfig defines the step a forEach step runs for each item.
// It has every WorkflowStepConfig field except the nested step, with the same
// names, types and schema, so an inner step written as a WorkflowStepConfig
// still decodes. It is a separate type because the CRD schema cannot describe
// a recursive type, and an inner step left without a schema is stored
// unvalidated. Only tool inner steps are supported, and only ID, Type, Tool,
// Arguments and OnError take effect; the other fields are accepted and ignored.
// +kubebuilder:object:generate=true
// +gendoc
type ForEachInnerStepConfig struct {
	// ID identifies the inner step in logs and errors.
	// +optional
	ID string `json:"id" yaml:"id"`

	// Type is the step type. Only "tool" is supported.
	// +kubebuilder:validation:Enum=tool;elicitation;forEach
	// +kubebuilder:default=tool
	// +optional
	Type string `json:"type,omitempty" yaml:"type,omitempty"`

	// Tool is the tool to call (format: "workload.tool_name")
	// +optional
	Tool string `json:"tool,omitempty" yaml:"tool,omitempty"`

	// Arguments is a map of argument values with template expansion support.
	// String values may also use .forEach.<itemVar> and .forEach.index.
	// +optional
	// +kubebuilder:pruning:PreserveUnknownFields
	// +kubebuilder:validation:Type=object
	Arguments thvjson.Map `json:"arguments,omitempty" yaml:"arguments,omitempty"`

	// Condition is ignored for an inner step.
	// +optional
	Condition string `json:"condition,omitempty" yaml:"condition,omitempty"`

	// DependsOn is ignored for an inner step.
	// +optional
	DependsOn []string `json:"dependsOn,omitempty" yaml:"dependsOn,omitempty"`

	// OnError defines retry behavior for each item's tool call
	// +optional
	OnError *StepErrorHandling `json:"onError,omitempty" yaml:"onError,omitempty"`

	// Message is ignored for an inner step.
	// +optional
	Message string `json:"message,omitempty" yaml:"message,omitempty"`

	// Schema is ignored for an inner step.
	// +optional
	// +kubebuilder:pruning:PreserveUnknownFields
	// +kubebuilder:validation:Type=object
	Schema thvjson.Map `json:"schema,omitempty" yaml:"schema,omitempty"`

	// Timeout is ignored for an inner step; the forEach step's own timeout
	// bounds all iterations.
	// +optional
	Timeout Duration `json:"timeout,omitempty" yaml:"timeout,omitempty"`

	// OnDecline is ignored for an inner step.
	// +optional
	OnDecline *ElicitationResponseConfig `json:"onDecline,omitempty" yaml:"onDecline,omitempty"`

	// OnCancel is ignored for an inner step.
	// +optional
	OnCancel *ElicitationResponseConfig `json:"onCancel,omitempty" yaml:"onCancel,omitempty"`

	// DefaultResults is ignored for an inner step.
	// +optional
	// +kubebuilder:pruning:PreserveUnknownFields
	// +kubebuilder:validation:Type=object
	DefaultResults thvjson.Map `json:"defaultResults,omitempty" yaml:"defaultResults,omitempty"`

	// Collection is ignored for an inner step.
	// +optional
	Collection string `json:"collection,omitempty" yaml:"collection,omitempty"`

	// ItemVar is ignored for an inner step.
	// +optional
	ItemVar string `json:"itemVar,omitempty" yaml:"itemVar,omitempty"`

	// MaxParallel is ignored for an inner step.
	// +optional
	MaxParallel int `json:"maxParallel,omitempty" yaml:"maxParallel,omitempty"`

	// MaxIterations is ignored for an inner step.
	// +optional
	MaxIterations int `json:"maxIterations,omitempty" yaml:"maxIterations,omitempty"`
}

// WorkflowStep returns the inner step as a WorkflowStepConfig, for code that
// handles every kind of step.
func (s *ForEachInnerStepConfig) WorkflowStep() *WorkflowStepConfig {
	return &WorkflowStepConfig{
		ID:             s.ID,
		Type:           s.Type,
		Tool:           s.Tool,
		Arguments:      s.Arguments,
		Condition:      s.Condition,
		DependsOn:      s.DependsOn,
		OnError:        s.OnError,
		Message:        s.Message,
		Schema:         s.Schema,
		Timeout:        s.Timeout,
		OnDecline:      s.OnDecline,
		OnCancel:       s.OnCancel,
		DefaultResults: s.DefaultResults,
		Collection:     s.Collection,
		ItemVar:        s.ItemVar,
		MaxParallel:    s.MaxParallel,
		MaxIterations:  s.MaxIterations,
	}
}

// StepErrorHandling defines error handling behavior for workflow steps.
// +kubebuilder:object:generate=true
// +gendoc
type StepErrorHandling struct {
	// Action defines the action to take on error
	// +kubebuilder:validation:Enum=abort;continue;retry
	// +kubebuilder:default=abort
	// +optional
	Action string `json:"action,omitempty" yaml:"action,omitempty"`

	// RetryCount is the maximum number of retries
	// Only used when Action is "retry"
	// +optional
	RetryCount int `json:"retryCount,omitempty" yaml:"retryCount,omitempty"`

	// RetryDelay is the delay between retry attempts
	// Only used when Action is "retry"
	// +optional
	RetryDelay Duration `json:"retryDelay,omitempty" yaml:"retryDelay,omitempty"`
}

// ElicitationResponseConfig defines how to handle user responses to elicitation requests.
// +kubebuilder:object:generate=true
// +gendoc
type ElicitationResponseConfig struct {
	// Action defines the action to take when the user declines or cancels
	// - skip_remaining: Skip remaining steps in the workflow
	// - abort: Abort the entire workflow execution
	// - continue: Continue to the next step
	// +kubebuilder:validation:Enum=skip_remaining;abort;continue
	// +kubebuilder:default=abort
	// +optional
	Action string `json:"action,omitempty" yaml:"action,omitempty"`
}

// OutputConfig defines the structured output schema for a composite tool workflow.
// This follows the same pattern as the Parameters field, defining both the
// MCP output schema (type, description) and runtime value construction (value, default).
// +kubebuilder:object:generate=true
// +gendoc
type OutputConfig struct {
	// Properties defines the output properties.
	// Map key is the property name, value is the property definition.
	Properties map[string]OutputProperty `json:"properties" yaml:"properties"`

	// Required lists property names that must be present in the output.
	// +optional
	Required []string `json:"required,omitempty" yaml:"required,omitempty"`
}

// OutputProperty defines a single output property.
// For non-object types, Value is required.
// For object types, either Value or Properties must be specified (but not both).
// +kubebuilder:object:generate=true
// +gendoc
type OutputProperty struct {
	// Type is the JSON Schema type: "string", "integer", "number", "boolean", "object", "array"
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Enum=string;integer;number;boolean;object;array
	Type string `json:"type" yaml:"type"`

	// Description is a human-readable description exposed to clients and models
	// +optional
	Description string `json:"description" yaml:"description"`

	// Value is a template string for constructing the runtime value.
	// For object types, this can be a JSON string that will be deserialized.
	// Supports template syntax: {{.steps.step_id.output.field}}, {{.params.param_name}}
	// +optional
	Value string `json:"value,omitempty" yaml:"value,omitempty"`

	// Properties defines nested properties for object types.
	// Each nested property has full metadata (type, description, value/properties).
	// +optional
	// +kubebuilder:pruning:PreserveUnknownFields
	// +kubebuilder:validation:Type=object
	// +kubebuilder:validation:Schemaless
	Properties map[string]OutputProperty `json:"properties,omitempty" yaml:"properties,omitempty"`

	// Default is the fallback value if template expansion fails.
	// Type coercion is applied to match the declared Type.
	// +optional
	// +kubebuilder:pruning:PreserveUnknownFields
	// +kubebuilder:validation:Schemaless
	Default thvjson.Any `json:"default,omitempty" yaml:"default,omitempty"`

	// propertiesErr records why Properties did not decode; see UnmarshalJSON.
	propertiesErr string `json:"-"` //nolint:revive // controller-gen requires a json tag on every field
}

// MaxOutputPropertyDepth is the deepest nesting level an output property may
// have, counting a top-level property as level 0. The composer rejects deeper
// properties, and OutputProperty.UnmarshalJSON stops decoding below it.
const MaxOutputPropertyDepth = 10

// UnmarshalJSON decodes an OutputProperty without failing on its nested
// properties. The CRD schema cannot describe Properties, because the type is
// recursive, so the apiserver stores any JSON there. A value that failed to
// decode would fail the operator's typed list of the whole kind and stall
// reconciliation of every object of that kind. Instead Properties is left
// empty and ValidateOutputDecoded reports the error. Decoding stops at
// MaxOutputPropertyDepth, so deep nesting costs at most that many passes over
// the data rather than one per level.
func (p *OutputProperty) UnmarshalJSON(data []byte) error {
	return p.decode(data, 0)
}

// decode decodes a property that sits depth levels below a top-level one.
func (p *OutputProperty) decode(data []byte, depth int) error {
	type plain OutputProperty
	var v struct {
		plain
		Properties json.RawMessage `json:"properties,omitempty"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*p = OutputProperty(v.plain)
	if len(v.Properties) == 0 {
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(v.Properties, &raw); err != nil {
		p.propertiesErr = describeDecodeError(err)
		return nil
	}
	if len(raw) == 0 {
		return nil
	}
	if depth >= MaxOutputPropertyDepth {
		p.propertiesErr = fmt.Sprintf("properties are nested more than %d levels deep", MaxOutputPropertyDepth)
		return nil
	}
	props := make(map[string]OutputProperty, len(raw))
	for _, name := range slices.Sorted(maps.Keys(raw)) {
		var prop OutputProperty
		if err := prop.decode(raw[name], depth+1); err != nil {
			p.propertiesErr = fmt.Sprintf("property %q %s", name, describeDecodeError(err))
			return nil
		}
		props[name] = prop
	}
	p.Properties = props
	return nil
}

// describeDecodeError says what was wrong with a value that did not decode,
// without the Go types that encoding/json names.
func describeDecodeError(err error) string {
	var typeErr *json.UnmarshalTypeError
	if !errors.As(err, &typeErr) {
		return "is not valid JSON"
	}
	got := "a " + typeErr.Value
	if typeErr.Value == "array" || typeErr.Value == "object" {
		got = "an " + typeErr.Value
	}
	if typeErr.Field == "" {
		return "must be a JSON object, not " + got
	}
	return fmt.Sprintf("field %q must be a %s, not %s", typeErr.Field, typeErr.Type, got)
}

// OptimizerConfig configures the MCP optimizer.
// When enabled, vMCP exposes only find_tool and call_tool operations to clients
// instead of all backend tools directly.
//
// +kubebuilder:object:generate=true
// +kubebuilder:validation:XValidation:rule="!has(self.embeddingHeaders) || (has(self.embeddingProvider) && self.embeddingProvider == 'openai')",message="embeddingHeaders is only supported when embeddingProvider is 'openai'"
// +kubebuilder:validation:XValidation:rule=`!has(self.embeddingHeaders) || self.embeddingHeaders.all(k, k.matches('^[!#$%&\\x27*+.^_\\x60|~0-9A-Za-z-]+$') && !(k.lowerAscii() in ['authorization', 'content-type']))`,message="embeddingHeaders names must be valid HTTP header names and must not include Authorization or Content-Type"
// +gendoc
//
//nolint:lll // CEL validation rules exceed line length limit
type OptimizerConfig struct {
	// EmbeddingService is the full base URL of the embedding service endpoint
	// (e.g., http://my-embedding.default.svc.cluster.local:8080) for semantic
	// tool discovery.
	//
	// In a Kubernetes environment, it is more convenient to use the
	// VirtualMCPServerSpec.EmbeddingServerRef field instead of setting this
	// directly. EmbeddingServerRef references an EmbeddingServer CRD by name,
	// and the operator automatically resolves the referenced resource's
	// Status.URL to populate this field. This provides managed lifecycle
	// (the operator watches the EmbeddingServer for readiness and URL changes)
	// and avoids hardcoding service URLs in the config. If both
	// EmbeddingServerRef and this field are set, EmbeddingServerRef takes
	// precedence and this value is overridden with a warning.
	// +optional
	EmbeddingService string `json:"embeddingService,omitempty" yaml:"embeddingService,omitempty"`

	// EmbeddingServiceTimeout is the HTTP request timeout for calls to the embedding service.
	// Defaults to 30s if not specified.
	// +kubebuilder:default="30s"
	// +optional
	EmbeddingServiceTimeout Duration `json:"embeddingServiceTimeout,omitempty" yaml:"embeddingServiceTimeout,omitempty"`

	// EmbeddingProvider selects the wire protocol used to talk to the embedding
	// service. "tei" speaks the HuggingFace Text Embeddings Inference API;
	// "openai" speaks the OpenAI-compatible /embeddings API, which lets the
	// optimizer use OpenAI, Azure OpenAI, or another OpenAI-compatible gateway.
	// Defaults to "tei" when empty.
	//
	// The "openai" provider reads EmbeddingService directly and cannot be combined
	// with EmbeddingServerRef, which provisions a managed TEI server; the operator
	// rejects that combination at admission.
	// +kubebuilder:validation:Enum=tei;openai
	// +kubebuilder:default="tei"
	// +optional
	EmbeddingProvider string `json:"embeddingProvider,omitempty" yaml:"embeddingProvider,omitempty"`

	// EmbeddingModel is the model name requested from the embedding service
	// (e.g. "text-embedding-3-small"). Required when EmbeddingProvider is
	// "openai". Ignored for the "tei" provider, where the model is fixed by the
	// running TEI container.
	//
	// The API key for an OpenAI-compatible service is not configured here: it is
	// read from the OPENAI_API_KEY environment variable so the secret never
	// lands in a CRD spec or ConfigMap. An empty key omits the Authorization
	// header, which supports keyless in-cluster gateways.
	// +optional
	EmbeddingModel string `json:"embeddingModel,omitempty" yaml:"embeddingModel,omitempty"`

	// EmbeddingHeaders holds additional HTTP headers sent with every embedding
	// request. Only supported when EmbeddingProvider is "openai". Values are
	// stored in plain text and must not contain secrets; Authorization
	// (derived from OPENAI_API_KEY) and Content-Type cannot be set.
	// +kubebuilder:validation:MaxProperties=32
	// +optional
	EmbeddingHeaders map[string]EmbeddingHeaderValue `json:"embeddingHeaders,omitempty" yaml:"embeddingHeaders,omitempty"`

	// MaxToolsToReturn is the maximum number of tool results returned by a search query.
	// Defaults to 8 if not specified or zero.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=50
	// +optional
	MaxToolsToReturn int `json:"maxToolsToReturn,omitempty" yaml:"maxToolsToReturn,omitempty"`

	// HybridSearchSemanticRatio controls the balance between semantic (meaning-based)
	// and keyword search results. 0.0 = all keyword, 1.0 = all semantic.
	// Defaults to "0.5" if not specified or empty.
	// Serialized as a string because CRDs do not support float types portably.
	// +kubebuilder:validation:Pattern=`^([0-9]*[.])?[0-9]+$`
	// +optional
	HybridSearchSemanticRatio string `json:"hybridSearchSemanticRatio,omitempty" yaml:"hybridSearchSemanticRatio,omitempty"`

	// SemanticDistanceThreshold is the maximum distance for semantic search results.
	// Results exceeding this threshold are filtered out from semantic search.
	// This threshold does not apply to keyword search.
	// Range: 0 = identical, 2 = completely unrelated.
	// Defaults to "1.0" if not specified or empty.
	// Serialized as a string because CRDs do not support float types portably.
	// +kubebuilder:validation:Pattern=`^([0-9]*[.])?[0-9]+$`
	// +optional
	SemanticDistanceThreshold string `json:"semanticDistanceThreshold,omitempty" yaml:"semanticDistanceThreshold,omitempty"`
}

// EmbeddingHeaderValue is a custom embedding request header value: 1 to 8192
// characters with no control characters other than tab.
// +kubebuilder:validation:MinLength=1
// +kubebuilder:validation:MaxLength=8192
// +kubebuilder:validation:Pattern=`^[^\x00-\x08\x0A-\x1F\x7F]*$`
type EmbeddingHeaderValue string

// CodeModeConfig configures vMCP code mode (the execute_tool_script virtual tool).
// When enabled, agents can submit a Starlark script that calls multiple backend tools
// server-side — with loops, conditionals, and parallel() fan-out — and receive a single
// aggregated result, collapsing many tool-call round-trips into one.
// +kubebuilder:object:generate=true
// +gendoc
type CodeModeConfig struct {
	// Enabled turns code mode on. When false (the default), execute_tool_script is not
	// advertised in tools/list and scripts cannot be executed.
	// +optional
	Enabled bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`

	// StepLimit is the maximum number of Starlark execution steps per script. It bounds
	// runaway loops and computation. Defaults to 100000 if unset or zero.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=100000
	// +optional
	StepLimit int64 `json:"stepLimit,omitempty" yaml:"stepLimit,omitempty"`

	// ParallelMaxConcurrency caps the number of goroutines a script's parallel() builtin
	// may run concurrently. Defaults to 10 if unset or zero.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=10
	// +optional
	ParallelMaxConcurrency int `json:"parallelMaxConcurrency,omitempty" yaml:"parallelMaxConcurrency,omitempty"`

	// ToolCallTimeout bounds each individual backend tool call made from within a script.
	// A call exceeding it is cancelled and surfaces a timeout error to the script.
	// Defaults to 30s if unset.
	// +kubebuilder:default="30s"
	// +optional
	ToolCallTimeout Duration `json:"toolCallTimeout,omitempty" yaml:"toolCallTimeout,omitempty"`

	// Sandbox runs every script in a separate process with a 128 MiB memory limit
	// (enforced on Linux), so a script cannot exhaust vMCP's memory. Defaults to true.
	// Setting it to false runs scripts inside the vMCP process with no memory bound:
	// one script can then allocate until the pod is OOM-killed, failing every request
	// it serves. Disable it only when every client that can call execute_tool_script is
	// fully trusted.
	// +kubebuilder:default=true
	// +optional
	Sandbox *bool `json:"sandbox,omitempty" yaml:"sandbox,omitempty"`

	// MaxConcurrentScripts caps how many sandboxed scripts run at once on this vMCP
	// server; another script waits for a free slot until its deadline. A script holds
	// its slot until it ends, including while it waits on backends. Defaults to 2 if
	// unset. Zero removes the cap: scripts then use up to 128 MiB each with no bound
	// on the total, so size the pod's memory limit for the expected number of
	// concurrent scripts. Applies only when sandbox is enabled.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:default=2
	// +optional
	MaxConcurrentScripts *int `json:"maxConcurrentScripts,omitempty" yaml:"maxConcurrentScripts,omitempty"`
}

// SessionStorageConfig configures session storage for stateful horizontal scaling.
// The Redis password is not stored here; it is injected as the THV_SESSION_REDIS_PASSWORD
// environment variable by the operator when spec.sessionStorage.passwordRef is set.
// +kubebuilder:object:generate=true
// +gendoc
type SessionStorageConfig struct {
	// Provider is the session storage backend type.
	// +kubebuilder:validation:Enum=memory;redis
	// +kubebuilder:validation:Required
	Provider string `json:"provider" yaml:"provider"`

	// Address is the Redis server address (required when provider is redis).
	// +optional
	Address string `json:"address,omitempty" yaml:"address,omitempty"`

	// DB is the Redis database number.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:default=0
	// +kubebuilder:validation:Maximum=2147483647
	// +optional
	DB int32 `json:"db,omitempty" yaml:"db,omitempty"`

	// KeyPrefix is an optional prefix for all Redis keys used by ToolHive.
	// +optional
	KeyPrefix string `json:"keyPrefix,omitempty" yaml:"keyPrefix,omitempty"`

	// TLS enables TLS for session storage and rate limiting. An empty
	// configuration verifies the Redis server using system roots.
	// On Kubernetes, set spec.sessionStorage.tls instead: the operator derives this
	// field from it and rejects a value set under spec.config.sessionStorage.
	// +optional
	TLS *redisconfig.TLSConfig `json:"tls,omitempty" yaml:"tls,omitempty"`
}

// Validator validates configuration.
type Validator interface {
	// Validate checks if the configuration is valid.
	// Returns detailed validation errors.
	Validate(cfg *Config) error
}

// Loader loads configuration from a source.
type Loader interface {
	// Load loads configuration from the source.
	Load() (*Config, error)
}
