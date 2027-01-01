// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package vmcpconfig provides conversion logic from VirtualMCPServer CRD to vmcp Config
package vmcpconfig

import (
	"cmp"
	"context"
	"fmt"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/controllerutil"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/oidc"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/spectoconfig"
	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/authserver/upstreamfilter"
	"github.com/stacklok/toolhive/pkg/runner"
	"github.com/stacklok/toolhive/pkg/telemetry"
	"github.com/stacklok/toolhive/pkg/vmcp/auth/converters"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	vmcpconfig "github.com/stacklok/toolhive/pkg/vmcp/config"
)

const (
	// authzLabelValueInline is the string value for inline authz configuration
	authzLabelValueInline = "inline"
	// AuthzConfigTypeCedarV1 is the MCPAuthzConfig.spec.type value for the Cedar
	// authorizer. vMCP's incoming-auth middleware is hard-coded to Cedar, so both
	// the converter and the VirtualMCPServer controller only resolve shared-config
	// references of this type; any other type fails fast.
	AuthzConfigTypeCedarV1 = "cedarv1"
	// conflictResolutionPrefix is the string value for prefix conflict resolution strategy
	conflictResolutionPrefix = "prefix"
	// vmcpOIDCClientSecretEnvVar is the environment variable name for the OIDC client secret.
	// The deployment controller mounts secrets as environment variables with this name.
	//nolint:gosec // This is an environment variable name, not a credential
	vmcpOIDCClientSecretEnvVar = "VMCP_OIDC_CLIENT_SECRET"
)

// Converter converts VirtualMCPServer CRD specs to vmcp Config
type Converter struct {
	oidcResolver oidc.Resolver
	k8sClient    client.Client
	defaultRedis *controllerutil.DefaultRedisConfig
}

// ConverterOption configures a Converter's injected dependencies.
type ConverterOption func(*Converter)

// WithDefaultRedisConfig supplies the read-only global Redis snapshot loaded at
// operator startup. Nil disables the global fallback. It does not read Secrets or
// connect to Redis; the controller projects referenced Secrets into workloads.
func WithDefaultRedisConfig(defaults *controllerutil.DefaultRedisConfig) ConverterOption {
	return func(c *Converter) {
		c.defaultRedis = defaults
	}
}

// DelegateClientConfigValidationError marks an invalid delegate-client
// configuration after its effective scopes and audiences have been derived.
// Controllers can surface it as a terminal spec error rather than retrying.
type DelegateClientConfigValidationError struct {
	Err error
}

func (e *DelegateClientConfigValidationError) Error() string {
	return e.Err.Error()
}

func (e *DelegateClientConfigValidationError) Unwrap() error {
	return e.Err
}

// NewConverter creates a new Converter instance.
// oidcResolver is required and used to resolve OIDC configuration from various sources
// (kubernetes, configMap, inline). Use a mock resolver in tests.
// k8sClient is required for resolving MCPToolConfig references and fetching referenced
// VirtualMCPCompositeToolDefinition resources.
// Without WithDefaultRedisConfig, only explicit session storage is configured;
// conversion does not read the operator's environment.
// Returns an error if oidcResolver or k8sClient is nil.
func NewConverter(oidcResolver oidc.Resolver, k8sClient client.Client, options ...ConverterOption) (*Converter, error) {
	if oidcResolver == nil {
		return nil, fmt.Errorf("oidcResolver is required")
	}
	if k8sClient == nil {
		return nil, fmt.Errorf("k8sClient is required")
	}
	c := &Converter{
		oidcResolver: oidcResolver,
		k8sClient:    k8sClient,
	}
	for _, option := range options {
		option(c)
	}
	return c, nil
}

// Convert converts VirtualMCPServer CRD spec to a vmcp Config and an optional
// auth server RunConfig.
//
// The conversion starts with a DeepCopy of the embedded config.Config from the CRD spec.
// This ensures that simple fields (like Optimizer, Metadata, etc.) are automatically
// passed through without explicit mapping. Only fields that require special handling
// (auth, aggregation, composite tools, telemetry) are explicitly converted below.
//
// telemetryCfg is the already-fetched MCPTelemetryConfig (nil when not referenced).
// It is passed in by the controller to avoid redundant API calls; normalizeTelemetry
// uses it directly instead of re-fetching.
//
// The returned Config is the serializable vMCP config. The RunConfig is non-nil only
// when AuthServerConfig is set on the VirtualMCPServer spec.
func (c *Converter) Convert(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	telemetryCfg *mcpv1beta1.MCPTelemetryConfig,
) (*vmcpconfig.Config, *authserver.RunConfig, error) {
	// Start with a deep copy of the embedded config for automatic field passthrough.
	// This ensures new fields added to config.Config are automatically included
	// without requiring explicit mapping in this converter.
	config := vmcp.Spec.Config.DeepCopy()

	// Promoted top-level field takes precedence over spec.config.passthroughHeaders.
	if len(vmcp.Spec.PassthroughHeaders) > 0 {
		config.PassthroughHeaders = vmcp.Spec.PassthroughHeaders
	}

	// Promoted top-level field. Admission rejects setting it together with
	// spec.config.instructions, which otherwise passes through as is.
	config.Instructions = cmp.Or(vmcp.Spec.Instructions.DeepCopy(), config.Instructions)

	config.AllowCredentialHeaderPassthrough = allowCredentialHeaderPassthrough(vmcp)

	// Override name with the CR name (authoritative source)
	config.Name = vmcp.Name

	// Set group from spec.groupRef (authoritative source for operator)
	config.Group = vmcp.ResolveGroupName()

	// Convert IncomingAuth - required field, no defaults
	if vmcp.Spec.IncomingAuth != nil {
		incomingAuth, err := c.convertIncomingAuth(ctx, vmcp)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to convert incoming auth: %w", err)
		}
		config.IncomingAuth = incomingAuth
	}

	// Convert OutgoingAuth - always set with defaults if not specified
	outgoingAuth, err := c.convertOutgoingAuthWithDefaults(ctx, vmcp)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to convert outgoing auth: %w", err)
	}
	config.OutgoingAuth = outgoingAuth

	// Convert Aggregation - always set with defaults if not specified
	agg, err := c.convertAggregationWithDefaults(ctx, vmcp)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to convert aggregation config: %w", err)
	}
	config.Aggregation = agg

	// Convert CompositeTools (inline and referenced)
	compositeTools, err := c.convertAllCompositeTools(ctx, vmcp)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to convert composite tools: %w", err)
	}
	if len(compositeTools) > 0 {
		config.CompositeTools = compositeTools
	}

	// Use Operational from spec.config directly
	config.Operational = vmcp.Spec.Config.Operational

	// Normalize telemetry config: prefer TelemetryConfigRef (shared MCPTelemetryConfig resource),
	// The inline config.telemetry field is no longer read by the operator.
	normalizedTelemetry := c.normalizeTelemetry(ctx, vmcp, telemetryCfg)
	config.Telemetry = normalizedTelemetry

	applyAudit(config, vmcp)

	config.SessionStorage, err = convertSessionStorage(vmcp, c.defaultRedis)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to convert session storage: %w", err)
	}

	// Apply operational defaults (fills missing values)
	config.EnsureOperationalDefaults()

	var authServerRC *authserver.RunConfig
	// Convert inline AuthServerConfig if specified.
	if vmcp.Spec.AuthServerConfig != nil {
		rc, err := c.convertAuthServerConfig(vmcp, config)
		if err != nil {
			if len(vmcp.Spec.AuthServerConfig.DelegateClients) > 0 {
				return nil, nil, &DelegateClientConfigValidationError{Err: err}
			}
			return nil, nil, fmt.Errorf("failed to convert auth server config: %w", err)
		}
		authServerRC = rc
	}

	return config, authServerRC, nil
}

// allowCredentialHeaderPassthrough resolves the credential-passthrough opt-in.
// The promoted top-level field only ever enables; neither level can switch the
// other off.
func allowCredentialHeaderPassthrough(vmcp *mcpv1beta1.VirtualMCPServer) bool {
	return vmcp.Spec.AllowCredentialHeaderPassthrough || vmcp.Spec.Config.AllowCredentialHeaderPassthrough
}

// convertIncomingAuth converts IncomingAuthConfig from CRD to vmcp config.
func (c *Converter) convertIncomingAuth(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
) (*vmcpconfig.IncomingAuthConfig, error) {
	oidcConfig, err := c.resolveOIDCConfig(ctx, vmcp)
	if err != nil {
		return nil, err
	}

	incoming := &vmcpconfig.IncomingAuthConfig{
		Type:               vmcp.Spec.IncomingAuth.Type,
		OIDC:               oidcConfig,
		ScopeAuthorization: vmcp.Spec.IncomingAuth.ScopeAuthorization.DeepCopy(),
	}

	// Convert authorization configuration. The inline/configMap authzConfig and
	// the shared authzConfigRef are mutually exclusive (enforced by CRD
	// XValidation). Guard here too so enforcement never depends solely on
	// apiserver CEL: if both are set, fail loud rather than silently letting one
	// override the other.
	if vmcp.Spec.IncomingAuth.AuthzConfig != nil && vmcp.Spec.IncomingAuth.AuthzConfigRef != nil {
		return nil, fmt.Errorf("authzConfig and authzConfigRef are mutually exclusive")
	}

	switch {
	case vmcp.Spec.IncomingAuth.AuthzConfig != nil:
		authz, err := c.convertAuthzConfig(ctx, vmcp)
		if err != nil {
			return nil, err
		}
		incoming.Authz = authz
	case vmcp.Spec.IncomingAuth.AuthzConfigRef != nil:
		authz, err := c.resolveAuthzConfigRef(ctx, vmcp)
		if err != nil {
			return nil, err
		}
		incoming.Authz = authz
	}

	return incoming, nil
}

// resolveAuthzConfigRef resolves a referenced MCPAuthzConfig
// (spec.incomingAuth.authzConfigRef) into a vmcpconfig.AuthzConfig.
//
// Only cedarv1 is supported today: vMCP's incoming-auth middleware hard-codes
// the Cedar authorizer (pkg/vmcp/auth/factory/incoming.go), so a non-Cedar
// reference fails fast here with a clear error rather than being carried through
// as inert config that would fail later with an opaque message. Generalising the
// vMCP runtime to other backends is tracked as a separate follow-up.
//
// The referenced config must exist and be Valid; otherwise an error is returned
// and the caller stops the conversion (and, in the controller, the reconcile).
func (c *Converter) resolveAuthzConfigRef(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
) (*vmcpconfig.AuthzConfig, error) {
	ref := vmcp.Spec.IncomingAuth.AuthzConfigRef

	authzConfig, err := controllerutil.GetAuthzConfigForWorkload(ctx, c.k8sClient, vmcp.Namespace, ref)
	if err != nil {
		return nil, err
	}
	if err := controllerutil.ValidateAuthzConfigReady(authzConfig); err != nil {
		return nil, err
	}

	if authzConfig.Spec.Type != AuthzConfigTypeCedarV1 {
		return nil, fmt.Errorf(
			"MCPAuthzConfig type %q is not yet supported for VirtualMCPServer; only %s is supported",
			authzConfig.Spec.Type, AuthzConfigTypeCedarV1)
	}

	cfg, err := controllerutil.BuildAuthzConfigFromRef(authzConfig)
	if err != nil {
		return nil, err
	}
	opts, err := controllerutil.ExtractCedarAuthzOptions(cfg)
	if err != nil {
		return nil, fmt.Errorf("MCPAuthzConfig %s/%s is not a Cedar config: %w",
			authzConfig.Namespace, authzConfig.Name, err)
	}

	authz := &vmcpconfig.AuthzConfig{
		Type:              "cedar",
		Policies:          opts.Policies,
		EntitiesJSON:      opts.EntitiesJSON,
		GroupClaimName:    opts.GroupClaimName,
		RoleClaimName:     opts.RoleClaimName,
		GroupEntityType:   opts.GroupEntityType,
		MultiValuedClaims: opts.MultiValuedClaims,
	}

	// PrimaryUpstreamProvider is an auth-server (control-plane) property resolved
	// from spec.authServerConfig, not from the shared MCPAuthzConfig payload —
	// identical to the inline/configMap path (convertAuthzConfig), which also does
	// not copy opts.PrimaryUpstreamProvider. resolvePrimaryUpstreamProvider is the
	// sole authority so a data-plane config author cannot pick the trusted upstream.
	if err := c.resolvePrimaryUpstreamProvider(vmcp, authz); err != nil {
		return nil, err
	}

	return authz, nil
}

// convertAuthzConfig resolves the AuthzConfig from either the inline spec or a
// referenced ConfigMap and applies spec-level overrides for the source-agnostic
// Cedar JWT-claim mapping fields (GroupClaimName, RoleClaimName,
// GroupEntityType, MultiValuedClaims) through
// controllerutil.ApplyClaimMappingOverridesToOptions, the same precedence
// helper the MCPServer/MCPRemoteProxy runner path uses. PrimaryUpstreamProvider
// lives on spec.authServerConfig.primaryUpstreamProvider and is resolved
// separately by resolvePrimaryUpstreamProvider. The ConfigMap path uses the
// shared loader so the same fetch/parse/validate path is exercised here as in
// the runner flow.
func (c *Converter) convertAuthzConfig(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
) (*vmcpconfig.AuthzConfig, error) {
	authzRef := vmcp.Spec.IncomingAuth.AuthzConfig

	// Both "inline" and "configMap" map to vmcp "cedar"; the difference is the
	// source the policies are loaded from. Unknown values are rejected by the
	// default arm of the switch below.
	authz := &vmcpconfig.AuthzConfig{Type: "cedar"}

	// Inline sources carry no claim-mapping baseline, so only the spec-level
	// fields apply. The ConfigMap arm replaces this with the ConfigMap values
	// overlaid by the spec.
	claimMapping := controllerutil.ApplyClaimMappingOverridesToOptions(nil, authzRef)

	// Pull policy content from the chosen source.
	switch authzRef.Type {
	case authzLabelValueInline:
		if authzRef.Inline != nil {
			authz.Policies = authzRef.Inline.Policies
			authz.EntitiesJSON = authzRef.Inline.EntitiesJSON
		}

	case mcpv1beta1.AuthzConfigTypeConfigMap:
		loaded, err := controllerutil.LoadAuthzConfigFromConfigMap(ctx, c.k8sClient, vmcp.Namespace, authzRef)
		if err != nil {
			return nil, err
		}
		opts, err := controllerutil.ExtractCedarAuthzOptions(loaded)
		if err != nil {
			return nil, fmt.Errorf("authz ConfigMap %s/%s is not a Cedar config: %w",
				vmcp.Namespace, authzRef.ConfigMap.Name, err)
		}
		authz.Policies = opts.Policies
		authz.EntitiesJSON = opts.EntitiesJSON
		// ConfigMap-supplied JWT-claim mapping values are the baseline and the
		// spec wins when both are set: the spec is the control-plane source of
		// truth and the ConfigMap is data-plane content that may be written by
		// an external controller. PrimaryUpstreamProvider is an auth-server
		// property (spec.authServerConfig.primaryUpstreamProvider) so it is not
		// read from the ConfigMap payload here.
		claimMapping = controllerutil.ApplyClaimMappingOverridesToOptions(opts, authzRef)

	default:
		// Defense in depth. The CRD enum (configMap;inline) blocks unknown
		// values at admission today, but the converter is also reachable from
		// CLI dry-runs, webhooks, and test harnesses where a stale schema or
		// a future authz source could slip through. Failing here keeps Cedar
		// from being constructed with an empty policy set (which silently
		// denies every request).
		return nil, fmt.Errorf("unsupported authz config type %q", authzRef.Type)
	}

	authz.GroupClaimName = claimMapping.GroupClaimName
	authz.RoleClaimName = claimMapping.RoleClaimName
	authz.GroupEntityType = claimMapping.GroupEntityType
	authz.MultiValuedClaims = claimMapping.MultiValuedClaims

	if err := c.resolvePrimaryUpstreamProvider(vmcp, authz); err != nil {
		return nil, err
	}

	return authz, nil
}

// resolvePrimaryUpstreamProvider finalises authz.PrimaryUpstreamProvider.
// Precedence:
//
//  1. spec.authServerConfig.primaryUpstreamProvider (canonical home).
//  2. spec.incomingAuth.authzConfig.inline.primaryUpstreamProvider (deprecated,
//     read for backward compatibility).
//  3. First entry of spec.authServerConfig.upstreamProviders, auto-selected.
//
// The resolved value is validated against the declared embedded auth server
// upstreams; an unresolvable value is rejected.
//
// validateAuthzUpstreamAvailable in virtualmcpserver_controller.go is the
// primary user-facing fail-loud point for explicit-provider misconfigurations
// and also emits the deprecation Warning event. The defense-in-depth check
// here ensures Convert cannot produce an unresolvable PrimaryUpstreamProvider
// even if invoked outside the reconcile flow (CLI dry-run, webhook, test
// harness).
//
// Leaving PrimaryUpstreamProvider empty (no upstreams configured AND no
// explicit override) lets Cedar fall back to claims from the ToolHive-issued
// token, which matches the historical behaviour before embedded auth servers
// were supported.
func (*Converter) resolvePrimaryUpstreamProvider(
	vmcp *mcpv1beta1.VirtualMCPServer,
	authz *vmcpconfig.AuthzConfig,
) error {
	explicit, _ := vmcp.ExplicitPrimaryUpstreamProvider()
	if explicit != "" {
		resolved := authserver.ResolveUpstreamName(explicit)
		if vmcp.Spec.AuthServerConfig == nil {
			return fmt.Errorf(
				"authz primaryUpstreamProvider %q set without an embedded auth server "+
					"(spec.authServerConfig must be configured)", explicit)
		}
		matched := false
		for _, up := range vmcp.Spec.AuthServerConfig.UpstreamProviders {
			if authserver.ResolveUpstreamName(up.Name) == resolved {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf(
				"authz primaryUpstreamProvider %q does not match any upstream declared "+
					"on spec.authServerConfig.upstreamProviders", explicit)
		}
		authz.PrimaryUpstreamProvider = resolved
		return nil
	}

	if vmcp.Spec.AuthServerConfig != nil && len(vmcp.Spec.AuthServerConfig.UpstreamProviders) > 0 {
		authz.PrimaryUpstreamProvider = authserver.ResolveUpstreamName(
			vmcp.Spec.AuthServerConfig.UpstreamProviders[0].Name,
		)
	}
	return nil
}

// resolveOIDCConfig resolves OIDC configuration from an MCPOIDCConfig reference.
// Returns nil when no OIDC config is present.
// Fails closed: returns an error when OIDC is configured but resolution fails,
// preventing deployment without authentication when OIDC is explicitly requested.
func (c *Converter) resolveOIDCConfig(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
) (*vmcpconfig.OIDCConfig, error) {
	if vmcp.Spec.IncomingAuth == nil {
		return nil, nil
	}

	ctxLogger := log.FromContext(ctx)

	// Resolve from MCPOIDCConfig reference
	if vmcp.Spec.IncomingAuth.OIDCConfigRef != nil {
		oidcCfg, err := controllerutil.GetOIDCConfigForServer(
			ctx, c.k8sClient, vmcp.Namespace, vmcp.Spec.IncomingAuth.OIDCConfigRef)
		if err != nil {
			return nil, fmt.Errorf("failed to get MCPOIDCConfig %s: %w",
				vmcp.Spec.IncomingAuth.OIDCConfigRef.Name, err)
		}
		resolved, err := c.oidcResolver.ResolveFromConfigRef(
			ctx, vmcp.Spec.IncomingAuth.OIDCConfigRef, oidcCfg,
			vmcp.Name, vmcp.Namespace, vmcp.GetProxyPort())
		if err != nil {
			ctxLogger.Error(err, "failed to resolve OIDC config from MCPOIDCConfig",
				"vmcp", vmcp.Name,
				"namespace", vmcp.Namespace,
				"oidcConfigRef", vmcp.Spec.IncomingAuth.OIDCConfigRef.Name)
			return nil, fmt.Errorf("OIDC resolution failed from MCPOIDCConfig %q: %w",
				vmcp.Spec.IncomingAuth.OIDCConfigRef.Name, err)
		}
		return mapResolvedOIDCToVmcpConfigFromRef(resolved, oidcCfg), nil
	}

	return nil, nil
}

// mapResolvedOIDCToVmcpConfigFromRef maps from oidc.OIDCConfig (resolved by the OIDC resolver)
// to vmcpconfig.OIDCConfig when using an MCPOIDCConfig reference.
// Client secret detection uses the MCPOIDCConfig's inline config rather than OIDCConfigRef.
func mapResolvedOIDCToVmcpConfigFromRef(
	resolved *oidc.OIDCConfig,
	oidcCfg *mcpv1beta1.MCPOIDCConfig,
) *vmcpconfig.OIDCConfig {
	if resolved == nil {
		return nil
	}

	config := &vmcpconfig.OIDCConfig{
		Issuer:                          resolved.Issuer,
		ClientID:                        resolved.ClientID,
		Audience:                        resolved.Audience,
		RequiredSubject:                 resolved.RequiredSubject,
		RequiredSubjectPrefix:           resolved.RequiredSubjectPrefix,
		Resource:                        resolved.ResourceURL,
		JWKSURL:                         resolved.JWKSURL,
		IntrospectionURL:                resolved.IntrospectionURL,
		ProtectedResourceAllowPrivateIP: resolved.ProtectedResourceAllowPrivateIP,
		JwksAllowPrivateIP:              resolved.JWKSAllowPrivateIP,
		InsecureAllowHTTP:               resolved.InsecureAllowHTTP,
		Scopes:                          resolved.Scopes,
		CABundlePath:                    resolved.ThvCABundlePath,
		JWKSAuthTokenPath:               resolved.JWKSAuthTokenPath,
		TokenHeader:                     resolved.TokenHeader,
	}

	// MCPOIDCConfig inline type may have a client secret
	if oidcCfg != nil &&
		oidcCfg.Spec.Type == mcpv1beta1.MCPOIDCConfigTypeInline &&
		oidcCfg.Spec.Inline != nil &&
		oidcCfg.Spec.Inline.ClientSecretRef != nil {
		config.ClientSecretEnv = vmcpOIDCClientSecretEnvVar
	}

	return config
}

// normalizeTelemetry resolves and normalizes the telemetry config from a
// pre-fetched MCPTelemetryConfig. Returns nil when TelemetryConfigRef is not set.
// The Config.Telemetry field is still valid for standalone CLI deployments but is
// no longer read by the operator — use TelemetryConfigRef instead.
func (*Converter) normalizeTelemetry(
	_ context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	telemetryCfg *mcpv1beta1.MCPTelemetryConfig,
) *telemetry.Config {
	if vmcp.Spec.TelemetryConfigRef != nil && telemetryCfg != nil {
		return spectoconfig.NormalizeMCPTelemetryConfig(
			&telemetryCfg.Spec, vmcp.Spec.TelemetryConfigRef.ServiceName, vmcp.Name)
	}
	return nil
}

// applyAudit takes the audit config from spec.config when it is enabled and
// defaults its component to the VirtualMCPServer name.
func applyAudit(config *vmcpconfig.Config, vmcp *mcpv1beta1.VirtualMCPServer) {
	if vmcp.Spec.Config.Audit != nil && vmcp.Spec.Config.Audit.Enabled {
		config.Audit = vmcp.Spec.Config.Audit
	}

	if config.Audit != nil && config.Audit.Component == "" {
		config.Audit.Component = vmcp.Name
	}
}

// convertSessionStorage populates SessionStorage from the VirtualMCPServer spec.
// Uses the injected global Redis default for absent or non-Redis storage,
// preserving the existing VirtualMCPServer fallback policy.
// The key prefix is always scoped to this VirtualMCPServer, so vMCPs that share
// a Redis never resume, rewrite or delete each other's session records.
// PasswordRef is K8s-specific and is resolved separately; the password is injected
// as the THV_SESSION_REDIS_PASSWORD environment variable by the deployment builder.
func convertSessionStorage(
	vmcp *mcpv1beta1.VirtualMCPServer, defaults *controllerutil.DefaultRedisConfig,
) (*vmcpconfig.SessionStorageConfig, error) {
	keyPrefix := func(base string) (string, error) {
		return runner.ScopedSessionKeyPrefix(cmp.Or(base, vmcpconfig.DefaultSessionKeyPrefix),
			runner.SessionKeyKindVirtualMCPServer, vmcp.Namespace, vmcp.Name)
	}
	if vmcp.Spec.SessionStorage != nil &&
		vmcp.Spec.SessionStorage.Provider == mcpv1beta1.SessionStorageProviderRedis {
		prefix, err := keyPrefix(vmcp.Spec.SessionStorage.KeyPrefix)
		if err != nil {
			return nil, err
		}
		return &vmcpconfig.SessionStorageConfig{
			Provider:  vmcp.Spec.SessionStorage.Provider,
			Address:   vmcp.Spec.SessionStorage.Address,
			DB:        vmcp.Spec.SessionStorage.DB,
			KeyPrefix: prefix,
			// Explicit spec.sessionStorage.tls overrides global defaults (CEL rejects
			// spec.config.sessionStorage.tls); CACertFile points at the CA bundle
			// the deployment builder mounts from caCertSecretRef.
			TLS: controllerutil.SessionRedisTLSConfig(vmcp.Spec.SessionStorage),
		}, nil
	}

	if def := defaults; def != nil {
		prefix, err := keyPrefix("")
		if err != nil {
			return nil, err
		}
		return &vmcpconfig.SessionStorageConfig{
			Provider:  mcpv1beta1.SessionStorageProviderRedis,
			Address:   def.Addr,
			KeyPrefix: prefix,
			TLS:       controllerutil.SessionRedisTLSConfig(def.SessionStorage()),
		}, nil
	}
	return nil, nil
}

// convertAuthServerConfig converts the inline EmbeddedAuthServerConfig from the
// VirtualMCPServer spec into an authserver.RunConfig using the shared builder in
// controllerutil, then layers vMCP-only auth-server concerns (currently just the
// upstream filter) on top. AllowedAudiences is derived from the resolved
// incoming OIDC config.
//
// Keeping the vMCP-only extensions here — rather than in BuildAuthServerRunConfig
// — preserves the shared builder's property that it only knows about fields
// present on EmbeddedAuthServerConfig, which is also used by MCPExternalAuthConfig.
func (*Converter) convertAuthServerConfig(
	vmcp *mcpv1beta1.VirtualMCPServer,
	config *vmcpconfig.Config,
) (*authserver.RunConfig, error) {
	if vmcp.Spec.AuthServerConfig == nil {
		return nil, nil
	}
	rc, err := controllerutil.BuildAuthServerRunConfig(
		vmcp.Namespace, vmcp.Name,
		vmcp.Spec.AuthServerConfig,
		deriveAllowedAudiences(config),
		deriveScopesSupported(config),
		deriveResourceURL(config),
	)
	if err != nil {
		return nil, err
	}
	rc.UpstreamFilter = ConvertUpstreamFilter(vmcp.Spec.AuthServerUpstreamFilter)
	return rc, nil
}

// ConvertUpstreamFilter converts the vMCP-only AuthServerUpstreamFilterConfig
// CRD field into the serializable upstreamfilter.GroupBasedFilterConfig that
// the auth-server runtime consumes. Returns nil when the CRD field is unset so
// the auth server preserves full-chain behavior.
//
// Slice elements are cloned defensively so the resulting RunConfig does not
// alias the caller's CRD object; this prevents a later mutation of the live
// CR (e.g. a status-only patch that reuses pointers) from racing with the
// serialized ConfigMap payload.
func ConvertUpstreamFilter(cfg *mcpv1beta1.AuthServerUpstreamFilterConfig) *upstreamfilter.GroupBasedFilterConfig {
	if cfg == nil {
		return nil
	}
	rules := make([]upstreamfilter.GroupRule, len(cfg.Rules))
	for i, r := range cfg.Rules {
		rules[i] = upstreamfilter.GroupRule{
			Groups:            append([]string(nil), r.Groups...),
			UpstreamProviders: append([]string(nil), r.UpstreamProviders...),
		}
	}
	return &upstreamfilter.GroupBasedFilterConfig{
		Claim:            cfg.Claim,
		Rules:            rules,
		DefaultUpstreams: append([]string(nil), cfg.DefaultUpstreams...),
	}
}

// deriveAllowedAudiences derives the AllowedAudiences list from the already-resolved
// vmcp Config. The CRD intentionally omits AllowedAudiences on EmbeddedAuthServerConfig
// — the converter derives it here so the auth server can validate the "resource"
// parameter (RFC 8707) on every token request.
//
// Per RFC 8707, the resource indicator is the authoritative value for token audience.
// Only Resource is used (consistent with controllerutil/authserver.go which requires
// ResourceURL). When Resource is not set, returns nil — ValidateAuthServerIntegration
// catches this as an error when AuthServerConfig is present.
//
// Using the resolved config (rather than the raw CRD spec) ensures the value is
// populated correctly for all OIDC config types (inline, configMap, kubernetes).
func deriveAllowedAudiences(config *vmcpconfig.Config) []string {
	if config.IncomingAuth == nil || config.IncomingAuth.OIDC == nil {
		return nil
	}
	resource := config.IncomingAuth.OIDC.Resource
	if resource == "" {
		return nil
	}
	return []string{resource}
}

// deriveResourceURL returns the resource URL from the resolved incoming OIDC config.
// Returns empty string when OIDC is not configured or Resource is empty.
// Used to default upstream provider RedirectURIs to {resourceURL}/oauth/callback.
func deriveResourceURL(config *vmcpconfig.Config) string {
	if config.IncomingAuth == nil || config.IncomingAuth.OIDC == nil {
		return ""
	}
	return config.IncomingAuth.OIDC.Resource
}

// deriveScopesSupported returns the scopes from the resolved incoming OIDC config.
// Returns nil when OIDC is not configured or scopes are empty, which causes the
// auth server to use its default scopes (["openid", "profile", "email", "offline_access"]).
func deriveScopesSupported(config *vmcpconfig.Config) []string {
	if config.IncomingAuth == nil || config.IncomingAuth.OIDC == nil {
		return nil
	}
	if len(config.IncomingAuth.OIDC.Scopes) == 0 {
		return nil
	}
	return config.IncomingAuth.OIDC.Scopes
}

// convertOutgoingAuthWithDefaults converts OutgoingAuthConfig or returns defaults.
func (c *Converter) convertOutgoingAuthWithDefaults(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
) (*vmcpconfig.OutgoingAuthConfig, error) {
	if vmcp.Spec.OutgoingAuth != nil {
		return c.convertOutgoingAuth(ctx, vmcp)
	}
	return &vmcpconfig.OutgoingAuthConfig{
		Source: "discovered", // Default to discovered mode
	}, nil
}

// convertAggregationWithDefaults converts AggregationConfig or returns defaults.
func (c *Converter) convertAggregationWithDefaults(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
) (*vmcpconfig.AggregationConfig, error) {
	if vmcp.Spec.Config.Aggregation != nil {
		return c.convertAggregation(ctx, vmcp)
	}
	return &vmcpconfig.AggregationConfig{
		ConflictResolution: conflictResolutionPrefix,
		ConflictResolutionConfig: &vmcpconfig.ConflictResolutionConfig{
			PrefixFormat: "{workload}_",
		},
	}, nil
}

// convertOutgoingAuth converts OutgoingAuthConfig from CRD to vmcp config
func (c *Converter) convertOutgoingAuth(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
) (*vmcpconfig.OutgoingAuthConfig, error) {
	outgoing := &vmcpconfig.OutgoingAuthConfig{
		Source:   vmcp.Spec.OutgoingAuth.Source,
		Backends: make(map[string]*authtypes.BackendAuthStrategy),
	}

	// Convert Default
	if vmcp.Spec.OutgoingAuth.Default != nil {
		defaultStrategy, err := c.convertBackendAuthConfig(ctx, vmcp, "default", vmcp.Spec.OutgoingAuth.Default)
		if err != nil {
			return nil, fmt.Errorf("failed to convert default backend auth: %w", err)
		}
		outgoing.Default = defaultStrategy
	}

	// Convert per-backend overrides. An explicit entry wins over the auth the
	// backend's workload references (see vmcpconfig.OutgoingAuthConfig.ApplyToBackend).
	for backendName, backendAuth := range vmcp.Spec.OutgoingAuth.Backends {
		if backendAuth.Type == mcpv1beta1.BackendAuthTypeDiscovered {
			// A "discovered" entry asks for the workload's own auth, so it must not
			// become an override. In discovered mode it travels as a marker the vMCP
			// resolves against the auth it discovers; in inline mode the reconciler
			// embeds the workload's strategy itself, so the entry is dropped here.
			if outgoing.Source == "discovered" {
				outgoing.Backends[backendName] = &authtypes.BackendAuthStrategy{
					Type: authtypes.StrategyTypeDiscovered,
				}
			}
			continue
		}
		strategy, err := c.convertBackendAuthConfig(ctx, vmcp, backendName, &backendAuth)
		if err != nil {
			return nil, fmt.Errorf("failed to convert backend auth for %s: %w", backendName, err)
		}
		outgoing.Backends[backendName] = strategy
	}

	return outgoing, nil
}

// convertBackendAuthConfig converts BackendAuthConfig from CRD to vmcp config
func (c *Converter) convertBackendAuthConfig(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	backendName string,
	crdConfig *mcpv1beta1.BackendAuthConfig,
) (*authtypes.BackendAuthStrategy, error) {
	// If type is "discovered", return unauthenticated strategy. Only the default
	// reaches this: per-backend "discovered" entries are handled in
	// convertOutgoingAuth so they defer to the workload's auth.
	if crdConfig.Type == mcpv1beta1.BackendAuthTypeDiscovered {
		return &authtypes.BackendAuthStrategy{
			Type: authtypes.StrategyTypeUnauthenticated,
		}, nil
	}

	// If type is "externalAuthConfigRef", resolve the MCPExternalAuthConfig
	if crdConfig.Type == mcpv1beta1.BackendAuthTypeExternalAuthConfigRef {
		if crdConfig.ExternalAuthConfigRef == nil {
			return nil, fmt.Errorf("backend %s: externalAuthConfigRef type requires externalAuthConfigRef field", backendName)
		}

		// Fetch the MCPExternalAuthConfig resource
		externalAuthConfig := &mcpv1beta1.MCPExternalAuthConfig{}
		err := c.k8sClient.Get(ctx, types.NamespacedName{
			Name:      crdConfig.ExternalAuthConfigRef.Name,
			Namespace: vmcp.Namespace,
		}, externalAuthConfig)
		if err != nil {
			return nil, fmt.Errorf("failed to get MCPExternalAuthConfig %s/%s: %w",
				vmcp.Namespace, crdConfig.ExternalAuthConfigRef.Name, err)
		}

		// Convert the external auth config to backend auth strategy
		return c.convertExternalAuthConfigToStrategy(ctx, externalAuthConfig)
	}

	// Unknown type
	return nil, fmt.Errorf("backend %s: unknown auth type %q", backendName, crdConfig.Type)
}

// convertExternalAuthConfigToStrategy converts MCPExternalAuthConfig to BackendAuthStrategy.
// This uses the converter registry to consolidate conversion logic and apply token type normalization consistently.
// The registry pattern makes adding new auth types easier and ensures conversion happens in one place.
func (*Converter) convertExternalAuthConfigToStrategy(
	_ context.Context,
	externalAuthConfig *mcpv1beta1.MCPExternalAuthConfig,
) (*authtypes.BackendAuthStrategy, error) {
	// Use the converter registry to convert to typed strategy
	registry := converters.DefaultRegistry()
	converter, err := registry.GetConverter(externalAuthConfig.Spec.Type)
	if err != nil {
		return nil, err
	}

	// Convert to typed BackendAuthStrategy (applies token type normalization)
	strategy, err := converter.ConvertToStrategy(externalAuthConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to convert external auth config to strategy: %w", err)
	}

	// Point secret-bearing fields at the env vars the Deployment mounts, using
	// the same helper as the reconciler so every strategy type (including xaa)
	// names a secret that is actually mounted.
	controllerutil.SetUniqueSecretEnvNames(strategy, externalAuthConfig)

	return strategy, nil
}

// convertAggregation converts AggregationConfig from config.Config, resolving ToolConfigRef references
func (c *Converter) convertAggregation(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
) (*vmcpconfig.AggregationConfig, error) {
	// Field-by-field copy, NOT a deep copy: scalars are copied by value, slices
	// (ConflictResolutionConfig.PriorityOrder, WorkloadToolConfig.Filter) are shared
	// with the source, and only Overrides is deep-copied. Two consequences:
	//   - Treat the source's slices as read-only; mutating them here would mutate the
	//     CR's in-memory spec.
	//   - Every new AggregationConfig field must be added HERE explicitly. A field
	//     omitted from this literal is accepted by the CRD and then silently dropped
	//     before the vMCP process ever sees it — which for a visibility setting means
	//     failing OPEN on config users rely on to withhold tools.
	srcAgg := vmcp.Spec.Config.Aggregation
	agg := &vmcpconfig.AggregationConfig{
		ConflictResolution:    srcAgg.ConflictResolution,
		ExcludeAllTools:       srcAgg.ExcludeAllTools,
		DefaultToolVisibility: srcAgg.DefaultToolVisibility,
	}

	// Apply defaults for conflict resolution
	c.applyConflictResolutionDefaults(srcAgg, agg)

	// Resolve ToolConfigRef references for each tool
	if err := c.resolveToolConfigRefs(ctx, vmcp, srcAgg, agg); err != nil {
		return nil, err
	}

	return agg, nil
}

// applyConflictResolutionDefaults applies defaults for conflict resolution
func (*Converter) applyConflictResolutionDefaults(
	srcAgg *vmcpconfig.AggregationConfig,
	agg *vmcpconfig.AggregationConfig,
) {
	// Apply default strategy if not set
	if agg.ConflictResolution == "" {
		agg.ConflictResolution = conflictResolutionPrefix
	}

	// Copy or create conflict resolution config
	if srcAgg.ConflictResolutionConfig != nil {
		agg.ConflictResolutionConfig = &vmcpconfig.ConflictResolutionConfig{
			PrefixFormat:  srcAgg.ConflictResolutionConfig.PrefixFormat,
			PriorityOrder: srcAgg.ConflictResolutionConfig.PriorityOrder,
		}
	} else if agg.ConflictResolution == conflictResolutionPrefix {
		// Provide default prefix format if using prefix strategy without explicit config
		agg.ConflictResolutionConfig = &vmcpconfig.ConflictResolutionConfig{
			PrefixFormat: "{workload}_",
		}
	} else {
		// For other strategies (manual, priority), provide an empty config
		// The validator requires a non-nil config for all strategies
		agg.ConflictResolutionConfig = &vmcpconfig.ConflictResolutionConfig{}
	}
}

// resolveToolConfigRefs resolves ToolConfigRef references in tool configurations
func (c *Converter) resolveToolConfigRefs(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	srcAgg *vmcpconfig.AggregationConfig,
	agg *vmcpconfig.AggregationConfig,
) error {
	if len(srcAgg.Tools) == 0 {
		return nil
	}

	ctxLogger := log.FromContext(ctx)
	agg.Tools = make([]*vmcpconfig.WorkloadToolConfig, 0, len(srcAgg.Tools))

	for _, toolConfig := range srcAgg.Tools {
		// Deep copy the tool config
		wtc := &vmcpconfig.WorkloadToolConfig{
			Workload:   toolConfig.Workload,
			Filter:     toolConfig.Filter,
			ExcludeAll: toolConfig.ExcludeAll,
		}

		// Copy inline overrides first
		if len(toolConfig.Overrides) > 0 {
			wtc.Overrides = make(map[string]*vmcpconfig.ToolOverride)
			for name, override := range toolConfig.Overrides {
				if override != nil {
					wtc.Overrides[name] = override.DeepCopy()
				}
			}
		}

		// Resolve ToolConfigRef if present (this may merge with inline config)
		if err := c.resolveToolConfigRef(ctx, ctxLogger, vmcp.Namespace, toolConfig, wtc); err != nil {
			return err
		}

		agg.Tools = append(agg.Tools, wtc)
	}
	return nil
}

// resolveToolConfigRef resolves and applies MCPToolConfig reference
func (c *Converter) resolveToolConfigRef(
	ctx context.Context,
	ctxLogger logr.Logger,
	namespace string,
	toolConfig *vmcpconfig.WorkloadToolConfig,
	wtc *vmcpconfig.WorkloadToolConfig,
) error {
	if toolConfig.ToolConfigRef == nil {
		return nil
	}

	resolvedConfig, err := c.resolveMCPToolConfig(ctx, namespace, toolConfig.ToolConfigRef.Name)
	if err != nil {
		ctxLogger.Error(err, "failed to resolve MCPToolConfig reference",
			"workload", toolConfig.Workload,
			"toolConfigRef", toolConfig.ToolConfigRef.Name)
		// Fail closed: return error when MCPToolConfig is configured but resolution fails
		// This prevents deploying without tool filtering when explicit configuration is requested
		return fmt.Errorf("MCPToolConfig resolution failed for %q: %w",
			toolConfig.ToolConfigRef.Name, err)
	}

	// Note: resolveMCPToolConfig never returns (nil, nil) - it either succeeds with
	// (toolConfig, nil) or fails with (nil, error), so no nil check needed here

	c.mergeToolConfigFilter(wtc, resolvedConfig)
	c.mergeToolConfigOverrides(wtc, resolvedConfig)
	return nil
}

// mergeToolConfigFilter merges filter from MCPToolConfig
func (*Converter) mergeToolConfigFilter(
	wtc *vmcpconfig.WorkloadToolConfig,
	resolvedConfig *mcpv1beta1.MCPToolConfig,
) {
	if len(wtc.Filter) == 0 && len(resolvedConfig.Spec.ToolsFilter) > 0 {
		wtc.Filter = resolvedConfig.Spec.ToolsFilter
	}
}

// mergeToolConfigOverrides merges overrides from MCPToolConfig
func (*Converter) mergeToolConfigOverrides(
	wtc *vmcpconfig.WorkloadToolConfig,
	resolvedConfig *mcpv1beta1.MCPToolConfig,
) {
	if len(resolvedConfig.Spec.ToolsOverride) == 0 {
		return
	}

	if wtc.Overrides == nil {
		wtc.Overrides = make(map[string]*vmcpconfig.ToolOverride)
	}

	for toolName, override := range resolvedConfig.Spec.ToolsOverride {
		if _, exists := wtc.Overrides[toolName]; !exists {
			wtc.Overrides[toolName] = convertCRDToolOverride(&override)
		}
	}
}

// convertCRDToolOverride converts a CRD ToolOverride to a config ToolOverride.
func convertCRDToolOverride(src *mcpv1beta1.ToolOverride) *vmcpconfig.ToolOverride {
	o := &vmcpconfig.ToolOverride{
		Name:        src.Name,
		Description: src.Description,
	}
	if src.Annotations != nil {
		o.Annotations = &vmcpconfig.ToolAnnotationsOverride{
			Title:           src.Annotations.Title,
			ReadOnlyHint:    src.Annotations.ReadOnlyHint,
			DestructiveHint: src.Annotations.DestructiveHint,
			IdempotentHint:  src.Annotations.IdempotentHint,
			OpenWorldHint:   src.Annotations.OpenWorldHint,
		}
	}
	return o
}

// resolveMCPToolConfig fetches an MCPToolConfig resource by name and namespace
func (c *Converter) resolveMCPToolConfig(
	ctx context.Context,
	namespace string,
	name string,
) (*mcpv1beta1.MCPToolConfig, error) {
	toolConfig := &mcpv1beta1.MCPToolConfig{}
	err := c.k8sClient.Get(ctx, types.NamespacedName{
		Name:      name,
		Namespace: namespace,
	}, toolConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to get MCPToolConfig %s/%s: %w", namespace, name, err)
	}
	return toolConfig, nil
}

// convertAllCompositeTools resolves CompositeToolRefs and merges them with inline CompositeTools.
func (c *Converter) convertAllCompositeTools(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
) ([]vmcpconfig.CompositeToolConfig, error) {
	// Resolve referenced composite tools
	referencedTools, err := c.resolveCompositeToolRefs(ctx, vmcp)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve composite tool references: %w", err)
	}

	// Merge inline and referenced tools
	allTools := append(vmcp.Spec.Config.CompositeTools, referencedTools...)

	// Validate for duplicate names
	if err := validateCompositeToolNames(allTools); err != nil {
		return nil, fmt.Errorf("invalid composite tools: %w", err)
	}

	return allTools, nil
}

// resolveCompositeToolRefs fetches and converts referenced VirtualMCPCompositeToolDefinition resources.
func (c *Converter) resolveCompositeToolRefs(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
) ([]vmcpconfig.CompositeToolConfig, error) {
	referencedTools := make([]vmcpconfig.CompositeToolConfig, 0, len(vmcp.Spec.Config.CompositeToolRefs))

	for i := range vmcp.Spec.Config.CompositeToolRefs {
		ref := &vmcp.Spec.Config.CompositeToolRefs[i]
		// Fetch the referenced VirtualMCPCompositeToolDefinition
		compositeToolDef := &mcpv1beta1.VirtualMCPCompositeToolDefinition{}
		key := types.NamespacedName{
			Name:      ref.Name,
			Namespace: vmcp.Namespace,
		}

		if err := c.k8sClient.Get(ctx, key, compositeToolDef); err != nil {
			if errors.IsNotFound(err) {
				return nil, fmt.Errorf("referenced VirtualMCPCompositeToolDefinition %q not found in namespace %q: %w",
					ref.Name, vmcp.Namespace, err)
			}
			return nil, fmt.Errorf("failed to get VirtualMCPCompositeToolDefinition %q: %w", ref.Name, err)
		}

		// Convert the referenced definition to CompositeToolConfig
		tool := c.convertCompositeToolDefinition(compositeToolDef)
		referencedTools = append(referencedTools, tool)
	}

	return referencedTools, nil
}

// convertCompositeToolDefinition converts a VirtualMCPCompositeToolDefinition to CompositeToolConfig.
// Since VirtualMCPCompositeToolDefinitionSpec embeds config.CompositeToolConfig directly,
// this is a simple copy operation.
func (*Converter) convertCompositeToolDefinition(
	def *mcpv1beta1.VirtualMCPCompositeToolDefinition,
) vmcpconfig.CompositeToolConfig {
	// The spec directly embeds CompositeToolConfig, so we can return it directly
	return def.Spec.CompositeToolConfig
}

// validateCompositeToolNames checks for duplicate tool names across all composite tools.
func validateCompositeToolNames(tools []vmcpconfig.CompositeToolConfig) error {
	seen := make(map[string]bool)
	for i := range tools {
		if seen[tools[i].Name] {
			return fmt.Errorf("duplicate composite tool name: %q", tools[i].Name)
		}
		seen[tools[i].Name] = true
	}
	return nil
}
