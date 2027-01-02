// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"

	httpval "github.com/stacklok/toolhive-core/validation/http"
	pkgauth "github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/transport/middleware"
	"github.com/stacklok/toolhive/pkg/vmcp"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
)

// Incoming auth type constants.
const (
	IncomingAuthTypeOIDC      = "oidc"
	IncomingAuthTypeLocal     = "local"
	IncomingAuthTypeAnonymous = "anonymous"
)

// defaultStrategyKey is the synthetic map key used for the default outgoing auth
// strategy in collectAllBackendStrategies. It is deliberately different from
// authserver.DefaultUpstreamName ("default") to avoid confusion with upstream
// provider names and to prevent key collisions with user-defined backend names.
const defaultStrategyKey = "<default-strategy>"

// DefaultValidator implements comprehensive configuration validation.
type DefaultValidator struct{}

// NewValidator creates a new configuration validator.
func NewValidator() *DefaultValidator {
	return &DefaultValidator{}
}

// Validate performs comprehensive validation of the configuration.
func (v *DefaultValidator) Validate(cfg *Config) error {
	if cfg == nil {
		return fmt.Errorf("%w: configuration is nil", vmcp.ErrInvalidConfig)
	}

	var errors []string

	// Validate basic fields
	if err := v.validateBasicFields(cfg); err != nil {
		errors = append(errors, err.Error())
	}

	// Validate incoming authentication
	if err := v.validateIncomingAuth(cfg.IncomingAuth); err != nil {
		errors = append(errors, err.Error())
	}
	if err := ValidateScopeAuthorization(cfg); err != nil {
		errors = append(errors, err.Error())
	}

	// The proxy token header rules also read passthroughHeaders, so they take
	// the whole config.
	if err := ValidateProxyTokenHeader(cfg); err != nil {
		errors = append(errors, err.Error())
	}

	// Validate outgoing authentication
	if err := v.validateOutgoingAuth(cfg.OutgoingAuth); err != nil {
		errors = append(errors, err.Error())
	}

	// Validate aggregation configuration
	if err := v.validateAggregation(cfg.Aggregation); err != nil {
		errors = append(errors, err.Error())
	}

	// Validate operational configuration
	if err := v.validateOperational(cfg.Operational); err != nil {
		errors = append(errors, err.Error())
	}

	// Validate session storage
	if err := v.validateSessionStorage(cfg.SessionStorage); err != nil {
		errors = append(errors, err.Error())
	}

	// Validate static backends
	if err := v.validateStaticBackends(cfg.Backends); err != nil {
		errors = append(errors, err.Error())
	}

	// Validate composite tools
	if err := v.validateCompositeTools(cfg.CompositeTools); err != nil {
		errors = append(errors, err.Error())
	}

	// Validate composite tool references
	if err := v.validateCompositeToolRefs(cfg.CompositeToolRefs); err != nil {
		errors = append(errors, err.Error())
	}

	// Validate passthrough headers allowlist
	if err := v.validatePassthroughHeaders(cfg); err != nil {
		errors = append(errors, err.Error())
	}

	// Note: Optimizer validation is handled by optimizer.GetAndValidateConfig
	// in pkg/vmcp/optimizer/optimizer.go when the optimizer is constructed.

	if len(errors) > 0 {
		return fmt.Errorf("%w:\n  - %s", vmcp.ErrInvalidConfig, strings.Join(errors, "\n  - "))
	}

	return nil
}

// validateCodeMode checks what the CRD schema enforces, for the CLI/YAML path,
// which has no admission; serve would refuse it at startup. Defaults are
// applied by the codemode package.
func validateCodeMode(c *CodeModeConfig) error {
	if c != nil && c.MaxConcurrentScripts != nil && *c.MaxConcurrentScripts < 0 {
		return fmt.Errorf("codeMode.maxConcurrentScripts must not be negative")
	}
	return nil
}

func (*DefaultValidator) validateBasicFields(cfg *Config) error {
	if cfg.Name == "" {
		return fmt.Errorf("name is required")
	}

	if cfg.Group == "" {
		return fmt.Errorf("group reference is required")
	}

	// Checked here so that validate rejects what serve would refuse at startup
	if cfg.Instructions != nil {
		if err := cfg.Instructions.Validate(); err != nil {
			return fmt.Errorf("instructions: %w", err)
		}
	}

	return validateCodeMode(cfg.CodeMode)
}

func (*DefaultValidator) validateStaticBackends(backends []StaticBackendConfig) error {
	for i, b := range backends {
		// Validate type if specified
		if b.Type != "" && b.Type != string(vmcp.BackendTypeEntry) {
			return fmt.Errorf("backends[%d].type must be empty or %q, got %q", i, vmcp.BackendTypeEntry, b.Type)
		}

		// CABundlePath is only valid for entry backends
		if b.CABundlePath != "" && b.Type != string(vmcp.BackendTypeEntry) {
			return fmt.Errorf("backends[%d].caBundlePath is only valid when type is %q", i, vmcp.BackendTypeEntry)
		}

		// Validate CA bundle path: reject null bytes, path traversal, and relative paths
		if b.CABundlePath != "" {
			if strings.ContainsRune(b.CABundlePath, 0) || strings.Contains(b.CABundlePath, "..") {
				return fmt.Errorf("backends[%d].caBundlePath contains invalid path characters", i)
			}
			if !filepath.IsAbs(b.CABundlePath) {
				return fmt.Errorf("backends[%d].caBundlePath must be an absolute path", i)
			}
		}
	}
	return nil
}

func (v *DefaultValidator) validateIncomingAuth(auth *IncomingAuthConfig) error {
	if auth == nil {
		return fmt.Errorf("incomingAuth is required")
	}

	// Validate auth type
	validTypes := []string{IncomingAuthTypeOIDC, IncomingAuthTypeLocal, IncomingAuthTypeAnonymous}
	if !slices.Contains(validTypes, auth.Type) {
		return fmt.Errorf("incomingAuth.type must be one of: %s", strings.Join(validTypes, ", "))
	}

	// Validate OIDC configuration
	if auth.Type == IncomingAuthTypeOIDC {
		if auth.OIDC == nil {
			return fmt.Errorf("incomingAuth.oidc is required when type is 'oidc'")
		}

		if auth.OIDC.Issuer == "" {
			return fmt.Errorf("incomingAuth.oidc.issuer is required")
		}

		if auth.OIDC.Audience == "" {
			return fmt.Errorf("incomingAuth.oidc.audience is required")
		}

		// ClientID is optional - only required for specific flows:
		// - Token introspection with client credentials
		// - Some OAuth flows requiring client identification
		// Not required for standard JWT validation using JWKS

		// ClientSecretEnv is optional - some OIDC flows don't require client secrets:
		// - PKCE flows (public clients)
		// - Token validation without introspection
		// - Kubernetes service account token validation

		if err := ValidateOIDCFilePaths(auth.OIDC); err != nil {
			return err
		}
	}

	// Validate authorization configuration
	if auth.Authz != nil {
		if err := v.validateAuthz(auth.Authz); err != nil {
			return fmt.Errorf("incomingAuth.authz: %w", err)
		}
	}

	return nil
}

func (*DefaultValidator) validateAuthz(authz *AuthzConfig) error {
	validTypes := []string{"cedar", "none"}
	if !slices.Contains(validTypes, authz.Type) {
		return fmt.Errorf("type must be one of: %s", strings.Join(validTypes, ", "))
	}

	if authz.Type == "cedar" && len(authz.Policies) == 0 {
		return fmt.Errorf("policies are required when type is 'cedar'")
	}

	return nil
}

func (v *DefaultValidator) validateOutgoingAuth(auth *OutgoingAuthConfig) error {
	if auth == nil {
		return fmt.Errorf("outgoingAuth is required")
	}

	// Validate source
	validSources := []string{"inline", "discovered"}
	if !slices.Contains(validSources, auth.Source) {
		return fmt.Errorf("outgoingAuth.source must be one of: %s", strings.Join(validSources, ", "))
	}

	// Validate default strategy
	if auth.Default != nil {
		if err := v.validateBackendAuthStrategy("default", auth.Default); err != nil {
			return fmt.Errorf("outgoingAuth.default: %w", err)
		}
	}

	// Validate per-backend strategies
	for backendName, strategy := range auth.Backends {
		// The discovered marker defers to the backend workload's own auth, which
		// only exists when backends are discovered from Kubernetes. It is accepted
		// per backend in that mode and nowhere else (never as the default).
		if strategy != nil && strategy.Type == authtypes.StrategyTypeDiscovered {
			if auth.Source != "discovered" {
				return fmt.Errorf("outgoingAuth.backends.%s: type %q requires outgoingAuth.source \"discovered\"",
					backendName, authtypes.StrategyTypeDiscovered)
			}
			continue
		}
		if err := v.validateBackendAuthStrategy(backendName, strategy); err != nil {
			return fmt.Errorf("outgoingAuth.backends.%s: %w", backendName, err)
		}
	}

	return nil
}

//nolint:gocyclo // Strategy-specific validation requires checking multiple fields per type
func (*DefaultValidator) validateBackendAuthStrategy(_ string, strategy *authtypes.BackendAuthStrategy) error {
	if strategy == nil {
		return fmt.Errorf("strategy is nil")
	}

	validTypes := []string{
		authtypes.StrategyTypeUnauthenticated,
		authtypes.StrategyTypeHeaderInjection,
		authtypes.StrategyTypeTokenExchange,
		authtypes.StrategyTypeUpstreamInject,
		authtypes.StrategyTypeAwsSts,
		authtypes.StrategyTypeOBO,
		authtypes.StrategyTypeXAA,
	}
	if !slices.Contains(validTypes, strategy.Type) {
		return fmt.Errorf("type must be one of: %s", strings.Join(validTypes, ", "))
	}

	// Validate type-specific requirements
	switch strategy.Type {
	case authtypes.StrategyTypeTokenExchange:
		// Token exchange requires TokenExchange config with tokenUrl
		if strategy.TokenExchange == nil {
			return fmt.Errorf("tokenExchange requires TokenExchange configuration")
		}
		if strategy.TokenExchange.TokenURL == "" {
			return fmt.Errorf("tokenExchange requires tokenUrl field")
		}

	case authtypes.StrategyTypeHeaderInjection:
		// Header injection requires HeaderInjection config with header name and value
		if strategy.HeaderInjection == nil {
			return fmt.Errorf("headerInjection requires HeaderInjection configuration")
		}
		if strategy.HeaderInjection.HeaderName == "" {
			return fmt.Errorf("headerInjection requires headerName field")
		}
		if strategy.HeaderInjection.HeaderValue == "" {
			return fmt.Errorf("headerInjection requires headerValue field")
		}

	case authtypes.StrategyTypeUpstreamInject:
		if strategy.UpstreamInject == nil {
			return fmt.Errorf("upstream_inject requires UpstreamInject configuration")
		}
		// Note: empty ProviderName is allowed here; ValidateAuthServerIntegration
		// handles provider name resolution including the empty→"default" mapping.

	case authtypes.StrategyTypeAwsSts:
		if strategy.AwsSts == nil {
			return fmt.Errorf("aws_sts requires AwsSts configuration")
		}
		if strategy.AwsSts.Region == "" {
			return fmt.Errorf("aws_sts requires region field")
		}

	case authtypes.StrategyTypeOBO:
		if strategy.OBO == nil {
			return fmt.Errorf("obo requires OBO configuration")
		}
		if strategy.OBO.TokenURL == "" {
			return fmt.Errorf("obo requires tokenUrl field")
		}
		if strategy.OBO.ClientSecret != "" && strategy.OBO.ClientSecretEnv != "" {
			return fmt.Errorf("obo: clientSecret and clientSecretEnv are mutually exclusive")
		}

	case authtypes.StrategyTypeXAA:
		if strategy.XAA == nil {
			return fmt.Errorf("xaa requires XAA configuration")
		}
		if strategy.XAA.IDPTokenURL == "" {
			return fmt.Errorf("xaa requires idpTokenUrl field")
		}
		if strategy.XAA.TargetTokenURL == "" {
			return fmt.Errorf("xaa requires targetTokenUrl field")
		}
		if strategy.XAA.TargetAudience == "" {
			return fmt.Errorf("xaa requires targetAudience field")
		}
		if strategy.XAA.SubjectTokenType != "" && strategy.XAA.SubjectTokenType != "urn:ietf:params:oauth:token-type:id_token" {
			return fmt.Errorf("xaa: unsupported subjectTokenType %q; only %q is accepted",
				strategy.XAA.SubjectTokenType, "urn:ietf:params:oauth:token-type:id_token")
		}
	}

	return nil
}

func (v *DefaultValidator) validateAggregation(agg *AggregationConfig) error {
	if agg == nil {
		return fmt.Errorf("aggregation is required")
	}

	// Validate conflict resolution strategy
	validStrategies := []vmcp.ConflictResolutionStrategy{
		vmcp.ConflictStrategyPrefix,
		vmcp.ConflictStrategyPriority,
		vmcp.ConflictStrategyManual,
	}
	if !slices.Contains(validStrategies, agg.ConflictResolution) {
		return fmt.Errorf("conflictResolution must be one of: prefix, priority, manual")
	}

	// Validate strategy-specific configuration
	if agg.ConflictResolutionConfig == nil {
		return fmt.Errorf("conflictResolutionConfig is required")
	}

	if err := v.validateConflictStrategy(agg); err != nil {
		return err
	}

	// Mirrors the CRD's enum for the CLI path, which has no API-server admission
	// to reject a bad value. "" is accepted and means allow, so configs written
	// before this setting existed stay valid.
	switch agg.DefaultToolVisibility {
	case "", DefaultToolVisibilityAllow, DefaultToolVisibilityDeny:
	default:
		return fmt.Errorf("defaultToolVisibility must be one of: allow, deny")
	}

	if err := validateDenyVisibilityPriorityOrder(agg); err != nil {
		return err
	}

	return v.validateToolConfigurations(agg.Tools)
}

// validateDenyVisibilityPriorityOrder rejects a priorityOrder entry that has no
// corresponding Tools entry when DefaultToolVisibility is deny.
//
// Conflict resolution runs BEFORE the advertising filter, and priorityOrder is
// independent of Tools. So an unlisted backend can win a name conflict — dropping
// the listed backend's version of that tool at resolution — and then be withheld
// by deny, leaving the tool advertised by nobody. That is strictly worse than
// allow, where the winner at least stays visible.
//
// Rejecting the combination up front is cheaper than reordering the pipeline,
// which would mean resolving conflicts twice: once over the visible candidates
// and once over the complete set that composite tools route against.
//
// validateAggregation guarantees ConflictResolutionConfig is non-nil before
// calling this, so it is safe to dereference below.
func validateDenyVisibilityPriorityOrder(agg *AggregationConfig) error {
	if agg.DefaultToolVisibility != DefaultToolVisibilityDeny ||
		agg.ConflictResolution != vmcp.ConflictStrategyPriority {
		return nil
	}

	listed := make(map[string]struct{}, len(agg.Tools))
	for _, wl := range agg.Tools {
		if wl != nil {
			listed[wl.Workload] = struct{}{}
		}
	}

	for _, workload := range agg.ConflictResolutionConfig.PriorityOrder {
		if _, ok := listed[workload]; !ok {
			return fmt.Errorf(
				"defaultToolVisibility deny with priority strategy: priorityOrder entry %q has no tools entry; "+
					"it could win a name conflict and then be withheld, hiding the tool entirely. "+
					"Add a tools entry for %q or remove it from priorityOrder",
				workload, workload)
		}
	}

	return nil
}

// validateConflictStrategy validates strategy-specific configuration
func (*DefaultValidator) validateConflictStrategy(agg *AggregationConfig) error {
	switch agg.ConflictResolution {
	case vmcp.ConflictStrategyPrefix:
		if agg.ConflictResolutionConfig.PrefixFormat == "" {
			return fmt.Errorf("prefixFormat is required for prefix strategy")
		}

	case vmcp.ConflictStrategyPriority:
		if len(agg.ConflictResolutionConfig.PriorityOrder) == 0 {
			return fmt.Errorf("priorityOrder is required for priority strategy")
		}

	case vmcp.ConflictStrategyManual:
		// Manual strategy requires explicit overrides
		if len(agg.Tools) == 0 {
			return fmt.Errorf("tool overrides are required for manual strategy")
		}
	}

	return nil
}

// validateToolConfigurations validates tool override configurations
func (v *DefaultValidator) validateToolConfigurations(tools []*WorkloadToolConfig) error {
	workloadNames := make(map[string]bool)
	for i, tool := range tools {
		if tool.Workload == "" {
			return fmt.Errorf("tools[%d].workload is required", i)
		}

		if workloadNames[tool.Workload] {
			return fmt.Errorf("duplicate workload configuration: %s", tool.Workload)
		}
		workloadNames[tool.Workload] = true

		if err := v.validateToolOverrides(tool.Overrides, i); err != nil {
			return err
		}
	}

	return nil
}

// validateToolOverrides validates individual tool overrides
func (*DefaultValidator) validateToolOverrides(overrides map[string]*ToolOverride, toolIndex int) error {
	for toolName, override := range overrides {
		if override.Name == "" && override.Description == "" {
			return fmt.Errorf("tools[%d].overrides.%s: at least one of name or description must be specified", toolIndex, toolName)
		}
	}
	return nil
}

// validateSessionStorage checks that TLS is only configured for the redis provider.
func (*DefaultValidator) validateSessionStorage(storage *SessionStorageConfig) error {
	if storage != nil && storage.TLS != nil && storage.Provider != "redis" {
		return fmt.Errorf("session storage TLS requires provider redis")
	}
	return nil
}

func (v *DefaultValidator) validateOperational(ops *OperationalConfig) error {
	if ops == nil {
		return nil // Operational config is optional (defaults apply)
	}

	// Validate timeouts
	if ops.Timeouts != nil {
		if err := validateTimeouts(ops.Timeouts); err != nil {
			return err
		}
	}

	// Validate failure handling
	if ops.FailureHandling != nil {
		if err := v.validateFailureHandling(ops.FailureHandling); err != nil {
			return fmt.Errorf("operational.failureHandling: %w", err)
		}
	}

	return nil
}

func validateTimeouts(t *TimeoutConfig) error {
	if t.Default <= 0 {
		return fmt.Errorf("operational.timeouts.default must be positive")
	}

	for workload, timeout := range t.PerWorkload {
		if timeout <= 0 {
			return fmt.Errorf("operational.timeouts.perWorkload.%s must be positive", workload)
		}
	}

	// Both are optional, so zero (unset) is allowed; only negatives are invalid.
	if t.BackendInit < 0 {
		return fmt.Errorf("operational.timeouts.backendInit must not be negative")
	}
	if t.SessionInit < 0 {
		return fmt.Errorf("operational.timeouts.sessionInit must not be negative")
	}
	// The session deadline caps every backend's allowance, so a longer
	// per-backend value could never be reached. Mirrors the CEL rule on
	// TimeoutConfig for defense-in-depth: the CLI/YAML path has no admission.
	if t.BackendInit > 0 && t.SessionInit > 0 && t.BackendInit > t.SessionInit {
		return fmt.Errorf("operational.timeouts.sessionInit must not be shorter than operational.timeouts.backendInit")
	}

	return nil
}

func (*DefaultValidator) validateFailureHandling(fh *FailureHandlingConfig) error {
	if fh.HealthCheckInterval <= 0 {
		return fmt.Errorf("healthCheckInterval must be positive")
	}

	if fh.UnhealthyThreshold <= 0 {
		return fmt.Errorf("unhealthyThreshold must be positive")
	}

	// Validate health check timeout
	// Zero means no timeout (not recommended but valid)
	// Negative values are invalid
	healthCheckTimeout := time.Duration(fh.HealthCheckTimeout)
	if healthCheckTimeout < 0 {
		return fmt.Errorf("healthCheckTimeout must be >= 0 (zero means no timeout), got %v", healthCheckTimeout)
	}

	// If timeout is configured (non-zero), validate that it's less than interval
	if healthCheckTimeout > 0 {
		checkInterval := time.Duration(fh.HealthCheckInterval)

		// Validate that timeout is less than interval to prevent checks from queuing up
		if healthCheckTimeout >= checkInterval {
			return fmt.Errorf("healthCheckTimeout (%v) must be less than healthCheckInterval (%v) to prevent checks from queuing up",
				healthCheckTimeout, checkInterval)
		}
	}

	validModes := []string{"fail", "best_effort"}
	if !slices.Contains(validModes, fh.PartialFailureMode) {
		return fmt.Errorf("partialFailureMode must be one of: %s", strings.Join(validModes, ", "))
	}

	// Validate circuit breaker
	if fh.CircuitBreaker != nil && fh.CircuitBreaker.Enabled {
		if fh.CircuitBreaker.FailureThreshold < 1 {
			return fmt.Errorf("circuitBreaker.failureThreshold must be >= 1, got %d",
				fh.CircuitBreaker.FailureThreshold)
		}

		cbTimeout := time.Duration(fh.CircuitBreaker.Timeout)
		if cbTimeout <= 0 {
			return fmt.Errorf("circuitBreaker.timeout must be > 0, got %v", cbTimeout)
		}

		if cbTimeout < time.Second {
			return fmt.Errorf("circuitBreaker.timeout must be >= 1s to prevent thrashing, got %v",
				cbTimeout)
		}
	}

	return nil
}

func (*DefaultValidator) validateCompositeTools(tools []CompositeToolConfig) error {
	if len(tools) == 0 {
		return nil // Composite tools are optional
	}

	toolNames := make(map[string]bool)

	for i := range tools {
		tool := &tools[i]

		// Check for duplicate tool names
		if toolNames[tool.Name] {
			return fmt.Errorf("duplicate composite tool name: %s", tool.Name)
		}
		toolNames[tool.Name] = true

		// Use shared validation
		if err := ValidateCompositeToolConfig(fmt.Sprintf("compositeTools[%d]", i), tool); err != nil {
			return err
		}
	}

	return nil
}

func (*DefaultValidator) validateCompositeToolRefs(refs []CompositeToolRef) error {
	if len(refs) == 0 {
		return nil // Composite tool references are optional
	}

	refNames := make(map[string]bool)

	for i := range refs {
		ref := &refs[i]

		if ref.Name == "" {
			return fmt.Errorf("compositeToolRefs[%d].name is required", i)
		}

		if refNames[ref.Name] {
			return fmt.Errorf("duplicate composite tool reference: %s", ref.Name)
		}
		refNames[ref.Name] = true
	}

	return nil
}

// The standalone header-forward middleware deliberately allows Authorization
// (an operator may legitimately forward it), but for vMCP passthrough the
// documented contract is stricter: Authorization and Cookie are rejected at
// startup because forwarding caller-supplied credentials verbatim to every
// backend is a credential-leak footgun, not a pass-through use case.
var vmcpRestrictedHeaders = map[string]bool{
	"Authorization": true,
	"Cookie":        true,
}

func (*DefaultValidator) validatePassthroughHeaders(cfg *Config) error {
	for i, name := range cfg.PassthroughHeaders {
		if name == "" {
			return fmt.Errorf("passthroughHeaders[%d]: header name must not be empty", i)
		}

		canonical := http.CanonicalHeaderKey(name)

		if middleware.RestrictedHeaders[canonical] || vmcpRestrictedHeaders[canonical] {
			return fmt.Errorf("passthroughHeaders[%d]: %q is a restricted header and cannot be forwarded", i, canonical)
		}

		if err := httpval.ValidateHeaderName(name); err != nil {
			return fmt.Errorf("passthroughHeaders[%d]: invalid header name %q: %w", i, name, err)
		}
	}
	return nil
}

// ValidateProxyTokenHeader refuses incomingAuth.oidc.tokenHeader settings that
// cannot work: an invalid header name, token introspection (the proxy forwards
// a signed JWT that is validated locally), and listing the header in
// passthroughHeaders (it carries the caller's credential, like Authorization
// does by default). The operator also runs it before writing the ConfigMap,
// because a failure at vMCP startup shows up only as a crash loop.
func ValidateProxyTokenHeader(cfg *Config) error {
	tokenHeader := proxyTokenHeader(cfg)
	if tokenHeader == "" {
		return nil
	}
	if !httpguts.ValidHeaderFieldName(tokenHeader) {
		return fmt.Errorf("incomingAuth.oidc.tokenHeader %q is not a valid HTTP header name", tokenHeader)
	}
	if cfg.IncomingAuth.OIDC.IntrospectionURL != "" {
		return fmt.Errorf("incomingAuth.oidc.introspectionUrl cannot be used with tokenHeader %q: "+
			"the proxy forwards a signed JWT, which is validated locally", tokenHeader)
	}
	for i, name := range cfg.PassthroughHeaders {
		if http.CanonicalHeaderKey(name) == http.CanonicalHeaderKey(tokenHeader) {
			return fmt.Errorf("passthroughHeaders[%d]: %q is incomingAuth.oidc.tokenHeader, which carries the caller's "+
				"credential, and cannot be forwarded", i, http.CanonicalHeaderKey(name))
		}
	}
	return nil
}

// proxyTokenHeader returns incomingAuth.oidc.tokenHeader when OIDC incoming
// auth reads tokens from a header other than Authorization, and "" otherwise.
func proxyTokenHeader(cfg *Config) string {
	if !hasOIDCIncoming(cfg) || pkgauth.IsAuthorizationHeader(cfg.IncomingAuth.OIDC.TokenHeader) {
		return ""
	}
	return cfg.IncomingAuth.OIDC.TokenHeader
}

// Note: Workflow step validation is now handled by the shared ValidateWorkflowSteps function
// in composite_validation.go, which is called by ValidateCompositeToolConfig.

// ValidateAuthServerIntegration validates cross-cutting rules between the
// embedded auth server configuration and backend auth strategies.
// This is called separately from Validate() because it needs the runtime-only
// auth server RunConfig that is not part of the serializable Config.
func ValidateAuthServerIntegration(cfg *Config, rc *authserver.RunConfig) error {
	strategies := collectAllBackendStrategies(cfg)
	hasUpstreamInject := hasStrategyType(strategies, authtypes.StrategyTypeUpstreamInject)

	// Guard clause: nothing to validate if no auth server and no upstream_inject backends.
	if rc == nil && !hasUpstreamInject {
		return nil
	}

	// upstream_inject requires an auth server to obtain upstream tokens.
	if hasUpstreamInject && rc == nil {
		return fmt.Errorf("upstream_inject requires an embedded auth server (authServer must be configured)")
	}

	// Structural validation of the auth server RunConfig.
	if err := validateAuthServerRunConfig(rc); err != nil {
		return err
	}

	// Auth server requires OIDC incoming auth to validate issued tokens.
	if err := validateAuthServerRequiresOIDC(cfg); err != nil {
		return err
	}

	// Clients send the auth server's tokens in Authorization, which a proxy
	// token header makes the middleware ignore.
	if err := ValidateAuthServerTokenHeader(cfg, rc); err != nil {
		return err
	}

	// Every upstream_inject providerName must reference an existing upstream.
	if err := validateUpstreamInjectProviders(rc, strategies); err != nil {
		return err
	}

	// The upstream whose claims drive authorization must not be optional.
	if err := validatePrimaryUpstreamRequired(cfg, rc); err != nil {
		return err
	}

	// Issuer and audience consistency between auth server and incoming auth.
	return validateAuthServerIncomingAuthConsistency(cfg, rc)
}

// validateAuthServerRunConfig performs lightweight structural validation of the
// auth server RunConfig (issuer, upstreams, allowed audiences). A config with no
// upstreams must have delegate clients, SPIFFE client associations or a JWT
// bearer issuer policy, judged on the normalized inbound grants, so errors from
// NormalizeInboundGrants, such as conflicting legacy and canonical grants, are
// returned here too. It also runs RunConfig.ValidateUpstreamCallbacks, so a
// redirect URI or OAuth 2.0 issuer the callback cannot use fails validation,
// not only startup.
func validateAuthServerRunConfig(rc *authserver.RunConfig) error {
	if rc == nil {
		return nil
	}
	if rc.Issuer == "" {
		return fmt.Errorf("auth server issuer is required")
	}
	if len(rc.Upstreams) == 0 {
		// Delegate clients and JWT bearer policies can each be declared in the
		// deprecated top-level shape or the canonical inbound_grants shape, and
		// the canonical JWT bearer policy only reaches TrustedIssuers after
		// normalization. Judge the same effective view the runtime uses.
		normalized, err := authserver.NormalizeInboundGrants(rc)
		if err != nil {
			return fmt.Errorf("auth server inbound grants are invalid: %w", err)
		}
		hasSPIFFEClients := rc.InboundGrants != nil && len(rc.InboundGrants.SPIFFEClientAuth) > 0
		if len(normalized.DelegateClients) == 0 && !hasSPIFFEClients &&
			!authserver.JWTBearerGrantEnabled(normalized.TrustedIssuers) {
			return fmt.Errorf("auth server requires at least one upstream unless delegate clients, SPIFFE client " +
				"associations or a trusted issuer with JWT bearer grant is configured")
		}
	}
	// AllowedAudiences is required for MCP compliance (RFC 8707).
	if len(rc.AllowedAudiences) == 0 {
		return fmt.Errorf("auth server requires at least one allowed audience (MCP clients must send RFC 8707 resource parameter)")
	}
	return rc.ValidateUpstreamCallbacks()
}

// validateUpstreamInjectProviders checks that every upstream_inject strategy
// references a provider that exists in the auth server upstreams.
func validateUpstreamInjectProviders(
	rc *authserver.RunConfig,
	strategies map[string]*authtypes.BackendAuthStrategy,
) error {
	if rc == nil {
		return nil
	}
	for name, strategy := range strategies {
		if strategy.Type != authtypes.StrategyTypeUpstreamInject || strategy.UpstreamInject == nil {
			continue
		}
		if !upstreamExists(rc, strategy.UpstreamInject.ProviderName) {
			return fmt.Errorf(
				"backend %q: upstream_inject providerName %q not found in auth server upstreams",
				name, strategy.UpstreamInject.ProviderName,
			)
		}
	}
	return nil
}

// validatePrimaryUpstreamRequired rejects an authz primaryUpstreamProvider that
// names an optional upstream (required=false). Cedar reads its claims from that
// upstream's token, so the vMCP must not start without it.
func validatePrimaryUpstreamRequired(cfg *Config, rc *authserver.RunConfig) error {
	if rc == nil || cfg.IncomingAuth == nil || cfg.IncomingAuth.Authz == nil {
		return nil
	}
	primary := cfg.IncomingAuth.Authz.PrimaryUpstreamProvider
	if primary == "" {
		return nil
	}
	resolved := authserver.ResolveUpstreamName(primary)
	for i := range rc.Upstreams {
		up := &rc.Upstreams[i]
		if authserver.ResolveUpstreamName(up.Name) == resolved && !up.IsRequired() {
			return fmt.Errorf("authz primaryUpstreamProvider %q names an optional upstream (required=false); "+
				"the primary upstream must be required", primary)
		}
	}
	return nil
}

// validateAuthServerIncomingAuthConsistency checks that the embedded auth server
// and the incoming OIDC middleware agree on issuer and audience.
//
// This is a general consistency check that applies whenever both the embedded AS
// and OIDC incoming auth are configured, regardless of which outgoing backend
// strategies (upstream_inject, token_exchange, etc.) are in use.
//
// The embedded AS issues tokens that the OIDC incoming auth middleware validates.
// If these two components disagree on issuer or audience, the middleware will
// reject every token the AS issues, and no authenticated request will succeed.
func validateAuthServerIncomingAuthConsistency(cfg *Config, rc *authserver.RunConfig) error {
	if !hasAuthServerWithOIDCIncoming(cfg, rc) {
		return nil
	}
	oidc := cfg.IncomingAuth.OIDC

	// The OIDC middleware validates the "iss" claim against incomingAuth.oidc.issuer.
	// If the AS uses a different issuer, every token it issues will fail validation.
	if rc.Issuer != oidc.Issuer {
		return fmt.Errorf(
			"auth server issuer mismatch: auth server issuer %q != incomingAuth.oidc.issuer %q",
			rc.Issuer, oidc.Issuer,
		)
	}

	// The embedded AS uses the RFC 8707 resource parameter value as the
	// token's aud claim (identity mapping). AllowedAudiences gates which resource
	// values the AS accepts. If incomingAuth expects an audience not in that list,
	// the AS will never issue a matching token.
	// Note: oidc.Audience is required when incomingAuth.type is "oidc" (enforced
	// by validateIncomingAuth), so the empty check is defensive for callers that
	// invoke ValidateAuthServerIntegration independently.
	if oidc.Audience != "" && !slices.Contains(rc.AllowedAudiences, oidc.Audience) {
		return fmt.Errorf(
			"incomingAuth.oidc.audience %q not in auth server's allowed audiences %v",
			oidc.Audience, rc.AllowedAudiences,
		)
	}

	return nil
}

// ValidateAuthServerTokenHeader refuses incomingAuth.oidc.tokenHeader together
// with the embedded auth server. Clients send the tokens the auth server issues
// in Authorization, but with a proxy token header the OIDC middleware reads
// only that header, so every request would be refused. Standalone vmcp serve
// calls it directly because it does not run ValidateAuthServerIntegration.
func ValidateAuthServerTokenHeader(cfg *Config, rc *authserver.RunConfig) error {
	if rc == nil {
		return nil
	}
	if tokenHeader := proxyTokenHeader(cfg); tokenHeader != "" {
		return fmt.Errorf("incomingAuth.oidc.tokenHeader %q cannot be used with the embedded auth server: "+
			"its clients send tokens in Authorization, which tokenHeader makes vMCP ignore", tokenHeader)
	}
	return nil
}

// hasOIDCIncoming reports whether the config has OIDC incoming auth fully configured.
func hasOIDCIncoming(cfg *Config) bool {
	return cfg.IncomingAuth != nil &&
		cfg.IncomingAuth.Type == IncomingAuthTypeOIDC &&
		cfg.IncomingAuth.OIDC != nil
}

// validateAuthServerRequiresOIDC checks that when the auth server is configured,
// incomingAuth is OIDC. The AS issues tokens that the OIDC middleware
// validates; without OIDC incoming auth the entire OAuth flow is pointless.
func validateAuthServerRequiresOIDC(cfg *Config) error {
	if !hasOIDCIncoming(cfg) {
		return fmt.Errorf("embedded auth server requires OIDC incoming auth")
	}
	return nil
}

// hasAuthServerWithOIDCIncoming returns true when both the auth server and
// incoming OIDC auth are configured, enabling cross-cutting validation.
func hasAuthServerWithOIDCIncoming(cfg *Config, rc *authserver.RunConfig) bool {
	return rc != nil && hasOIDCIncoming(cfg)
}

// collectAllBackendStrategies returns all backend auth strategies from the config.
func collectAllBackendStrategies(cfg *Config) map[string]*authtypes.BackendAuthStrategy {
	result := make(map[string]*authtypes.BackendAuthStrategy)
	if cfg.OutgoingAuth == nil {
		return result
	}
	if cfg.OutgoingAuth.Default != nil {
		result[defaultStrategyKey] = cfg.OutgoingAuth.Default
	}
	for name, strategy := range cfg.OutgoingAuth.Backends {
		result[name] = strategy
	}
	return result
}

// hasStrategyType checks if any strategy in the map uses the given type.
func hasStrategyType(strategies map[string]*authtypes.BackendAuthStrategy, strategyType string) bool {
	for _, s := range strategies {
		if s.Type == strategyType {
			return true
		}
	}
	return false
}

// upstreamExists checks if a provider name exists in the RunConfig's upstreams.
// Provider names and upstream names are resolved via authserver.ResolveUpstreamName
// before comparison to ensure consistent empty→"default" normalization.
func upstreamExists(rc *authserver.RunConfig, providerName string) bool {
	if rc == nil {
		return false
	}
	resolved := authserver.ResolveUpstreamName(providerName)
	for i := range rc.Upstreams {
		if authserver.ResolveUpstreamName(rc.Upstreams[i].Name) == resolved {
			return true
		}
	}
	return false
}

// ValidateOIDCFilePaths checks the file path fields of an incoming OIDC
// configuration (caBundlePath and jwksAuthTokenPath). Each path, when set,
// must be absolute and must not contain a null byte or "..". A nil config is
// valid. The operator calls this before writing the vMCP ConfigMap so a bad
// path is reported on the VirtualMCPServer status rather than as a vMCP
// startup failure; Validate also calls it when vMCP loads its configuration.
func ValidateOIDCFilePaths(oidc *OIDCConfig) error {
	if oidc == nil {
		return nil
	}
	if err := validateOIDCFilePath("caBundlePath", oidc.CABundlePath); err != nil {
		return err
	}
	return validateOIDCFilePath("jwksAuthTokenPath", oidc.JWKSAuthTokenPath)
}

// validateOIDCFilePath rejects null bytes, path traversal, and relative paths
// in an optional incomingAuth.oidc file path field. An empty path is valid.
func validateOIDCFilePath(field, path string) error {
	if path == "" {
		return nil
	}
	if strings.ContainsRune(path, 0) || strings.Contains(path, "..") {
		return fmt.Errorf("incomingAuth.oidc.%s contains invalid path characters", field)
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("incomingAuth.oidc.%s must be an absolute path", field)
	}
	return nil
}
