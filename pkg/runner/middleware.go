// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"

	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/awssts"
	"github.com/stacklok/toolhive/pkg/auth/obo"
	"github.com/stacklok/toolhive/pkg/auth/tokenexchange"
	"github.com/stacklok/toolhive/pkg/auth/upstreamswap"
	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/authz"
	"github.com/stacklok/toolhive/pkg/authz/authorizers/cedar"
	"github.com/stacklok/toolhive/pkg/bodylimit"
	cfg "github.com/stacklok/toolhive/pkg/config"
	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/mcp/instructions"
	"github.com/stacklok/toolhive/pkg/ratelimit"
	"github.com/stacklok/toolhive/pkg/recovery"
	"github.com/stacklok/toolhive/pkg/telemetry"
	headerfwd "github.com/stacklok/toolhive/pkg/transport/middleware"
	"github.com/stacklok/toolhive/pkg/transport/middleware/origin"
	"github.com/stacklok/toolhive/pkg/transport/types"
	"github.com/stacklok/toolhive/pkg/usagemetrics"
	"github.com/stacklok/toolhive/pkg/webhook/mutating"
	"github.com/stacklok/toolhive/pkg/webhook/validating"
)

// RunConfig reports its audit configuration to the OBO middleware through this
// interface, so a change to GetAuditConfig fails the build instead of silently
// turning the middleware's audit event off.
var _ obo.AuditConfigured = (*RunConfig)(nil)

// GetSupportedMiddlewareFactories returns a map of supported middleware types to their factory functions
func GetSupportedMiddlewareFactories() map[string]types.MiddlewareFactory {
	return map[string]types.MiddlewareFactory{
		auth.MiddlewareType:                   auth.CreateMiddleware,
		tokenexchange.MiddlewareType:          tokenexchange.CreateMiddleware,
		upstreamswap.MiddlewareType:           upstreamswap.CreateMiddleware,
		awssts.MiddlewareType:                 awssts.CreateMiddleware,
		obo.MiddlewareType:                    obo.CreateMiddleware,
		bodylimit.MiddlewareType:              bodylimit.CreateMiddleware,
		mcp.ParserMiddlewareType:              mcp.CreateParserMiddleware,
		mcp.ToolFilterMiddlewareType:          mcp.CreateToolFilterMiddleware,
		mcp.ToolCallFilterMiddlewareType:      mcp.CreateToolCallFilterMiddleware,
		mcp.InstructionsMiddlewareType:        mcp.CreateInstructionsMiddleware,
		ratelimit.MiddlewareType:              ratelimit.CreateMiddleware,
		usagemetrics.MiddlewareType:           usagemetrics.CreateMiddleware,
		telemetry.MiddlewareType:              telemetry.CreateMiddleware,
		authz.MiddlewareType:                  authz.CreateMiddleware,
		audit.MiddlewareType:                  audit.CreateMiddleware,
		recovery.MiddlewareType:               recovery.CreateMiddleware,
		headerfwd.HeaderForwardMiddlewareName: headerfwd.CreateMiddleware,
		headerfwd.StripAuthMiddlewareName:     headerfwd.CreateStripAuthMiddleware,
		origin.MiddlewareType:                 origin.CreateMiddleware,
		validating.MiddlewareType:             validating.CreateMiddleware,
		mutating.MiddlewareType:               mutating.CreateMiddleware,
	}
}

// PopulateMiddlewareConfigs populates the MiddlewareConfigs slice based on the RunConfig settings
// This function serves as a bridge between the old configuration style and the new generic middleware system
//
//nolint:gocyclo // Function complexity is acceptable for middleware configuration
func PopulateMiddlewareConfigs(config *RunConfig) error {
	var middlewareConfigs []types.MiddlewareConfig
	// TODO: Consider extracting other middleware setup into helper functions like addUsageMetricsMiddleware
	//
	// NOTE: Origin-validation middleware is intentionally NOT added here. It is
	// wired centrally in runner.Run (via prependOriginMiddleware) for both the
	// operator/proxyrunner path (this function) and the CLI path
	// (WithMiddlewareFromFlags), because that is the only place where the
	// effective Host/Port/AllowedOrigins are fully resolved.

	// Body size limit middleware (always present, outermost). See addBodyLimitMiddleware.
	middlewareConfigs, err := addBodyLimitMiddleware(middlewareConfigs, config.MaxRequestBodySize)
	if err != nil {
		return err
	}

	// Audit middleware (if enabled). Added directly inside body-limit so it
	// wraps the REST of the chain: every request that passes the size cap
	// produces an audit event no matter which middleware rejects it.
	// Authentication (401) and authorization/webhook denials (403) map to
	// outcome "denied"; other rejections such as rate limiting (429) map to
	// "failure" (see audit.determineOutcome). Identity and parsed MCP data are
	// read back from the inner auth/parser middlewares via the holder
	// carriers (see auth.IdentityHolder, mcp.ParsedRequestHolder).
	if config.GetAuditConfig() != nil {
		auditParams := audit.MiddlewareParams{
			ConfigPath:    config.AuditConfigPath, // Keep for backwards compatibility
			ConfigData:    config.AuditConfig,     // Use the loaded config data
			Component:     config.AuditConfig.Component,
			TransportType: config.Transport.String(), // Pass the actual transport type
		}
		auditConfig, err := types.NewMiddlewareConfig(audit.MiddlewareType, auditParams)
		if err != nil {
			return fmt.Errorf("failed to create audit middleware config: %w", err)
		}
		middlewareConfigs = append(middlewareConfigs, *auditConfig)
	}

	// Authentication middleware (always present)
	embeddedAuthServerIssuer := func() string {
		if config.EmbeddedAuthServerConfig != nil {
			return config.EmbeddedAuthServerConfig.Issuer
		}
		return ""
	}()
	authParams := auth.MiddlewareParams{
		OIDCConfig:               config.OIDCConfig,
		EmbeddedAuthServerIssuer: embeddedAuthServerIssuer,
	}
	authConfig, authErr := types.NewMiddlewareConfig(auth.MiddlewareType, authParams)
	if authErr != nil {
		return fmt.Errorf("failed to create auth middleware config: %w", authErr)
	}
	middlewareConfigs = append(middlewareConfigs, *authConfig)

	// Upstream swap middleware (if embedded auth server is configured)
	// This exchanges ToolHive JWTs for upstream IdP tokens when embedded auth server is used.
	// IMPORTANT: Must run BEFORE token exchange middleware so it can read the `tsid` claim
	// from the original ToolHive JWT before any token modification occurs.
	middlewareConfigs, err = addUpstreamSwapMiddleware(middlewareConfigs, config)
	if err != nil {
		return err
	}

	// Token exchange middleware (if configured)
	// Runs after upstream swap so that if both are configured, upstream swap can first
	// inject the upstream IdP token, then token exchange can further transform it if needed.
	middlewareConfigs, err = addTokenExchangeMiddleware(middlewareConfigs, config.TokenExchangeConfig)
	if err != nil {
		return err
	}

	// Tools filter and override middleware (if enabled)
	if len(config.ToolsFilter) > 0 || len(config.ToolsOverride) > 0 {
		// Prepare overrides map (convert runner.ToolOverride -> mcp.ToolOverride)
		overrides := make(map[string]mcp.ToolOverride)
		for actualName, tool := range config.ToolsOverride {
			overrides[actualName] = mcp.ToolOverride{
				Name:        tool.Name,
				Description: tool.Description,
			}
		}

		// Add tool filter middleware with both filter and overrides
		toolFilterParams := mcp.ToolFilterMiddlewareParams{
			FilterTools:   config.ToolsFilter,
			ToolsOverride: overrides,
		}
		toolFilterConfig, err := types.NewMiddlewareConfig(mcp.ToolFilterMiddlewareType, toolFilterParams)
		if err != nil {
			return fmt.Errorf("failed to create tool filter middleware config: %w", err)
		}
		middlewareConfigs = append(middlewareConfigs, *toolFilterConfig)

		// Add tool call filter middleware with same params
		toolCallFilterConfig, err := types.NewMiddlewareConfig(mcp.ToolCallFilterMiddlewareType, toolFilterParams)
		if err != nil {
			return fmt.Errorf("failed to create tool call filter middleware config: %w", err)
		}
		middlewareConfigs = append(middlewareConfigs, *toolCallFilterConfig)
	}

	// MCP Parser middleware (always present)
	mcpParserParams := mcp.ParserMiddlewareParams{}
	mcpParserConfig, err := types.NewMiddlewareConfig(mcp.ParserMiddlewareType, mcpParserParams)
	if err != nil {
		return fmt.Errorf("failed to create MCP parser middleware config: %w", err)
	}
	middlewareConfigs = append(middlewareConfigs, *mcpParserConfig)

	// Instructions middleware (if configured). See addInstructionsMiddleware.
	middlewareConfigs, err = addInstructionsMiddleware(
		middlewareConfigs, config.Instructions, types.EffectiveProxyMode(config.Transport, config.ProxyMode))
	if err != nil {
		return err
	}

	// Telemetry middleware (if enabled).
	// Positioned after MCP parsing and before rate limiting so the limiter can
	// annotate an active request span. MCP identity is finalized after the inner
	// chain returns, using the parse republished by any mutating webhook.
	if config.TelemetryConfig != nil {
		telemetryParams := telemetry.FactoryMiddlewareParams{
			Config:     config.TelemetryConfig,
			ServerName: config.Name,
			Transport:  config.Transport.String(),
		}
		telemetryConfig, err := types.NewMiddlewareConfig(telemetry.MiddlewareType, telemetryParams)
		if err != nil {
			return fmt.Errorf("failed to create telemetry middleware config: %w", err)
		}
		middlewareConfigs = append(middlewareConfigs, *telemetryConfig)
	}

	// Rate limit middleware (if configured)
	// Positioned after MCP parser (needs tool name from context) and telemetry
	// (needs the active request span for rate-limit attributes).
	middlewareConfigs, err = addRateLimitMiddleware(middlewareConfigs, config)
	if err != nil {
		return err
	}

	// Mutating Webhooks middleware (if configured).
	// Must run before validating webhooks and authorization. Parsing, telemetry,
	// and rate limiting remain outside both webhook layers; republishing through
	// the shared parsed-request holder lets telemetry observe the final request
	// after the inner chain returns.
	middlewareConfigs, err = addMutatingWebhookMiddleware(middlewareConfigs, config)
	if err != nil {
		return err
	}

	// Validating Webhooks middleware (if configured)
	middlewareConfigs, err = addValidatingWebhookMiddleware(middlewareConfigs, config)
	if err != nil {
		return err
	}

	// Load application config for global settings
	configProvider := cfg.NewDefaultProvider()
	appConfig := configProvider.GetConfig()

	// Usage metrics middleware (if enabled)
	middlewareConfigs, err = addUsageMetricsMiddleware(middlewareConfigs, appConfig.DisableUsageMetrics)
	if err != nil {
		return err
	}

	// Authorization middleware (if enabled)
	if config.AuthzConfig != nil {
		authzCfgData, err := injectUpstreamProviderIfNeeded(config.AuthzConfig, config.EmbeddedAuthServerConfig)
		if err != nil {
			return fmt.Errorf("failed to inject upstream provider into authorization config: %w", err)
		}
		authzParams := authz.FactoryMiddlewareParams{
			ConfigPath: config.AuthzConfigPath, // Keep for backwards compatibility
			ConfigData: authzCfgData,           // Use the (possibly-enriched) config data
		}
		authzConfig, err := types.NewMiddlewareConfig(authz.MiddlewareType, authzParams)
		if err != nil {
			return fmt.Errorf("failed to create authorization middleware config: %w", err)
		}
		middlewareConfigs = append(middlewareConfigs, *authzConfig)
	}

	// AWS STS middleware (if configured)
	// Placed after audit/authz so that authorization is checked before exchanging
	// credentials, and close to the backend so SigV4 signing happens as late as
	// possible — minimizing the chance of subsequent middleware invalidating the signature.
	middlewareConfigs, err = addAWSStsMiddleware(middlewareConfigs, config)
	if err != nil {
		return err
	}

	// Header forward middleware (if configured for remote servers).
	// Added near the end so it executes closest to the backend handler (innermost).
	// By this point, WithSecrets() has resolved any secret-backed headers
	// into resolvedHeaders, so we pass the merged map to the factory.
	middlewareConfigs, err = addHeaderForwardMiddleware(middlewareConfigs, config)
	if err != nil {
		return err
	}

	// Additional middleware configs injected by external-auth handlers via
	// WithAdditionalMiddlewareConfigs (e.g. the operator's OBO config). The runner
	// carries these pre-built configs verbatim and does not interpret their
	// parameters. They are spliced into the backend-egress group here: after auth
	// (so the authenticated identity is available) and after the awssts /
	// header-forward middleware, and before recovery — giving an injected egress
	// middleware the final say on the outbound request to the backend. Appending an
	// empty slice is a no-op, so this is harmless when nothing was injected.
	//
	// config.AdditionalMiddlewareConfigs is intentionally NOT cleared after the
	// splice. Two reasons: (1) this overwrite-based build is idempotent — re-running
	// PopulateMiddlewareConfigs rebuilds the local slice from scratch and re-reads
	// the carrier, so the injected entry appears exactly once each time rather than
	// accumulating; and (2) the carrier stays serialized as a fallback, so a config
	// persisted before population (empty MiddlewareConfigs) still gets the entry when
	// the proxyrunner re-populates via the len(MiddlewareConfigs)==0 guard. The cost
	// is that a fully-populated ConfigMap carries the entry in both slices; the
	// duplicate is inert because the proxyrunner reads MiddlewareConfigs.
	//
	// The one exception to "verbatim" is the OBO subject provider default; see
	// defaultOBOSubjectProvider.
	additional, err := defaultOBOSubjectProvider(config.AdditionalMiddlewareConfigs, config.EmbeddedAuthServerConfig)
	if err != nil {
		return err
	}
	middlewareConfigs = append(middlewareConfigs, additional...)

	// Recovery middleware (always present, added last). The proxy transports
	// apply this slice in reverse order (see applyMiddlewares), so the
	// last-appended entry becomes the INNERMOST wrapper and executes closest to
	// the handler. Recovery therefore catches panics from the handler and the
	// inner middleware; panics raised in middleware that wrap it (earlier
	// entries, such as body-limit and auth) are not caught here.
	recoveryConfig, err := types.NewMiddlewareConfig(recovery.MiddlewareType, nil)
	if err != nil {
		return fmt.Errorf("failed to create recovery middleware config: %w", err)
	}
	middlewareConfigs = append(middlewareConfigs, *recoveryConfig)

	// Set the populated middleware configs
	config.MiddlewareConfigs = middlewareConfigs
	return nil
}

// addInstructionsMiddleware appends the instructions middleware when
// configured is set. It reads the parsed request to find initialize and
// server/discover requests, so it goes inside the MCP parser. Middleware
// outside it (audit, the tool filter) sees the rewritten result. proxyMode is
// the transport clients speak, which decides whether the middleware reads
// the legacy SSE event stream or POST responses (see
// mcp.InstructionsMiddlewareParams).
func addInstructionsMiddleware(
	middlewareConfigs []types.MiddlewareConfig,
	configured *instructions.Config,
	proxyMode types.ProxyMode,
) ([]types.MiddlewareConfig, error) {
	if configured == nil {
		return middlewareConfigs, nil
	}
	params := mcp.InstructionsMiddlewareParams{
		Instructions: *configured,
		LegacySSE:    proxyMode == types.ProxyModeSSE,
	}
	instructionsConfig, err := types.NewMiddlewareConfig(mcp.InstructionsMiddlewareType, params)
	if err != nil {
		return nil, fmt.Errorf("failed to create instructions middleware config: %w", err)
	}
	return append(middlewareConfigs, *instructionsConfig), nil
}

// oboSubjectProviderKey is the obo.MiddlewareParameters JSON key that selects
// the upstream provider whose token is the OBO subject.
const oboSubjectProviderKey = "subjectTokenProviderName"

// defaultOBOSubjectProvider returns middlewares with every OBO config that
// leaves subjectTokenProviderName empty defaulted to the embedded auth server's
// first upstream. Behind an embedded auth server the inbound token is
// ToolHive's own session JWT, which Entra rejects with invalid_grant, so
// without the default every request would fail. The upstream is chosen the
// same way addUpstreamSwapMiddleware chooses the one whose token it injects:
// the first, with no error when there are several.
//
// This deliberately differs from vMCP, whose authtypes.DefaultSubjectProviderName
// returns ErrAmbiguousSubjectProvider for more than one upstream. The operator,
// the only producer of OBO entries in AdditionalMiddlewareConfigs, rejects an
// MCPServer or MCPRemoteProxy with more than one embedded upstream before the
// RunConfig is built, so the first upstream is the only one here; following
// upstream swap keeps the OBO subject and the injected token on one provider.
//
// Without an embedded auth server, or one with no upstreams, middlewares is
// returned as is. Otherwise the result is a copy and middlewares is never
// modified, so the serialized AdditionalMiddlewareConfigs carrier keeps the
// operator's original. Other parameters, including keys this version does not
// know, are kept.
func defaultOBOSubjectProvider(
	middlewares []types.MiddlewareConfig,
	embeddedCfg *authserver.RunConfig,
) ([]types.MiddlewareConfig, error) {
	if embeddedCfg == nil || len(embeddedCfg.Upstreams) == 0 {
		return middlewares, nil
	}
	names := make([]string, len(embeddedCfg.Upstreams))
	for i, u := range embeddedCfg.Upstreams {
		names[i] = u.Name
	}
	providerName, err := json.Marshal(authserver.ResolveFirstUpstreamName(names))
	if err != nil {
		return nil, fmt.Errorf("failed to encode OBO subject provider name: %w", err)
	}

	out := slices.Clone(middlewares)
	for i, mw := range out {
		if mw.Type != obo.MiddlewareType {
			continue
		}
		var params map[string]json.RawMessage
		if err := json.Unmarshal(mw.Parameters, &params); err != nil {
			return nil, fmt.Errorf("invalid OBO middleware parameters: %w", err)
		}
		var current string
		if raw, ok := params[oboSubjectProviderKey]; ok {
			if err := json.Unmarshal(raw, &current); err != nil {
				return nil, fmt.Errorf("invalid OBO %s: %w", oboSubjectProviderKey, err)
			}
		}
		if current != "" {
			continue
		}
		if params == nil {
			params = map[string]json.RawMessage{}
		}
		params[oboSubjectProviderKey] = providerName
		updated, err := json.Marshal(params)
		if err != nil {
			return nil, fmt.Errorf("failed to encode OBO middleware parameters: %w", err)
		}
		out[i].Parameters = updated
	}
	return out, nil
}

var errOIDCAuthenticationMiddlewareCount = errors.New("OIDC configuration requires exactly one authentication middleware")

// canonicalizeOIDCMiddlewareConfig synchronizes the serialized authentication
// middleware with the canonical OIDC configuration when the chain is populated.
func canonicalizeOIDCMiddlewareConfig(config *RunConfig) error {
	if config.OIDCConfig == nil || len(config.MiddlewareConfigs) == 0 {
		return nil
	}

	authMiddlewareIndex := -1
	for i, middlewareConfig := range config.MiddlewareConfigs {
		if middlewareConfig.Type != auth.MiddlewareType {
			continue
		}
		if authMiddlewareIndex >= 0 {
			return errOIDCAuthenticationMiddlewareCount
		}
		authMiddlewareIndex = i
	}
	if authMiddlewareIndex < 0 {
		return errOIDCAuthenticationMiddlewareCount
	}

	var params auth.MiddlewareParams
	parameters := config.MiddlewareConfigs[authMiddlewareIndex].Parameters
	if string(bytes.TrimSpace(parameters)) == "null" {
		return errors.New("authentication middleware parameters cannot be null")
	}
	if err := json.Unmarshal(parameters, &params); err != nil {
		return fmt.Errorf("failed to decode authentication middleware parameters: %w", err)
	}

	if embeddedAuthServerConfig := config.EmbeddedAuthServerConfig; embeddedAuthServerConfig != nil &&
		embeddedAuthServerConfig.Issuer != "" {
		params.EmbeddedAuthServerIssuer = embeddedAuthServerConfig.Issuer
	}

	canonicalConfig := *config.OIDCConfig
	canonicalConfig.Scopes = slices.Clone(config.OIDCConfig.Scopes)
	params.OIDCConfig = &canonicalConfig
	middlewareConfig, err := types.NewMiddlewareConfig(auth.MiddlewareType, params)
	if err != nil {
		return fmt.Errorf("failed to encode authentication middleware parameters: %w", err)
	}
	config.MiddlewareConfigs[authMiddlewareIndex] = *middlewareConfig
	return nil
}

// addMutatingWebhookMiddleware configures the mutating webhook middleware if any webhooks are defined.
// It must be called before addValidatingWebhookMiddleware to preserve the RFC-specified ordering.
func addMutatingWebhookMiddleware(configs []types.MiddlewareConfig, runConfig *RunConfig) ([]types.MiddlewareConfig, error) {
	if len(runConfig.MutatingWebhooks) == 0 {
		return configs, nil
	}

	params := mutating.FactoryMiddlewareParams{
		MiddlewareParams: mutating.MiddlewareParams{
			Webhooks: runConfig.MutatingWebhooks,
		},
		ServerName: runConfig.Name,
		Transport:  runConfig.Transport.String(),
	}

	config, err := types.NewMiddlewareConfig(mutating.MiddlewareType, params)
	if err != nil {
		return nil, fmt.Errorf("failed to create mutating webhook middleware config: %w", err)
	}

	return append(configs, *config), nil
}

// addValidatingWebhookMiddleware configures the validating webhook middleware if any webhooks are defined
func addValidatingWebhookMiddleware(configs []types.MiddlewareConfig, runConfig *RunConfig) ([]types.MiddlewareConfig, error) {
	if len(runConfig.ValidatingWebhooks) == 0 {
		return configs, nil
	}

	params := validating.FactoryMiddlewareParams{
		MiddlewareParams: validating.MiddlewareParams{
			Webhooks: runConfig.ValidatingWebhooks,
		},
		ServerName: runConfig.Name,
		Transport:  runConfig.Transport.String(),
	}

	config, err := types.NewMiddlewareConfig(validating.MiddlewareType, params)
	if err != nil {
		return nil, fmt.Errorf("failed to create validating webhook middleware config: %w", err)
	}

	return append(configs, *config), nil
}

// addTokenExchangeMiddleware adds token exchange middleware if configured
func addTokenExchangeMiddleware(
	middlewares []types.MiddlewareConfig,
	tokenExchangeConfig *tokenexchange.Config,
) ([]types.MiddlewareConfig, error) {
	if tokenExchangeConfig == nil {
		return middlewares, nil
	}

	tokenExchangeParams := tokenexchange.MiddlewareParams{
		TokenExchangeConfig: tokenExchangeConfig,
	}
	tokenExchangeMwConfig, err := types.NewMiddlewareConfig(
		tokenexchange.MiddlewareType,
		tokenExchangeParams,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create token exchange middleware config: %w", err)
	}
	return append(middlewares, *tokenExchangeMwConfig), nil
}

// addBodyLimitMiddleware ensures the body-size-limit middleware is present as the
// outermost entry (index 0) of the chain. It is the symmetric counterpart to recovery
// ("always present, innermost"): body-limit is "always present, outermost", so an
// oversized request body is rejected with 413 before auth, the MCP parser, or any
// handler buffers it via io.ReadAll — regardless of which builder assembled the chain.
//
// Existing body-limit entries are replaced so the typed RunConfig field remains
// authoritative. The relative order of every other middleware is preserved.
// Zero defaults to bodylimit.DefaultMaxRequestBodySize; negative values are rejected.
func addBodyLimitMiddleware(
	middlewares []types.MiddlewareConfig,
	maxRequestBodySize int64,
) ([]types.MiddlewareConfig, error) {
	if maxRequestBodySize < 0 {
		return nil, fmt.Errorf("max_request_body_size must be non-negative, got %d", maxRequestBodySize)
	}
	if maxRequestBodySize == 0 {
		maxRequestBodySize = bodylimit.DefaultMaxRequestBodySize
	}
	bodyLimitConfig, err := types.NewMiddlewareConfig(bodylimit.MiddlewareType, bodylimit.MiddlewareParams{
		MaxBytes: maxRequestBodySize,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create body limit middleware config: %w", err)
	}

	result := make([]types.MiddlewareConfig, 0, len(middlewares)+1)
	result = append(result, *bodyLimitConfig)
	for _, middleware := range middlewares {
		if middleware.Type != bodylimit.MiddlewareType {
			result = append(result, middleware)
		}
	}
	return result, nil
}

// addHeaderForwardMiddleware adds header forward middleware if configured for remote servers
func addHeaderForwardMiddleware(middlewares []types.MiddlewareConfig, config *RunConfig) ([]types.MiddlewareConfig, error) {
	if config.RemoteURL == "" || !config.HeaderForward.HasHeaders() {
		return middlewares, nil
	}

	headerForwardParams := headerfwd.HeaderForwardMiddlewareParams{
		AddHeaders: config.HeaderForward.ResolvedHeaders(),
	}
	headerForwardConfig, err := types.NewMiddlewareConfig(headerfwd.HeaderForwardMiddlewareName, headerForwardParams)
	if err != nil {
		return nil, fmt.Errorf("failed to create header forward middleware config: %w", err)
	}
	return append(middlewares, *headerForwardConfig), nil
}

// addUsageMetricsMiddleware adds usage metrics middleware if enabled
func addUsageMetricsMiddleware(middlewares []types.MiddlewareConfig, configDisabled bool) ([]types.MiddlewareConfig, error) {
	if !usagemetrics.ShouldEnableMetrics(configDisabled) {
		return middlewares, nil
	}

	usageMetricsParams := usagemetrics.MiddlewareParams{}
	usageMetricsConfig, err := types.NewMiddlewareConfig(usagemetrics.MiddlewareType, usageMetricsParams)
	if err != nil {
		return nil, fmt.Errorf("failed to create usage metrics middleware config: %w", err)
	}
	return append(middlewares, *usageMetricsConfig), nil
}

// addUpstreamSwapMiddleware adds upstream swap middleware if the embedded auth server is configured.
// This middleware exchanges ToolHive JWTs for upstream IdP tokens.
// The middleware is only added when EmbeddedAuthServerConfig is set and
// DisableUpstreamTokenInjection is false. If UpstreamSwapConfig is nil,
// default configuration values are used.
func addUpstreamSwapMiddleware(
	middlewares []types.MiddlewareConfig,
	config *RunConfig,
) ([]types.MiddlewareConfig, error) {
	// Only add middleware if embedded auth server is configured
	if config.EmbeddedAuthServerConfig == nil {
		return middlewares, nil
	}

	// A token-only embedded auth server has no upstream credential to swap. Like
	// DisableUpstreamTokenInjection, it strips client credentials only after auth.
	// An explicit swap configuration is invalid rather than silently ignored.
	if len(config.EmbeddedAuthServerConfig.Upstreams) == 0 {
		if config.UpstreamSwapConfig != nil {
			return nil, fmt.Errorf("upstream swap cannot be configured without upstreams")
		}
		if err := validateCredentialInjectionConflicts(config, "token-only embedded auth server"); err != nil {
			return nil, err
		}
		return addAuthHeaderStripMiddleware(middlewares)
	}

	// When upstream token injection is disabled, strip the client's credential
	// headers (Authorization, Cookie, Proxy-Authorization) so they never reach
	// the upstream server. Two ordering invariants apply, pinned by
	// TestPopulateMiddlewareConfigs_StripAuthOrdering:
	//   - strip-auth is appended after the auth middleware, so the client JWT
	//     is fully validated (and the identity stored in the request context
	//     for authz/audit) before the header is removed;
	//   - token-injecting middlewares (token exchange, AWS STS) run closer to
	//     the backend and would re-add an Authorization header after the
	//     strip, silently defeating the flag — that contradiction is rejected
	//     here instead.
	if config.EmbeddedAuthServerConfig.DisableUpstreamTokenInjection {
		if config.UpstreamSwapConfig != nil {
			return nil, fmt.Errorf("disableUpstreamTokenInjection cannot be combined with upstream swap: " +
				"upstream swap would re-add an Authorization header after strip-auth removes it")
		}
		if err := validateCredentialInjectionConflicts(config, "disableUpstreamTokenInjection"); err != nil {
			return nil, err
		}
		return addAuthHeaderStripMiddleware(middlewares)
	}

	// Use provided config or defaults
	upstreamSwapConfig := config.UpstreamSwapConfig
	if upstreamSwapConfig == nil {
		upstreamSwapConfig = &upstreamswap.Config{}
	}

	// Derive ProviderName from the upstream config if not explicitly set
	if upstreamSwapConfig.ProviderName == "" {
		var names []string
		if embeddedCfg := config.EmbeddedAuthServerConfig; embeddedCfg != nil {
			names = make([]string, len(embeddedCfg.Upstreams))
			for i, u := range embeddedCfg.Upstreams {
				names[i] = u.Name
			}
		}
		upstreamSwapConfig.ProviderName = authserver.ResolveFirstUpstreamName(names)
	}

	upstreamSwapParams := upstreamswap.MiddlewareParams{
		Config: upstreamSwapConfig,
	}
	upstreamSwapMwConfig, err := types.NewMiddlewareConfig(
		upstreamswap.MiddlewareType,
		upstreamSwapParams,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create upstream swap middleware config: %w", err)
	}
	return append(middlewares, *upstreamSwapMwConfig), nil
}

// injectUpstreamProviderIfNeeded enriches an authz.Config with the
// PrimaryUpstreamProvider derived from the embedded auth server config.
// When the embedded auth server is active, Cedar policies should evaluate
// claims from the upstream IDP token rather than the ToolHive-issued JWT.
// If embeddedCfg is nil the original authzCfg is returned unchanged.
func injectUpstreamProviderIfNeeded(
	authzCfg *authz.Config,
	embeddedCfg *authserver.RunConfig,
) (*authz.Config, error) {
	if embeddedCfg == nil {
		return authzCfg, nil
	}

	if len(embeddedCfg.Upstreams) == 0 {
		return authzCfg, nil
	}

	names := make([]string, len(embeddedCfg.Upstreams))
	for i, u := range embeddedCfg.Upstreams {
		names[i] = u.Name
	}
	providerName := authserver.ResolveFirstUpstreamName(names)

	return cedar.InjectUpstreamProvider(authzCfg, providerName)
}

// validateCredentialStrippingMiddleware verifies that a pre-built middleware chain
// cannot bypass the credential-stripping guarantees required when no upstream
// credential is available or its injection is disabled. The chain must include
// exactly one strip-auth middleware after authentication, and the MCP parser
// after it: only the parser can refuse the Events webhook requests that the
// backend, which no longer sees the caller, cannot tell apart.
func validateCredentialStrippingMiddleware(
	middlewares []types.MiddlewareConfig,
	config *RunConfig,
) error {
	if !requiresCredentialStripping(config) {
		return nil
	}
	if err := validateCredentialStrippingConfig(config); err != nil {
		return err
	}

	authIndex, stripAuthIndex, err := credentialStrippingMiddlewareIndices(middlewares)
	if err != nil {
		return err
	}
	if stripAuthIndex == -1 {
		return fmt.Errorf("credential stripping requires strip-auth middleware")
	}
	if authIndex == -1 {
		return fmt.Errorf("credential stripping requires auth middleware")
	}
	if stripAuthIndex < authIndex {
		return fmt.Errorf("credential stripping requires strip-auth middleware after auth middleware")
	}
	// The first parser must follow strip-auth: a later one reuses its parse and
	// never sees the mark, so it would not refuse Events webhook requests.
	if slices.IndexFunc(middlewares, func(m types.MiddlewareConfig) bool {
		return m.Type == mcp.ParserMiddlewareType
	}) < stripAuthIndex {
		return fmt.Errorf("credential stripping requires mcp-parser middleware after strip-auth middleware, and none before it")
	}
	return nil
}

// validateSharedCredentialMiddleware verifies that a pre-built middleware chain
// that replaces an authenticated caller's Authorization with one credential for
// every caller (Header Forward of a fixed Authorization, or the --remote-auth
// token injection, which runs after the whole chain) can refuse Events webhook
// requests. That middleware refuses by the parsed method and the caller's
// identity, so auth and the MCP parser must both come before it: without
// them, it would forward the requests under the shared credential. Chains
// that ToolHive builds always meet this.
func validateSharedCredentialMiddleware(middlewares []types.MiddlewareConfig, config *RunConfig) error {
	authIndex := slices.IndexFunc(middlewares, func(m types.MiddlewareConfig) bool {
		return m.Type == auth.MiddlewareType
	})
	if authIndex == -1 {
		return nil // no caller is authenticated, so none is refused
	}
	sharedIndex := slices.IndexFunc(middlewares, forwardsAuthorization)
	if sharedIndex == -1 && config.RemoteURL != "" && config.RemoteAuthConfig != nil {
		sharedIndex = len(middlewares)
	}
	if sharedIndex == -1 {
		return nil
	}
	parserIndex := slices.IndexFunc(middlewares, func(m types.MiddlewareConfig) bool {
		return m.Type == mcp.ParserMiddlewareType
	})
	if parserIndex == -1 || parserIndex > sharedIndex || authIndex > sharedIndex {
		return errors.New("a shared Authorization credential requires auth and mcp-parser middleware before it")
	}
	return nil
}

// forwardsAuthorization reports whether m is a Header Forward middleware that
// sets Authorization.
func forwardsAuthorization(m types.MiddlewareConfig) bool {
	var params headerfwd.HeaderForwardMiddlewareParams
	if m.Type != headerfwd.HeaderForwardMiddlewareName || json.Unmarshal(m.Parameters, &params) != nil {
		return false
	}
	for name := range params.AddHeaders {
		if http.CanonicalHeaderKey(name) == "Authorization" {
			return true
		}
	}
	return false
}

func requiresCredentialStripping(config *RunConfig) bool {
	return config.EmbeddedAuthServerConfig != nil &&
		(len(config.EmbeddedAuthServerConfig.Upstreams) == 0 ||
			config.EmbeddedAuthServerConfig.DisableUpstreamTokenInjection)
}

func validateCredentialStrippingConfig(config *RunConfig) error {
	if config.UpstreamSwapConfig != nil {
		return fmt.Errorf("credential stripping cannot be combined with upstream swap")
	}
	if config.TokenExchangeConfig != nil {
		return fmt.Errorf("credential stripping cannot be combined with token exchange")
	}
	if config.AWSStsConfig != nil {
		return fmt.Errorf("credential stripping cannot be combined with AWS STS")
	}
	if hasCredentialInjectingAdditionalMiddleware(config.AdditionalMiddlewareConfigs) {
		return fmt.Errorf("credential stripping cannot be combined with OBO middleware")
	}
	return nil
}

func credentialStrippingMiddlewareIndices(middlewares []types.MiddlewareConfig) (int, int, error) {
	authIndex, stripAuthIndex := -1, -1
	for i, middleware := range middlewares {
		if err := credentialInjectingMiddlewareError(middleware.Type); err != nil {
			return 0, 0, err
		}
		if middleware.Type == auth.MiddlewareType && authIndex == -1 {
			authIndex = i
		}
		if middleware.Type != headerfwd.StripAuthMiddlewareName {
			continue
		}
		if stripAuthIndex != -1 {
			return 0, 0, fmt.Errorf("credential stripping requires exactly one strip-auth middleware")
		}
		stripAuthIndex = i
	}
	return authIndex, stripAuthIndex, nil
}

func credentialInjectingMiddlewareError(middlewareType string) error {
	switch middlewareType {
	case upstreamswap.MiddlewareType:
		return fmt.Errorf("credential stripping cannot be combined with upstream swap middleware")
	case tokenexchange.MiddlewareType:
		return fmt.Errorf("credential stripping cannot be combined with token exchange middleware")
	case awssts.MiddlewareType:
		return fmt.Errorf("credential stripping cannot be combined with AWS STS middleware")
	case obo.MiddlewareType:
		return fmt.Errorf("credential stripping cannot be combined with OBO middleware")
	default:
		return nil
	}
}

func validateCredentialInjectionConflicts(config *RunConfig, reason string) error {
	if hasCredentialInjectingAdditionalMiddleware(config.AdditionalMiddlewareConfigs) {
		return fmt.Errorf(
			"%s cannot be combined with OBO middleware: "+
				"OBO would re-add credentials after strip-auth removes them", reason)
	}
	if config.TokenExchangeConfig != nil {
		return fmt.Errorf(
			"%s cannot be combined with token exchange: "+
				"token exchange would re-add an Authorization header after strip-auth removes it", reason)
	}
	if config.AWSStsConfig != nil {
		return fmt.Errorf(
			"%s cannot be combined with AWS STS: "+
				"SigV4 signing would re-add credentials after strip-auth removes them", reason)
	}
	return nil
}

func hasCredentialInjectingAdditionalMiddleware(middlewares []types.MiddlewareConfig) bool {
	return slices.ContainsFunc(middlewares, func(middleware types.MiddlewareConfig) bool {
		return middleware.Type == obo.MiddlewareType
	})
}

// addAuthHeaderStripMiddleware adds the strip-auth middleware
// (pkg/transport/middleware), which removes the client's credential headers
// before forwarding to the upstream. This prevents the client's ToolHive JWT,
// cookies, and proxy credentials from leaking to upstream servers that don't
// expect them.
func addAuthHeaderStripMiddleware(
	middlewares []types.MiddlewareConfig,
) ([]types.MiddlewareConfig, error) {
	mwConfig, err := types.NewMiddlewareConfig(headerfwd.StripAuthMiddlewareName, struct{}{})
	if err != nil {
		return nil, fmt.Errorf("failed to create strip-auth middleware config: %w", err)
	}
	return append(middlewares, *mwConfig), nil
}

// addAWSStsMiddleware adds AWS STS middleware if configured.
// Returns an error if AWSStsConfig is set but RemoteURL is empty, because
// SigV4 signing is only meaningful for remote MCP servers.
func addAWSStsMiddleware(middlewares []types.MiddlewareConfig, config *RunConfig) ([]types.MiddlewareConfig, error) {
	if config.AWSStsConfig == nil {
		return middlewares, nil
	}

	if config.RemoteURL == "" {
		return nil, fmt.Errorf("AWS STS middleware requires a remote URL: SigV4 signing is only meaningful for remote MCP servers")
	}

	awsStsParams := awssts.MiddlewareParams{
		AWSStsConfig: config.AWSStsConfig,
		TargetURL:    config.RemoteURL, // Use remote URL as the target for SigV4 signing
	}
	awsStsMwConfig, err := types.NewMiddlewareConfig(awssts.MiddlewareType, awsStsParams)
	if err != nil {
		return nil, fmt.Errorf("failed to create AWS STS middleware config: %w", err)
	}
	return append(middlewares, *awsStsMwConfig), nil
}

// prependOriginMiddleware prepends Origin-header validation middleware for
// DNS-rebind protection per MCP 2025-11-25 §"Security Warning". It is placed at
// the front of the chain so disallowed Origin values are rejected before
// authentication or any business logic runs. Default-derivation logic lives in
// origin.ResolveAllowedOrigins so the standalone `thv proxy` command and the
// runner path agree on behavior.
//
// This is called from runner.Run after both middleware-population paths
// (PopulateMiddlewareConfigs and WithMiddlewareFromFlags) have run, because
// that is the only point where the effective Host/Port/AllowedOrigins are
// fully resolved — the CLI builder defers port resolution to validateConfig.
//
// An empty Host resolves to the transport's 127.0.0.1 default bind first, so
// a config that skipped the builder still gets the loopback allowlist.
//
// When the effective allowlist is empty — which happens when the operator
// binds to a non-loopback host without supplying --allowed-origins — the
// middleware is skipped entirely and a WARN is logged so the security-disabled
// state is visible in operator logs. A follow-up PR hardens the non-loopback
// path by requiring an explicit opt-in flag (see audit row 22).
func prependOriginMiddleware(middlewares []types.MiddlewareConfig, config *RunConfig) ([]types.MiddlewareConfig, error) {
	host := effectiveBindHost(config)
	allowed := origin.ResolveAllowedOrigins(host, config.Port, config.AllowedOrigins)
	if len(allowed) == 0 {
		slog.Warn("Origin validation disabled — no allowlist configured for non-loopback bind",
			"host", host,
			"port", config.Port,
			"hint", "pass --allowed-origins=https://your-client.example to enable DNS-rebind protection",
		)
		return middlewares, nil
	}

	params := origin.MiddlewareParams{AllowedOrigins: allowed}
	mwCfg, err := types.NewMiddlewareConfig(origin.MiddlewareType, params)
	if err != nil {
		return nil, fmt.Errorf("failed to create origin middleware config: %w", err)
	}
	// Prepend so Origin validation is the outermost wrapper (runs first at
	// request time). Build a new slice to avoid mutating the caller's backing
	// array.
	return append([]types.MiddlewareConfig{*mwCfg}, middlewares...), nil
}

// addRateLimitMiddleware adds rate limit middleware if configured.
func addRateLimitMiddleware(middlewares []types.MiddlewareConfig, config *RunConfig) ([]types.MiddlewareConfig, error) {
	if config.RateLimitConfig == nil {
		return middlewares, nil
	}

	if config.ScalingConfig == nil || config.ScalingConfig.SessionRedis == nil {
		return nil, fmt.Errorf("rate limiting requires sessionStorage with provider redis")
	}
	redisAddr := config.ScalingConfig.SessionRedis.Address
	redisDB := config.ScalingConfig.SessionRedis.DB

	params := ratelimit.MiddlewareParams{
		Namespace:  config.RateLimitNamespace,
		ServerName: config.Name,
		Config:     config.RateLimitConfig,
		RedisAddr:  redisAddr,
		RedisDB:    redisDB,
		RedisTLS:   config.ScalingConfig.SessionRedis.TLS,
	}
	mwConfig, err := types.NewMiddlewareConfig(ratelimit.MiddlewareType, params)
	if err != nil {
		return nil, fmt.Errorf("failed to create rate limit middleware config: %w", err)
	}
	return append(middlewares, *mwConfig), nil
}
