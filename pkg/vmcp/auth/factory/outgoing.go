// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package factory provides factory functions for creating vMCP authentication components.
package factory

import (
	"context"
	"log/slog"

	"github.com/stacklok/toolhive-core/env"
	"github.com/stacklok/toolhive/pkg/vmcp/auth"
	"github.com/stacklok/toolhive/pkg/vmcp/auth/strategies"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
)

// OutgoingAuthOption configures NewOutgoingAuthRegistry.
type OutgoingAuthOption func(*outgoingAuthOptions)

type outgoingAuthOptions struct {
	auditLogger  *slog.Logger
	auditEnabled bool
}

// WithAudit sets whether the strategies that write audit events write them, and
// the logger they write to. Without the option they write none, the same as a
// server that has audit disabled: pass enabled only for a server whose audit is
// enabled. A nil logger keeps each strategy's default audit logger.
func WithAudit(logger *slog.Logger, enabled bool) OutgoingAuthOption {
	return func(o *outgoingAuthOptions) {
		o.auditLogger = logger
		o.auditEnabled = enabled
	}
}

// NewOutgoingAuthRegistry creates an OutgoingAuthRegistry with all available strategies.
//
// All strategies are registered upfront. Most are stateless; token_exchange and
// aws_sts maintain an internal per-config cache initialized on first use. This
// simplifies the factory and eliminates on-demand strategy registration.
//
// Registered Strategies:
//   - "unauthenticated": Default fallback for backends without auth
//   - "header_injection": Custom HTTP header injection
//   - "token_exchange": RFC-8693 OAuth 2.0 token exchange
//   - "upstream_inject": Per-upstream token injection from stored credentials
//   - "aws_sts": AWS STS AssumeRoleWithWebIdentity + SigV4 request signing
//   - "obo": Microsoft Entra on-behalf-of (OBO) token exchange
//   - "xaa": Cross-Application Access (two-step ID-JAG exchange per
//     draft-ietf-oauth-identity-assertion-authz-grant)
//
// Parameters:
//   - ctx: Context for any initialization that requires it
//   - envReader: Environment variable reader for dependency injection
//   - opts: Options; see WithAudit
//
// Returns:
//   - auth.OutgoingAuthRegistry: Registry with all strategies registered
//   - error: Any error during strategy initialization or registration
func NewOutgoingAuthRegistry(
	_ context.Context,
	envReader env.Reader,
	opts ...OutgoingAuthOption,
) (auth.OutgoingAuthRegistry, error) {
	var options outgoingAuthOptions
	for _, opt := range opts {
		opt(&options)
	}

	registry := auth.NewDefaultOutgoingAuthRegistry()

	// Register all strategies upfront.
	if err := registry.RegisterStrategy(
		authtypes.StrategyTypeUnauthenticated,
		strategies.NewUnauthenticatedStrategy(),
	); err != nil {
		return nil, err
	}
	if err := registry.RegisterStrategy(
		authtypes.StrategyTypeHeaderInjection,
		strategies.NewHeaderInjectionStrategy(),
	); err != nil {
		return nil, err
	}
	if err := registry.RegisterStrategy(
		authtypes.StrategyTypeTokenExchange,
		strategies.NewTokenExchangeStrategy(envReader),
	); err != nil {
		return nil, err
	}
	if err := registry.RegisterStrategy(
		authtypes.StrategyTypeUpstreamInject,
		strategies.NewUpstreamInjectStrategy(),
	); err != nil {
		return nil, err
	}
	if err := registry.RegisterStrategy(
		authtypes.StrategyTypeAwsSts,
		strategies.NewAwsStsStrategy(),
	); err != nil {
		return nil, err
	}
	if err := registry.RegisterStrategy(
		authtypes.StrategyTypeOBO,
		strategies.NewOBOStrategy(envReader, strategies.WithOBOAudit(options.auditLogger, options.auditEnabled)),
	); err != nil {
		return nil, err
	}
	if err := registry.RegisterStrategy(
		authtypes.StrategyTypeXAA,
		strategies.NewXAAStrategy(envReader),
	); err != nil {
		return nil, err
	}

	return registry, nil
}
