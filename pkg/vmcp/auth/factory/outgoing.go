// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package factory provides factory functions for creating vMCP authentication components.
package factory

import (
	"context"

	"github.com/stacklok/toolhive-core/env"
	"github.com/stacklok/toolhive/pkg/auth/upstreamtoken"
	"github.com/stacklok/toolhive/pkg/vmcp/auth"
	"github.com/stacklok/toolhive/pkg/vmcp/auth/strategies"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
)

// OutgoingAuthRegistryOption configures NewOutgoingAuthRegistry.
type OutgoingAuthRegistryOption func(*outgoingAuthRegistryOptions)

type outgoingAuthRegistryOptions struct {
	userCredentialReader upstreamtoken.UserCredentialReader
}

// WithUserCredentialReader supplies the built-in strategies with a reader for
// provider-backed delegated calls. A nil reader is a no-op; without a reader,
// those calls fail closed. Deprecated OBO overrides do not receive this option.
func WithUserCredentialReader(reader upstreamtoken.UserCredentialReader) OutgoingAuthRegistryOption {
	return func(o *outgoingAuthRegistryOptions) {
		if reader != nil {
			o.userCredentialReader = reader
		}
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
//   - opts: Optional configuration for outgoing strategies
//
// Returns:
//   - auth.OutgoingAuthRegistry: Registry with all strategies registered
//   - error: Any error during strategy initialization or registration
func NewOutgoingAuthRegistry(
	_ context.Context,
	envReader env.Reader,
	opts ...OutgoingAuthRegistryOption,
) (auth.OutgoingAuthRegistry, error) {
	var options outgoingAuthRegistryOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}
	var strategyOpts []strategies.Option
	if reader := options.userCredentialReader; reader != nil {
		strategyOpts = []strategies.Option{strategies.WithUserCredentialReader(reader)}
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
		strategies.NewTokenExchangeStrategy(envReader, strategyOpts...),
	); err != nil {
		return nil, err
	}
	if err := registry.RegisterStrategy(
		authtypes.StrategyTypeUpstreamInject,
		strategies.NewUpstreamInjectStrategy(strategyOpts...),
	); err != nil {
		return nil, err
	}
	if err := registry.RegisterStrategy(
		authtypes.StrategyTypeAwsSts,
		strategies.NewAwsStsStrategy(strategyOpts...),
	); err != nil {
		return nil, err
	}
	if err := registry.RegisterStrategy(
		authtypes.StrategyTypeOBO,
		auth.NewOBOStrategy(envReader, strategyOpts...),
	); err != nil {
		return nil, err
	}
	if err := registry.RegisterStrategy(
		authtypes.StrategyTypeXAA,
		strategies.NewXAAStrategy(envReader, strategyOpts...),
	); err != nil {
		return nil, err
	}

	return registry, nil
}
