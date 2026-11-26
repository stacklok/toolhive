// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package factory

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/env"
	incomingauth "github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/upstreamtoken"
	"github.com/stacklok/toolhive/pkg/vmcp/auth/strategies"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
)

func TestNewOutgoingAuthRegistry(t *testing.T) {
	t.Parallel()

	t.Run("creates registry with all strategies registered", func(t *testing.T) {
		t.Parallel()

		ctx := context.Background()
		envReader := &env.OSReader{}
		registry, err := NewOutgoingAuthRegistry(ctx, envReader)

		require.NoError(t, err)
		require.NotNil(t, registry)

		// Verify all strategies are registered
		strategyTypes := []string{
			authtypes.StrategyTypeUnauthenticated,
			authtypes.StrategyTypeHeaderInjection,
			authtypes.StrategyTypeTokenExchange,
			authtypes.StrategyTypeUpstreamInject,
			authtypes.StrategyTypeAwsSts,
			authtypes.StrategyTypeOBO,
		}

		for _, strategyType := range strategyTypes {
			strategy, err := registry.GetStrategy(strategyType)
			require.NoError(t, err, "strategy %s should be registered", strategyType)
			assert.NotNil(t, strategy, "strategy %s should not be nil", strategyType)
		}
	})

	t.Run("unknown strategy returns error", func(t *testing.T) {
		t.Parallel()

		ctx := context.Background()
		envReader := &env.OSReader{}
		registry, err := NewOutgoingAuthRegistry(ctx, envReader)

		require.NoError(t, err)
		require.NotNil(t, registry)

		// Try to get a strategy that doesn't exist
		_, err = registry.GetStrategy("nonexistent_strategy")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not found")
	})

	t.Run("header_injection strategy can be retrieved and used", func(t *testing.T) {
		t.Parallel()

		ctx := context.Background()
		envReader := &env.OSReader{}
		registry, err := NewOutgoingAuthRegistry(ctx, envReader)

		require.NoError(t, err)
		require.NotNil(t, registry)

		// Get header injection strategy
		strategy, err := registry.GetStrategy(authtypes.StrategyTypeHeaderInjection)
		require.NoError(t, err)
		require.NotNil(t, strategy)

		// Verify it's the correct type
		assert.Equal(t, authtypes.StrategyTypeHeaderInjection, strategy.Name())

		// Verify it can validate strategy
		validStrategy := &authtypes.BackendAuthStrategy{
			Type: authtypes.StrategyTypeHeaderInjection,
			HeaderInjection: &authtypes.HeaderInjectionConfig{
				HeaderName:  "X-API-Key",
				HeaderValue: "test-key",
			},
		}
		err = strategy.Validate(validStrategy)
		assert.NoError(t, err, "valid strategy should pass validation")

		// Verify it rejects invalid strategy
		invalidStrategy := &authtypes.BackendAuthStrategy{
			Type: authtypes.StrategyTypeHeaderInjection,
			HeaderInjection: &authtypes.HeaderInjectionConfig{
				HeaderName: "X-API-Key",
				// missing header_value
			},
		}
		err = strategy.Validate(invalidStrategy)
		assert.Error(t, err, "invalid strategy should fail validation")
		assert.Contains(t, err.Error(), "header_value")
	})

	t.Run("token_exchange strategy can be retrieved and used", func(t *testing.T) {
		t.Parallel()

		ctx := context.Background()
		envReader := &env.OSReader{}
		registry, err := NewOutgoingAuthRegistry(ctx, envReader)

		require.NoError(t, err)
		require.NotNil(t, registry)

		// Get token exchange strategy
		strategy, err := registry.GetStrategy(authtypes.StrategyTypeTokenExchange)
		require.NoError(t, err)
		require.NotNil(t, strategy)

		// Verify it's the correct type
		assert.Equal(t, authtypes.StrategyTypeTokenExchange, strategy.Name())
	})

	t.Run("unauthenticated strategy can be retrieved and used", func(t *testing.T) {
		t.Parallel()

		ctx := context.Background()
		envReader := &env.OSReader{}
		registry, err := NewOutgoingAuthRegistry(ctx, envReader)

		require.NoError(t, err)
		require.NotNil(t, registry)

		// Get unauthenticated strategy
		strategy, err := registry.GetStrategy(authtypes.StrategyTypeUnauthenticated)
		require.NoError(t, err)
		require.NotNil(t, strategy)

		// Verify it's the correct type
		assert.Equal(t, authtypes.StrategyTypeUnauthenticated, strategy.Name())

		// Verify it validates any strategy (no-op validation)
		err = strategy.Validate(nil)
		assert.NoError(t, err, "unauthenticated strategy should accept nil strategy")

		err = strategy.Validate(&authtypes.BackendAuthStrategy{Type: authtypes.StrategyTypeUnauthenticated})
		assert.NoError(t, err, "unauthenticated strategy should accept empty strategy")
	})

	t.Run("obo strategy is the built-in Entra OBO strategy", func(t *testing.T) {
		t.Parallel()

		registry, err := NewOutgoingAuthRegistry(context.Background(), &env.OSReader{})
		require.NoError(t, err)

		strategy, err := registry.GetStrategy(authtypes.StrategyTypeOBO)
		require.NoError(t, err, "obo strategy should be registered")
		assert.IsType(t, &strategies.OBOStrategy{}, strategy)

		// A strategy with no OBO block at all is rejected by the real validator,
		// not by a licensing stub.
		err = strategy.Validate(&authtypes.BackendAuthStrategy{Type: authtypes.StrategyTypeOBO})
		require.Error(t, err)
		assert.ErrorContains(t, err, "OBO configuration is required")
	})

	t.Run("all strategies have correct names", func(t *testing.T) {
		t.Parallel()

		ctx := context.Background()
		envReader := &env.OSReader{}
		registry, err := NewOutgoingAuthRegistry(ctx, envReader)

		require.NoError(t, err)
		require.NotNil(t, registry)

		// Test that strategy names match their types
		testCases := []struct {
			strategyType string
			expectedName string
		}{
			{authtypes.StrategyTypeUnauthenticated, "unauthenticated"},
			{authtypes.StrategyTypeHeaderInjection, "header_injection"},
			{authtypes.StrategyTypeTokenExchange, "token_exchange"},
			{authtypes.StrategyTypeUpstreamInject, "upstream_inject"},
			{authtypes.StrategyTypeAwsSts, "aws_sts"},
			{authtypes.StrategyTypeOBO, "obo"},
		}

		for _, tc := range testCases {
			strategy, err := registry.GetStrategy(tc.strategyType)
			require.NoError(t, err, "should retrieve %s strategy", tc.strategyType)
			assert.Equal(t, tc.expectedName, strategy.Name(),
				"strategy type %s should have name %s", tc.strategyType, tc.expectedName)
		}
	})
}

func TestNewOutgoingAuthRegistry_DelegatedCredentialReader(t *testing.T) {
	t.Parallel()

	const (
		userID   = "canonical-user"
		provider = "upstream-provider"
		tokenURL = "https://idp.example.com/token"
	)
	configs := []authtypes.BackendAuthStrategy{
		{
			Type:           authtypes.StrategyTypeUpstreamInject,
			UpstreamInject: &authtypes.UpstreamInjectConfig{ProviderName: provider},
		},
		{
			Type: authtypes.StrategyTypeTokenExchange,
			TokenExchange: &authtypes.TokenExchangeConfig{
				TokenURL: tokenURL, SubjectProviderName: provider,
			},
		},
		{
			Type: authtypes.StrategyTypeAwsSts,
			AwsSts: &authtypes.AwsStsConfig{
				Region: "us-east-1", FallbackRoleArn: "arn:aws:iam::123456789012:role/delegated", SubjectProviderName: provider,
			},
		},
		{
			Type: authtypes.StrategyTypeOBO,
			OBO: &authtypes.OBOConfig{
				TokenURL:                 "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token",
				ClientID:                 "test-client",
				ClientSecret:             "test-secret",
				Scopes:                   []string{"api://backend/.default"},
				SubjectTokenProviderName: provider,
			},
		},
		{
			Type: authtypes.StrategyTypeXAA,
			XAA: &authtypes.XAAConfig{
				IDPTokenURL: tokenURL, TargetTokenURL: "https://target.example.com/token",
				TargetAudience: "https://target.example.com", SubjectProviderName: provider,
			},
		},
	}
	cases := []struct {
		name       string
		options    []OutgoingAuthRegistryOption
		withReader bool
	}{
		{name: "zero options"},
		{name: "nil reader", options: []OutgoingAuthRegistryOption{WithUserCredentialReader(nil)}},
		{name: "configured reader", withReader: true},
		{
			name:       "nil options do not clear configured reader",
			options:    []OutgoingAuthRegistryOption{nil, WithUserCredentialReader(nil)},
			withReader: true,
		},
	}

	for _, cfg := range configs {
		t.Run(cfg.Type, func(t *testing.T) {
			t.Parallel()
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()

					ctx := incomingauth.WithIdentity(t.Context(), &incomingauth.Identity{
						PrincipalInfo: incomingauth.PrincipalInfo{
							PlatformUserID: userID,
							Subject:        "caller-subject",
							Claims:         map[string]any{"sub": "caller-subject"},
						},
						AdmissionRoute:   incomingauth.AdmissionRouteDelegated,
						UpstreamTokens:   map[string]string{provider: "fallback-access-token"},
						UpstreamIDTokens: map[string]string{provider: "fallback-id-token"},
					})
					var reader credentialReaderSpy
					options := tc.options
					if tc.withReader {
						options = append([]OutgoingAuthRegistryOption{WithUserCredentialReader(&reader)}, options...)
					}
					registry, err := NewOutgoingAuthRegistry(ctx, &env.OSReader{}, options...)
					require.NoError(t, err)
					strategy, err := registry.GetStrategy(cfg.Type)
					require.NoError(t, err)

					req := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://backend.example.com/mcp", nil)
					err = strategy.Authenticate(ctx, req, &cfg)
					assert.Empty(t, req.Header.Get("Authorization"))
					if !tc.withReader {
						require.ErrorIs(t, err, authtypes.ErrDelegatedCredentialUnavailable)
						return
					}
					assert.Equal(t, 1, reader.calls)
					assert.Equal(t, userID, reader.userID)
					assert.Equal(t, provider, reader.provider)
					var authErr *authtypes.DelegatedAuthRequiredError
					require.ErrorAs(t, err, &authErr)
					assert.Equal(t, provider, authErr.Provider)
				})
			}
		})
	}
}

type credentialReaderSpy struct {
	calls    int
	userID   string
	provider string
}

func (s *credentialReaderSpy) GetValidTokensForUser(_ context.Context, userID, provider string) (*upstreamtoken.UpstreamCredential, error) {
	s.calls++
	s.userID = userID
	s.provider = provider
	return nil, upstreamtoken.ErrNeedsAuthorization
}
