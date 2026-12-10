// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package factory

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/env"
	"github.com/stacklok/toolhive/pkg/auth"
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

	t.Run("obo strategy is the Entra OBO strategy", func(t *testing.T) {
		t.Parallel()

		registry, err := NewOutgoingAuthRegistry(context.Background(), &env.OSReader{})
		require.NoError(t, err)

		strategy, err := registry.GetStrategy(authtypes.StrategyTypeOBO)
		require.NoError(t, err, "obo strategy should be registered")
		assert.IsType(t, &strategies.OBOStrategy{}, strategy)
	})

	t.Run("obo strategy resolves secrets through the injected env reader", func(t *testing.T) {
		t.Parallel()

		oboStrategy := &authtypes.BackendAuthStrategy{
			Type: authtypes.StrategyTypeOBO,
			OBO: &authtypes.OBOConfig{
				TokenURL:        "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token",
				ClientID:        "client-id",
				ClientSecretEnv: "OBO_TEST_CLIENT_SECRET",
				Scopes:          []string{"api://backend/.default"},
			},
		}
		validate := func(reader env.Reader) error {
			registry, err := NewOutgoingAuthRegistry(context.Background(), reader)
			require.NoError(t, err)
			strategy, err := registry.GetStrategy(authtypes.StrategyTypeOBO)
			require.NoError(t, err)
			return strategy.Validate(oboStrategy)
		}

		assert.NoError(t, validate(stubEnvReader{"OBO_TEST_CLIENT_SECRET": "from-the-injected-reader"}),
			"the secret is only resolvable through the reader passed to NewOutgoingAuthRegistry")
		assert.ErrorContains(t, validate(stubEnvReader{}), "OBO_TEST_CLIENT_SECRET")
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

// testOBOObjectID is the Entra object id of the user in the OBO audit tests.
const (
	testOBOObjectID = "00000000-0000-0000-0000-0000000000d4"
	testOBOTenantID = "0a1b2c3d-0000-4000-8000-0123456789ab"
)

// TestNewOutgoingAuthRegistry_OBOAuditFollowsWithAudit proves the registry
// hands the audit setting to the OBO strategy: its conditional-access event is
// written to the given logger when audit is enabled, and not otherwise.
func TestNewOutgoingAuthRegistry_OBOAuditFollowsWithAudit(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		opts      func(*slog.Logger) []OutgoingAuthOption
		wantEvent bool
	}{
		{
			name:      "audit enabled",
			opts:      func(l *slog.Logger) []OutgoingAuthOption { return []OutgoingAuthOption{WithAudit(l, true)} },
			wantEvent: true,
		},
		{
			name: "audit disabled",
			opts: func(l *slog.Logger) []OutgoingAuthOption { return []OutgoingAuthOption{WithAudit(l, false)} },
		},
		{
			name: "no option",
			opts: func(*slog.Logger) []OutgoingAuthOption { return nil },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			entra := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"interaction_required"}`))
			}))
			t.Cleanup(entra.Close)

			var auditBuf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&auditBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			registry, err := NewOutgoingAuthRegistry(t.Context(), &env.OSReader{}, tt.opts(logger)...)
			require.NoError(t, err)
			strategy, err := registry.GetStrategy(authtypes.StrategyTypeOBO)
			require.NoError(t, err)

			identity := &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{Subject: "user-1", Claims: map[string]any{"oid": testOBOObjectID, "tid": testOBOTenantID, "iss": "https://sts.windows.net/" + testOBOTenantID + "/"}},
				Token:         "user-token",
			}
			req, err := http.NewRequestWithContext(auth.WithIdentity(t.Context(), identity),
				http.MethodGet, "http://backend.example/mcp", nil)
			require.NoError(t, err)

			err = strategy.Authenticate(req.Context(), req, &authtypes.BackendAuthStrategy{
				Type: authtypes.StrategyTypeOBO,
				OBO: &authtypes.OBOConfig{
					TokenURL:     entra.URL + "/tenant/oauth2/v2.0/token",
					ClientID:     "client-id",
					ClientSecret: "client-secret",
					Scopes:       []string{"api://backend/.default"},
				},
			})

			require.Error(t, err)
			if tt.wantEvent {
				assert.Contains(t, auditBuf.String(), "obo_token_exchange")
				assert.Contains(t, auditBuf.String(), testOBOObjectID)
				assert.Contains(t, auditBuf.String(), `"issuer":"`+entra.URL+"/"+testOBOTenantID+`/v2.0"`)
			} else {
				assert.Empty(t, auditBuf.String())
			}
		})
	}
}
