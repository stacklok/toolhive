// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestJWTBearerGrantFactories_RequireSharedValidator pins that both
// redemption factories refuse to build without a caller-owned shared validator.
func TestJWTBearerGrantFactories_RequireSharedValidator(t *testing.T) {
	t.Parallel()

	issuers := []TrustedIssuer{testRedemptionIssuer(idJAGTestIssuer, nil)}
	tests := []struct {
		name  string
		build func() (any, error)
	}{
		{"JWTBearerIssuanceFactory", func() (any, error) { return JWTBearerIssuanceFactory(issuers, nil) }},
		{"IDJAGIssuanceFactory", func() (any, error) { return IDJAGIssuanceFactory(issuers, nil, nil, nil) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f, err := tt.build()
			assert.ErrorContains(t, err, "a shared validator built via NewSharedTrustedIssuerValidator is required")
			assert.Nil(t, f)
		})
	}
}

// TestFactoryOptions_Refusals pins that a factory refuses an option it does
// not apply, and that IDJAGIssuanceFactory refuses a client lifespan outside
// [MinClientAccessTokenLifespan, MaxAccessTokenLifespan]. No case sets
// trusted issuers, so no shared validator is needed: in
// FactoryWithSharedTrustedIssuerValidator the shared-validator check runs
// before the lifespan refusal.
func TestFactoryOptions_Refusals(t *testing.T) {
	t.Parallel()

	idJAG := func(option FactoryOption) func() (any, error) {
		return func() (any, error) { return IDJAGIssuanceFactory(nil, nil, nil, nil, option) }
	}
	lifespans := func(id string, d time.Duration) FactoryOption {
		return WithClientAccessTokenLifespans(map[string]time.Duration{id: d})
	}
	tests := []struct {
		name    string
		build   func() (any, error)
		wantErr string
	}{
		{
			name: "token exchange refuses client lifespans",
			build: func() (any, error) {
				return FactoryWithSharedTrustedIssuerValidator(time.Hour, nil, nil, nil, nil, lifespans("client", time.Minute))
			},
			wantErr: "per-client access token lifespans apply to ID-JAG redemption only",
		},
		{name: "ID-JAG refuses a zero lifespan", build: idJAG(lifespans("client", 0)), wantErr: "must be at least 2s"},
		{name: "ID-JAG refuses a negative lifespan", build: idJAG(lifespans("client", -time.Second)), wantErr: "must be at least 2s"},
		{name: "ID-JAG refuses a lifespan just under the floor", build: idJAG(lifespans("client", 2*time.Second-time.Millisecond)), wantErr: "must be at least 2s"},
		{name: "ID-JAG refuses a lifespan one second above the maximum", build: idJAG(lifespans("client", 24*time.Hour+time.Second)), wantErr: "at most 24h0m0s"},
		{name: "ID-JAG refuses an empty client ID", build: idJAG(lifespans("", time.Minute)), wantErr: "empty client ID"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f, err := tt.build()
			assert.ErrorContains(t, err, tt.wantErr)
			assert.Nil(t, f)
		})
	}
}

// TestJWTBearerIssuanceFactory_ReadsIssuerFromServerConfig pins that the
// factory passes the server's issuer into the handler's grant profile, which
// decides issuerIsResource from it.
func TestJWTBearerIssuanceFactory_ReadsIssuerFromServerConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name               string
		issuerIsAllowedAud bool
		wantIsResource     bool
	}{
		{name: "issuer is not a resource audience", wantIsResource: false},
		{name: "issuer is also a resource audience", issuerIsAllowedAud: true, wantIsResource: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := buildTestAuthServerConfig(t)
			if tt.issuerIsAllowedAud {
				cfg.AllowedAudiences = append(cfg.AllowedAudiences, cfg.GetIssuer(t.Context()))
			}
			issuers := []TrustedIssuer{testRedemptionIssuer(idJAGTestIssuer, nil, JWTBearerAssertionTypeJWTBearer)}
			shared, err := NewSharedTrustedIssuerValidator(cfg, issuers)
			require.NoError(t, err)
			t.Cleanup(func() { _ = shared.Close() })

			f, err := JWTBearerIssuanceFactory(issuers, shared)
			require.NoError(t, err)
			result, err := f(cfg, &jwtBearerFactoryStorage{
				fakeFactoryStorage:         fakeFactoryStorage{mockAccessTokenStorage: &mockAccessTokenStorage{}},
				recordingAssertionConsumer: &recordingAssertionConsumer{},
			}, &mockAccessTokenStrategy{})
			require.NoError(t, err)
			handler, ok := result.(*JWTBearerHandler)
			require.True(t, ok, "factory closure must return *JWTBearerHandler, got %T", result)

			assert.Equal(t, tt.wantIsResource, handler.wagProfile.issuerIsResource)
		})
	}
}
