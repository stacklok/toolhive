// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGrantProfile(t *testing.T) {
	t.Parallel()

	const issuer = "https://as.example.com"
	tests := []struct {
		name             string
		issuer           string
		allowedAudiences []string
		wantDefaults     []string
		wantIsResource   bool
	}{
		{
			name:         "issuer set and not a resource",
			issuer:       issuer,
			wantDefaults: []string{testTokenEndpoint, issuer},
		},
		{
			name:             "issuer is a resource",
			issuer:           issuer,
			allowedAudiences: []string{issuer},
			wantDefaults:     []string{testTokenEndpoint},
			wantIsResource:   true,
		},
		{
			name:         "empty issuer",
			wantDefaults: []string{testTokenEndpoint},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			deps := testIssuanceDeps(&testJWTBearerAssertionValidator{}, nil)
			deps.config.AccessTokenIssuer = tt.issuer
			deps.allowedAudiences = tt.allowedAudiences

			p := deps.grantProfile("ID-JAG assertion", tt.issuer)

			assert.Equal(t, tt.wantIsResource, p.issuerIsResource)
			assert.Equal(t, tt.wantDefaults, p.defaultAudiences(context.Background()))
		})
	}
}

func TestGrantProfile_ValidateAssertion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		validatorErr    error
		claims          *ValidatedClaims
		wantCode        string
		wantDescription string
	}{
		{
			name:            "validator error",
			validatorErr:    errors.New("bad signature"),
			wantCode:        "invalid_grant",
			wantDescription: "invalid_assertion: The ID-JAG assertion is invalid or could not be verified.",
		},
		{
			name:            "two audiences",
			claims:          &ValidatedClaims{Audience: []string{testTokenEndpoint, "https://other.example.com"}},
			wantCode:        "invalid_grant",
			wantDescription: "invalid_assertion: The ID-JAG assertion aud must name exactly one audience.",
		},
		{
			name:            "cnf claim",
			claims:          &ValidatedClaims{Extra: map[string]any{"cnf": map[string]any{"jkt": "thumbprint"}}},
			wantCode:        "invalid_grant",
			wantDescription: "invalid_assertion: The ID-JAG assertion must not carry a 'cnf' claim.",
		},
		{
			name:   "valid",
			claims: &ValidatedClaims{Subject: "alice", Audience: []string{testTokenEndpoint}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			validator := &testJWTBearerAssertionValidator{err: tt.validatorErr, claims: tt.claims}
			deps := testIssuanceDeps(validator, nil)
			deps.config.AccessTokenIssuer = "https://as.example.com"
			p := deps.grantProfile("ID-JAG assertion", deps.config.AccessTokenIssuer)

			got, err := p.validateAssertion(context.Background(), validator, "assertion")

			assert.Equal(t, p.defaultAudiences(context.Background()), validator.gotDefaults)
			if tt.wantCode != "" {
				requireRefusal(t, err, tt.wantCode, tt.wantDescription)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			assert.Same(t, tt.claims, got)
		})
	}
}

func TestGrantProfile_RequireJTI(t *testing.T) {
	t.Parallel()

	p := testIssuanceDeps(&testJWTBearerAssertionValidator{}, nil).grantProfile("ID-JAG assertion", "")

	requireRefusal(t, p.requireJTI(&ValidatedClaims{}), "invalid_grant",
		"invalid_assertion: The ID-JAG assertion must carry a 'jti' claim.")
	assert.NoError(t, p.requireJTI(&ValidatedClaims{JWTID: "jti-1"}))
}
