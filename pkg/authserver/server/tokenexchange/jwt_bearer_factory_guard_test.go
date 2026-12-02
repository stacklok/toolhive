// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver/server"
)

const guardTestIssuer = "https://guard-issuer.example.com"

type guardTestBuilder func(issuers []TrustedIssuer, shared *MultiIssuerTokenValidator) (server.Factory, error)

func guardTestFactoryBuilders() map[string]guardTestBuilder {
	return map[string]guardTestBuilder{
		"JWTBearerIssuanceFactory": JWTBearerIssuanceFactory,
		"IDJAGIssuanceFactory": func(issuers []TrustedIssuer, shared *MultiIssuerTokenValidator) (server.Factory, error) {
			return IDJAGIssuanceFactory(issuers, shared, nil, nil)
		},
	}
}

func guardTestClaimIssuer(types ...JWTBearerAssertionType) TrustedIssuer {
	ti := testRedemptionIssuer(guardTestIssuer, nil, types...)
	ti.JWTBearerGrant.SubjectBindings = []JWTBearerSubjectBinding{{
		Claim:            &JWTBearerClaimMatch{Name: "workload", Value: "a"},
		AllowedResources: []string{idJAGTestResource},
	}}
	return ti
}

// TestJWTBearerGrantFactory_RequiresPolicyMatchingSharedValidator pins that a
// factory refuses an issuer list whose grant policy is not the one the shared
// validator was built from.
func TestJWTBearerGrantFactory_RequiresPolicyMatchingSharedValidator(t *testing.T) {
	t.Parallel()

	otherAudiences := guardTestClaimIssuer(JWTBearerAssertionTypeWAG)
	otherAudiences.JWTBearerGrant.AcceptedAudiences = []string{"https://auth.example.com", "https://auth.example.com/token"}
	otherTenant := guardTestClaimIssuer(JWTBearerAssertionTypeWAG)
	otherTenant.JWTBearerGrant.TenantClaim.Value = "evil"
	singleTenant := guardTestClaimIssuer(JWTBearerAssertionTypeWAG)
	singleTenant.JWTBearerGrant.TenantClaim = nil
	singleTenant.JWTBearerGrant.SingleTenantIssuer = true
	absent := guardTestClaimIssuer(JWTBearerAssertionTypeWAG)
	absent.IssuerURL = "https://absent-issuer.example.com"

	tests := []struct {
		name       string
		factory    []TrustedIssuer
		wantIssuer string
	}{
		{
			name:       "claim binding with accepted_assertion_types jwt_bearer",
			factory:    []TrustedIssuer{guardTestClaimIssuer(JWTBearerAssertionTypeJWTBearer)},
			wantIssuer: guardTestIssuer,
		},
		{
			name:       "different accepted_audiences",
			factory:    []TrustedIssuer{otherAudiences},
			wantIssuer: guardTestIssuer,
		},
		{
			name:       "different tenant_claim",
			factory:    []TrustedIssuer{otherTenant},
			wantIssuer: guardTestIssuer,
		},
		{
			name:       "single_tenant_issuer instead of tenant_claim",
			factory:    []TrustedIssuer{singleTenant},
			wantIssuer: guardTestIssuer,
		},
		{
			name:       "issuer absent from the shared validator",
			factory:    []TrustedIssuer{absent},
			wantIssuer: absent.IssuerURL,
		},
	}

	for name, build := range guardTestFactoryBuilders() {
		for _, tt := range tests {
			t.Run(name+"/"+tt.name, func(t *testing.T) {
				t.Parallel()

				cfg := buildTestAuthServerConfig(t)
				shared, err := NewSharedTrustedIssuerValidator(cfg, []TrustedIssuer{guardTestClaimIssuer(JWTBearerAssertionTypeWAG)})
				require.NoError(t, err)
				t.Cleanup(func() { _ = shared.Close() })

				_, err = build(tt.factory, shared)
				require.EqualError(t, err, `JWT-bearer: issuer_url "`+tt.wantIssuer+
					`" policy differs from the shared validator's; build the validator and the factory from the same trusted issuers`)
			})
		}
	}
}

// TestJWTBearerGrantFactory_RevalidatesTrustedIssuers pins that composing the
// factory applies the full trusted-issuer validation even when the shared
// validator was handed the same (invalid) policy, as an embedder that builds
// the validator by other means could.
func TestJWTBearerGrantFactory_RevalidatesTrustedIssuers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		issuer  TrustedIssuer
		wantErr string
	}{
		{
			name: "empty claim name",
			issuer: func() TrustedIssuer {
				ti := guardTestClaimIssuer(JWTBearerAssertionTypeWAG)
				ti.JWTBearerGrant.SubjectBindings[0].Claim.Name = ""
				return ti
			}(),
			wantErr: "JWT-bearer trusted issuers: issuer_url \"" + guardTestIssuer +
				"\": jwt_bearer_grant.subject_bindings[0].claim.name is required",
		},
		{
			name: "subject together with claim",
			issuer: func() TrustedIssuer {
				ti := guardTestClaimIssuer(JWTBearerAssertionTypeWAG)
				ti.JWTBearerGrant.SubjectBindings[0].Subject = idJAGTestSubject
				return ti
			}(),
			wantErr: "JWT-bearer trusted issuers: issuer_url \"" + guardTestIssuer +
				"\": jwt_bearer_grant.subject_bindings[0] must set exactly one of subject and claim",
		},
		{
			name: "wag accepted_audiences without the server issuer",
			issuer: func() TrustedIssuer {
				ti := guardTestClaimIssuer(JWTBearerAssertionTypeWAG)
				ti.JWTBearerGrant.AcceptedAudiences = []string{"https://auth.example.com/token"}
				return ti
			}(),
			wantErr: "JWT-bearer trusted issuers: issuer_url \"" + guardTestIssuer +
				"\": jwt_bearer_grant.accepted_audiences must include the authorization server issuer " +
				"\"https://auth.example.com\" when wag is enabled",
		},
		{
			name: "jwt_bearer and wag with accepted_audiences",
			issuer: func() TrustedIssuer {
				ti := testRedemptionIssuer(guardTestIssuer, []string{"https://auth.example.com"},
					JWTBearerAssertionTypeJWTBearer, JWTBearerAssertionTypeWAG)
				return ti
			}(),
			wantErr: "JWT-bearer trusted issuers: issuer_url \"" + guardTestIssuer +
				"\": jwt_bearer_grant.accepted_audiences must be empty when accepted_assertion_types " +
				"lists both jwt_bearer and wag",
		},
	}

	for name, build := range guardTestFactoryBuilders() {
		for _, tt := range tests {
			t.Run(name+"/"+tt.name, func(t *testing.T) {
				t.Parallel()

				cfg := buildTestAuthServerConfig(t)
				issuers := []TrustedIssuer{tt.issuer}
				// Built by hand: NewMultiIssuerTokenValidator would refuse the
				// invalid policy before the factory could see it.
				shared := &MultiIssuerTokenValidator{
					issuers: map[string]*externalIssuerConfig{
						tt.issuer.IssuerURL: {TrustedIssuer: tt.issuer},
					},
				}

				factory, err := build(issuers, shared)
				require.NoError(t, err)
				_, err = factory(cfg, &jwtBearerFactoryStorage{
					fakeFactoryStorage:         fakeFactoryStorage{mockAccessTokenStorage: &mockAccessTokenStorage{}},
					recordingAssertionConsumer: &recordingAssertionConsumer{},
				}, &mockAccessTokenStrategy{})
				require.ErrorContains(t, err, tt.wantErr)
			})
		}
	}
}
