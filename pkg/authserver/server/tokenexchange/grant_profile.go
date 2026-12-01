// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"slices"

	"github.com/ory/fosite"
)

// grantProfile holds the assertion rules shared by the JWT-bearer grant
// profiles that name this server as their audience: ID-JAG and WAG.
type grantProfile struct {
	// noun names the assertion in refusal hints, e.g. "ID-JAG assertion".
	noun          string
	tokenEndpoint string

	// issuer supplies this authorization server's issuer identifier, the same
	// value the server's own token validator uses (fosite.Config
	// AccessTokenIssuer).
	issuer fosite.AccessTokenIssuerProvider

	// issuerIsResource is set once at construction when the issuer identifier
	// is also one of the server's resource audiences (allowed_audiences). The
	// issuer then stays out of the default accepted audiences, because an
	// access token minted for that resource would otherwise be redeemable as
	// an assertion, and audience_not_issuer is not logged, because no IdP
	// could fix it. It is a bool, not a copy of the issuer, so the issuer
	// provider above remains the only source of the issuer value.
	issuerIsResource bool
}

// grantProfile builds a grant profile from the compose-time dependencies.
// noun names the assertion in refusal hints, for example "ID-JAG assertion".
// asIssuer is this server's issuer identifier as the caller read it once at
// compose time, so the caller and the profile's issuerIsResource decision use
// the same value.
func (d issuanceDeps) grantProfile(noun, asIssuer string) grantProfile {
	return grantProfile{
		noun:             noun,
		tokenEndpoint:    d.tokenEndpoint,
		issuer:           d.config,
		issuerIsResource: asIssuer != "" && slices.Contains(d.allowedAudiences, asIssuer),
	}
}

// defaultAudiences is what a profile's assertion aud may name when the
// issuer's policy configures no accepted_audiences. The ID-JAG and WAG drafts
// make the resource AS's issuer identifier the aud (ID-JAG draft section
// 4.4.1), so it is accepted along with the token endpoint.
//
// Accepting the issuer is safe only if the profile's assertion typ is refused
// on the RFC 8693 subject-token path and the access-token path
// (oauthproto.IsAuthorizationGrantJWT, used by rejectAuthorizationGrantType
// and pkg/auth's token validator). Otherwise an assertion with aud = issuer
// could also be presented to this server as a subject token or an access
// token. A profile for a new assertion type must add its typ to that check
// first. When the issuer's accepted_audiences is unset, a plain JWT with aud =
// issuer takes the plain branch, which still accepts only the token endpoint.
// A configured list replaces the defaults for every form, so validation
// refuses a list when both jwt_bearer and wag are enabled. The issuer is left
// out when it is also a resource audience (issuerIsResource).
func (p grantProfile) defaultAudiences(ctx context.Context) []string {
	audiences := []string{p.tokenEndpoint}
	if issuer := p.issuer.GetAccessTokenIssuer(ctx); issuer != "" && !p.issuerIsResource {
		audiences = append(audiences, issuer)
	}
	return audiences
}

// validateAssertion verifies the assertion against the profile's default
// audiences (or the issuer's accepted_audiences), then refuses an aud array
// with more than one element and a cnf claim, for every issuer. It runs before
// the assertion is consumed. A handler must also call requireJTI; it is a
// separate step so the handler can run its own checks, such as the per-issuer
// policy lookup, between the two and keep the order of refusals clients see.
//
// An RFC 7800 cnf claim means the issuer expects proof of possession of a key.
// This is stricter than the WAG draft, which has no cnf rule; it follows the
// ID-JAG draft (section 9.11), which says a server that cannot verify the
// confirmation method of an assertion with a cnf claim MUST refuse it. This
// server cannot verify proof of possession yet, so accepting the assertion
// would silently drop the key binding the IdP asked for. The refusal stays
// until proof of possession (DPoP or mTLS) is verified.
func (p grantProfile) validateAssertion(
	ctx context.Context, v JWTBearerAssertionValidator, assertion string,
) (*ValidatedClaims, error) {
	claims, err := v.ValidateJWTBearerAssertion(ctx, assertion, p.defaultAudiences(ctx))
	if err != nil {
		return nil, assertionValidationRefusal(err, "The "+p.noun+" is invalid or could not be verified.")
	}
	if len(claims.Audience) > 1 {
		return nil, invalidAssertion("The " + p.noun + " aud must name exactly one audience.")
	}
	if restrictionsOf(claims).Confirmation {
		return nil, invalidAssertion("The " + p.noun + " must not carry a 'cnf' claim.")
	}
	return claims, nil
}

// requireJTI refuses an assertion without a jti. Unlike a plain RFC 7523
// assertion (where many IdPs omit jti and the replay key falls back to an
// assertion hash), the ID-JAG and WAG drafts require jti, and it is what makes
// the assertion single-use. Absence means the token does not conform; reject
// rather than fall back. Every handler that calls validateAssertion must call
// this on the returned claims, or it accepts replayable assertions.
func (p grantProfile) requireJTI(claims *ValidatedClaims) error {
	if claims.JWTID == "" {
		return invalidAssertion("The " + p.noun + " must carry a 'jti' claim.")
	}
	return nil
}
