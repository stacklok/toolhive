// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
)

// KeySource says which key verified a token's signature. The zero value fails
// closed, and so does any value other than KeySourceOther and KeySourceEmbedded.
type KeySource int

const (
	// KeySourceNone marks claims that did not come from a verified JWT, for
	// example an introspection response: the introspection endpoint's word, not
	// a token the verifier saw signed.
	KeySourceNone KeySource = iota
	// KeySourceOther marks a JWT whose signature was verified with a key from an
	// HTTP JWKS (for example an operator-configured jwksUrl). With a non-empty
	// EmbeddedIssuer, it asserts that the verifier trusts that key specifically
	// for EmbeddedIssuer, not just as part of an unpartitioned multi-issuer set.
	KeySourceOther
	// KeySourceEmbedded marks a JWT whose signature was verified with a key from
	// the embedded authorization server's in-process key provider, so that
	// server signed it.
	KeySourceEmbedded
)

// signed reports whether the claims come from a JWT whose signature was verified.
func (k KeySource) signed() bool {
	return k == KeySourceOther || k == KeySourceEmbedded
}

// AdmissionPolicy is per-deployment configuration for AdmissionPolicy.Identity.
// An empty field turns off whatever needs it.
type AdmissionPolicy struct {
	// EmbeddedIssuer is the embedded authorization server's issuer. Set it only
	// when the caller's verifier enforces iss == this value and, for any
	// non-KeySourceNone input, trusts the verifying key specifically for this
	// issuer. Checking iss against a token verified with an unpartitioned
	// multi-issuer key set is not enough. Empty means the deployment is not bound
	// to the embedded server: no token gets a route or a SessionlessGrant.
	EmbeddedIssuer string
	// Audience is the audience the caller's verifier requires. Set it only when
	// the verifier enforces this aud. Empty (or whitespace only) means routes
	// are off.
	Audience string
}

// VerifiedToken is a token the caller has already verified.
type VerifiedToken struct {
	// Raw is the bearer token as received.
	Raw string
	// Claims are the verified claims, unfiltered. Identity does not modify
	// them. Identity.Claims is a shallow copy without the internal claims, so it
	// shares nested values (act, aud and groups slices) with this map.
	Claims map[string]any
	// KeySource says which key verified the signature.
	KeySource KeySource
	// AdmittedAfterExpiry is the token's exp when the caller admitted the token
	// after it expired; zero otherwise. It must equal the time.Time that
	// jwt.MapClaims.GetExpirationTime returns for Claims.
	AdmittedAfterExpiry time.Time
}

// ErrUndelegatedMarker is matched (errors.Is) by the error AdmissionPolicy.Identity
// returns for a token that carries the delegated-access marker but is not
// admitted as delegated.
var ErrUndelegatedMarker = errors.New("delegated-access marker present without delegated admission")

// ErrMissingSubject is returned by AdmissionPolicy.Identity for claims with no
// non-empty string sub claim.
var ErrMissingSubject = errors.New("missing or invalid 'sub' claim (required by OIDC Core 1.0 § 5.1)")

// ErrAdmittedAfterExpiryMismatch is returned by AdmissionPolicy.Identity when
// VerifiedToken.AdmittedAfterExpiry is not the token's exp, or is in the future.
var ErrAdmittedAfterExpiryMismatch = errors.New("admitted-after-expiry time does not match an expired exp claim")

// UndelegatedMarkerError reports a token that carries the delegated-access
// marker on a deployment bound to the embedded issuer, but that did not
// qualify for the delegated route. Reason names the first failed condition:
//
//   - not_verified_with_in_process_key: the key source is not KeySourceEmbedded
//   - no_audience: the policy has no audience
//   - token_session_present: the token also carries a usable tsid
//   - issuer_mismatch: the iss claim is not the embedded issuer
//   - audience_mismatch: the aud claim does not contain the policy audience
//   - unclassified: none of the above; a new condition not yet named
type UndelegatedMarkerError struct {
	Reason string
}

// Error implements error.
func (e *UndelegatedMarkerError) Error() string {
	return fmt.Sprintf("%s: %s", ErrUndelegatedMarker.Error(), e.Reason)
}

// Is reports whether target is ErrUndelegatedMarker.
func (*UndelegatedMarkerError) Is(target error) bool {
	return target == ErrUndelegatedMarker
}

// Identity builds the Identity for a verified token: the subject and standard
// claims, the filtered claims, the delegation chain, the admission route,
// SessionlessGrant and AdmittedAfterExpiry.
//
// Each input is an assertion by the caller. Claims must be the claims of a
// token whose signature, expiry (expiry excepted when AdmittedAfterExpiry is
// set), issuer, audience and any subject restriction the caller verified.
// KeySource says which key verified the signature; only KeySourceEmbedded can
// yield a route, and KeySourceNone (the zero value) can yield neither a route
// nor a SessionlessGrant. Passing any non-KeySourceNone value with a non-empty
// EmbeddedIssuer asserts that the verifier trusts the verifying key specifically
// for EmbeddedIssuer. Checking iss alone is not enough with an unpartitioned
// multi-issuer key set: another issuer's key could verify a token that claims
// EmbeddedIssuer. Set EmbeddedIssuer and Audience only when the verifier
// enforces them. Raw is stored as Identity.Token. AdmittedAfterExpiry must be
// zero unless the caller admitted an expired token; otherwise it must equal
// the time.Time that jwt.MapClaims.GetExpirationTime returns for the claims
// and not be in the future, or Identity returns ErrAdmittedAfterExpiryMismatch.
// Identity does not infer it from the claims. A missing or empty sub claim is
// an error that matches ErrMissingSubject.
//
// Identity does not load credentials and leaves UpstreamTokens and
// UpstreamIDTokens nil. It sets PlatformUserID to the sub claim; a caller that
// maps users differently must overwrite it. A caller that has an upstream token
// reader then calls LoadUpstreamTokens, which loads the credentials and clears
// SessionlessGrant for a filled UpstreamTokens or a token with a usable tsid
// (a non-empty string under claimnames.TokenSessionIDKey in
// VerifiedToken.Claims, the raw claims; Identity.Claims has the tsid stripped).
// A caller that loads credentials another way must clear SessionlessGrant
// itself in those cases, even when it skips the load (for example after
// expiry), because a session-less proof next to a tsid is never one the
// embedded server mints. A caller without a reader keeps the SessionlessGrant
// that Identity set.
//
// A token whose iss claim is not the policy's EmbeddedIssuer, or whose aud
// claim does not contain the policy's Audience, gets no route and no
// SessionlessGrant. That is not an error: the caller's verifier should have
// refused such a token already, so Identity only makes sure it cannot be
// admitted by route.
//
// When the policy is bound to the embedded issuer, a token that carries the
// delegated-access marker (with any value) but is not admitted as delegated is
// refused with an *UndelegatedMarkerError, which matches ErrUndelegatedMarker
// under errors.Is. Its Reason names the first failed condition, so a caller
// can log it. A marked token must not fall back to ordinary admission.
//
// SessionlessGrant requires a verified signature (KeySourceOther or
// KeySourceEmbedded), a bound issuer that matches the iss claim, a matching aud
// when the policy has an audience, and proof of a session-less mint. It relies
// on the caller's assertion that the verifier trusts the key specifically for
// EmbeddedIssuer; Identity checks the iss claim, not which issuers the key is
// trusted for. It needs neither the in-process key nor a configured audience.
func (p AdmissionPolicy) Identity(t VerifiedToken) (*Identity, error) {
	claims := jwt.MapClaims(t.Claims)

	identity, err := identityFromClaims(claims, t.Raw)
	if err != nil {
		return nil, err
	}

	if err := checkAdmittedAfterExpiry(claims, t.AdmittedAfterExpiry); err != nil {
		return nil, err
	}
	identity.AdmittedAfterExpiry = t.AdmittedAfterExpiry

	// Bound: the caller's verifier enforces the embedded server's issuer. The
	// binding comes from the policy rather than the token's own "iss" claim,
	// because without a verifier-enforced issuer that claim is a self-assertion
	// beyond the signature. Binding to the verifier's issuer makes "validated for
	// the configured embedded authorization-server issuer" true by construction
	// instead of by deployment convention. Trim, as the validator does: an issuer
	// configured with stray whitespace must not silently turn the gate off, which
	// would deny every session-less grant and leave every route unspecified with
	// no diagnostic.
	embeddedIssuer := strings.TrimSpace(p.EmbeddedIssuer)
	bound := embeddedIssuer != ""

	issuerMatches := bound && issuerIs(claims, embeddedIssuer)

	// An audience is configured when it is not blank, as the route needs: a
	// whitespace-only audience counts as none. A configured audience is compared
	// exactly, as the validator does.
	audienceConfigured := strings.TrimSpace(p.Audience) != ""
	audienceMatches := !audienceConfigured || audienceIncludes(claims, p.Audience)

	identity.AdmissionRoute = classifyRoute(identity, claims, t.KeySource,
		issuerMatches && audienceMatches, audienceConfigured)

	if _, marked := claims[claimnames.DelegatedAccessKey]; marked && bound &&
		identity.AdmissionRoute != AdmissionRouteDelegated {
		return nil, &UndelegatedMarkerError{Reason: undelegatedMarkerReason(
			t.KeySource, audienceConfigured, claims, issuerMatches, audienceMatches)}
	}

	// A validated token from the embedded authorization server affirmatively
	// proves it was minted without an upstream session only with a verified
	// signature, a bound issuer and, when the policy has one, the audience. A nil
	// upstream-token map alone is never sufficient. Claims that did not come from a
	// verified JWT (KeySourceNone, e.g. an introspection response) never qualify,
	// whatever they assert. Unlike the route, this does not need the in-process
	// key or an audience.
	identity.SessionlessGrant = t.KeySource.signed() && issuerMatches && audienceMatches &&
		sessionlessProof(identity, claims)

	return identity, nil
}

// checkAdmittedAfterExpiry accepts a zero admittedAfter, or one that equals the
// claims' exp and is not in the future, the same predicate admitExpiredToken
// applies.
func checkAdmittedAfterExpiry(claims jwt.MapClaims, admittedAfter time.Time) error {
	if admittedAfter.IsZero() {
		return nil
	}
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil || !exp.Equal(admittedAfter) || admittedAfter.After(time.Now()) {
		return ErrAdmittedAfterExpiryMismatch
	}
	return nil
}

// issuerIs reports whether the iss claim, trimmed, equals the trimmed issuer.
func issuerIs(claims jwt.MapClaims, trimmedIssuer string) bool {
	issuer, ok := claims["iss"].(string)
	return ok && strings.TrimSpace(issuer) == trimmedIssuer
}

// audienceIncludes reports whether the aud claim contains audience exactly.
func audienceIncludes(claims jwt.MapClaims, audience string) bool {
	audiences, err := claims.GetAudience()
	return err == nil && slices.Contains(audiences, audience)
}

// classifyRoute derives the admission route from the raw verified claims.
// issuerAndAudienceMatch is true only for a bound policy whose issuer and
// audience match the claims.
//
// A token gets a route only when the policy is bound to the embedded
// authorization server (and the iss and aud claims match it) and the JWT was
// verified with the in-process key provider (KeySourceEmbedded). Introspected
// claims, and a JWT whose key came only from an HTTP JWKS, are not proof this
// server minted the token. A bound caller with no in-process key therefore
// never assigns a route. Both routes also require a configured audience: a
// verifier checks "aud" only when one is set, so without it a token minted for
// another resource on the same authorization server would be admitted. Every
// token that is neither interactive nor delegated, including one carrying both
// a tsid and the delegated-access marker, is left unspecified; Identity then
// refuses such a marked token on a bound policy.
func classifyRoute(
	identity *Identity, claims jwt.MapClaims, keySource KeySource, issuerAndAudienceMatch, audienceConfigured bool,
) AdmissionRoute {
	if keySource != KeySourceEmbedded || !issuerAndAudienceMatch || !audienceConfigured {
		return AdmissionRouteUnspecified
	}
	_, markerPresent := claims[claimnames.DelegatedAccessKey]
	hasTSID := hasUsableTSID(claims)

	if isInteractiveToken(identity, claims, hasTSID, markerPresent) {
		return AdmissionRouteInteractive
	}
	if markerPresent && !hasTSID {
		return AdmissionRouteDelegated
	}
	return AdmissionRouteUnspecified
}

// undelegatedMarkerReason names why a marked token on a bound policy was not
// admitted as delegated, covering the conditions classifyRoute checks, in this
// order. It returns "unclassified" for a cause it does not know, so a new
// classifyRoute condition cannot be misreported as an existing one.
func undelegatedMarkerReason(
	keySource KeySource, audienceConfigured bool, claims jwt.MapClaims, issuerMatches, audienceMatches bool,
) string {
	switch {
	case keySource != KeySourceEmbedded:
		return "not_verified_with_in_process_key"
	case !audienceConfigured:
		return "no_audience"
	case hasUsableTSID(claims):
		return "token_session_present"
	case !issuerMatches:
		return "issuer_mismatch"
	case !audienceMatches:
		return "audience_mismatch"
	default:
		return "unclassified"
	}
}

// hasUsableTSID reports whether the claims carry a non-empty string tsid, the
// same predicate LoadUpstreamTokens uses to decide whether to load credentials.
func hasUsableTSID(claims jwt.MapClaims) bool {
	tsid, ok := claims[claimnames.TokenSessionIDKey].(string)
	return ok && tsid != ""
}

// isInteractiveToken reports whether a token that classifyRoute has already
// gated (bound policy, configured audience, verified claims) came from an
// interactive login: it has a usable tsid, no delegated-access marker, and no
// proof of a session-less mint.
func isInteractiveToken(identity *Identity, claims jwt.MapClaims, hasTSID, markerPresent bool) bool {
	return hasTSID && !markerPresent && !sessionlessProof(identity, claims)
}

// sessionlessProof reports whether the token affirmatively proves it was minted
// without an upstream session: a well-formed act chain or the
// no-upstream-session marker.
func sessionlessProof(identity *Identity, claims jwt.MapClaims) bool {
	if chain := identity.DelegationChain; chain != nil && !chain.Malformed && len(chain.Chain) > 0 {
		return true
	}
	marker, ok := claims[claimnames.NoUpstreamSessionKey].(bool)
	return ok && marker
}

// identityFromClaims converts verified claims to an Identity. It requires the
// 'sub' claim per OIDC Core 1.0 § 5.1. The original token is kept for
// passthrough scenarios.
//
// Note: The Groups field is intentionally NOT populated here.
// Authorization logic MUST extract groups from the Claims map, as group claim
// names vary by provider (e.g., "groups", "roles", "cognito:groups").
func identityFromClaims(claims jwt.MapClaims, token string) (*Identity, error) {
	// Validate required 'sub' claim per OIDC Core 1.0 spec
	sub, ok := claims["sub"].(string)
	if !ok || sub == "" {
		return nil, ErrMissingSubject
	}

	// Filter internal claims that should not be externalized (e.g., in
	// webhook payloads or audit logs). The tsid is a session identifier
	// used to look up upstream tokens in storage; exposing it widens the
	// attack surface if a webhook receiver is compromised. The delegated-access
	// marker is stripped the same way. A check that needs the marker (or the
	// tsid) must read the raw validated jwt.MapClaims before this point, not
	// Identity.Claims, which never contains them.
	filteredClaims := filterInternalClaims(claims)

	identity := &Identity{
		PrincipalInfo: PrincipalInfo{
			Subject:        sub,
			PlatformUserID: sub,
			Claims:         filteredClaims,
		},
		Token:     token,
		TokenType: "Bearer",
	}

	// Extract optional standard claims
	if name, ok := claims["name"].(string); ok {
		identity.Name = name
	}
	if email, ok := claims["email"].(string); ok {
		identity.Email = email
	}

	// Parse the RFC 8693 "act" claim (if present) into a delegation chain.
	// This is primarily for audit: per RFC 8693 §4.1, an authorizer applying
	// access control MUST consider only the current actor (chain.Chain[0]);
	// any nested actors in chain.Chain[1:] are informational only.
	// The parse cannot fail by design: a malformed act claim must never fail
	// authentication, only be recorded (Malformed/MalformedReason on the chain).
	if act, ok := claims["act"]; ok && act != nil {
		chain := audit.ParseDelegationChain(act, DefaultMaxDelegationDepth)
		if !chain.IsZero() {
			identity.DelegationChain = chain
		}
	}

	return identity, nil
}
