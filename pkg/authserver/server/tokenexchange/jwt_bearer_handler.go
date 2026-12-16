// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/x/errorsx"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	corejose "github.com/stacklok/toolhive-core/jose"
	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

const (
	jwtBearerReplayPurpose      = "jwt-bearer"
	jwtBearerNoJTIReplayPurpose = "jwt-bearer-no-jti" //nolint:gosec // G101: replay-store purpose label, not a credential
)

// JWTBearerAssertionValidator verifies cryptographic and registered claims of a
// plain RFC 7523 JWT-bearer assertion.
type JWTBearerAssertionValidator interface {
	ValidateJWTBearerAssertion(
		ctx context.Context, rawToken string, defaultAudiences []string,
	) (*ValidatedClaims, error)
}

// JWTBearerHandler implements the unbound RFC 7523 JWT-bearer grant, for plain
// assertions and Workload Authorization Grants (WAG). Neither form needs client
// authentication; the JOSE typ header selects the form (classifyAssertionType).
type JWTBearerHandler struct {
	validator     JWTBearerAssertionValidator
	tokenEndpoint string
	// policies holds the issuers whose policy accepts plain assertions.
	policies map[string]*JWTBearerGrantPolicy
	// wagPolicies holds the issuers whose policy accepts WAGs.
	wagPolicies map[string]*JWTBearerGrantPolicy
	// wagProfile holds the WAG assertion rules shared with ID-JAG: default
	// audiences, single aud, cnf refusal and required jti. The plain form has
	// no profile: it accepts only the token endpoint as aud and does not
	// require a jti.
	//
	// Two forms are handled by acceptAssertion's if. If a third form is added,
	// replace policies, wagPolicies and wagProfile with one struct per form
	// (its policies, its profile and its assertion check) held in a map keyed
	// by form, and make acceptAssertion a lookup.
	wagProfile grantProfile
	redeemer   *redeemer
}

// newJWTBearerIssuanceHandler constructs the production handler for plain
// jwt-bearer assertions. See issuanceDeps.validate for the dependency
// requirements.
func newJWTBearerIssuanceHandler(deps issuanceDeps) (*JWTBearerHandler, error) {
	if err := deps.validate(); err != nil {
		return nil, err
	}
	return &JWTBearerHandler{
		validator:     deps.validator,
		tokenEndpoint: deps.tokenEndpoint,
		// AcceptedAssertionTypes may exclude the plain type. Filtering here,
		// rather than in HandleTokenEndpointRequest, is the entire enforcement
		// mechanism: an issuer left out of the policy map is indistinguishable
		// from an issuer never configured at all, so the existing "issuer not
		// enabled for this grant" rejection already covers issuers that exclude
		// the plain type. An empty result is valid: every assertion of that
		// form is then rejected as not enabled.
		policies:    deps.policiesFor(JWTBearerAssertionTypeJWTBearer),
		wagPolicies: deps.policiesFor(JWTBearerAssertionTypeWAG),
		wagProfile:  deps.grantProfile("WAG assertion"),
		redeemer:    newRedeemer(deps),
	}, nil
}

// CanHandleTokenEndpointRequest only claims plain assertions. A recognized ID-JAG
// assertion belongs to the bound handler (IDJAGHandler); malformed and
// unsupported typ values remain this handler's responsibility to reject.
func (*JWTBearerHandler) CanHandleTokenEndpointRequest(_ context.Context, requester oauth2.AccessRequester) bool {
	return requester.GetGrantTypes().ExactOne(oauthproto.GrantTypeJWTBearer) &&
		assertionType(requester.GetRequestForm().Get("assertion")) != corejose.JWTTypeIDJAG
}

// CanSkipClientAuth permits a credential-free plain JWT-bearer assertion.
// oauth2.NewAccessRequest always calls AuthenticateClient first and only
// discards its error when this returns true (access_request_handler.go),
// and AuthenticateClient falls back to reading HTTP Basic credentials off
// the raw request when no form-based client_assertion is present
// (client_authentication.go). If this only inspected the form, a request
// carrying a valid assertion plus a wrong HTTP Basic password would be
// silently accepted, since the resulting clientErr would be discarded
// without ever being looked at. So the raw *http.Request that oauth2 stashes
// under RequestContextKey must be checked for Basic credentials too; treat a
// missing/malformed request as "credentials might be present" so this fails
// closed rather than open.
func (*JWTBearerHandler) CanSkipClientAuth(ctx context.Context, requester oauth2.AccessRequester) bool {
	form := requester.GetRequestForm()
	return assertionType(form.Get("assertion")) != corejose.JWTTypeIDJAG && !mayCarryClientCredentials(ctx, form)
}

// GrantTypesSupported returns the grant types supported by this handler.
func (*JWTBearerHandler) GrantTypesSupported(_ context.Context) []string {
	return []string{oauthproto.GrantTypeJWTBearer}
}

// CodeChallengeMethodsSupported returns nil because this handler does not use PKCE.
func (*JWTBearerHandler) CodeChallengeMethodsSupported(_ context.Context) []string { return nil }

// IDTokenSigningAlgValuesSupported returns nil because this handler does not issue ID tokens.
func (*JWTBearerHandler) IDTokenSigningAlgValuesSupported(_ context.Context) []string { return nil }

// RFC8693TokenTypesSupported returns nil because this handler does not issue RFC 8693 tokens.
func (*JWTBearerHandler) RFC8693TokenTypesSupported(_ context.Context) []string { return nil }

// mayCarryClientCredentials reports whether a token request might carry client
// credentials: a client_id, client_secret, client_assertion or
// client_assertion_type form field, or HTTP Basic credentials. A missing or
// malformed raw request counts as "might carry", so callers fail closed.
func mayCarryClientCredentials(ctx context.Context, form url.Values) bool {
	// Every value of a field is checked, not just the first, so the decision
	// matches what a client-authentication strategy that reads any value accepts.
	for _, field := range []string{"client_id", "client_secret", "client_assertion", "client_assertion_type"} {
		if slices.ContainsFunc(form[field], func(v string) bool { return v != "" }) {
			return true
		}
	}
	req, ok := ctx.Value(oauth2.RequestContextKey).(*http.Request)
	if !ok || req == nil {
		return true
	}
	_, _, basic := req.BasicAuth()
	return basic
}

// HandleTokenEndpointRequest validates policy and prepares a bounded access-token session.
func (h *JWTBearerHandler) HandleTokenEndpointRequest(ctx context.Context, requester oauth2.AccessRequester) error {
	if !h.CanHandleTokenEndpointRequest(ctx, requester) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}
	assertion, err := validateJWTBearerAssertionForm(requester.GetRequestForm())
	if err != nil {
		return err
	}
	segments, err := canonicalAssertionSegments(assertion)
	if err != nil {
		return err
	}
	form, err := classifyAssertionType(assertion)
	if err != nil {
		return err
	}
	claims, policy, err := h.acceptAssertion(ctx, form, assertion)
	if err != nil {
		return err
	}
	// The synthetic client is minted from the validated assertion, so the
	// parameter refusal's log line names a server-minted client_id. The grant
	// needs no client authentication and a refused assertion is not consumed,
	// so the line is at Warn only the first time per (issuer, reason).
	clientID := jwtBearerClientID(claims.Issuer, claims.Subject)
	level := func(reason string) slog.Level { return h.redeemer.firstRefusalLevel(claims.Issuer, reason) }
	if err := refuseDetailsParameter(ctx, requester.GetRequestForm(), clientID, level); err != nil {
		return err
	}
	if err := checkAssertionMaxAge(claims, policy); err != nil {
		return err
	}
	resource, err := requestedResource(requester.GetRequestForm())
	if err != nil {
		return err
	}
	isWAG := form == JWTBearerAssertionTypeWAG
	// A WAG token gets a short fixed lifetime; see redemption.lifetimeCap.
	lifetimeCap := func() time.Duration {
		if isWAG {
			return wagAccessTokenLifetime
		}
		return 0
	}()
	granted, err := bindAndGrantScopes(requester, claims, policy, resource, isWAG)
	if err != nil {
		return err
	}
	// A WAG always has a jti (requireJTI), so it shares the plain purpose.
	purpose := jwtBearerReplayPurpose
	if claims.JWTID == "" {
		purpose = jwtBearerNoJTIReplayPurpose
	}
	if err := h.redeemer.complete(ctx, requester, redemption{
		claims:   claims,
		resource: resource,
		// Namespaced by issuer, so a resource server sees one consistent
		// subject form for every assertion-derived token, whichever handler
		// minted it. carryAct stays false: neither form's act claim, nor any
		// other claim the platform asserts, is copied into the token.
		subject:           claimnames.QualifySubject(claims.Issuer, claims.Subject),
		replayPurpose:     purpose,
		replayKey:         assertionReplayKey(segments, claims.JWTID),
		syntheticClientID: clientID,
		scopes:            granted,
		lifetimeCap:       lifetimeCap,
	}); err != nil {
		return err
	}
	if isWAG {
		logWAGBindings(ctx, claims, policy, resource, clientID, granted)
	}
	return nil
}

// acceptAssertion validates the assertion according to its form and returns
// its claims and the issuer's policy for that form. A WAG follows the rules
// shared with ID-JAG (wagProfile) and is looked up among the issuers that
// accept WAGs; a plain assertion keeps the plain rules. It runs before the
// assertion is consumed.
func (h *JWTBearerHandler) acceptAssertion(
	ctx context.Context, form JWTBearerAssertionType, assertion string,
) (*ValidatedClaims, *JWTBearerGrantPolicy, error) {
	if form != JWTBearerAssertionTypeWAG {
		claims, err := h.validateAssertion(ctx, assertion)
		if err != nil {
			return nil, nil, err
		}
		policy, err := h.enabledPolicy(ctx, h.policies, "JWT bearer assertion", claims)
		if err != nil {
			return nil, nil, err
		}
		return claims, policy, nil
	}
	claims, err := h.wagProfile.validateAssertion(ctx, h.validator, assertion)
	if err != nil {
		return nil, nil, err
	}
	policy, err := h.enabledPolicy(ctx, h.wagPolicies, h.wagProfile.noun, claims)
	if err != nil {
		return nil, nil, err
	}
	if err := h.wagProfile.requireJTI(claims); err != nil {
		return nil, nil, err
	}
	return claims, policy, nil
}

// validateAssertion verifies a plain assertion and refuses a cnf claim. It
// runs before the assertion is consumed.
func (h *JWTBearerHandler) validateAssertion(ctx context.Context, assertion string) (*ValidatedClaims, error) {
	claims, err := h.validator.ValidateJWTBearerAssertion(ctx, assertion, []string{h.tokenEndpoint})
	if err != nil {
		return nil, assertionValidationRefusal(err, "The JWT bearer assertion is invalid or could not be verified.")
	}
	// RFC 7800 cnf means the issuer expects proof of possession of a key.
	// Redeeming the assertion as a bearer token would silently drop that
	// binding, so refuse it until proof of possession (DPoP or mTLS) is
	// verified.
	if restrictionsOf(claims).Confirmation {
		return nil, invalidAssertion("The JWT bearer assertion must not carry a 'cnf' claim.")
	}
	return claims, nil
}

// checkAssertionMaxAge rejects assertions whose lifetime exceeds the policy maximum.
func checkAssertionMaxAge(claims *ValidatedClaims, policy *JWTBearerGrantPolicy) error {
	if claims.IssuedAt.IsZero() || claims.Expiry.IsZero() || claims.Expiry.Sub(claims.IssuedAt) > policy.maxAssertionAge {
		return invalidAssertion("The JWT bearer assertion exceeds the configured maximum age.")
	}
	return nil
}

// requestedResource returns the single resource parameter of the request. Each assertion profile
// chooses its resource, so this is the choice for plain RFC 7523 and other profiles may differ.
func requestedResource(form url.Values) (string, error) {
	resources, present := form["resource"]
	if !present || len(resources) != 1 || resources[0] == "" {
		return "", errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(
			"Exactly one resource parameter is required for the JWT-bearer grant."))
	}
	if err := server.ValidateAudienceURI(resources[0]); err != nil {
		return "", errorsx.WithStack(err)
	}
	return resources[0], nil
}

var (
	errSubjectUnbound  = errors.New("assertion subject is not listed in subject_bindings")
	errResourceUnbound = errors.New("resource is not allowed for the assertion subject")
)

// evaluateBindings reports which of the policy's bindings admit resource for
// the assertion, by index, and whether any binding matched the assertion at
// all. Claim bindings are evaluated only when allowClaim is true (the WAG
// branch). checkBindings decides from it and logWAGBindings names from it, so
// the log can never disagree with the decision.
func evaluateBindings(
	claims *ValidatedClaims, policy *JWTBearerGrantPolicy, resource string, allowClaim bool,
) (admitting []int, matched bool) {
	for i, binding := range policy.SubjectBindings {
		if !binding.matches(claims, allowClaim) {
			continue
		}
		matched = true
		if slices.Contains(binding.AllowedResources, resource) {
			admitting = append(admitting, i)
		}
	}
	return admitting, matched
}

// checkBindings allows resource when any binding that matches the assertion
// lists it. Matching bindings combine (union); binding order does not change
// the allow or deny decision. Claim bindings are evaluated only when
// allowClaim is true (the WAG branch). It also returns the union, in binding
// order without duplicates, of the Scopes of the matching bindings that list
// resource. It returns errSubjectUnbound when no binding matches and
// errResourceUnbound when some binding matches but none lists resource; each
// handler maps them to its own response.
func checkBindings(
	claims *ValidatedClaims, policy *JWTBearerGrantPolicy, resource string, allowClaim bool,
) ([]string, error) {
	admitting, matched := evaluateBindings(claims, policy, resource, allowClaim)
	switch {
	case len(admitting) > 0:
		var ceiling []string
		for _, i := range admitting {
			for _, scope := range policy.SubjectBindings[i].Scopes {
				if !slices.Contains(ceiling, scope) {
					ceiling = append(ceiling, scope)
				}
			}
		}
		return ceiling, nil
	case matched:
		return nil, errResourceUnbound
	}
	return nil, errSubjectUnbound
}

// checkSubjectBinding is checkBindings without claim bindings, for plain and
// ID-JAG assertions. Those grants carry no binding scopes, so it discards them.
func checkSubjectBinding(claims *ValidatedClaims, policy *JWTBearerGrantPolicy, resource string) error {
	_, err := checkBindings(claims, policy, resource, false)
	return err
}

// assertedScopes reads the WAG's scope claim from the raw verified claims.
// present is false when the claim is absent. A present claim that is not a
// JSON string (array, number, null, object) is refused: dropping it would
// read as "no platform limit". scp is never read for a WAG.
func assertedScopes(claims *ValidatedClaims) (scopes []string, present bool, err error) {
	raw, present := claims.Claims["scope"]
	if !present {
		return nil, false, nil
	}
	str, ok := raw.(string)
	if !ok {
		return nil, true, invalidAssertion("The WAG assertion scope claim must be a string.")
	}
	return strings.Fields(str), true, nil
}

// wagGrantedScopes applies the WAG scope rule: the ceiling, narrowed to the
// asserted scopes when the claim is present; no requested scope grants the
// whole narrowed ceiling; a requested scope outside it is refused with
// invalid_scope, the rule of the SPIFFE client_credentials grant. A non-empty
// ceiling that the claim narrows to nothing is refused too when no scope is
// requested, because an empty grant would be written as "scope":"", which the
// RFC 6749 scope grammar does not allow.
func wagGrantedScopes(requested, ceiling, asserted []string, assertedPresent bool) ([]string, error) {
	permitted := ceiling
	if assertedPresent {
		permitted = make([]string, 0, len(ceiling))
		for _, scope := range ceiling {
			if slices.Contains(asserted, scope) {
				permitted = append(permitted, scope)
			}
		}
	}
	if len(requested) == 0 {
		if len(ceiling) > 0 && len(permitted) == 0 {
			return nil, errorsx.WithStack(oauth2.ErrInvalidScope.WithHint(
				"The WAG scope claim leaves no scope to grant."))
		}
		return permitted, nil
	}
	granted := make([]string, 0, len(requested))
	for _, scope := range requested {
		if !slices.Contains(permitted, scope) {
			return nil, errorsx.WithStack(oauth2.ErrInvalidScope.WithHintf(
				"The requested scope '%s' is not permitted for this grant.", scope))
		}
		if !slices.Contains(granted, scope) {
			granted = append(granted, scope)
		}
	}
	return granted, nil
}

// bindingRefusal maps a checkBindings error for the WAG or the plain grant.
func bindingRefusal(isWAG bool, err error) error {
	if isWAG {
		return wagBindingRefusal(err)
	}
	return plainBindingRefusal(err)
}

// plainBindingRefusal maps a checkSubjectBinding error for the plain RFC 7523
// grant, which keeps invalid_grant for an unlisted subject and a bare
// invalid_target for a resource that is not allowed.
func plainBindingRefusal(err error) error {
	switch {
	case errors.Is(err, errResourceUnbound):
		return errorsx.WithStack(&oauth2.RFC6749Error{ErrorField: "invalid_target", CodeField: http.StatusBadRequest})
	case errors.Is(err, errSubjectUnbound):
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint(
			"The JWT bearer assertion subject is not configured for this grant."))
	}
	return err
}

// bindAndGrantScopes checks the bindings for resource and, for a WAG, returns
// the scopes to grant. A WAG's scope claim is read first, so a malformed one
// is refused before the bindings are evaluated. Plain assertions grant no
// scopes.
func bindAndGrantScopes(
	requester oauth2.AccessRequester, claims *ValidatedClaims, policy *JWTBearerGrantPolicy, resource string, isWAG bool,
) ([]string, error) {
	var asserted []string
	var assertedPresent bool
	if isWAG {
		// oauth2 reads only the first scope value, so a repeated parameter
		// would silently drop the rest and could widen the grant.
		if len(requester.GetRequestForm()["scope"]) > 1 {
			return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(
				"The scope parameter must not be repeated."))
		}
		var err error
		if asserted, assertedPresent, err = assertedScopes(claims); err != nil {
			return nil, err
		}
	}
	ceiling, err := checkBindings(claims, policy, resource, isWAG)
	if err != nil {
		return nil, bindingRefusal(isWAG, err)
	}
	if !isWAG {
		return nil, nil
	}
	return wagGrantedScopes(requester.GetRequestedScopes(), ceiling, asserted, assertedPresent)
}

// logWAGBindings records at Debug which bindings admitted a redeemed WAG, so
// an operator can trace a token back to the configuration that allowed it.
// Bindings are named from configuration only: a claim binding by its index
// and label, a subject binding by its index alone, because its subject is the
// assertion's sub, which is never logged. No claim value is taken from the
// assertion. The granted scopes come from server configuration, so they are
// safe to log. It runs after the token is minted, so a refused or replayed WAG
// is never logged as admitted.
func logWAGBindings(
	ctx context.Context, claims *ValidatedClaims, policy *JWTBearerGrantPolicy, resource, clientID string,
	granted []string,
) {
	if !slog.Default().Enabled(ctx, slog.LevelDebug) {
		return
	}
	admitting, _ := evaluateBindings(claims, policy, resource, true)
	matched := make([]string, 0, len(admitting))
	for _, i := range admitting {
		name := fmt.Sprintf("subject_bindings[%d]", i)
		if binding := policy.SubjectBindings[i]; binding.Claim != nil {
			name += " " + binding.Label()
		}
		matched = append(matched, name)
	}
	slog.DebugContext(ctx, "WAG redeemed",
		"client_id", clientID, "issuer", claims.Issuer, "resource", resource, "bindings", matched, "scopes", granted)
}

// wagBindingRefusal maps a checkBindings error for a WAG. The assertion is
// valid and only this server's bindings refuse it, so both cases are
// invalid_target with resource_denied: the server's administrator must act.
// subject_unknown is never used: no WAG subject is known in advance.
func wagBindingRefusal(err error) error {
	if errors.Is(err, errSubjectUnbound) || errors.Is(err, errResourceUnbound) {
		return errorsx.WithStack(redemptionRefusal("invalid_target", reasonResourceDenied, ""))
	}
	return err
}

// idJAGBindingRefusal maps a checkSubjectBinding error for the ID-JAG path: a
// valid ID-JAG that the allowlist does not permit is access_denied, because a
// re-issued one will not help.
func idJAGBindingRefusal(err error) error {
	switch {
	case errors.Is(err, errResourceUnbound):
		return errorsx.WithStack(redemptionRefusal(oauth2.ErrAccessDenied.ErrorField, reasonResourceDenied, ""))
	case errors.Is(err, errSubjectUnbound):
		return refuseSubjectUnknown()
	}
	return err
}

// PopulateTokenEndpointResponse issues only an access token.
func (h *JWTBearerHandler) PopulateTokenEndpointResponse(
	ctx context.Context, requester oauth2.AccessRequester, responder oauth2.AccessResponder,
) error {
	if !h.CanHandleTokenEndpointRequest(ctx, requester) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}
	return h.redeemer.populate(ctx, requester, responder)
}

func jwtBearerClientID(issuer, subject string) string {
	digest := sha256.Sum256([]byte(issuer + "\x00" + subject))
	return storage.SyntheticClientIDPrefix + "jwt-bearer-" + base64.RawURLEncoding.EncodeToString(digest[:])
}

// canonicalAssertionSegments rejects alternate encodings of a compact JWT before
// it reaches the validator. The decoded protected header and payload are reused
// for replay keying; the signature is checked for canonical form but not keyed.
func canonicalAssertionSegments(assertion string) ([2][]byte, error) {
	var replaySegments [2][]byte
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return replaySegments, invalidAssertion("The assertion is not a valid signed JWT.")
	}
	for i, part := range parts {
		decoded, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != part {
			return replaySegments, invalidAssertion("The assertion is not a valid signed JWT.")
		}
		if i < len(replaySegments) {
			replaySegments[i] = decoded
		}
	}
	return replaySegments, nil
}

// assertionReplayKey uses jti when present; otherwise it hashes the decoded
// protected header and payload with a length-delimited header. Excluding the
// signature makes re-signings of the same assertion share a replay slot. The
// no-jti purpose keeps these keys separate from issuer-supplied jti values.
func assertionReplayKey(segments [2][]byte, jti string) string {
	if jti != "" {
		return jti
	}
	framed := binary.BigEndian.AppendUint64(nil, uint64(len(segments[0])))
	framed = append(framed, segments[0]...)
	framed = append(framed, segments[1]...)
	digest := sha256.Sum256(framed)
	return "jwt-bearer-noJTI-" + base64.RawURLEncoding.EncodeToString(digest[:])
}

func validateJWTBearerAssertionForm(form url.Values) (string, error) {
	assertions, ok := form["assertion"]
	if !ok || len(assertions) != 1 || assertions[0] == "" {
		return "", errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(
			"The 'assertion' parameter is required exactly once for the JWT-bearer grant."))
	}
	return assertions[0], nil
}

// classifyAssertionType returns the assertion form named by the JOSE typ
// header. Absent, "" or "JWT" is a plain assertion; a typ that matches
// corejose.JWTTypeWAG per RFC 7515 Section 4.1.9 (case-insensitive, optional
// "application/" prefix) is a WAG. Every other value is refused, including
// every spelling of the ID-JAG type.
func classifyAssertionType(assertion string) (JWTBearerAssertionType, error) {
	parsed, err := parseSignedJWT(assertion)
	if err != nil {
		return "", invalidAssertion("The assertion is not a valid signed JWT.")
	}
	if len(parsed.Headers) != 1 {
		return "", invalidAssertion("The assertion must contain exactly one JOSE signature.")
	}
	typ, ok := parsed.Headers[0].ExtraHeaders[jose.HeaderType]
	if !ok {
		return JWTBearerAssertionTypeJWTBearer, nil
	}
	value, ok := typ.(string)
	if !ok {
		return "", invalidAssertion("The assertion JOSE typ header must be a string.")
	}
	// An ID-JAG is not accepted here. Routing sends only the exact
	// corejose.JWTTypeIDJAG type to IDJAGHandler, so this handler never sees
	// that spelling, and any other spelling of the ID-JAG type must stay
	// refused: it has not been through the client authentication IDJAGHandler
	// requires.
	switch {
	case value == "" || value == "JWT":
		return JWTBearerAssertionTypeJWTBearer, nil
	case corejose.IsWAG(value):
		return JWTBearerAssertionTypeWAG, nil
	}
	return "", invalidAssertion("The assertion JOSE typ header is not supported.")
}

// assertionType returns the raw JOSE typ header of the assertion, with no
// normalization. JWT-bearer and ID-JAG routing (CanHandleTokenEndpointRequest
// of both handlers, and CanSkipClientAuth) compare this value exactly to
// "oauth-id-jag+jwt", the spelling the ID-JAG draft requires of an issuer.
// RFC 7515 Section 4.1.9 would also treat a different case, or the
// "application/" prefix, as the same type, but redemption does not: such an
// assertion is not routed to IDJAGHandler, and classifyAssertionType refuses
// it with invalid_grant. That narrowness is intended and fails closed. A WAG
// is different: it is matched per RFC 7515 Section 4.1.9, the same comparison
// the deny side uses, which is safe because a WAG needs no client
// authentication and so every spelling lands in the plain handler either way.
// The deny side is the opposite for ID-JAG: rejectAuthorizationGrantType and
// pkg/auth call corejose.IsAuthorizationGrant, which compares with
// corejose.IsJOSEType, so no spelling of the ID-JAG or WAG type passes as an
// access token. Revisit the ID-JAG exactness if an issuer is found to emit a
// variant spelling.
func assertionType(assertion string) string {
	parsed, err := parseSignedJWT(assertion)
	if err != nil || len(parsed.Headers) != 1 {
		return ""
	}
	typ, _ := parsed.Headers[0].ExtraHeaders[jose.HeaderType].(string)
	return typ
}

// validateJWTBearerAssertionClaims validates the assertion's registered
// claims. acceptedAudiences is the set of "this AS" identity strings the
// assertion's "aud" must intersect — see JWTBearerGrantPolicy.AcceptedAudiences.
// "jti" is not required: many real-world IdPs (e.g. Microsoft Entra ID
// client_credentials tokens) never emit one. When absent, assertionReplayKey
// hashes the decoded protected header and payload for the replay check.
func validateJWTBearerAssertionClaims(claims jwt.Claims, issuer string, acceptedAudiences []string) error {
	if claims.Expiry == nil {
		return errors.New("assertion is missing required 'exp' claim")
	}
	if claims.IssuedAt == nil {
		return errors.New("assertion is missing required 'iat' claim")
	}
	if claims.Subject == "" {
		return errors.New("assertion is missing required 'sub' claim")
	}
	if !audienceIntersects(claims.Audience, acceptedAudiences) {
		return fmt.Errorf("assertion audience must include one of the accepted authorization server identities %q", acceptedAudiences)
	}
	if err := claims.ValidateWithLeeway(jwt.Expected{Issuer: issuer}, externalClockSkewLeeway); err != nil {
		return fmt.Errorf("assertion claims validation failed: %w", err)
	}
	if claims.Expiry.Time().Before(time.Now()) {
		return errors.New("assertion has expired")
	}
	return nil
}

// audienceIntersects reports whether any value in audience is a member of
// accepted. RFC 7523 §3 permits a multi-valued assertion "aud"; membership
// (not equality) is deliberate so the assertion can additionally name other
// audiences (e.g. an IdP-specific application ID) without losing its match
// against one of this AS's own accepted identities.
func audienceIntersects(audience jwt.Audience, accepted []string) bool {
	for _, value := range audience {
		if slices.Contains(accepted, value) {
			return true
		}
	}
	return false
}

// JWTBearerIssuanceFactory builds the production RFC 7523 handler. Like the
// ID-JAG handler it is registered whenever the grant is enabled, even when no
// trusted issuer accepts the jwt_bearer assertion type (every issuer does
// unless acceptedAssertionTypes excludes it): a plain assertion from an
// excluded issuer then gets the precise "issuer is not enabled for this grant"
// rejection instead of fosite's generic invalid_request.
//
// shared is used as the JWTBearerAssertionValidator and is REQUIRED whenever
// trustedIssuers is non-empty (an error is returned otherwise). The RFC 8693
// token-exchange factory and this one are usually enabled for the same trusted
// issuers, and each MultiIssuerTokenValidator registers its own per-issuer
// jwkfetch.Cache and background refresh goroutines; sharing one instance avoids
// doubling that cost, and — since the validator's JWKS workers are released
// only by its Close — keeps them owned by the caller rather than built and
// abandoned inside this compose-time closure. Build it once with
// NewSharedTrustedIssuerValidator and hold it for Close. trustedIssuers must be
// the list shared was built from: each issuer's grant policy is checked against
// shared's, and the list is re-validated against the server's issuer and
// allowed audiences when the factory is composed.
func JWTBearerIssuanceFactory(trustedIssuers []TrustedIssuer, shared *MultiIssuerTokenValidator) (server.Factory, error) {
	return jwtBearerGrantFactory(trustedIssuers, shared,
		func(deps issuanceDeps) (any, error) { return newJWTBearerIssuanceHandler(deps) })
}

// jwtBearerGrantFactory is the shared core of JWTBearerIssuanceFactory and
// IDJAGIssuanceFactory: policy resolution, the shared-validator ownership
// requirement, and the compose-time dependency and audience checks are
// identical for both handlers — only the handler constructed at the end
// differs, supplied as build. It requires every issuer's grant policy to
// equal the one shared validates, so the policy maps built from
// trustedIssuers cannot diverge from the validator's snapshot, and it
// re-validates trustedIssuers against the server's issuer and allowed
// audiences when composed. Both factories are registered from the same
// issuer policies, so every check here runs once per factory; that is
// deliberate redundancy, not waste — each factory must stay independently
// safe to register alone.
func jwtBearerGrantFactory(
	trustedIssuers []TrustedIssuer,
	shared *MultiIssuerTokenValidator,
	build func(deps issuanceDeps) (any, error),
) (server.Factory, error) {
	resolvedIssuers, err := ResolveJWTBearerGrantPolicies(trustedIssuers)
	if err != nil {
		return nil, fmt.Errorf("JWT-bearer trusted issuers: %w", err)
	}
	// Unconditionally required (unlike the token-exchange factory, which validly
	// supports self-issued-only): JWT-bearer issuance is meaningful only against
	// trusted issuers, so there is no no-issuer case that would legitimately
	// leave shared nil. Requiring it also keeps the validator's JWKS workers
	// owned by the caller for Close rather than built and abandoned here.
	if shared == nil {
		return nil, fmt.Errorf("JWT-bearer: a shared validator built via NewSharedTrustedIssuerValidator " +
			"is required so its JWKS refresh workers can be released on shutdown")
	}
	// Both sides go through the same clone: the validator stores a clone of
	// the policy, with the parsed maxAssertionAge filled in.
	for _, issuer := range trustedIssuers {
		if issuer.JWTBearerGrant == nil {
			continue
		}
		sharedIssuer, ok := shared.issuers[issuer.IssuerURL]
		if !ok || !reflect.DeepEqual(
			cloneJWTBearerGrantPolicy(sharedIssuer.JWTBearerGrant), cloneJWTBearerGrantPolicy(issuer.JWTBearerGrant)) {
			return nil, fmt.Errorf("JWT-bearer: issuer_url %q policy differs from the shared validator's; "+
				"build the validator and the factory from the same trusted issuers", issuer.IssuerURL)
		}
	}
	return func(config *server.AuthorizationServerConfig, rawStorage oauth2.Storage, strategy any) (any, error) {
		consumer, err := assertionJWTConsumer(rawStorage)
		if err != nil {
			return nil, err
		}
		atStrategy, ok := strategy.(hoauth2.AccessTokenStrategy)
		if !ok {
			return nil, fmt.Errorf("JWT-bearer strategy does not implement hoauth2.AccessTokenStrategy (got %T)", strategy)
		}
		atStorage, ok := rawStorage.(hoauth2.AccessTokenStorage)
		if !ok {
			return nil, fmt.Errorf("JWT-bearer storage does not implement hoauth2.AccessTokenStorage (got %T)", rawStorage)
		}
		if err := ValidateTrustedIssuers(
			resolvedIssuers, config.GetAccessTokenIssuer(), config.AllowedAudiences,
		); err != nil {
			return nil, fmt.Errorf("JWT-bearer trusted issuers: %w", err)
		}
		if err := checkPolicyAudiences(resolvedIssuers, config.AllowedAudiences); err != nil {
			return nil, err
		}
		// shared is guaranteed non-nil (checked when this factory was built), so
		// the validator is always the caller-owned, closeable one — this closure
		// never builds a MultiIssuerTokenValidator whose JWKS workers leak.
		var validator JWTBearerAssertionValidator = shared
		return build(issuanceDeps{
			validator:        validator,
			tokenEndpoint:    config.EndpointURLs.Token,
			consumer:         consumer,
			config:           config.Config,
			asIssuer:         config.GetAccessTokenIssuer(),
			strategy:         atStrategy,
			tokenStorage:     atStorage,
			trustedIssuers:   resolvedIssuers,
			allowedAudiences: config.AllowedAudiences,
		})
	}, nil
}

// checkPolicyAudiences refuses a policy whose binding resources are not in
// allowedAudiences, or whose accepted_audiences names one of them.
func checkPolicyAudiences(issuers []TrustedIssuer, allowedAudiences []string) error {
	for _, issuer := range issuers {
		if issuer.JWTBearerGrant == nil {
			continue
		}
		for _, binding := range issuer.JWTBearerGrant.SubjectBindings {
			for _, resource := range binding.AllowedResources {
				if !slices.Contains(allowedAudiences, resource) {
					return fmt.Errorf("JWT-bearer resource %q is not an allowed audience", resource)
				}
			}
		}
		// accepted_audiences identifies this authorization server, not a
		// resource; checked here (this is the runtime choke point every
		// JWTBearerIssuanceFactory call goes through) as well as inside
		// NewSharedTrustedIssuerValidator, so a caller that builds shared
		// separately is still covered.
		for _, audience := range issuer.JWTBearerGrant.AcceptedAudiences {
			if slices.Contains(allowedAudiences, audience) {
				return fmt.Errorf(
					"JWT-bearer accepted_audiences value %q must not also be a configured "+
						"resource audience (allowed_audiences)", audience)
			}
		}
	}
	return nil
}

// assertionJWTConsumer resolves rawStorage's AssertionJWTConsumer capability.
// Every decorator in the actual composition chain must itself implement (and
// forward, one level down) AssertionJWTConsumer for this to succeed -- there
// is no automatic bypass via storage.Unwrap. That is deliberate: a decorator
// that sits between rawStorage and the innermost backend gets an explicit,
// visible opportunity to intercept or audit assertion-JWT consumption, rather
// than being silently skipped past. See CIMDStorageDecorator.ConsumeAssertionJWT
// (and the shape guard that NewCIMDShapeGuardStorage returns when CIMD is
// disabled), SPIFFEStorageDecorator.ConsumeAssertionJWT,
// ClientAdmissionStorage.ConsumeAssertionJWT and
// UserKeyedUpstreamStorage.ConsumeAssertionJWT for the production decorators
// that forward it today. A future decorator that omits this method
// breaks visibly, right here, with an error naming the offending type -- not
// silently, by having its ConsumeAssertionJWT logic (if any) never run.
func assertionJWTConsumer(rawStorage oauth2.Storage) (storage.AssertionJWTConsumer, error) {
	consumer, ok := rawStorage.(storage.AssertionJWTConsumer)
	if !ok {
		return nil, fmt.Errorf("JWT-bearer storage %T does not implement storage.AssertionJWTConsumer", rawStorage)
	}
	return consumer, nil
}

var _ oauth2.TokenEndpointHandler = (*JWTBearerHandler)(nil)

// enabledPolicy returns the issuer's policy from policies, the map of the
// assertion's form; noun names that form in the refusal. It refuses an issuer
// that is not enabled for the form first, so an issuer the validator trusts
// for another grant or form gets that refusal. The tenant check is part of "is
// this issuer enabled for this form": a WAG for a foreign tenant gets the same
// refusal as an issuer that is not enabled for the form (WAG draft -02
// section 6.1, "matches no registration") and learns nothing about which
// tenants are trusted. Only then
// is an assertion that carries authorization_details refused: the details
// refusal and its log line name only issuers this form accepts. It runs before
// the assertion is consumed.
func (h *JWTBearerHandler) enabledPolicy(
	ctx context.Context, policies map[string]*JWTBearerGrantPolicy, noun string, claims *ValidatedClaims,
) (*JWTBearerGrantPolicy, error) {
	policy, ok := policies[claims.Issuer]
	if !ok {
		return nil, invalidAssertion("The " + noun + " issuer is not enabled for this grant.")
	}
	if claim := policy.TenantClaim; claim != nil && !claim.matchesString(claims) {
		level := h.redeemer.firstRefusalLevel(claims.Issuer, reasonTenantMismatch)
		slog.Log(ctx, level, "Assertion refused", "reason", reasonTenantMismatch,
			"issuer", claims.Issuer, "tenant_claim", claim.Name)
		return nil, invalidAssertion("The " + noun + " issuer is not enabled for this grant.")
	}
	if err := h.redeemer.refuseSignedDetails(ctx, claims); err != nil {
		return nil, err
	}
	return policy, nil
}
