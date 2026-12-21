// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/x/errorsx"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/authserver/authorizationdetails"
	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authserver/server/session"
	spiffeauth "github.com/stacklok/toolhive/pkg/authserver/spiffe"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// Compile-time check that Handler implements oauth2.TokenEndpointHandler.
var _ oauth2.TokenEndpointHandler = (*Handler)(nil)

// maxDelegationDepth bounds how many nested "act" entries a subject token's
// delegation chain may carry. Without a cap, a client could repeatedly
// re-exchange a delegated token to grow the chain without limit, bloating the
// issued token and the load it places on downstream resource servers that
// parse it.
//
// maxActClaimSize bounds the serialized normalized act data (iss/sub) after
// chainToAct strips non-identity claims, preventing a shallow prior chain from
// inflating every re-issued token.
const (
	maxDelegationDepth = 10
	maxActClaimSize    = 8 * 1024
)

// anyDelegateClient is the TrustedIssuer.AllowedDelegateClients entry that
// explicitly opts an issuer into "any ToolHive confidential client holding
// the token-exchange grant may act as its delegate" — the behavior that used
// to be the implicit default whenever the field was left empty. See
// checkDelegationConsent's doc comment for why that default was removed:
// permissiveness must now be declared with this wildcard, not left to an
// absent field.
const anyDelegateClient = "*"

// Handler implements RFC 8693 token exchange for user-to-agent delegation.
//
// When an authenticated OAuth client (the acting agent) presents a user's JWT
// as subject_token, the handler validates the token and issues a delegated JWT
// with sub=user and an act claim containing the client's identity, per
// RFC 8693 Section 4.1.
//
// Subject tokens are intentionally reusable within their lifetime: per
// RFC 8693's security considerations, a token exchange does not invalidate
// the subject token, so the same subject token may be exchanged more than
// once. Replay is bounded by the delegated token's lifetime cap
// (min(subject-remaining, delegation)), not by single-use tracking; per-jti
// single-use enforcement is deferred to the broader M2M/sender-constrained-
// token effort. Single-use applies only to requests for a refresh token (see
// RefreshTokenHandler).
type Handler struct {
	*hoauth2.HandleHelper
	validator          SubjectTokenValidator // for subject tokens (multi-issuer)
	selfValidator      SubjectTokenValidator // for actor tokens (self-issued only)
	issuer             string
	delegationLifespan time.Duration
	config             tokenExchangeConfig
	allowedAudiences   []string
	// configuredDelegateClients holds the operator-configured delegate-client
	// IDs (Config.DelegateClients, ID-only).
	configuredDelegateClients []string
	// authorizationDetailsRegistry validates RFC 9396 details on token exchange.
	authorizationDetailsRegistry *authorizationdetails.Registry
	// clientPolicies holds the source policy of the delegate clients whose
	// self_issued_subject_tokens is restricted. It is built once at startup
	// and never mutated.
	clientPolicies map[string]ConfiguredClientPolicy
}

// ConfiguredClientPolicy is the token-exchange policy of a delegate client
// whose self_issued_subject_tokens is restricted: an entry means restricted.
// A client with any, or without a token_exchange block, has no entry and keeps
// blanket trust of self-issued subject tokens.
type ConfiguredClientPolicy struct {
	// AllowedSourceClients are the client_id values, besides the client
	// itself, whose self-issued subject tokens the client may exchange on the
	// default path. The exchange-grant path accepts only these clients, not the
	// client's own tokens, so startup requires the list with
	// exchange_refresh_tokens.
	AllowedSourceClients []string
	// SubjectTokenAudiences are the audiences a self-issued subject token must
	// carry (one of them, matched exactly) on every exchange path, including
	// the client's own tokens. They are input only and never grant an
	// access-token audience. Empty means no requirement on the default path
	// but refuses on the exchange-grant path, which is why startup requires
	// the list with exchange_refresh_tokens.
	SubjectTokenAudiences []string
	// ExchangeRefreshTokens caps the lifetime of refresh tokens this client may
	// obtain through token exchange, keyed by the token-type URN of the grant
	// (oauthproto.TokenTypeIDJAG or oauthproto.TokenTypeRefreshToken). A missing
	// key means that grant kind is refused, so look up with the comma-ok form.
	// Every present value is > 0 and <= 720h, as config validation enforces. Nil
	// when the client has no exchange_refresh_tokens block.
	ExchangeRefreshTokens map[string]time.Duration
	// IDJAGTargets are the authorization servers this client may ask for an
	// ID-JAG for, keyed by the issuer exactly as configured. Request-time
	// lookup of the audience parameter is exact. Nil when the client has no
	// id_jag block.
	IDJAGTargets map[string]IDJAGTarget
	// ActorProfile is the actor-token check ID-JAG issuance runs for this
	// client. Nil when the client has no actor profile. It is set only for
	// clients configured at startup, never for dynamically registered ones.
	ActorProfile *ActorProfile
}

// IDJAGTarget is one authorization server a delegate client may ask for an
// ID-JAG for, and the limits of what it may ask.
type IDJAGTarget struct {
	// Issuer is the target authorization server's issuer as configured. It is
	// the request's audience and the ID-JAG's aud.
	Issuer string
	// ClientID is the delegate client's client_id at the target.
	ClientID string
	// Resources are the resource values the client may request.
	Resources []string
	// Lifetime is how long each ID-JAG lives.
	Lifetime time.Duration
	// RequiredSubjectClaims are the subject claims every ID-JAG for this target
	// must carry, as configuration tokens (upstream_subject, sub_id).
	RequiredSubjectClaims []string
}

// formParams holds the validated RFC 8693 form parameters extracted from a
// token exchange request.
type formParams struct {
	subjectToken string
	actorToken   string // empty if not provided
}

// tokenExchangeConfig defines the configuration interface needed by the handler.
type tokenExchangeConfig interface {
	oauth2.ScopeStrategyProvider
	oauth2.AudienceStrategyProvider
	oauth2.AccessTokenLifespanProvider
}

// CanHandleTokenEndpointRequest returns true if the request's grant_type is
// the RFC 8693 token exchange grant type and the request does not involve a
// refresh-token type. RefreshTokenHandler claims the opposite, through the same
// server.IsRefreshTokenExchange predicate, so the two never both handle a request.
func (*Handler) CanHandleTokenEndpointRequest(_ context.Context, requester oauth2.AccessRequester) bool {
	return requester.GetGrantTypes().ExactOne(oauthproto.GrantTypeTokenExchange) &&
		!server.IsRefreshTokenExchange(requester.GetRequestForm())
}

// CanSkipClientAuth always returns false: RFC 8693 token exchange requires
// client authentication, and other handlers decide their own requirements.
func (*Handler) CanSkipClientAuth(_ context.Context, _ oauth2.AccessRequester) bool {
	return false
}

// GrantTypesSupported returns the grant types supported by this handler.
func (*Handler) GrantTypesSupported(_ context.Context) []string {
	return []string{oauthproto.GrantTypeTokenExchange}
}

// CodeChallengeMethodsSupported returns nil because this handler does not use PKCE.
func (*Handler) CodeChallengeMethodsSupported(_ context.Context) []string { return nil }

// IDTokenSigningAlgValuesSupported returns nil because this handler does not issue ID tokens.
func (*Handler) IDTokenSigningAlgValuesSupported(_ context.Context) []string { return nil }

// RFC8693TokenTypesSupported returns nil because this handler does not advertise RFC 8693 provider token types.
func (*Handler) RFC8693TokenTypesSupported(_ context.Context) []string { return nil }

// HandleTokenEndpointRequest validates the token exchange request parameters,
// verifies the subject token, and constructs a delegated session with the act claim.
//
// The delegated token's lifetime is the minimum of the subject token's remaining
// lifetime and the configured delegation lifespan.
func (h *Handler) HandleTokenEndpointRequest(ctx context.Context, requester oauth2.AccessRequester) error {
	if !h.CanHandleTokenEndpointRequest(ctx, requester) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	client := requester.GetClient()

	// The client MUST be confidential — only authenticated confidential clients
	// may act on behalf of a user.
	if client.IsPublic() {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint(
			"The OAuth 2.0 Client is marked as public and is thus not allowed to use authorization grant 'token-exchange'."))
	}

	// Reject clients not registered for this grant type up front, before any
	// subject-token validation work. PopulateTokenEndpointResponse repeats
	// this check as defense-in-depth.
	if !client.GetGrantTypes().Has(oauthproto.GrantTypeTokenExchange) {
		return errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHint(
			"The OAuth 2.0 Client is not allowed to use authorization grant 'token-exchange'."))
	}

	// The authenticated client is the acting party ("actor"). The client is
	// already authenticated by fosite's client authentication strategy before
	// this handler runs.
	actorID := client.GetID()
	form := requester.GetRequestForm()

	// Validate required RFC 8693 form parameters.
	params, err := validateFormParams(form)
	if err != nil {
		return err
	}

	pendingDetails, err := h.parseAuthorizationDetails(form, actorID)
	if err != nil {
		return err
	}

	// Validate requested_token_type per RFC 8693 Section 2.1: if the client
	// requests a token type the server does not support, the request must fail.
	requestedTokenType := form.Get("requested_token_type")
	if requestedTokenType != "" && requestedTokenType != oauthproto.TokenTypeAccessToken {
		return errorsx.WithStack(unsupportedTokenType("requested_token_type", requestedTokenType))
	}

	// Validate the subject token against the configured token validator.
	validatedClaims, err := h.validator.Validate(ctx, params.subjectToken)
	if err != nil {
		slog.Debug("Subject token validation failed",
			"error", err,
			"actor", actorID,
		)
		// RFC 8693 §2.2.2 mandates invalid_request here: "if either the
		// subject_token or actor_token are invalid for any reason, or are
		// unacceptable based on policy ... The value of the error parameter
		// MUST be the invalid_request error code." checkSourcePolicy and
		// checkDelegationConsent below deliberately return invalid_grant
		// instead for their own failures (and so does checkSubjectTokenAudience).
		// This is a documented deviation: RFC 6749 §5.2's invalid_grant covers
		// "was issued to another client", §2.2.2 permits other error codes for
		// other failures, and both Keycloak and Hydra follow this same split.
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(
			"The subject token is invalid or could not be verified."))
	}

	// A delegated-access token, or one that carries authorization_details, is
	// terminal: refuse it before any other claim of it is read. This holds for
	// every issuer, external ones included, so a narrowed token from a server
	// this one trusts cannot be exchanged here for an unrestricted one.
	if err := refuseTerminalToken(restrictionsOf(validatedClaims), "Subject", actorID,
		hintSubjectDelegatedAccess, hintSubjectAuthorizationDetails); err != nil {
		return err
	}

	// Resolve the actor identity: the authenticated caller, which an
	// actor_token may confirm but never change.
	actorSub, err := h.resolveActorIdentity(ctx, params, client)
	if err != nil {
		return err
	}

	if err := h.authorizeDelegation(ctx, requester, client, params, validatedClaims, actorSub, pendingDetails); err != nil {
		return err
	}

	delegatedSession, err := h.newDelegatedSession(client, validatedClaims, actorSub)
	if err != nil {
		return err
	}

	// Compute the delegated token lifetime: the shorter of the subject token's
	// remaining lifetime and the configured delegation lifespan.
	lifetime, err := h.computeLifetime(validatedClaims.Expiry)
	if err != nil {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint(
			"The subject token has expired."))
	}
	delegatedSession.SetExpiresAt(oauth2.AccessToken, time.Now().UTC().Add(lifetime))

	requester.SetSession(delegatedSession)

	logExchangeValidated(client, validatedClaims, actorSub, lifetime)

	return nil
}

// newDelegatedSession builds the session for an authorized exchange. A
// self-exchange (see isSelfExchange) gets no act hop and keeps the subject
// token's no-upstream-session marker; every other exchange gets the act claim
// from buildActClaim and no marker.
func (h *Handler) newDelegatedSession(
	client oauth2.Client, validatedClaims *ValidatedClaims, actorSub string,
) (*session.Session, error) {
	// Build the delegated session with the user's identity and the
	// authenticated client's identity. The third argument becomes the
	// issued token's RFC 9068 client_id, so it must identify the client the
	// token was actually issued to (client.GetID()) — not actorSub, which
	// for a SPIFFE client is the workload's SPIFFE ID and belongs only in
	// the act claim below.
	delegatedSession := session.New(
		delegatedSubject(validatedClaims),
		"", // No IDP session link for delegated tokens.
		client.GetID(),
		session.UserClaims{
			Name:  validatedClaims.Name,
			Email: validatedClaims.Email,
		},
	)

	externalIssuer := externalOrigin(validatedClaims)
	if isSelfExchange(validatedClaims, client, actorSub) {
		// No act hop, so the no-upstream-session marker carried over from the
		// subject token is the only remaining sign that the issued token has no
		// upstream session. isSelfExchange already requires the marker to be true.
		delegatedSession.JWTClaims.Extra[claimnames.NoUpstreamSessionKey] = true
	} else {
		act, err := buildActClaim(validatedClaims, h.issuer, actorSub)
		if err != nil {
			return nil, err
		}
		delegatedSession.JWTClaims.Extra["act"] = act
	}
	// external_issuer records that this exchange (or, on re-exchange, a
	// prior one in the chain) involved a trusted external issuer,
	// independent of whether a client-namespace actor was also resolved
	// (see buildActClaim's doc comment for why this is not nested inside
	// act, and for how it is carried forward across re-exchanges).
	if externalIssuer != "" {
		delegatedSession.JWTClaims.Extra[claimnames.ExternalIssuerKey] = externalIssuer
	}
	return delegatedSession, nil
}

// Hints for a refused terminal token. RFC 8693 section 2.2.2 requires
// invalid_request for a subject or actor token that policy makes unacceptable.
const (
	hintSubjectDelegatedAccess = "The subject token is a delegated-access token and cannot be exchanged."
	hintActorDelegatedAccess   = "The actor token is a delegated-access token and cannot be exchanged."

	hintSubjectAuthorizationDetails = "The subject token carries authorization_details and cannot be exchanged."
	hintActorAuthorizationDetails   = "The actor token carries authorization_details and cannot be exchanged."
)

// refuseTerminalToken refuses an RFC 8693 subject or actor token that carries
// the delegated-access marker or an authorization_details claim. The marker is
// checked first, so a token that carries both gets the marker's hint and
// reason, as before authorization_details was refused. The WARN line reads
// "<label> token refused" and names the acting identity.
func refuseTerminalToken(r restrictions, label, actorID, delegatedHint, detailsHint string) error {
	switch {
	case r.DelegatedAccess:
		slog.Warn(label+" token refused", "reason", reasonDelegatedAccessToken, "actor", actorID)
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(delegatedHint))
	case r.AuthorizationDetails:
		slog.Warn(label+" token refused", "reason", reasonAuthorizationDetailsToken, "actor", actorID)
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(detailsHint))
	}
	return nil
}

// unsupportedTokenType is the invalid_request error for a token-type parameter
// this client or request cannot use. Both token-exchange handlers return it, so
// a client sees one text whichever of them refuses.
func unsupportedTokenType(param, value string) error {
	return oauth2.ErrInvalidRequest.WithHintf(
		"The '%s' value %q is not supported for this client. The access token type %q is always supported.",
		param, value, oauthproto.TokenTypeAccessToken)
}

// PopulateTokenEndpointResponse issues the delegated access token and sets
// the RFC 8693 issued_token_type in the response. When an authorization_details
// registry is configured and details were granted, it also echoes the granted
// details as the RFC 9396 authorization_details response member.
func (h *Handler) PopulateTokenEndpointResponse(
	ctx context.Context, requester oauth2.AccessRequester, responder oauth2.AccessResponder,
) error {
	if !h.CanHandleTokenEndpointRequest(ctx, requester) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	if !requester.GetClient().GetGrantTypes().Has(oauthproto.GrantTypeTokenExchange) {
		return errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHint(
			"The OAuth 2.0 Client is not allowed to use authorization grant 'token-exchange'."))
	}

	if err := issueBoundedAccessToken(ctx, h.HandleHelper, h.config.GetAccessTokenLifespan(ctx), requester, responder,
		func() error {
			return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The delegated token's bound lifetime has already elapsed."))
		}); err != nil {
		return err
	}

	// Per RFC 8693 Section 2.2.1, the response MUST include issued_token_type.
	responder.SetExtra(oauthproto.ParamIssuedTokenType, oauthproto.TokenTypeAccessToken)

	h.echoAuthorizationDetails(requester, responder)

	return nil
}

// issueBoundedAccessToken issues an access token that expires at the session's
// access-token expiry (set during HandleTokenEndpointRequest). The session
// expiry is the authoritative bound, so it respects limits computed earlier
// such as min(subject_remaining, delegation) or a redeeming client's own
// lifespan, even one longer than lifespan: fosite takes both exp and
// expires_in from the session expiry whenever it is set. lifespan applies only
// to a session with no expiry. That is fosite behaviour, not ours: a fosite
// upgrade that took exp from lifespan instead would quietly cap a longer
// client lifespan at the server lifespan. The "client lifespan longer than the
// server lifespan" case in TestRedeemer_ClientAccessTokenLifespan guards it.
//
// If the session's bound has already elapsed since HandleTokenEndpointRequest
// computed it, the call fails closed with the error elapsed returns
// (invalid_grant) instead of signing a token whose exp is already in the past
// while reporting a negative expires_in. elapsed is a function so the error and
// its stack capture are built only on this path, not on every issuance.
// fosite's JWT strategy sets exp directly from the session's expiry
// (GetExpiresAt), independent of lifespan, so letting this fall through would
// not simply hand out a longer-lived token, it would issue an already-expired
// one.
func issueBoundedAccessToken(
	ctx context.Context,
	helper *hoauth2.HandleHelper,
	lifespan time.Duration,
	requester oauth2.AccessRequester,
	responder oauth2.AccessResponder,
	elapsed func() error,
) error {
	if sessionExpiry := requester.GetSession().GetExpiresAt(oauth2.AccessToken); !sessionExpiry.IsZero() {
		remaining := time.Until(sessionExpiry)
		if remaining <= 0 {
			return elapsed()
		}
		if remaining < lifespan {
			lifespan = remaining
		}
	}
	_, err := helper.IssueAccessToken(ctx, lifespan, requester, responder)
	return err
}

// verifiedSPIFFEID returns the verified SPIFFE ID of an authenticated SPIFFE
// client, and "" for every other client.
func verifiedSPIFFEID(client oauth2.Client) string {
	if spiffeClient, ok := client.(*registration.AuthenticatedSPIFFEClient); ok {
		return spiffeClient.SPIFFEID().String()
	}
	return ""
}

// authorizeDelegation runs the source policy (for clients that have one), then
// consent, then scopes, then audiences, then the authorization_details hook,
// in that order, so the hook sees only a request that passed every other
// check.
func (h *Handler) authorizeDelegation(
	ctx context.Context,
	requester oauth2.AccessRequester,
	client oauth2.Client,
	params *formParams,
	validatedClaims *ValidatedClaims,
	actorSub string,
	pendingDetails *authorizationdetails.Pending,
) error {
	configuredDelegate := slices.Contains(h.configuredDelegateClients, client.GetID())
	if policy, ok := h.clientPolicies[client.GetID()]; ok {
		if err := checkSourcePolicy(validatedClaims, client.GetID(), policy); err != nil {
			return err
		}
		if err := checkSubjectTokenAudience(validatedClaims, policy); err != nil {
			return err
		}
	}
	if err := checkDelegationConsent(
		validatedClaims, client.GetID(), actorSub, verifiedSPIFFEID(client), configuredDelegate,
	); err != nil {
		return err
	}

	if err := h.grantScopes(ctx, requester, client, validatedClaims); err != nil {
		return err
	}

	if err := h.grantAndBoundAudiences(ctx, requester, client, validatedClaims); err != nil {
		return err
	}

	if pendingDetails != nil {
		if err := h.grantAuthorizationDetails(ctx, pendingDetails, requester, params, validatedClaims, actorSub); err != nil {
			return err
		}
	}

	return nil
}

// resolveActorIdentity determines the acting party identity, which becomes
// the outermost act.sub of the delegated token: the verified SPIFFE ID for an
// authenticated SPIFFE client, the client ID for any other client.
//
// An actor_token never changes that identity: its "client_id" claim must name
// the authenticated client and its "sub" must equal the caller identity above.
// A non-SPIFFE client cannot use client_credentials, so any token it holds
// names someone else (a user it logged in, or a subject it exchanged). If its
// sub were accepted, a delegate client D that exchanged workload A's token,
// receiving {sub: A, client_id: D, act: {sub: D}}, could present that token as
// an actor_token and become act.sub = A, satisfying a may_act meant for A. For
// a SPIFFE client, a wildcard association gives many workloads one client ID,
// so without the sub check workload B could present workload A's
// client_credentials token and become act.sub = A. A distinct actor identity
// is only available through an actor profile on ID-JAG issuance.
//
// Client IDs and SPIFFE IDs share act.sub, so a client that is not a SPIFFE
// client is refused when its own client ID starts with "spiffe:". Configuration
// validation and client registration already refuse such client IDs, but a
// stored client an embedder wrote around them (an unmarked row
// ClientAdmissionStorage still serves) must not be able to act as a workload.
func (h *Handler) resolveActorIdentity(
	ctx context.Context, params *formParams, client oauth2.Client,
) (string, error) {
	spiffeClient, isSPIFFE := client.(*registration.AuthenticatedSPIFFEClient)

	callerID := client.GetID()
	mismatchHint := "The actor token's subject does not match the authenticated client."
	if isSPIFFE {
		callerID = spiffeClient.SPIFFEID().String()
		mismatchHint = "The actor token's subject does not match the authenticated workload."
	} else if spiffeauth.HasSPIFFEPrefix(callerID) {
		slog.Warn("Token exchange refused: client ID is in the reserved SPIFFE ID namespace",
			"client_id", client.GetID())
		return "", errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHint(
			"The client's ID is reserved for SPIFFE IDs, so it cannot act in a token exchange."))
	}

	if params.actorToken == "" {
		return callerID, nil
	}

	// Validate actor_token against the AS's own JWKS (must be self-issued).
	actorClaims, err := h.selfValidator.Validate(ctx, params.actorToken)
	if err != nil {
		slog.Debug("Actor token validation failed", "error", fmt.Errorf("actor token: %w", err))
		return "", errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(
			"The actor token is invalid or could not be verified."))
	}
	// A terminal token is refused as an actor token too. This runs before any
	// other claim of the token is used.
	if err := refuseTerminalToken(restrictionsOf(actorClaims), "Actor", client.GetID(),
		hintActorDelegatedAccess, hintActorAuthorizationDetails); err != nil {
		return "", err
	}
	// Client-ID binding: actor_token's client_id claim MUST match the
	// authenticated client ID. This prevents replay attacks where a leaked
	// actor token is presented by a different client. The client ID is
	// always verified by the provider's client authentication before reaching here.
	// RFC 8693 §2.2.2 requires invalid_request when an actor token is
	// unacceptable based on policy.
	if actorClaims.ClientID != client.GetID() {
		slog.Warn("Token exchange refused: actor token client_id does not match the caller",
			"client_id", client.GetID())
		return "", errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(
			"The actor token's client_id claim does not match the authenticated client identity."))
	}
	if actorClaims.Subject != callerID {
		slog.Warn("Token exchange refused: actor token subject does not match the caller identity",
			"client_id", client.GetID())
		return "", errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(mismatchHint))
	}
	return callerID, nil
}

// validateFormParams validates the required RFC 8693 form parameters and returns
// the parsed parameters on success.
func validateFormParams(form url.Values) (*formParams, error) {
	subjectToken := form.Get("subject_token")
	if subjectToken == "" {
		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(
			"The 'subject_token' parameter is required for token exchange."))
	}

	subjectTokenType := form.Get("subject_token_type")
	if subjectTokenType == "" {
		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(
			"The 'subject_token_type' parameter is required for token exchange."))
	}

	// id_token is intentionally excluded here, the same as for actor_token
	// tokens below: an ID token's claim conventions differ from an access
	// token's (e.g. "aud" names the relying-party client, not a resource) and
	// this validator applies neither a distinct validation profile nor an
	// id_token-specific claim mapping — accepting the type would let a client
	// declare "id_token" while the token is validated exactly like an access
	// token, silently ignoring the declared type's semantics.
	switch subjectTokenType {
	case oauthproto.TokenTypeAccessToken, oauthproto.TokenTypeJWT:
		// Valid subject token types.
	default:
		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf(
			"The 'subject_token_type' value %q is not supported. Use %q or %q.",
			subjectTokenType, oauthproto.TokenTypeAccessToken, oauthproto.TokenTypeJWT))
	}

	actorToken := form.Get("actor_token")
	actorTokenType := form.Get("actor_token_type")

	// actor_token_type without actor_token is invalid.
	if actorTokenType != "" && actorToken == "" {
		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(
			"The 'actor_token_type' parameter requires 'actor_token' to be present."))
	}

	// actor_token requires actor_token_type.
	if actorToken != "" && actorTokenType == "" {
		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(
			"The 'actor_token_type' parameter is required when 'actor_token' is present."))
	}

	// Validate actor_token_type if present.
	// Note: id_token is intentionally excluded for actor tokens. An actor presents
	// a bearer credential (access_token/jwt), not an identity assertion (id_token).
	if actorTokenType != "" {
		switch actorTokenType {
		case oauthproto.TokenTypeAccessToken, oauthproto.TokenTypeJWT:
			// Valid actor token types.
		default:
			return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf(
				"The 'actor_token_type' value %q is not supported. Use %q or %q.",
				actorTokenType, oauthproto.TokenTypeAccessToken, oauthproto.TokenTypeJWT))
		}
	}

	return &formParams{
		subjectToken: subjectToken,
		actorToken:   actorToken,
	}, nil
}

// computeLifetime returns the minimum of the subject token's remaining lifetime
// and the configured delegation lifespan. Returns an error if the subject token
// has already expired.
func (h *Handler) computeLifetime(subjectExpiry time.Time) (time.Duration, error) {
	remaining := time.Until(subjectExpiry)
	if remaining <= 0 {
		return 0, fmt.Errorf("subject token expired %v ago", -remaining)
	}

	if remaining < h.delegationLifespan {
		return remaining, nil
	}
	return h.delegationLifespan, nil
}

// delegatedSubject returns the "sub" to embed in the delegated token: the
// subject unchanged for self-issued tokens, or qualified with the external
// issuer otherwise. See claimnames.QualifySubject.
func delegatedSubject(validatedClaims *ValidatedClaims) string {
	if validatedClaims.ExternalIssuer == "" {
		return validatedClaims.Subject
	}
	return claimnames.QualifySubject(validatedClaims.ExternalIssuer, validatedClaims.Subject)
}

// logExchangeValidated records a validated exchange at debug level. A SPIFFE
// client's log line also names how it authenticated.
func logExchangeValidated(client oauth2.Client, validatedClaims *ValidatedClaims, actorSub string, lifetime time.Duration) {
	attrs := []any{
		"subject", validatedClaims.Subject,
		"actor", actorSub,
		"issuer", validatedClaims.Issuer,
		"subject_token_client", validatedClaims.ExternalActor,
		"subject_token_client_id", validatedClaims.ClientID,
		"lifetime", lifetime.String(),
	}
	if spiffeClient, ok := client.(*registration.AuthenticatedSPIFFEClient); ok {
		attrs = append(attrs, "authentication_method", spiffeClient.AuthenticationMethod())
	}
	slog.Debug("Token exchange request validated", attrs...)
}

// buildActClaim assembles the RFC 8693 Section 4.1 "act" claim for the
// delegated token. The external issuer of the original external hop (if any)
// is not part of it: the caller records externalOrigin as its own top-level
// claim. That is either the external issuer this exchange itself resolved,
// or — when this exchange has none of its own (a self-issued subject token
// being re-exchanged) — the value already carried in the subject token's own
// "external_issuer" claim, so the fact that an external issuer was ever
// involved survives across re-exchanges (up to whatever depth
// maxDelegationDepth still permits) instead of disappearing after one hop.
//
// The external issuer is deliberately NOT nested inside act: RFC 8693 §4.1
// defines act as identifying a party that acted, and an issuer alone names
// no party — "the combination of the two claims iss and sub might be
// necessary to uniquely identify an actor" (§4.1) treats iss only as a
// qualifier for an already-identified sub, never as a standalone actor.
// Nesting a bare {"iss": ...} entry under act.act would present a
// non-actor as a prior actor to any RFC-8693-aware consumer that walks the
// chain -- including this codebase's own pkg/audit, whose
// extractDelegationChainFromIdentity is documented as extracting "the full
// chain of acting parties." A may_act-bearing or ActorMatcher-only external
// token has no client-namespace actor to report (see ExternalActor's doc
// comment), so for those the act claim stops at the outer, genuinely-acting
// hop, and the external issuer is reported only via the returned string.
//
// The outermost act.sub is always actorID (see resolveActorIdentity: the
// client ID, or for a SPIFFE client the workload's SPIFFE ID) — every
// downstream consumer reads that as "who is acting", and it must not change
// regardless of how the subject token was obtained.
//
// Extracted from HandleTokenEndpointRequest rather than inlined: the external
// provenance nesting, the prior-chain depth gate, and the encoded-size gate
// below add several branches that have nothing to do with the surrounding
// request plumbing, and multiple of them reject the request outright.
func buildActClaim(validatedClaims *ValidatedClaims, issuer, actorID string) (map[string]any, error) {
	act := map[string]any{"iss": issuer, "sub": actorID}
	nestUnder := act
	newLevels := 1

	// When the subject token came from a trusted external issuer
	// (ValidatedClaims.ExternalIssuer is set only there — see
	// multi_issuer_validator.go), nest that issuer's allowlisted actor one
	// level in, when one was resolved: RFC 8693 §4.1 anticipates exactly
	// this, "the combination of the two claims 'iss' and 'sub' might be
	// necessary to uniquely identify an actor." A may_act-bearing or
	// ActorMatcher-only external token has no such actor to nest (see
	// ExternalActor's doc comment) — its act claim stays a single hop, and
	// the external_issuer claim the caller writes from externalOrigin is this
	// exchange's only record that an external issuer was involved.
	if validatedClaims.ExternalActor != "" {
		external := map[string]any{"iss": validatedClaims.ExternalIssuer, "sub": validatedClaims.ExternalActor}
		act["act"] = external
		nestUnder = external
		newLevels = 2
	}

	// If the subject token itself carries an "act" claim (i.e. it is a
	// previously-delegated token being re-exchanged), nest it so the full
	// delegation chain remains auditable rather than being discarded.
	// newLevels accounts for the external wrapper above, if any, so the
	// resulting chain never exceeds maxDelegationDepth regardless of how
	// many levels this exchange itself adds.
	if priorAct, ok := validatedClaims.Extra["act"]; ok && priorAct != nil {
		// Parse with the shared audit-side parser rather than a bespoke walker: it
		// reports both the chain depth and any RFC 8693 Section 4.1 conformance
		// violation, so a non-object act cannot slip past the depth gate and be
		// re-minted. A JSON-null act is filtered by the guard above: it asserts no
		// delegation and must not read as malformed.
		chain := coreaudit.ParseDelegationChain(priorAct, maxDelegationDepth)
		if chain.Malformed {
			// MalformedReason is a closed, value-free enum; it is surfaced to the
			// client and MUST stay that way — never interpolate claim contents here.
			return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf(
				"The subject token's delegation chain is malformed (%s).", chain.MalformedReason))
		}
		// len(Chain) is the prior chain's depth: the parser appends exactly one
		// hop per level and stops at maxDelegationDepth, so it is
		// min(depth, maxDelegationDepth). newLevels is what this exchange adds
		// on top — one for the acting client, two when an external issuer is
		// also nested — so the resulting chain never exceeds the cap.
		if len(chain.Chain)+newLevels > maxDelegationDepth {
			return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(
				"The subject token's delegation chain is too deep."))
		}
		// Rebuild the nested act from the parsed chain rather than nesting
		// priorAct verbatim: the subject token's prior act claim may itself
		// have originated from an untrusted external issuer (e.g. a
		// re-exchange of a token whose own nested act content we never
		// validated), and nesting it verbatim would re-sign that content
		// under ToolHive's own key, presenting it as vouched-for. Rebuilding
		// from chain.Chain keeps only iss/sub per hop — extraClaims in
		// coreaudit are dropped by the parser into an in-memory-only map and
		// never resurface here — so unknown or untrusted per-hop claims are
		// normalized away while the audit trail of who-acted-for-whom
		// (Section 4.1's stated purpose for act) is preserved.
		//
		// nestUnder is the innermost entry this exchange added: the acting
		// client normally, or the external-issuer entry when one was nested
		// above, so the prior chain hangs below the provenance rather than
		// displacing it.
		normalizedAct, err := chainToAct(chain.Chain)
		if err != nil {
			return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(
				"The subject token's delegation chain contains an empty actor."))
		}
		nestUnder["act"] = normalizedAct
	}
	encodedAct, err := json.Marshal(act)
	if err != nil {
		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(
			"The subject token's delegation chain cannot be serialized."))
	}
	if len(encodedAct) > maxActClaimSize {
		return nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(
			"The subject token's delegation chain is too large."))
	}

	return act, nil
}

// isSelfExchange reports whether a SPIFFE workload is exchanging its own
// client_credentials token. Nobody acts on anyone's behalf then, so the caller
// writes no act hop, and the issued token keeps the machine subject and the
// no-upstream-session marker so it is still not a user login token.
//
// It requires all of: a verified SPIFFE caller (see verifiedSPIFFEID), the
// actor being that SPIFFE ID, and a self-issued subject token whose sub is that
// ID, whose client_id is the caller's client ID, that has no act chain (a JSON
// null act counts as none, as in buildActClaim), and that carries the
// no-upstream-session marker set to true. Without the marker the token could be
// a user login token, and omitting the hop would let any client turn it into a
// token indistinguishable from a login token. Every other exchange gets a hop.
func isSelfExchange(validatedClaims *ValidatedClaims, client oauth2.Client, actorID string) bool {
	spiffeID := verifiedSPIFFEID(client)
	// actorID != spiffeID cannot happen today (resolveActorIdentity always
	// returns a SPIFFE client's own ID); it stays as a backstop.
	if spiffeID == "" || actorID != spiffeID || validatedClaims.ExternalIssuer != "" ||
		validatedClaims.Subject != spiffeID || validatedClaims.ClientID != client.GetID() {
		return false
	}
	if prior, ok := validatedClaims.Extra["act"]; ok && prior != nil {
		return false
	}
	marked, _ := validatedClaims.Extra[claimnames.NoUpstreamSessionKey].(bool)
	return marked
}

// externalOrigin returns the trusted external issuer the subject token was
// validated against or, for a self-issued token, the one recorded in its own
// "external_issuer" claim. It is empty only when no external token is in the
// token's ancestry.
//
// Under the current handler structure there is only ever one external hop, so
// "original" and "most recent" coincide today; if a design ever introduces
// multiple external-issuer hops, this will need to change to keep tracking the
// original rather than the latest.
func externalOrigin(validatedClaims *ValidatedClaims) string {
	if validatedClaims.ExternalIssuer != "" {
		return validatedClaims.ExternalIssuer
	}
	prior, _ := validatedClaims.Extra[claimnames.ExternalIssuerKey].(string)
	return prior
}

// chainToAct rebuilds a nested RFC 8693 act structure from a parsed
// delegation chain, keeping only each hop's iss/sub — never the hop's extra
// claims, which coreaudit.ParseDelegationChain deliberately keeps out of the
// returned struct's serializable fields. This is what strips arbitrary
// content an untrusted prior issuer may have placed in a nested act before
// it gets re-signed under ToolHive's own key. hops is outermost-first (see
// coreaudit.DelegationChain's doc comment); the result nests them in that
// same order. It rejects any hop without an issuer or subject. Returns nil for
// an empty chain.
func chainToAct(hops []coreaudit.DelegatedActor) (map[string]any, error) {
	var nested map[string]any
	for i := len(hops) - 1; i >= 0; i-- {
		if hops[i].Issuer == "" && hops[i].Subject == "" {
			return nil, fmt.Errorf("delegation hop %d has no issuer or subject", i)
		}

		hop := make(map[string]any, 3)
		if hops[i].Issuer != "" {
			hop["iss"] = hops[i].Issuer
		}
		if hops[i].Subject != "" {
			hop["sub"] = hops[i].Subject
		}
		if nested != nil {
			hop["act"] = nested
		}
		nested = hop
	}
	return nested, nil
}

// delegateClientAllowed reports whether actorID may use an issuer's
// AllowedDelegateClients-bound consent grant (a may_act.sub match or external
// actor authorization): either the list contains the wildcard
// anyDelegateClient, or it contains actorID directly. An empty list denies
// every client — validateTrustedIssuer rejects that configuration outright
// for any TrustedIssuer, so the empty case here is an extra fail-closed
// backstop, not the path an operator is expected to reach. Callers must only
// invoke this for a claim that actually went through that per-issuer
// validation (ExternalIssuer != ""); a self-issued token's
// AllowedDelegateClients is always nil, since that field has no equivalent
// concept on the self-issued path.
func delegateClientAllowed(allowedDelegateClients []string, actorID string) bool {
	return slices.Contains(allowedDelegateClients, anyDelegateClient) ||
		slices.Contains(allowedDelegateClients, actorID)
}

// checkSourcePolicy narrows the self-issued blanket trust of a delegate client
// whose self_issued_subject_tokens is restricted: the subject token must have
// been issued to the client itself or to one of its allowed source clients.
// It runs before checkDelegationConsent, so a may_act claim must also match;
// neither check overrides the other. External-issuer tokens are left to the issuer policy
// in checkDelegationConsent.
func checkSourcePolicy(validatedClaims *ValidatedClaims, clientID string, policy ConfiguredClientPolicy) error {
	if sourceClientAllowed(validatedClaims, clientID, policy) {
		return nil
	}
	return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint(
		"The subject token was not issued to this client or to one of its allowed source clients."))
}

// checkSubjectTokenAudience requires a self-issued subject token to carry one
// of the policy's SubjectTokenAudiences. An empty list sets no requirement, and
// external-issuer tokens are left to the issuer policy.
func checkSubjectTokenAudience(validatedClaims *ValidatedClaims, policy ConfiguredClientPolicy) error {
	if len(policy.SubjectTokenAudiences) == 0 || validatedClaims.ExternalIssuer != "" {
		return nil
	}
	if carriesAnyAudience(validatedClaims, policy.SubjectTokenAudiences) {
		return nil
	}
	return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint(
		"The subject token was not issued for one of this client's accepted audiences."))
}

// carriesAnyAudience reports whether the token's aud contains one of accepted,
// matched exactly.
func carriesAnyAudience(validatedClaims *ValidatedClaims, accepted []string) bool {
	return slices.ContainsFunc(validatedClaims.Audience, func(audience string) bool {
		return slices.Contains(accepted, audience)
	})
}

// sourceClientAllowed reports whether the source policy accepts the subject
// token: it came from a trusted external issuer, or was issued to the client
// itself or to one of its allowed source clients.
func sourceClientAllowed(validatedClaims *ValidatedClaims, clientID string, policy ConfiguredClientPolicy) bool {
	if validatedClaims.ExternalIssuer != "" {
		return true
	}
	return validatedClaims.ClientID == clientID || slices.Contains(policy.AllowedSourceClients, validatedClaims.ClientID)
}

// checkDelegationConsent enforces the RFC 8693 §4.4 delegation consent check.
//
// There are three consent sources, checked in order:
//
//  1. may_act: if present, it is the authoritative consent signal — only the
//     party named in may_act.sub may delegate. The client_id binding is
//     skipped in this case because may_act enables cross-client delegation
//     (the token was issued to client A but authorizes client B to act).
//     ValidatedClaims.AllowedDelegateClients is additionally enforced here,
//     but ONLY when ExternalIssuer is set: that field is a TrustedIssuer
//     concept with no self-issued equivalent, so a self-issued may_act (a
//     ToolHive user token delegating to a ToolHive client directly) is
//     bound by may_act.sub alone, the same as before this check existed.
//     On the external path, may_act bypasses AllowedActors and ActorMatcher,
//     not per-client containment — delegateClientAllowed still applies there.
//
//  2. External actor authorization: if may_act is absent but the multi-issuer
//     validator has already established consent for this token
//     (multi_issuer_validator.go), it did so by matching the subject token's
//     actor claim against that issuer's operator-configured AllowedActors or
//     ActorMatcher. An allowlisted actor claim — even when configured as
//     "client_id" — names a client in the EXTERNAL issuer's namespace, not ToolHive's, so it must never be compared
//     against actorID the way case 3 below compares ValidatedClaims.ClientID.
//     This case MUST be checked before case 3: it is not a fallback for an
//     empty ClientID, it is a distinct, already-verified consent signal that
//     takes priority whenever it is set, even if ClientID also happens to be
//     populated.
//
//     ValidatedClaims.AllowedDelegateClients binds this to specific ToolHive
//     clients: actorID must appear in it (or it must contain the wildcard
//     anyDelegateClient), checked below by delegateClientAllowed. Without
//     this, the allowlist would authorize "this external client's tokens may
//     be exchanged", not "...by this particular ToolHive client" — every
//     ToolHive confidential client holding the token-exchange grant would be
//     delegation-equivalent with respect to an allowlisted external actor, so
//     compromise of the weakest such client would be as good as compromise
//     of all of them (see #5989). validateTrustedIssuer rejects an empty
//     AllowedDelegateClients at construction for exactly this reason: an
//     operator must declare permissiveness with the wildcard, not get it by
//     omission. Either way this remains bounded by: the calling client must
//     already possess a valid subject token (it cannot forge one), and
//     grantScopes/grantAndBoundAudiences still narrow the result to what
//     both the client and the subject token are authorized for.
//
//  3. client_id: if neither of the above applies, fall back to client_id
//     binding — the subject token's client_id must match the authenticated
//     client. This prevents a stolen subject token from being exchanged by a
//     different client.
//
//     Exception: a configured delegate client (Handler.configuredDelegateClients,
//     Config.DelegateClients ID-only) is exempt from this binding when the
//     subject token is self-issued (ExternalIssuer == ""). Such a client may
//     present ANY self-issued subject token regardless of which client it was
//     originally issued to, unless the client's self_issued_subject_tokens is
//     restricted, in which case checkSourcePolicy has already limited it to
//     its own and its listed source clients' tokens. This is deliberately
//     scoped to the self-issued path only — see selfIssuedDelegate below —
//     because delegate clients are
//     operator-declared at server startup, not obtained through self-service
//     registration (DCR), matching the blanket-trust model already accepted
//     for the AllowedDelegateClients wildcard (anyDelegateClient) above.
//     The remaining bounds still apply: grantScopes/grantAndBoundAudiences
//     narrow the result to what both the client and the subject token are
//     authorized for, and the delegated token's lifetime is capped as usual.
//
// If none of the three consent sources apply, the subject token carries no
// verifiable binding to any client at all — this fails closed (CWE-863)
// rather than allowing an unbound token through.
//
// spiffeID is the verified SPIFFE ID of an authenticated SPIFFE client, empty
// for every other client. A wildcard association gives many workloads the same
// client ID, so for a SPIFFE client the client_id binding in case 3 alone would
// let workload B exchange workload A's token. For that case the token must also
// belong to this workload: its sub or its outermost act.sub must be spiffeID.
// Only the outermost act entry is read, because it names the party that made the
// exchange; prior actors in the chain are never used for an access decision
// (RFC 8693 §4.1). A token whose act.sub is the client ID is refused for a
// SPIFFE caller, since it does not say which workload it belongs to. For a
// SPIFFE caller, may_act.sub may name either the workload or the client ID:
// consent to the client lets any of its workloads act, and the result is still
// bound to the exchanging workload because act.sub is its SPIFFE ID. The
// external actor case names its party explicitly and is unaffected.
func checkDelegationConsent(
	validatedClaims *ValidatedClaims, clientID, actorSub, spiffeID string, configuredDelegate bool,
) error {
	// selfIssuedDelegate is true only when a configured delegate client is
	// presenting a self-issued token (ExternalIssuer == "" rules out the
	// external-issuer path explicitly, rather than relying on ExternalActor
	// always being set there — see multi_issuer_validator.go). Without this,
	// a future change to that file's actor-resolution logic could let a
	// delegate client bypass AllowedDelegateClients (the #5989 protection)
	// on the external path.
	selfIssuedDelegate := configuredDelegate && validatedClaims.ExternalIssuer == ""

	switch {
	case validatedClaims.MayAct != nil:
		// may_act.sub is compared against actorSub, not clientID: this is
		// the one binding that is meant to key off the acting party —
		// may_act's whole purpose is authorizing a specific actor, which for
		// a SPIFFE client is its workload, not the client ID that many
		// workloads share. A SPIFFE caller may also be named by its client ID: the
		// consent then covers every workload of that client, and the issued
		// token still names only the exchanging workload.
		if validatedClaims.MayAct.Sub != actorSub && (spiffeID == "" || validatedClaims.MayAct.Sub != clientID) {
			return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint(
				"The subject token does not authorize this client to act on behalf of the subject."))
		}
		// AllowedDelegateClients binds to the authenticated ToolHive client
		// (clientID), not the acting party — see the doc comment above.
		if validatedClaims.ExternalIssuer != "" && !delegateClientAllowed(validatedClaims.AllowedDelegateClients, clientID) {
			return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint(
				"This client is not authorized to exchange subject tokens from the external actor's issuer."))
		}
	case validatedClaims.ExternalActorAuthorized:
		// Consent was already established by the external-issuer validator:
		// either the subject token's actor claim matched this issuer's
		// operator-configured AllowedActors or its complete verified claims
		// matched ActorMatcher. An allowlisted actor claim lives in the external
		// issuer's client namespace, not ToolHive's, so — even when ClientID is
		// also populated (ActorClaim: "client_id") — it must never be compared
		// against clientID or actorSub. This case must be checked before the
		// client_id cases below, not merged with them.
		//
		// AllowedDelegateClients binds this authorization to a specific set of
		// ToolHive clients — see delegateClientAllowed. This must be the
		// authenticated client (clientID), not the acting party (actorSub):
		// the allowlist is "this external actor's tokens may be exchanged by
		// this ToolHive client", independent of which of the client's
		// workloads makes the request.
		if !delegateClientAllowed(validatedClaims.AllowedDelegateClients, clientID) {
			return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint(
				"This client is not authorized to exchange subject tokens from the external actor's issuer."))
		}
	case validatedClaims.ClientID != "" && validatedClaims.ClientID != clientID && !selfIssuedDelegate:
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint(
			"The subject token was issued to a different client."))
	case validatedClaims.ClientID == "":
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint(
			"The subject token carries no verifiable client binding: it has neither a 'may_act' claim nor a 'client_id' claim."))
	// The same hint also covers a token that names no workload, for example one
	// whose act.sub is the client ID or whose act is malformed. Every token
	// ToolHive issues with this client ID names a workload, so such a token
	// cannot be this caller's.
	case isAnotherWorkloadsToken(validatedClaims, clientID, spiffeID):
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint(
			"The subject token was issued to a different workload of this client."))
	}
	return nil
}

// isAnotherWorkloadsToken reports whether a ToolHive-issued subject token that
// is bound to clientID belongs to a different workload than the SPIFFE caller.
// The token belongs to the caller only if its sub or its outermost act.sub is
// spiffeID; anything else, including a token whose act.sub is the client ID or
// whose act entry cannot be read, is refused. Only the outermost act entry is
// read: prior actors are never used for an access decision (RFC 8693 §4.1). It
// is false for a caller that is not a SPIFFE client (empty spiffeID), for an
// external token, and for a token bound to another client.
func isAnotherWorkloadsToken(validatedClaims *ValidatedClaims, clientID, spiffeID string) bool {
	if spiffeID == "" || validatedClaims.ExternalIssuer != "" || validatedClaims.ClientID != clientID {
		return false
	}
	if validatedClaims.Subject == spiffeID {
		return false
	}
	if act, ok := validatedClaims.Extra["act"].(map[string]any); ok {
		if sub, ok := act["sub"].(string); ok && sub == spiffeID {
			return false
		}
	}
	return true
}

// grantScopes validates that each requested scope is allowed for both the
// client and the subject token, granting the intersection. The delegated
// token's scope set is the intersection of the client's registered scopes
// and the subject token's granted scopes, preventing a client from
// escalating privileges beyond what the user authorized. A subject token
// without a scope claim grants no scopes.
func (h *Handler) grantScopes(
	ctx context.Context, requester oauth2.AccessRequester, client oauth2.Client, validatedClaims *ValidatedClaims,
) error {
	subjectScopes := strings.Fields(validatedClaims.Scopes)
	subjectScopeSet := make(map[string]bool, len(subjectScopes))
	for _, s := range subjectScopes {
		subjectScopeSet[s] = true
	}

	for _, scope := range requester.GetRequestedScopes() {
		if !h.config.GetScopeStrategy(ctx)(client.GetScopes(), scope) {
			return errorsx.WithStack(oauth2.ErrInvalidScope.WithHintf(
				"The OAuth 2.0 Client is not allowed to request scope '%s'.", scope))
		}
		if !subjectScopeSet[scope] {
			return errorsx.WithStack(oauth2.ErrInvalidScope.WithHintf(
				"The scope '%s' was not granted by the subject token.", scope))
		}
		requester.GrantScope(scope)
	}
	return nil
}

// grantAndBoundAudiences resolves the delegated token's audience and then
// bounds the result by the subject token. Clients that carry a resource list
// (server.ResourceScopedClient, today the SPIFFE clients) are targeted by one
// RFC 8707 resource from that list, with no "audience" parameter and no default
// audience. All other clients use the explicit
// "audience", RFC 8707 "resource", or the configured default.
//
// The delegated token must not target a resource the subject token was not
// itself valid for: every granted audience must be covered by the subject
// token's audience — delegation narrows, never broadens, the resource
// boundary, with no exceptions. This mirrors grantScopes, which bounds scopes
// by the subject token; without it a client registered for audiences A and B
// could exchange a user token minted for A into a token for B, an escalation
// the user never consented to.
func (h *Handler) grantAndBoundAudiences(
	ctx context.Context, requester oauth2.AccessRequester, client oauth2.Client, validatedClaims *ValidatedClaims,
) error {
	if scoped, ok := client.(server.ResourceScopedClient); ok {
		if err := server.GrantSingleResource(requester, scoped.Resources(), h.allowedAudiences); err != nil {
			slog.Debug("SPIFFE token exchange rejected",
				"client_id", client.GetID(), "reason", oauth2.ErrorToRFC6749Error(err).HintField)
			return errorsx.WithStack(err)
		}
		return ensureAudienceSubsetOfSubject(requester.GetGrantedAudience(), validatedClaims.Audience)
	}
	if err := h.grantAudiences(ctx, requester, client); err != nil {
		return err
	}
	if err := h.grantResourceAudience(ctx, requester, client); err != nil {
		return err
	}
	if err := h.grantDefaultAudience(ctx, requester, client); err != nil {
		return err
	}
	return ensureAudienceSubsetOfSubject(requester.GetGrantedAudience(), validatedClaims.Audience)
}

// grantAudiences validates that the requested audience is allowed for this
// client and grants it. A refused audience is reported as invalid_target, as a
// refused "resource" is (RFC 8693 §2.2.2); an audience that is not a parseable
// URI is a malformed request and keeps the strategy's invalid_request.
func (h *Handler) grantAudiences(ctx context.Context, requester oauth2.AccessRequester, client oauth2.Client) error {
	match := h.config.GetAudienceStrategy(ctx)
	requested := requester.GetRequestedAudience()
	if err := match(client.GetAudience(), requested); err != nil {
		for _, aud := range requested {
			if _, parseErr := url.Parse(aud); parseErr != nil {
				return errorsx.WithStack(
					oauth2.ErrInvalidRequest.WithHintf("Requested audience %q is not a valid URI.", aud).WithWrap(parseErr),
				)
			}
		}
		refused := strings.Join(requested, " ")
		for _, aud := range requested {
			if match(client.GetAudience(), []string{aud}) != nil {
				refused = aud
				break
			}
		}
		return errorsx.WithStack(server.ErrAudienceNotPermitted(refused))
	}
	for _, aud := range requester.GetRequestedAudience() {
		requester.GrantAudience(aud)
	}
	return nil
}

// grantResourceAudience validates the RFC 8707 resource parameter against
// the server's allowedAudiences and the client's own registered resource
// allowlist, and grants it as an additional audience claim, binding the
// issued token to a specific resource server (e.g., an MCP server).
//
// Per RFC 8707 §2, a request MAY carry multiple resource parameters; this
// handler deliberately narrows that to at most one, since a delegated MCP
// token is expected to target a single resource.
func (h *Handler) grantResourceAudience(ctx context.Context, requester oauth2.AccessRequester, client oauth2.Client) error {
	resources := requester.GetRequestForm()["resource"]
	if len(resources) > 1 {
		return errorsx.WithStack(server.ErrInvalidTarget.WithHint(
			"Multiple resource parameters are not supported."))
	}
	if len(resources) == 1 && resources[0] != "" {
		resource := resources[0]
		if err := server.ValidateAudienceURI(resource); err != nil {
			return errorsx.WithStack(err)
		}
		if err := server.ValidateAudienceAllowed(resource, h.allowedAudiences); err != nil {
			return errorsx.WithStack(err)
		}
		// The resource parameter is RFC 8707's mechanism for requesting a
		// resource-bound token, so it must be subject to the client's own
		// registered allowlist — otherwise a client could bypass its
		// registration simply by using "resource" instead of "audience".
		if err := server.ValidateClientAudience(resource, client, h.config.GetAudienceStrategy(ctx)); err != nil {
			return errorsx.WithStack(err)
		}
		requester.GrantAudience(resource)
	}
	return nil
}

// grantDefaultAudience ensures the delegated token carries at least one
// audience, since RFC 9068 §4 makes "aud" a required claim. grantAudiences and
// grantResourceAudience only grant an audience when the client explicitly
// requests one; if neither was requested, this defaults to the server's sole
// configured audience when unambiguous (mirroring handlers/token.go's
// authorization_code fallback), or rejects the request when no unambiguous
// default exists rather than silently issuing an audience-less token. The
// default audience is checked against the client's registered audiences
// like any explicitly requested audience, so a client is never granted an
// audience it wasn't registered for.
func (h *Handler) grantDefaultAudience(ctx context.Context, requester oauth2.AccessRequester, client oauth2.Client) error {
	if len(requester.GetGrantedAudience()) > 0 {
		return nil
	}
	if len(h.allowedAudiences) != 1 {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint(
			"An explicit 'resource' or 'audience' parameter is required because no unambiguous default audience is configured."))
	}
	defaultAudience := h.allowedAudiences[0]
	if err := h.config.GetAudienceStrategy(ctx)(client.GetAudience(), []string{defaultAudience}); err != nil {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf(
			"The client is not permitted to request a token for the default audience %q; "+
				"an explicit 'resource' or 'audience' parameter is required.", defaultAudience))
	}
	slog.Debug("no resource parameter, defaulting to sole allowed audience",
		"audience", defaultAudience,
	)
	requester.GrantAudience(defaultAudience)
	return nil
}

// ensureAudienceSubsetOfSubject verifies that every audience granted to the
// delegated token is covered by the subject token's own audience. A subject
// token always carries at least one audience, so an empty subject audience
// here can only reject — but what guarantees that non-empty audience differs
// by path. On the self-issued path, SelfIssuedTokenValidator rejects tokens
// whose aud does not intersect this server's AllowedAudiences. On the
// external path, validateExternalToken instead requires aud to contain the
// issuer's own configured ExpectedAudience, which has no required
// relationship to AllowedAudiences — see the TrustedIssuers field doc
// comment in pkg/authserver/config.go for the operator-facing consequence.
func ensureAudienceSubsetOfSubject(granted, subjectAud []string) error {
	subj := make(map[string]bool, len(subjectAud))
	for _, a := range subjectAud {
		subj[a] = true
	}
	for _, a := range granted {
		if !subj[a] {
			return errorsx.WithStack(server.ErrInvalidTarget.WithHintf(
				"The delegated token audience %q is not covered by the subject token's audience.", a))
		}
	}
	return nil
}
