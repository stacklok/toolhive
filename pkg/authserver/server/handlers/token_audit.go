// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"authelia.com/provider/oauth2"
	"github.com/golang-jwt/jwt/v5"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/authserver/authaudit"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/session"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// reasonCIMDRateLimited is the reason of the refusal written when the CIMD
// fetch limiter refuses the client lookup of a token request.
const reasonCIMDRateLimited = "cimd_rate_limited"

// Keys of the target extra of a token event. They hold identifiers only.
const (
	tokenAuditKeyGrantType      = "grant_type"
	tokenAuditKeyScope          = "scope"
	tokenAuditKeyAudience       = "audience"
	tokenAuditKeySessionID      = "tsid"
	tokenAuditKeyUpstreamIssuer = "upstream_issuer"
	// tokenAuditKeyRequestedTokenType is the RFC 8693 requested_token_type
	// of a token exchange.
	tokenAuditKeyRequestedTokenType = "requested_token_type"
)

// tokenAudit writes the audit events of one token request. It audits the
// grants tokenEventType names; for any other request, or when the handler has
// no auditor, every method does nothing.
type tokenAudit struct {
	auditor authaudit.Auditor
	req     *http.Request
	// eventType is the type tokenEventType chose for the request.
	eventType string
	grantType string
	// issuer is the issuer of the tokens the server issues, and of the user
	// actors of its events.
	issuer string
	// replacedClient records the client the provider authenticated when a
	// grant handler replaced the request's client, or is nil.
	replacedClient *server.ReplacedClient
}

// newTokenAudit returns the audit of the token request req, whose
// NewAccessRequest ran with replacedClient on its context. Call it after the
// provider's NewAccessRequest, which parses the form it reads.
func (h *Handler) newTokenAudit(req *http.Request, replacedClient *server.ReplacedClient) tokenAudit {
	if h.auditor == nil {
		return tokenAudit{}
	}
	// The provider reads the grant type from the same form value, split on spaces
	// with each part trimmed and empty parts dropped, so a padded value such
	// as "refresh_token " is served as refresh_token. Parse it the same way,
	// or a padded request would be served without an event. A value naming
	// several grants is refused as unsupported, so it is not audited here.
	grantType := singleGrantType(req.PostForm.Get("grant_type"))
	eventType := tokenEventType(req.PostForm, grantType)
	if eventType == "" {
		return tokenAudit{}
	}
	return tokenAudit{
		auditor:   h.auditor,
		req:       req,
		eventType: eventType,
		grantType: grantType,
		issuer:    h.config.GetAccessTokenIssuer(),

		replacedClient: replacedClient,
	}
}

// clientID returns the id of the client request was made through: the client
// the provider authenticated, which is "" when it authenticated none. A grant
// handler that replaced the request's client with a server-minted one (the
// plain JWT-bearer grant) recorded the authenticated client on replacedClient,
// so the event names that client, never the minted one.
func (t *tokenAudit) clientID(request oauth2.AccessRequester) string {
	if id, replaced := t.replacedClient.AuthenticatedID(); replaced {
		return id
	}
	if request == nil {
		return ""
	}
	if client := request.GetClient(); client != nil {
		return client.GetID()
	}
	return ""
}

// tokenEventType returns the event type of a token request for grantType
// with form, or "" for a request this code does not audit:
//
//   - authorization_code, device_code, client_credentials, and jwt-bearer
//     with any assertion but an ID-JAG, issue tokens: auth_server.token.issue
//   - refresh_token refreshes them: auth_server.token.refresh
//   - an RFC 8693 token exchange for an access token is
//     auth_server.token.exchange
//
// A request the exchange-grant and ID-JAG events own is not audited here
// (#7375, #7187): a jwt-bearer grant the token endpoint routes to the ID-JAG
// handler (server.AssertionType is oauthproto.JWTTypeIDJAG), a token exchange
// asking for an ID-JAG, and a token exchange that issues or redeems an
// exchange grant, which names the refresh-token type as its requested or
// subject token type. Each form value is read as its first value, as the
// handlers that serve these grants read it.
func tokenEventType(form url.Values, grantType string) string {
	switch grantType {
	case oauthproto.GrantTypeAuthorizationCode, oauthproto.GrantTypeDeviceCode,
		oauthproto.GrantTypeClientCredentials:
		return authaudit.EventTypeTokenIssue
	case oauthproto.GrantTypeRefreshToken:
		return authaudit.EventTypeTokenRefresh
	case oauthproto.GrantTypeJWTBearer:
		// The router's own predicate: tokenexchange sends a request to the
		// ID-JAG handler exactly when this holds. Any other assertion, such as
		// another spelling of the ID-JAG type or one signed with an algorithm
		// the parser refuses, reaches the plain JWT-bearer handler, and its
		// refusal is audited here.
		if server.AssertionType(form.Get("assertion")) == oauthproto.JWTTypeIDJAG {
			return ""
		}
		return authaudit.EventTypeTokenIssue
	case oauthproto.GrantTypeTokenExchange:
		if form.Get("requested_token_type") == oauthproto.TokenTypeIDJAG ||
			form.Get("requested_token_type") == oauthproto.TokenTypeRefreshToken ||
			form.Get("subject_token_type") == oauthproto.TokenTypeRefreshToken {
			return ""
		}
		return authaudit.EventTypeTokenExchange
	default:
		return ""
	}
}

// singleGrantType returns the grant type that value names, parsed as the provider
// parses the grant_type form value: split on spaces, each part trimmed, empty
// parts dropped. It returns "" unless exactly one grant type remains, which
// is also what the provider's ExactOne requires before it serves a grant.
func singleGrantType(value string) string {
	var grants []string
	for _, part := range strings.Split(value, " ") {
		if part = strings.TrimSpace(part); part != "" {
			grants = append(grants, part)
		}
	}
	if len(grants) != 1 {
		return ""
	}
	return grants[0]
}

// issued writes the success event for the token request issued, naming the
// access token response carries by its jti. A token exchange's event also
// carries the delegation chain of the issued token's act claim.
func (t *tokenAudit) issued(request oauth2.AccessRequester, response oauth2.AccessResponder) {
	if t.eventType == "" {
		return
	}
	claims := issuedTokenClaims(t.req.Context(), response)
	jti := accessTokenID(t.req.Context(), claims)
	event := authaudit.Event{
		Type:    t.eventType,
		Outcome: coreaudit.OutcomeSuccess,
		Actor:   t.issuedActor(request, claims),
		Target:  coreaudit.Target{Type: authaudit.TargetTypeAccessToken, ID: jti, Extra: t.details(request)},
	}
	if t.eventType == authaudit.EventTypeTokenExchange {
		if act, ok := claims["act"]; ok {
			event.Delegation = coreaudit.ParseDelegationChain(act, coreaudit.DefaultMaxDelegationDepth)
		}
	}
	t.auditor.Record(t.req.Context(), t.req, event)
}

// issuedActor returns the actor of the success event for request, which
// issued a token with claims: the client itself, as a service account, for
// client_credentials; the user the issued token's sub names for jwt-bearer and
// token exchange, whose session the grant's handler built, acting through the
// client the provider authenticated (see clientID); and otherwise the actor
// of actor.
func (t *tokenAudit) issuedActor(request oauth2.AccessRequester, claims jwt.MapClaims) coreaudit.Actor {
	switch t.grantType {
	case oauthproto.GrantTypeJWTBearer, oauthproto.GrantTypeTokenExchange:
		if sub, _ := claims["sub"].(string); sub != "" {
			return authaudit.UserActor(sub, t.issuer, t.clientID(request))
		}
	}
	return t.actor(request)
}

// refused writes a refusal with reason, made before the provider looked up the
// client, so its actor is anonymous and names the client id the request
// claims.
func (t *tokenAudit) refused(reason string) {
	if t.eventType == "" {
		return
	}
	t.writeEvent(coreaudit.OutcomeDenied, t.anonymousActor(nil), reason)
}

// requestError writes the event for the error err that the provider's
// NewAccessRequest returned with request, which may be nil.
// The provider may have loaded the stored session into request before it refused,
// but nothing has verified the user, so the actor is anonymous; it names the
// client the provider authenticated, when it got that far.
func (t *tokenAudit) requestError(request oauth2.AccessRequester, err error) {
	if t.eventType == "" {
		return
	}
	t.writeError(t.anonymousActor(request), err)
}

// accessError writes the event for the error err the server answered the
// access request request with, after NewAccessRequest accepted it. Its actor
// is the user the session names.
func (t *tokenAudit) accessError(request oauth2.AccessRequester, err error) {
	if t.eventType == "" {
		return
	}
	t.writeError(t.actor(request), err)
}

// writeError writes the event for the error response err produced, by
// actor: a refusal for a 4xx and an error for a 5xx, with the OAuth error
// code as the reason. Callers check that the request is audited.
func (t *tokenAudit) writeError(actor coreaudit.Actor, err error) {
	rfcErr := oauth2.ErrorToRFC6749Error(err)
	if isDevicePollAnswer(rfcErr) {
		return
	}
	switch {
	case rfcErr.CodeField >= http.StatusInternalServerError:
		t.writeEvent(coreaudit.OutcomeError, actor, rfcErr.ErrorField)
	case rfcErr.CodeField >= http.StatusBadRequest:
		t.writeEvent(coreaudit.OutcomeDenied, actor, rfcErr.ErrorField)
	}
}

// writeEvent writes a token endpoint event that issued no token: a refusal
// (outcome denied) or an error, by actor, with reason.
func (t *tokenAudit) writeEvent(outcome string, actor coreaudit.Actor, reason string) {
	t.auditor.Record(t.req.Context(), t.req, authaudit.Event{
		Type:    t.eventType,
		Outcome: outcome,
		Actor:   actor,
		Target:  coreaudit.Target{Type: authaudit.TargetTypeTokenEndpoint},
		Reason:  reason,
	})
}

// isDevicePollAnswer reports whether rfcErr is how RFC 8628 section 3.5 tells
// a polling device to keep waiting: authorization_pending or slow_down. These
// answer every poll until the user decides, so they are part of the protocol,
// not refusals, and writing them would spend the anonymous refusal budget on
// healthy devices.
func isDevicePollAnswer(rfcErr *oauth2.RFC6749Error) bool {
	return rfcErr.ErrorField == oauth2.ErrAuthorizationPending.ErrorField ||
		rfcErr.ErrorField == oauth2.ErrSlowDown.ErrorField
}

// actor returns the actor of an event about request, which NewAccessRequest
// accepted: for client_credentials the authenticated client as a service
// account, otherwise the user its session names, issued by this server and
// acting through its client, or, when the session names no user, the
// anonymous actor of anonymousActor.
func (t *tokenAudit) actor(request oauth2.AccessRequester) coreaudit.Actor {
	if t.grantType == oauthproto.GrantTypeClientCredentials {
		if client := request.GetClient(); client != nil && client.GetID() != "" {
			return coreaudit.NewServiceAccountActor(client.GetID())
		}
		return t.anonymousActor(request)
	}
	if sess, ok := request.GetSession().(*session.Session); ok && sess.JWTSession != nil &&
		sess.JWTClaims != nil && sess.JWTClaims.Subject != "" {
		return authaudit.UserActor(sess.JWTClaims.Subject, t.issuer, t.clientID(request))
	}
	return t.anonymousActor(request)
}

// anonymousActor returns an anonymous actor for an event about request. It
// names the client the provider authenticated for request (for a public client,
// only looked up by its id), or, when request is nil or the provider set no client,
// the client id the request claims.
func (t *tokenAudit) anonymousActor(request oauth2.AccessRequester) coreaudit.Actor {
	clientID := func() string {
		if id := t.clientID(request); id != "" {
			return id
		}
		return claimedClientID(t.req)
	}()
	var opts []coreaudit.ActorOption
	if clientID != "" {
		opts = append(opts, coreaudit.WithActorClientID(clientID))
	}
	return coreaudit.NewAnonymousActor(opts...)
}

// details returns the target extra of the issue event for request: the grant
// type, the requested token type of a token exchange, the granted scopes and
// audience, the upstream session id, and the issuer of the verified upstream
// login when the session records one. Each is an identifier, never a token.
func (t *tokenAudit) details(request oauth2.AccessRequester) map[string]string {
	details := map[string]string{tokenAuditKeyGrantType: t.grantType}
	if t.eventType == authaudit.EventTypeTokenExchange {
		if requested := t.req.PostForm.Get("requested_token_type"); requested != "" {
			details[tokenAuditKeyRequestedTokenType] = requested
		}
	}
	if scope := strings.Join(request.GetGrantedScopes(), " "); scope != "" {
		details[tokenAuditKeyScope] = scope
	}
	if aud := strings.Join(request.GetGrantedAudience(), " "); aud != "" {
		details[tokenAuditKeyAudience] = aud
	}
	if sess, ok := request.GetSession().(*session.Session); ok {
		if tsid := sess.GetIDPSessionID(); tsid != "" {
			details[tokenAuditKeySessionID] = tsid
		}
		if sess.VerifiedUpstream.IsComplete() {
			details[tokenAuditKeyUpstreamIssuer] = sess.VerifiedUpstream.Issuer
		}
	}
	return details
}

// claimedClientID returns the client id an unauthenticated token request
// names, in the order the OAuth2 provider reads it when it authenticates the
// client: its client_id form value, or else the user name of its HTTP Basic
// credentials, decoded as RFC 6749 section 2.3.1 encodes it. The provider
// refuses a request whose two ids differ, and the client id inside a client
// assertion is not read. The password is never read. The value is the
// client's claim, not a verified identity.
func claimedClientID(req *http.Request) string {
	if clientID := req.PostForm.Get("client_id"); clientID != "" {
		return clientID
	}
	if user, _, ok := req.BasicAuth(); ok {
		if decoded, err := url.QueryUnescape(user); err == nil {
			return decoded
		}
		return user
	}
	return ""
}

// accessTokenID returns the jti claim of claims, the issued access token's
// claims issuedTokenClaims read. Every access token the server issues is a JWT
// (the provider's JWT strategy), which gives each one a fresh jti while
// signing, so the jti is read from the token rather than stored anywhere.
// When it cannot be read, the event is still written, without a target id.
func accessTokenID(ctx context.Context, claims jwt.MapClaims) string {
	jti, _ := claims["jti"].(string)
	if jti == "" {
		slog.DebugContext(ctx, "issued access token has no jti for its audit event")
	}
	return jti
}

// issuedTokenClaims returns the claims of the access token response carries,
// or nil when they cannot be read. The server just signed the token, so its
// payload is decoded without verifying the signature, with golang-jwt rather
// than the provider's token/jwt or jose packages.
func issuedTokenClaims(ctx context.Context, response oauth2.AccessResponder) jwt.MapClaims {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(response.GetAccessToken(), claims); err != nil {
		slog.DebugContext(ctx, "failed to read the claims of an issued access token for its audit event", "error", err)
		return nil
	}
	return claims
}
