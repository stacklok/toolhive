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
	corejose "github.com/stacklok/toolhive-core/jose"
	"github.com/stacklok/toolhive/pkg/authserver/authaudit"
	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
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
// handler (server.AssertionType is corejose.JWTTypeIDJAG), and a token
// exchange that names the refresh-token type as its requested or subject token
// type (server.IsRefreshTokenExchange), which issues or redeems an exchange
// grant or mints an ID-JAG from one. Each form value is read as its first
// value, as the handlers that serve these grants read it.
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
		if server.AssertionType(form.Get("assertion")) == corejose.JWTTypeIDJAG {
			return ""
		}
		return authaudit.EventTypeTokenIssue
	case oauthproto.GrantTypeTokenExchange:
		// The router's own predicate: tokenexchange's RefreshTokenHandler,
		// which the exchange-grant events will own, serves a request exactly
		// when this holds. Every other exchange, including one asking for an
		// ID-JAG with an access token as its subject, reaches the RFC 8693
		// handler, and is audited here.
		if server.IsRefreshTokenExchange(form) {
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
// issued a token with claims. For jwt-bearer and token exchange it is the
// subject the issued token's sub names, whose session the grant's handler
// built, acting through the client the provider authenticated (see clientID):
// a service account for a SPIFFE workload exchanging its own token (see
// isSPIFFESelfExchange), and otherwise a user. For any other grant it is the
// actor of actor.
func (t *tokenAudit) issuedActor(request oauth2.AccessRequester, claims jwt.MapClaims) coreaudit.Actor {
	switch t.grantType {
	case oauthproto.GrantTypeJWTBearer, oauthproto.GrantTypeTokenExchange:
		if sub, _ := claims["sub"].(string); sub != "" {
			if t.isSPIFFESelfExchange(request, sub, claims) {
				return serviceAccountActor(sub, t.issuer, t.clientID(request))
			}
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
	t.writeEvent(coreaudit.OutcomeDenied, t.anonymousActor(nil), reason, nil)
}

// requestError writes the event for the error err that the provider's
// NewAccessRequest returned with request, which may be nil. Its actor is the
// caller the server had verified before it refused (see requestErrorActor).
func (t *tokenAudit) requestError(request oauth2.AccessRequester, err error) {
	if t.eventType == "" {
		return
	}
	t.writeError(t.requestErrorActor(request), nil, err)
}

// requestErrorActor returns the actor of an event about request, which the
// provider's NewAccessRequest refused, and which may be nil:
//
//   - for refresh_token, the user the session names: the provider sets the
//     stored session only after the refresh token's signature and its client
//     binding pass, so a refusal after that, such as the upstream refresh
//     guard's, is the user's. Every other grant may load a stored session
//     before it verifies the request (authorization_code loads it before
//     PKCE), so its session is never read here;
//   - when a grant handler replaced the request's client, the client it
//     recorded as authenticated, as a service account, or the anonymous actor
//     when it recorded none;
//   - a SPIFFE client the provider authenticated, as the service account of
//     its workload (see serviceAccountActor);
//   - a confidential client the provider authenticated, as a service account.
//     The provider sets the request's client only when it authenticated one,
//     and a public client proves nothing;
//   - otherwise the anonymous actor of anonymousActor.
//
// An authenticated actor's refusals are bounded per actor by the refusal
// limiter, instead of sharing the anonymous budget.
func (t *tokenAudit) requestErrorActor(request oauth2.AccessRequester) coreaudit.Actor {
	if t.grantType == oauthproto.GrantTypeRefreshToken && request != nil {
		if subject := sessionSubject(request); subject != "" {
			return authaudit.UserActor(subject, t.issuer, t.clientID(request))
		}
	}
	if id, replaced := t.replacedClient.AuthenticatedID(); replaced {
		if id != "" {
			return coreaudit.NewServiceAccountActor(id)
		}
		return t.anonymousActor(request)
	}
	if request != nil {
		if actor, ok := t.authenticatedClientActor(request.GetClient()); ok {
			return actor
		}
	}
	return t.anonymousActor(request)
}

// authenticatedClientActor returns the service account actor of client, which
// the provider authenticated, and true, or false when client is nil, public or
// has no id. A SPIFFE client is its workload's service account (see
// serviceAccountActor); any other client is a service account named by its id.
func (t *tokenAudit) authenticatedClientActor(client oauth2.Client) (coreaudit.Actor, bool) {
	if spiffeClient, ok := client.(*registration.AuthenticatedSPIFFEClient); ok {
		return serviceAccountActor(spiffeClient.SPIFFEID().String(), t.issuer, spiffeClient.GetID()), true
	}
	if client == nil || client.IsPublic() || client.GetID() == "" {
		return coreaudit.Actor{}, false
	}
	return coreaudit.NewServiceAccountActor(client.GetID()), true
}

// accessError writes the event for the error err the server answered the
// access request request with, after NewAccessRequest accepted it. Its actor
// is the subject the session names, and a token exchange's event carries the
// delegation chain the grant handler built for the token it would have
// issued.
func (t *tokenAudit) accessError(request oauth2.AccessRequester, err error) {
	if t.eventType == "" {
		return
	}
	t.writeError(t.actor(request), t.sessionDelegation(request), err)
}

// sessionDelegation returns the delegation chain of the act claim the token
// exchange handler put on request's session, or nil for any other event or a
// session without one.
func (t *tokenAudit) sessionDelegation(request oauth2.AccessRequester) *coreaudit.DelegationChain {
	if t.eventType != authaudit.EventTypeTokenExchange || request == nil {
		return nil
	}
	sess, ok := request.GetSession().(*session.Session)
	if !ok || sess.JWTSession == nil || sess.JWTClaims == nil {
		return nil
	}
	act, ok := sess.JWTClaims.Extra["act"]
	if !ok || act == nil {
		return nil
	}
	return coreaudit.ParseDelegationChain(act, coreaudit.DefaultMaxDelegationDepth)
}

// writeError writes the event for the error response err produced, by
// actor: a refusal for a 4xx and an error for a 5xx, with the OAuth error
// code as the reason. Callers check that the request is audited.
func (t *tokenAudit) writeError(actor coreaudit.Actor, delegation *coreaudit.DelegationChain, err error) {
	rfcErr := oauth2.ErrorToRFC6749Error(err)
	if isDevicePollAnswer(rfcErr) {
		return
	}
	switch {
	case rfcErr.CodeField >= http.StatusInternalServerError:
		t.writeEvent(coreaudit.OutcomeError, actor, rfcErr.ErrorField, delegation)
	case rfcErr.CodeField >= http.StatusBadRequest:
		t.writeEvent(coreaudit.OutcomeDenied, actor, rfcErr.ErrorField, delegation)
	}
}

// writeEvent writes a token endpoint event that issued no token: a refusal
// (outcome denied) or an error, by actor, with reason and the delegation
// chain of the token the request would have issued, if any.
func (t *tokenAudit) writeEvent(
	outcome string, actor coreaudit.Actor, reason string, delegation *coreaudit.DelegationChain,
) {
	t.auditor.Record(t.req.Context(), t.req, authaudit.Event{
		Type:       t.eventType,
		Outcome:    outcome,
		Actor:      actor,
		Target:     coreaudit.Target{Type: authaudit.TargetTypeTokenEndpoint},
		Reason:     reason,
		Delegation: delegation,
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
// accepted. For client_credentials it is the authenticated client as a service
// account: a SPIFFE client as its workload's (see serviceAccountActor). For
// any other grant it is the subject its session names, acting through its
// client: the service account of a SPIFFE self-exchange (see
// isSPIFFESelfExchange), otherwise a user issued by this server. When the
// session names no subject it is the anonymous actor of anonymousActor.
func (t *tokenAudit) actor(request oauth2.AccessRequester) coreaudit.Actor {
	if t.grantType == oauthproto.GrantTypeClientCredentials {
		if spiffeClient, ok := request.GetClient().(*registration.AuthenticatedSPIFFEClient); ok {
			return serviceAccountActor(spiffeClient.SPIFFEID().String(), t.issuer, spiffeClient.GetID())
		}
		if client := request.GetClient(); client != nil && client.GetID() != "" {
			return coreaudit.NewServiceAccountActor(client.GetID())
		}
		return t.anonymousActor(request)
	}
	if subject := sessionSubject(request); subject != "" {
		sess, _ := request.GetSession().(*session.Session)
		if t.isSPIFFESelfExchange(request, subject, sess.JWTClaims.Extra) {
			return serviceAccountActor(subject, t.issuer, t.clientID(request))
		}
		return authaudit.UserActor(subject, t.issuer, t.clientID(request))
	}
	return t.anonymousActor(request)
}

// sessionSubject returns the subject the session of request names, or "".
func sessionSubject(request oauth2.AccessRequester) string {
	sess, ok := request.GetSession().(*session.Session)
	if !ok || sess.JWTSession == nil || sess.JWTClaims == nil {
		return ""
	}
	return sess.JWTClaims.Subject
}

// serviceAccountActor returns the service account actor of the workload id,
// such as a SPIFFE ID, which is the sub of the tokens issuer (this server)
// issues it, acting through clientID when it is not empty. Under a wildcard
// SPIFFE association many workloads share one client id, so naming the
// workload keeps them apart, keeps the refusal limiter's per-actor keys
// apart, and joins the event with the MCP events of its tokens.
func serviceAccountActor(id, issuer, clientID string) coreaudit.Actor {
	var opts []coreaudit.ActorOption
	if issuer != "" {
		opts = append(opts, coreaudit.WithActorIssuer(issuer))
	}
	if clientID != "" {
		opts = append(opts, coreaudit.WithActorClientID(clientID))
	}
	return coreaudit.NewServiceAccountActor(id, opts...)
}

// isSPIFFESelfExchange reports whether request is a token exchange in which an
// authenticated SPIFFE workload exchanged a token of its own: the token's sub
// is the client's SPIFFE ID and its claims (extra) carry the no-upstream-session
// marker, which tokenexchange keeps only on a self-exchange. Plain jwt-bearer
// also sets the marker, so the grant type is checked first.
func (t *tokenAudit) isSPIFFESelfExchange(request oauth2.AccessRequester, sub string, extra map[string]any) bool {
	if t.grantType != oauthproto.GrantTypeTokenExchange || request == nil {
		return false
	}
	spiffeClient, ok := request.GetClient().(*registration.AuthenticatedSPIFFEClient)
	if !ok || sub != spiffeClient.SPIFFEID().String() {
		return false
	}
	noUpstream, _ := extra[claimnames.NoUpstreamSessionKey].(bool)
	return noUpstream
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
