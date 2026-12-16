// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"github.com/ory/fosite"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/authserver/authaudit"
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
)

// tokenAudit writes the audit events of one token request. It audits the
// authorization_code and refresh_token grants only; for any other grant, or
// when the handler has no auditor, every method does nothing.
type tokenAudit struct {
	auditor   authaudit.TokenAuditor
	req       *http.Request
	eventType string
	grantType string
	// issuer is the issuer of the tokens the server issues, and of the user
	// actors of its events.
	issuer string
}

// newTokenAudit returns the audit of the token request req. Call it after
// fosite's NewAccessRequest, which parses the form it reads.
func (h *Handler) newTokenAudit(req *http.Request) tokenAudit {
	if h.auditor == nil {
		return tokenAudit{}
	}
	// fosite reads the grant type from the same form value, split on spaces
	// with each part trimmed and empty parts dropped, so a padded value such
	// as "refresh_token " is served as refresh_token. Parse it the same way,
	// or a padded request would be served without an event. A value naming
	// several grants is refused as unsupported, so it is not audited here.
	grantType := singleGrantType(req.PostForm.Get("grant_type"))
	eventType := func() string {
		switch grantType {
		case oauthproto.GrantTypeAuthorizationCode:
			return authaudit.EventTypeTokenIssue
		case oauthproto.GrantTypeRefreshToken:
			return authaudit.EventTypeTokenRefresh
		default:
			return ""
		}
	}()
	if eventType == "" {
		return tokenAudit{}
	}
	return tokenAudit{
		auditor:   h.auditor,
		req:       req,
		eventType: eventType,
		grantType: grantType,
		issuer:    h.config.GetAccessTokenIssuer(),
	}
}

// singleGrantType returns the grant type that value names, parsed as fosite
// parses the grant_type form value: split on spaces, each part trimmed, empty
// parts dropped. It returns "" unless exactly one grant type remains, which
// is also what fosite's ExactOne requires before it serves a grant.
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
// access token response carries by its jti.
func (t *tokenAudit) issued(request fosite.AccessRequester, response fosite.AccessResponder) {
	if t.eventType == "" {
		return
	}
	t.auditor.TokenIssued(t.req, t.eventType, t.actor(request), accessTokenID(t.req.Context(), response),
		t.details(request))
}

// refused writes a refusal with reason, made before fosite looked up the
// client, so its actor is anonymous and names the client id the request
// claims.
func (t *tokenAudit) refused(reason string) {
	if t.eventType == "" {
		return
	}
	t.auditor.TokenRefused(t.req, t.eventType, t.anonymousActor(nil), reason)
}

// requestError writes the event for the error err that fosite's
// NewAccessRequest returned with request, which is nil on one fosite branch.
// fosite may have loaded the stored session into request before it refused,
// but nothing has verified the user, so the actor is anonymous; it names the
// client fosite authenticated, when it got that far.
func (t *tokenAudit) requestError(request fosite.AccessRequester, err error) {
	if t.eventType == "" {
		return
	}
	t.writeError(t.anonymousActor(request), err)
}

// accessError writes the event for the error err the server answered the
// access request request with, after NewAccessRequest accepted it. Its actor
// is the user the session names.
func (t *tokenAudit) accessError(request fosite.AccessRequester, err error) {
	if t.eventType == "" {
		return
	}
	t.writeError(t.actor(request), err)
}

// writeError writes the event for the error response err produced, by
// actor: a refusal for a 4xx and an error for a 5xx, with the OAuth error
// code as the reason. Callers check that the request is audited.
func (t *tokenAudit) writeError(actor coreaudit.Actor, err error) {
	rfcErr := fosite.ErrorToRFC6749Error(err)
	switch {
	case rfcErr.CodeField >= http.StatusInternalServerError:
		t.auditor.TokenFailed(t.req, t.eventType, actor, rfcErr.ErrorField)
	case rfcErr.CodeField >= http.StatusBadRequest:
		t.auditor.TokenRefused(t.req, t.eventType, actor, rfcErr.ErrorField)
	}
}

// actor returns the actor of an event about request, which NewAccessRequest
// accepted: the user its session names, issued by this server and acting
// through its client, or, when the session names no user, the anonymous
// actor of anonymousActor.
func (t *tokenAudit) actor(request fosite.AccessRequester) coreaudit.Actor {
	if sess, ok := request.GetSession().(*session.Session); ok && sess.JWTSession != nil &&
		sess.JWTClaims != nil && sess.JWTClaims.Subject != "" {
		var opts []coreaudit.ActorOption
		if client := request.GetClient(); client != nil {
			opts = append(opts, coreaudit.WithActorClientID(client.GetID()))
		}
		return coreaudit.NewUserActor(sess.JWTClaims.Subject, t.issuer, opts...)
	}
	return t.anonymousActor(request)
}

// anonymousActor returns an anonymous actor for an event about request. It
// names the client fosite authenticated for request (for a public client,
// only looked up by its id), or, when request is nil or fosite set no client,
// the client id the request claims.
func (t *tokenAudit) anonymousActor(request fosite.AccessRequester) coreaudit.Actor {
	clientID := func() string {
		if request != nil {
			if client := request.GetClient(); client != nil && client.GetID() != "" {
				return client.GetID()
			}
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
// type, the granted scopes and audience, the upstream session id, and the
// issuer of the verified upstream login when the session records one. Each
// is an identifier, never a token.
func (t *tokenAudit) details(request fosite.AccessRequester) map[string]string {
	details := map[string]string{tokenAuditKeyGrantType: t.grantType}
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
// names, in the order fosite authenticates the client. A request with a
// client_assertion_type names its client_id form value only: fosite then
// ignores the Basic header, and the client id in the assertion is not read.
// Otherwise it is the user name of its HTTP Basic credentials, decoded as RFC
// 6749 section 2.3.1 encodes it, or else its client_id form value. The
// password is never read. The value is the client's claim, not a verified
// identity.
func claimedClientID(req *http.Request) string {
	if req.PostForm.Get("client_assertion_type") != "" {
		return req.PostForm.Get("client_id")
	}
	if user, _, ok := req.BasicAuth(); ok {
		if decoded, err := url.QueryUnescape(user); err == nil {
			return decoded
		}
		return user
	}
	return req.PostForm.Get("client_id")
}

// accessTokenID returns the jti claim of the access token response carries.
// Every access token the server issues is a JWT (fosite's JWT strategy), and
// fosite gives each one a fresh jti while signing, so the jti is read from the
// token rather than stored anywhere. The server just signed the token, so its
// payload is decoded without verifying the signature, with golang-jwt rather
// than fosite's token/jwt or go-jose v3. When it cannot be read, the event is
// still written, without a target id.
func accessTokenID(ctx context.Context, response fosite.AccessResponder) string {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(response.GetAccessToken(), claims); err != nil {
		slog.DebugContext(ctx, "failed to read the jti of an issued access token for its audit event", "error", err)
		return ""
	}
	jti, _ := claims["jti"].(string)
	if jti == "" {
		slog.DebugContext(ctx, "issued access token has no jti for its audit event")
	}
	return jti
}
