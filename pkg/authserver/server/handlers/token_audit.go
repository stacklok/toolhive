// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/google/uuid"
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
	// tokenID is the jti stampTokenID set on the access token.
	tokenID string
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

// stampTokenID sets a fresh UUID as the jti of the access token request will
// issue, so the issue event can name the token. fosite would otherwise
// generate the jti while signing and keep it nowhere. The handler calls
// clearStoredTokenID before this; see its doc comment for why a stored jti
// must be cleared. The session is cloned before it is changed, so a session
// fosite loaded from storage is not modified in place.
func (t *tokenAudit) stampTokenID(request fosite.AccessRequester) {
	if t.eventType == "" || request.GetSession() == nil {
		return
	}
	cloned := request.GetSession().Clone()
	sess, ok := cloned.(*session.Session)
	if !ok || sess.JWTSession == nil || sess.JWTClaims == nil {
		return
	}
	request.SetSession(cloned)
	t.tokenID = uuid.NewString()
	sess.JWTClaims.JTI = t.tokenID
}

// issued writes the success event for the token request issued.
func (t *tokenAudit) issued(request fosite.AccessRequester) {
	if t.eventType == "" {
		return
	}
	t.auditor.TokenIssued(t.req, t.eventType, t.actor(request), t.tokenID, t.details(request))
}

// refused writes a refusal with reason. request is the access request the
// refusal came after, or nil when the server had not tied the request to a
// session, in which case the actor is anonymous.
func (t *tokenAudit) refused(request fosite.AccessRequester, reason string) {
	if t.eventType == "" {
		return
	}
	t.auditor.TokenRefused(t.req, t.eventType, t.actor(request), reason)
}

// accessError writes the event for the error response err produced: a
// refusal for a 4xx and an error for a 5xx, with the OAuth error code as the
// reason. request is as for refused.
func (t *tokenAudit) accessError(request fosite.AccessRequester, err error) {
	if t.eventType == "" {
		return
	}
	rfcErr := fosite.ErrorToRFC6749Error(err)
	switch {
	case rfcErr.CodeField >= http.StatusInternalServerError:
		t.auditor.TokenFailed(t.req, t.eventType, t.actor(request), rfcErr.ErrorField)
	case rfcErr.CodeField >= http.StatusBadRequest:
		t.refused(request, rfcErr.ErrorField)
	}
}

// actor returns the actor of an event about request: the user its session
// names, issued by this server and acting through its client, or, when
// request is nil or names no user, an anonymous actor carrying the client id
// the request claims.
func (t *tokenAudit) actor(request fosite.AccessRequester) coreaudit.Actor {
	if request != nil {
		if sess, ok := request.GetSession().(*session.Session); ok && sess.JWTSession != nil &&
			sess.JWTClaims != nil && sess.JWTClaims.Subject != "" {
			var opts []coreaudit.ActorOption
			if client := request.GetClient(); client != nil {
				opts = append(opts, coreaudit.WithActorClientID(client.GetID()))
			}
			return coreaudit.NewUserActor(sess.JWTClaims.Subject, t.issuer, opts...)
		}
	}
	var opts []coreaudit.ActorOption
	if clientID := claimedClientID(t.req); clientID != "" {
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
// names, in the order fosite authenticates the client: the user name of its
// HTTP Basic credentials, decoded as RFC 6749 section 2.3.1 encodes it, or
// else its client_id form value. The password is never read. The value is the
// client's claim, not a verified identity.
func claimedClientID(req *http.Request) string {
	if user, _, ok := req.BasicAuth(); ok {
		if decoded, err := url.QueryUnescape(user); err == nil {
			return decoded
		}
		return user
	}
	return req.PostForm.Get("client_id")
}
