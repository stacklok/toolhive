// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"authelia.com/provider/oauth2"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/authserver/authaudit"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// Target types of the handlers' audit events, besides the token endpoint's.
const (
	// targetTypeUser is the ToolHive user a login created. Its id is the
	// user id.
	targetTypeUser = "user"
	// targetTypeUpstreamLogin is one upstream login leg. It has no id; its
	// extra names the upstream and the leg kind.
	targetTypeUpstreamLogin = "upstream_login"
	// targetTypeAuthorizeRequest is the authorization request an
	// authorization code was issued for. Its id is the OAuth2 provider's
	// request id, which the grant keeps for the tokens issued from the code.
	targetTypeAuthorizeRequest = "authorize_request"
	// targetTypeAuthorizationEndpoint is an /oauth/authorize request the
	// server refused before it stored anything.
	targetTypeAuthorizationEndpoint = "authorization_endpoint"
	// targetTypeDeviceRequest is a pending device authorization request. Its
	// id is deviceRequestID of the device code, never the code itself.
	targetTypeDeviceRequest = "device_request"
	// targetTypePendingAuthorization is an authorization /oauth/authorize or
	// the connect entry point started. Its id is the authorization's session
	// id, which every later leg keeps and the issued tokens carry as their
	// tsid claim; it is never a storage key of the pending authorization.
	targetTypePendingAuthorization = "pending_authorization"
	// targetTypeClient is an OAuth client /oauth/register registered. Its id
	// is the issued client_id; a refused registration has none.
	targetTypeClient = "client"
)

// Keys of the target extra of the handlers' audit events. They hold
// identifiers and public client metadata only.
const (
	auditKeyLeg = "leg"
	// auditKeyResource is the resource an authorization is bound to.
	auditKeyResource = "resource"
	// auditKeyConnect is "true" on an authorization the connect entry point
	// started, and "false" otherwise.
	auditKeyConnect = "connect"
	// auditKeyConnectProvider names the upstream a connect start connects.
	auditKeyConnectProvider = "connect_provider"
	// auditKeyRememberConsent is "true" when an approved consent is
	// remembered for later requests.
	auditKeyRememberConsent = "remember_consent"
	// auditKeyConsent says how /oauth/authorize settled consent for an
	// authorization it started: consentPrompt (it showed the consent page),
	// consentExempt (the client is exempt from consent) or consentRemembered
	// (a remembered approval covers the request). A connect start has none.
	auditKeyConsent = "consent"
	// auditKeyClientName, auditKeyGrantTypes and
	// auditKeyTokenEndpointAuthMethod are RFC 7591 metadata of a registered
	// client.
	auditKeyClientName              = "client_name"
	auditKeyGrantTypes              = "grant_types"
	auditKeyTokenEndpointAuthMethod = "token_endpoint_auth_method"
)

// Leg kinds of an upstream login: the first leg of a chain signs the user in,
// and every later leg connects a further upstream for the signed-in user.
const (
	legSignIn  = "sign_in"
	legConnect = "connect"
)

// Reasons of the handlers' refusals and failures. The token endpoint and
// /oauth/authorize use the OAuth error code instead.
const (
	reasonUpstreamError   = "upstream_error"
	reasonStateMismatch   = "state_mismatch"
	reasonExchangeFailed  = "exchange_failed"
	reasonInvalidUserCode = "invalid_user_code"
	// reasonAccessDenied is the reason of a device request the user declined,
	// or of a consent the browser declined: the OAuth error code the client
	// then receives.
	reasonAccessDenied = "access_denied"
	// Reasons of a sign-in whose upstream login succeeded but whose ToolHive
	// user could not be resolved: the user storage refuses to provision the
	// identity, the upstream may not create users, or the identity's link was
	// made under a different issuer or subject claim (all refusals), or the
	// resolution failed (an error).
	reasonUserNotProvisioned        = "user_not_provisioned"
	reasonUpstreamCannotCreateUsers = "upstream_cannot_create_users"
	reasonIdentityBindingMismatch   = "identity_binding_mismatch"
	reasonUserResolutionFailed      = "user_resolution_failed"
	// reasonRateLimited is the reason of a request an endpoint's own rate
	// limiter refused.
	reasonRateLimited = "rate_limited"
	// reasonRegistrationCapReached is the reason of a registration refused
	// because the server holds as many registered clients as it allows.
	reasonRegistrationCapReached = "registration_cap_reached"
	// reasonServerError is the reason of an open-endpoint request the server
	// failed to serve after it passed validation.
	reasonServerError = "server_error"
	// reasonInvalidRequest is the reason of a consent form that is malformed
	// or names an authorization that is unknown, expired, already decided or
	// at another stage.
	reasonInvalidRequest = "invalid_request"
	// reasonInvalidOrigin is the reason of a consent form posted from an
	// origin other than this server's (a cross-site request).
	reasonInvalidOrigin = "invalid_origin"
	// reasonInvalidClient is the reason of a consent form whose
	// authorization's client can no longer be resolved.
	reasonInvalidClient = "invalid_client"
)

// record writes event for req through the handler's auditor, if it has one.
func (h *Handler) record(req *http.Request, event authaudit.Event) {
	if h.auditor == nil {
		return
	}
	h.auditor.Record(req.Context(), req, event)
}

// userActor returns the actor of an event about the ToolHive user userID,
// issued by this server, acting through clientID when it is not empty.
func (h *Handler) userActor(userID, clientID string) coreaudit.Actor {
	return authaudit.UserActor(userID, h.config.GetAccessTokenIssuer(), clientID)
}

// claimedClientActor returns the anonymous actor of a refusal made before the
// caller was known, naming clientID, the client the request claims or the
// pending authorization names, when it is not empty.
func claimedClientActor(clientID string) coreaudit.Actor {
	var opts []coreaudit.ActorOption
	if clientID != "" {
		opts = append(opts, coreaudit.WithActorClientID(clientID))
	}
	return coreaudit.NewAnonymousActor(opts...)
}

// recordOpenEndpoint writes event, an action of an endpoint that is
// unauthenticated by design, through the handler's auditor, if it has one,
// marked as such (authaudit.Event.OpenEndpoint). The auditor writes the mark
// only on an anonymous success, the event it lets the anonymous actor record.
func (h *Handler) recordOpenEndpoint(req *http.Request, event authaudit.Event) {
	event.OpenEndpoint = true
	h.record(req, event)
}

// refusalOutcome returns the outcome of an open-endpoint request answered
// with status: error for a 5xx, and denied, a refusal, otherwise.
func refusalOutcome(status int) string {
	if status >= http.StatusInternalServerError {
		return coreaudit.OutcomeError
	}
	return coreaudit.OutcomeDenied
}

// auditClientRegistered writes the event for the client clientID that
// /oauth/register registered with the effective metadata validated and
// authMethod. Nothing authenticated the caller, so the actor is anonymous. The
// target records public client metadata only, never the issued client secret,
// and the client name with the control and format runes the consent page
// strips removed.
func (h *Handler) auditClientRegistered(
	req *http.Request, clientID string, validated *oauthproto.DynamicClientRegistrationRequest, authMethod string,
) {
	extra := map[string]string{auditKeyTokenEndpointAuthMethod: authMethod}
	// The name is free text from an unauthenticated caller: strip control and
	// format runes (bidi overrides, zero-width characters) and trim it, as the
	// consent page does. It is not cut to the page's width: the event builder
	// caps its length and records the cut, with the full value's digest, in
	// metadata.extra.truncated. A name with nothing left is left out.
	if name := strings.TrimSpace(stripControlAndFormatRunes(validated.ClientName)); name != "" {
		extra[auditKeyClientName] = name
	}
	if grantTypes := strings.Join(validated.GrantTypes, " "); grantTypes != "" {
		extra[auditKeyGrantTypes] = grantTypes
	}
	h.recordOpenEndpoint(req, authaudit.Event{
		Type:    authaudit.EventTypeClientRegister,
		Outcome: coreaudit.OutcomeSuccess,
		Actor:   coreaudit.NewAnonymousActor(),
		Target:  coreaudit.Target{Type: targetTypeClient, ID: clientID, Extra: extra},
	})
}

// auditRegistrationRefused writes the event for a registration /oauth/register
// answered with outcome and reason instead of registering a client.
func (h *Handler) auditRegistrationRefused(req *http.Request, outcome, reason string) {
	h.recordOpenEndpoint(req, authaudit.Event{
		Type:    authaudit.EventTypeClientRegister,
		Outcome: outcome,
		Actor:   coreaudit.NewAnonymousActor(),
		Target:  coreaudit.Target{Type: targetTypeClient},
		Reason:  reason,
	})
}

// The values of auditKeyConsent.
const (
	consentPrompt     = "prompt"
	consentExempt     = "exempt"
	consentRemembered = "remembered"
)

// auditAuthorizationStarted writes the success event for the authorization
// pending that /oauth/authorize or the connect entry point started: it showed
// the consent page or redirected the browser upstream. Nothing has verified
// the user yet, so the actor is anonymous, naming the authorization's client.
// For /oauth/authorize the target says how consent was settled (see
// auditKeyConsent), so a login with no consent decision is explained.
func (h *Handler) auditAuthorizationStarted(req *http.Request, pending *storage.PendingAuthorization) {
	target := pendingAuthorizationTarget(pending)
	if disposition := consentDisposition(pending); disposition != "" {
		target.Extra[auditKeyConsent] = disposition
	}
	h.recordOpenEndpoint(req, authaudit.Event{
		Type:    authaudit.EventTypeAuthorizationRequest,
		Outcome: coreaudit.OutcomeSuccess,
		Actor:   claimedClientActor(pending.ClientID),
		Target:  target,
	})
}

// consentDisposition returns how /oauth/authorize settled consent for
// pending, which it just started: consentRemembered when a remembered approval
// approved it (it records the approval's session digest), consentExempt when it
// was approved without one, and consentPrompt while it awaits the consent page.
// A connect start has no consent step, so it returns "".
func consentDisposition(pending *storage.PendingAuthorization) string {
	switch {
	case pending.Connect != nil:
		return ""
	case pending.ConsentStage != storage.ConsentStageApproved:
		return consentPrompt
	case pending.ConsentSessionDigest != "":
		return consentRemembered
	default:
		return consentExempt
	}
}

// auditConnectRefused writes the event for a connect start of provider that
// the connect entry point answered with outcome and reason instead of
// redirecting the browser: rate_limited for its limiter's 429, and
// server_error for a failure to store the authorization or build the
// upstream URL. Nothing was stored, so the target names no authorization.
func (h *Handler) auditConnectRefused(req *http.Request, provider, outcome, reason string) {
	h.recordOpenEndpoint(req, authaudit.Event{
		Type:    authaudit.EventTypeAuthorizationRequest,
		Outcome: outcome,
		Actor:   coreaudit.NewAnonymousActor(),
		Target: coreaudit.Target{Type: targetTypePendingAuthorization, Extra: map[string]string{
			auditKeyConnect:         "true",
			auditKeyConnectProvider: provider,
		}},
		Reason: reason,
	})
}

// auditConsentDecision writes the event for the browser's decision on the
// consent page of pending: outcome success when approved is true, and a
// refusal with reason access_denied otherwise. The actor is anonymous, naming
// the authorization's client, since the user signs in only after consent.
func (h *Handler) auditConsentDecision(req *http.Request, pending *storage.PendingAuthorization, approved bool) {
	event := authaudit.Event{
		Type:    authaudit.EventTypeConsentDecide,
		Outcome: coreaudit.OutcomeSuccess,
		Actor:   claimedClientActor(pending.ClientID),
		Target:  pendingAuthorizationTarget(pending),
	}
	if !approved {
		event.Outcome, event.Reason = coreaudit.OutcomeDenied, reasonAccessDenied
	}
	h.recordOpenEndpoint(req, event)
}

// auditConsentRefused writes the event for a consent form /oauth/consent
// refused before the browser's decision was taken, with reason: a refusal, or
// an error for reasonServerError. clientID is the client of the authorization
// the form names, when the server loaded it. The target names no
// authorization: the form may come from a browser that did not start it, and
// a refused form decides nothing about it.
func (h *Handler) auditConsentRefused(req *http.Request, clientID, reason string) {
	outcome := coreaudit.OutcomeDenied
	if reason == reasonServerError {
		outcome = coreaudit.OutcomeError
	}
	h.recordOpenEndpoint(req, authaudit.Event{
		Type:    authaudit.EventTypeConsentDecide,
		Outcome: outcome,
		Actor:   claimedClientActor(clientID),
		Target:  coreaudit.Target{Type: targetTypePendingAuthorization},
		Reason:  reason,
	})
}

// pendingAuthorizationTarget returns the target that names pending by its
// session id, with its requested scopes, resource and upstream, and whether
// the connect entry point started it.
func pendingAuthorizationTarget(pending *storage.PendingAuthorization) coreaudit.Target {
	extra := map[string]string{auditKeyConnect: strconv.FormatBool(pending.Connect != nil)}
	if scope := strings.Join(pending.Scopes, " "); scope != "" {
		extra[tokenAuditKeyScope] = scope
	}
	if pending.Resource != "" {
		extra[auditKeyResource] = pending.Resource
	}
	if pending.UpstreamProviderName != "" {
		extra[authaudit.KeyUpstreamProvider] = pending.UpstreamProviderName
	}
	if pending.Connect != nil && pending.Connect.Provider != "" {
		extra[auditKeyConnectProvider] = pending.Connect.Provider
	}
	if pending.RememberConsent {
		extra[auditKeyRememberConsent] = "true"
	}
	return coreaudit.Target{Type: targetTypePendingAuthorization, ID: pending.SessionID, Extra: extra}
}

// deviceClientActor returns the actor of a device authorization request by
// client, which the request authenticated: for a SPIFFE client, the service
// account of its workload (see serviceAccountActor); the client's service
// account for any other confidential client; and for a public client, whose
// authentication proves nothing, the anonymous actor naming its client id.
func (h *Handler) deviceClientActor(client oauth2.Client) coreaudit.Actor {
	if spiffeClient, ok := client.(*registration.AuthenticatedSPIFFEClient); ok {
		return serviceAccountActor(spiffeClient.SPIFFEID().String(), h.config.GetAccessTokenIssuer(), spiffeClient.GetID())
	}
	if client.IsPublic() {
		return claimedClientActor(client.GetID())
	}
	return coreaudit.NewServiceAccountActor(client.GetID())
}

// auditDeviceAuthorization writes the event of a device authorization
// request by actor with outcome and reason. deviceCode is the code of the
// device request it stored, or empty when it stored none; the target names
// the request by deviceRequestID of the code, never the code, and records
// the granted scopes. The user code is never recorded.
func (h *Handler) auditDeviceAuthorization(
	req *http.Request, actor coreaudit.Actor, outcome, reason, deviceCode string, scopes []string,
) {
	target := coreaudit.Target{Type: targetTypeDeviceRequest}
	if deviceCode != "" {
		target.ID = deviceRequestID(deviceCode)
	}
	if scope := strings.Join(scopes, " "); scope != "" {
		target.Extra = map[string]string{tokenAuditKeyScope: scope}
	}
	h.recordOpenEndpoint(req, authaudit.Event{
		Type:    authaudit.EventTypeDeviceAuthorizationRequest,
		Outcome: outcome,
		Actor:   actor,
		Target:  target,
		Reason:  reason,
	})
}

// auditUserCreate writes the event for the user userID a login through
// provider created, acting through clientID.
func (h *Handler) auditUserCreate(req *http.Request, userID, clientID, provider string) {
	h.record(req, authaudit.Event{
		Type:    authaudit.EventTypeUserCreate,
		Outcome: coreaudit.OutcomeSuccess,
		Actor:   h.userActor(userID, clientID),
		Target: coreaudit.Target{
			Type:  targetTypeUser,
			ID:    userID,
			Extra: map[string]string{authaudit.KeyUpstreamProvider: provider},
		},
	})
}

// auditUpstreamLogin writes the success event of a login leg of kind leg at
// provider, for the user userID acting through clientID.
func (h *Handler) auditUpstreamLogin(req *http.Request, userID, clientID, provider, leg string) {
	h.record(req, authaudit.Event{
		Type:    authaudit.EventTypeUpstreamLoginComplete,
		Outcome: coreaudit.OutcomeSuccess,
		Actor:   h.userActor(userID, clientID),
		Target:  upstreamLoginTarget(provider, leg),
	})
}

// auditLoginRefusal writes the refusal of a login leg at provider whose user
// is not known, with reason, by the anonymous actor naming clientID. Either
// is empty when the callback could not be tied to a pending login, or that
// login names no client. The target has no leg kind: nothing tells which leg
// failed.
func (h *Handler) auditLoginRefusal(req *http.Request, clientID, provider, reason string) {
	h.auditAnonymousLoginFailure(req, clientID, provider, coreaudit.OutcomeDenied, reason)
}

// auditAnonymousLoginFailure writes the event of a login leg at provider whose
// user is not known, with outcome (denied for a refusal, error when the server
// failed) and reason, by the anonymous actor naming clientID. See
// auditLoginRefusal.
func (h *Handler) auditAnonymousLoginFailure(req *http.Request, clientID, provider, outcome, reason string) {
	h.record(req, authaudit.Event{
		Type:    authaudit.EventTypeUpstreamLoginComplete,
		Outcome: outcome,
		Actor:   claimedClientActor(clientID),
		Target:  upstreamLoginTarget(provider, ""),
		Reason:  reason,
	})
}

// auditUserResolveFailure writes the event of a sign-in at provider, through
// clientID, whose upstream login succeeded but whose ToolHive user could not
// be resolved with err: a refusal when the resolver deliberately refused the
// identity, and an error otherwise. No user is known, so the actor is
// anonymous.
func (h *Handler) auditUserResolveFailure(req *http.Request, clientID, provider string, err error) {
	outcome, reason := func() (string, string) {
		switch {
		case errors.Is(err, storage.ErrUserNotProvisioned):
			return coreaudit.OutcomeDenied, reasonUserNotProvisioned
		case errors.Is(err, ErrUpstreamCannotCreateUsers):
			return coreaudit.OutcomeDenied, reasonUpstreamCannotCreateUsers
		case errors.Is(err, ErrIdentityBindingMismatch):
			return coreaudit.OutcomeDenied, reasonIdentityBindingMismatch
		default:
			return coreaudit.OutcomeError, reasonUserResolutionFailed
		}
	}()
	h.auditAnonymousLoginFailure(req, clientID, provider, outcome, reason)
}

// auditLaterLegFailure writes outcome failure, with reason, for a login leg at
// provider that the user userID, acting through clientID, started. A user is
// known only on a later leg of a chain, which carries the user the first leg
// resolved, so the leg kind is always connect.
func (h *Handler) auditLaterLegFailure(req *http.Request, userID, clientID, provider, reason string) {
	h.record(req, authaudit.Event{
		Type:    authaudit.EventTypeUpstreamLoginComplete,
		Outcome: coreaudit.OutcomeFailure,
		Actor:   h.userActor(userID, clientID),
		Target:  upstreamLoginTarget(provider, legConnect),
		Reason:  reason,
	})
}

// upstreamLoginTarget returns the target of a login leg of kind leg at
// provider, leaving out either when it is empty.
func upstreamLoginTarget(provider, leg string) coreaudit.Target {
	extra := map[string]string{}
	if provider != "" {
		extra[authaudit.KeyUpstreamProvider] = provider
	}
	if leg != "" {
		extra[auditKeyLeg] = leg
	}
	return coreaudit.Target{Type: targetTypeUpstreamLogin, Extra: extra}
}

// auditPendingLoginFailure writes the failure event of the login leg pending
// records: auditLaterLegFailure when pending carries the user an earlier leg
// resolved, otherwise auditLoginRefusal.
func (h *Handler) auditPendingLoginFailure(req *http.Request, pending *storage.PendingAuthorization, reason string) {
	if pending.ResolvedUserID != "" {
		h.auditLaterLegFailure(req, pending.ResolvedUserID, pending.ClientID, pending.UpstreamProviderName, reason)
		return
	}
	h.auditLoginRefusal(req, pending.ClientID, pending.UpstreamProviderName, reason)
}

// auditAuthCodeIssue writes the event for the authorization code the server
// issued for request to the user userID. It records the request's id, granted
// scopes and audience, never the code.
func (h *Handler) auditAuthCodeIssue(req *http.Request, request oauth2.AuthorizeRequester, userID string) {
	if h.auditor == nil {
		return
	}
	extra := map[string]string{}
	if scope := strings.Join(request.GetGrantedScopes(), " "); scope != "" {
		extra[tokenAuditKeyScope] = scope
	}
	if aud := strings.Join(request.GetGrantedAudience(), " "); aud != "" {
		extra[tokenAuditKeyAudience] = aud
	}
	clientID := ""
	if client := request.GetClient(); client != nil {
		clientID = client.GetID()
	}
	h.record(req, authaudit.Event{
		Type:    authaudit.EventTypeAuthCodeIssue,
		Outcome: coreaudit.OutcomeSuccess,
		Actor:   h.userActor(userID, clientID),
		Target:  coreaudit.Target{Type: targetTypeAuthorizeRequest, ID: request.GetID(), Extra: extra},
	})
}

// auditAuthorizeRefusal writes the event for the error err /oauth/authorize
// answered req with, before it stored anything: a refusal for a 4xx with the
// OAuth error code as the reason, or cimd_rate_limited when the CIMD fetch
// limiter refused the client lookup, a refusal with rate_limited when the
// authorize limiter refused the request (a 503 on the wire), and an error for
// any other 5xx. Nothing has
// verified the user, so the actor is anonymous and names the client id the
// request claims.
func (h *Handler) auditAuthorizeRefusal(req *http.Request, err error) {
	if h.auditor == nil {
		return
	}
	outcome, reason := func() (string, string) {
		if errors.Is(err, storage.ErrCIMDRateLimited) {
			return coreaudit.OutcomeDenied, reasonCIMDRateLimited
		}
		// The limiter's answer is a 503 temporarily_unavailable on the wire,
		// but the server is healthy and refused the caller, as every other
		// open endpoint's limiter does.
		if errors.Is(err, errAuthorizeRateLimited) {
			return coreaudit.OutcomeDenied, reasonRateLimited
		}
		rfcErr := oauth2.ErrorToRFC6749Error(err)
		if rfcErr.CodeField >= http.StatusInternalServerError {
			return coreaudit.OutcomeError, rfcErr.ErrorField
		}
		return coreaudit.OutcomeDenied, rfcErr.ErrorField
	}()
	h.record(req, authaudit.Event{
		Type:    authaudit.EventTypeAuthorizationRequest,
		Outcome: outcome,
		Actor:   claimedClientActor(req.Form.Get("client_id")),
		Target:  coreaudit.Target{Type: targetTypeAuthorizationEndpoint},
		Reason:  reason,
	})
}

// auditDeviceApproval writes the event for the signed-in user's decision on
// the pending device request confirmation records: outcome success when
// approved is true, and a refusal with reason access_denied otherwise. The
// actor is confirmation's resolved user, acting through the client its
// upstream tokens name. The target names the request by deviceRequestID of
// its device code, never the code.
func (h *Handler) auditDeviceApproval(
	req *http.Request, confirmation *storage.PendingDeviceConfirmation, approved bool,
) {
	clientID := ""
	if confirmation.UpstreamTokens != nil {
		clientID = confirmation.UpstreamTokens.ClientID
	}
	event := authaudit.Event{
		Type:    authaudit.EventTypeDeviceAuthorizationApprove,
		Outcome: coreaudit.OutcomeSuccess,
		Actor:   h.userActor(confirmation.ResolvedUserID, clientID),
		Target:  coreaudit.Target{Type: targetTypeDeviceRequest, ID: deviceRequestID(confirmation.DeviceCode)},
	}
	if !approved {
		event.Outcome, event.Reason = coreaudit.OutcomeDenied, reasonAccessDenied
	}
	h.record(req, event)
}

// auditDeviceDeniedOnUpstreamError writes the refusal of the device request
// deviceCode names, which the server denied because the upstream login
// started for it failed. No user signed in, so the actor is anonymous and
// names clientID, the device request's client, when it is not empty. The
// target names the request by deviceRequestID, never the code.
func (h *Handler) auditDeviceDeniedOnUpstreamError(req *http.Request, deviceCode, clientID string) {
	h.record(req, authaudit.Event{
		Type:    authaudit.EventTypeDeviceAuthorizationApprove,
		Outcome: coreaudit.OutcomeDenied,
		Actor:   claimedClientActor(clientID),
		Target:  coreaudit.Target{Type: targetTypeDeviceRequest, ID: deviceRequestID(deviceCode)},
		Reason:  reasonUpstreamError,
	})
}

// auditInvalidUserCode writes the refusal of a submitted user code that
// matches no pending device request. Nothing identifies the caller, and the
// submitted code is never recorded.
func (h *Handler) auditInvalidUserCode(req *http.Request) {
	h.record(req, authaudit.Event{
		Type:    authaudit.EventTypeDeviceAuthorizationApprove,
		Outcome: coreaudit.OutcomeDenied,
		Actor:   coreaudit.NewAnonymousActor(),
		Target:  coreaudit.Target{Type: targetTypeDeviceRequest},
		Reason:  reasonInvalidUserCode,
	})
}

// deviceRequestID returns the id an audit event names a device request by:
// the hex SHA-256 digest of its device code, cut to 128 bits. The device code
// is a high-entropy secret, so the digest identifies the request without
// disclosing the code, and the same request always gets the same id.
func deviceRequestID(deviceCode string) string {
	sum := sha256.Sum256([]byte(deviceCode))
	return hex.EncodeToString(sum[:16])
}
