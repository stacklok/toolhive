// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"

	"authelia.com/provider/oauth2"

	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/session"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// logAccessError logs a token-endpoint failure from fosite's access
// request/response flow at a level determined by the error's HTTP status:
// Debug for 4xx (the only class an unauthenticated caller can trigger, so
// logging every one at Error would let a caller flood the log stream) and
// Error for 5xx (a storage outage or server failure, which must not be
// silent at default log level). The exception is the 503 issuer-unavailable
// refusal: an unauthenticated caller can trigger it on every request while an
// issuer is down, so it logs at Debug here, and the validator logs the cause
// once per backoff window at Error. RFC6749Error.Error() returns only the
// error code, so the diagnostic fields are read individually.
func logAccessError(ctx context.Context, msg string, err error) {
	rfcErr := oauth2.ErrorToRFC6749Error(err)
	lvl := slog.LevelDebug
	if rfcErr.CodeField >= http.StatusInternalServerError && !isIssuerUnavailable(rfcErr) {
		lvl = slog.LevelError
	}
	//nolint:gosec // G706: error is request-derived (form parsing, client auth);
	// fields are error code/hint/debug, not raw client input
	slog.Log(ctx, lvl, msg,
		"error", rfcErr.ErrorField,
		"debug", rfcErr.DebugField,
		"status", rfcErr.CodeField,
	)
}

// isIssuerUnavailable reports whether rfcErr is the 503 issuer-unavailable
// refusal the redemption grants return when an issuer's signing keys cannot
// be obtained. No other token-endpoint path returns temporarily_unavailable,
// so matching on the code and status is enough here.
func isIssuerUnavailable(rfcErr *oauth2.RFC6749Error) bool {
	return rfcErr.ErrorField == oauth2.ErrTemporarilyUnavailable.ErrorField &&
		rfcErr.CodeField == http.StatusServiceUnavailable
}

// TokenHandler handles POST /oauth/token requests.
// It processes token requests using fosite's access request/response flow.
func (h *Handler) TokenHandler(w http.ResponseWriter, req *http.Request) {
	ctx := req.Context()

	// Create a placeholder session for the token request.
	// All parameters are empty because Fosite's NewAccessRequest will:
	// 1. Extract the authorization code from the request
	// 2. Retrieve the stored authorize session from storage (created in CallbackHandler)
	// 3. Use the stored session's claims (subject, tsid, client_id) for token generation
	// This session object is only used as a deserialization template.
	sess := session.New("", "", "", session.UserClaims{})

	// Token endpoint only: lets the CIMD decorator use the persisted client
	// row when its fetch limiter refuses.
	ctx = storage.WithPersistedClientFallback(ctx)
	// Lets the audit name the client the provider authenticated when a grant
	// handler replaces the request's client (the plain JWT-bearer grant).
	ctx, replacedClient := server.ContextWithReplacedClient(ctx)

	restoreResource := stashLegacyResourceParam(req)

	// Parse and validate the access request
	accessRequest, err := h.provider.NewAccessRequest(ctx, req, sess)
	restoreResource(accessRequest)
	// Built after NewAccessRequest, which parses the form the audit reads the
	// grant type and the claimed client id from. Every event is written after
	// the response, so auditing cannot change it.
	trail := h.newTokenAudit(req, replacedClient)
	if err != nil {
		err = normalizeMissingCredentialsError(req, err)
		if errors.Is(err, storage.ErrCIMDRateLimited) {
			writeCIMDRateLimitedOAuth(w)
			trail.refused(reasonCIMDRateLimited)
			return
		}
		// RFC6749Error.Error() returns only the error code, so a bare "error"
		// field carries no diagnostic detail; logAccessError reads CodeField,
		// DebugField, and DescriptionField instead. Client errors (4xx, the
		// only class an unauthenticated caller can trigger) stay at Debug so a
		// flood can't drown real errors; a genuine 5xx (storage outage, signing
		// failure) still surfaces at Error.
		logAccessError(ctx, "failed to create access request", err)
		h.provider.WriteAccessError(ctx, w, accessRequest, err)
		trail.requestError(accessRequest, err)
		return
	}

	ownsResource := server.OwnsResourceParameter(accessRequest)
	if ownsResource {
		// DPoP-bound ID-JAGs are unsupported: the server cannot bind a cnf claim
		// yet, and ignoring the proof would issue an unbound token. The handler's
		// own phase-1 refusals come first, in NewAccessRequest.
		if len(req.Header.Values("DPoP")) > 0 {
			slog.Warn("DPoP-bound ID-JAGs are not supported; request refused",
				"client_id", accessRequest.GetClient().GetID(),
			)
			h.provider.WriteAccessError(ctx, w, accessRequest, &oauth2.RFC6749Error{
				ErrorField:       oauth2.ErrInvalidRequest.ErrorField,
				DescriptionField: server.ReasonDPoPNotSupported,
				CodeField:        http.StatusBadRequest,
			})
			return
		}
	} else if err := h.applyResourceAudience(accessRequest); err != nil {
		h.provider.WriteAccessError(ctx, w, accessRequest, err)
		trail.accessError(accessRequest, err)
		return
	}
	h.applySubjectIdentifier(accessRequest)

	// Generate the access response (tokens)
	response, err := h.provider.NewAccessResponse(ctx, accessRequest)
	if err != nil {
		// Same reasoning as the NewAccessRequest failure above: split on
		// status so a 500 from a storage outage or signing-key failure isn't
		// silently swallowed at Debug level.
		logAccessError(ctx, "failed to create access response", err)
		h.provider.WriteAccessError(ctx, w, accessRequest, err)
		trail.accessError(accessRequest, err)
		return
	}

	// Only a server defect can reach this: a handler claimed the request without
	// owning the resource. Its side effects are not undone, but nothing is sent.
	if ownsResource && (response.GetExtra(oauthproto.ParamIssuedTokenType) != oauthproto.TokenTypeIDJAG ||
		len(accessRequest.GetGrantedAudience()) > 0) {
		slog.Error("token response for an ID-JAG request is not a bare ID-JAG; request refused",
			"client_id", accessRequest.GetClient().GetID(),
			"issued_token_type", fmt.Sprint(response.GetExtra(oauthproto.ParamIssuedTokenType)),
			"granted_audience_count", len(accessRequest.GetGrantedAudience()),
		)
		h.provider.WriteAccessError(ctx, w, accessRequest,
			oauth2.ErrServerError.WithHint("The token could not be issued."))
		return
	}

	// Renew the registration TTL for DCR-issued clients (public or confidential) on a
	// successful token exchange/refresh. This is the proven-use signal — unlike the
	// unauthenticated /oauth/authorize client read — so an actively-used client does
	// not expire mid-lifecycle and is not forced to re-register. The first renewal also
	// raises a newly registered client from DefaultUnusedDCRClientTTL to
	// DefaultDCRClientTTL. Best-effort: a renewal failure must not fail the token that
	// was just issued. Storage is a no-op for pre-provisioned/static clients, which
	// carry no DCRIssued marker, and the CIMD decorator skips CIMD rows (each
	// successful fetch already renews them).
	if client := accessRequest.GetClient(); client != nil {
		if err := h.storage.RenewClientTTL(ctx, client); err != nil {
			slog.Warn("failed to renew client registration TTL",
				"client_id", client.GetID(),
				"error", err,
			)
		}
	}

	// Write the token response
	h.provider.WriteAccessResponse(ctx, w, accessRequest, response)
	trail.issued(accessRequest, response)
}

// stashLegacyResourceParam temporarily removes the RFC 8707 resource parameter
// from req.PostForm for authorization_code and refresh_token grants across
// NewAccessRequest so Authelia's handlers restore GrantedAudience into
// RequestedAudience rather than skipping it in favor of GrantedResource.
// The returned function restores the stashed values onto both req.PostForm and
// accessRequest.GetRequestForm() so applyResourceAudience enforces exact
// equality against the authorized audience.
func stashLegacyResourceParam(req *http.Request) func(oauth2.AccessRequester) {
	if err := req.ParseForm(); err != nil {
		return func(oauth2.AccessRequester) {}
	}
	gt := req.PostForm.Get("grant_type")
	if (gt != oauthproto.GrantTypeAuthorizationCode && gt != oauthproto.GrantTypeRefreshToken) ||
		!req.PostForm.Has("resource") {
		return func(oauth2.AccessRequester) {}
	}
	stashed := slices.Clone(req.PostForm["resource"])
	delete(req.PostForm, "resource")
	return func(accessRequest oauth2.AccessRequester) {
		req.PostForm["resource"] = stashed
		if accessRequest != nil && accessRequest.GetRequestForm() != nil {
			accessRequest.GetRequestForm()["resource"] = stashed
		}
	}
}

// normalizeMissingCredentialsError maps a provider-emitted 401 invalid_client
// to 400 invalid_client when the token request presented no client credentials
// at all (no Authorization header and no non-empty client_id, client_secret,
// client_assertion, or client_assertion_type form field). Per RFC 6749 §5.2
// and RFC 9110 §15.5.2, a 401 response requires an applicable WWW-Authenticate
// challenge, whereas 400 invalid_client is the standard status when HTTP
// authentication was not attempted. Requests that attempted HTTP Basic auth
// keep 401 with the provider's Basic challenge, requests presenting form
// secrets or client assertions keep their provider status, and handler-authored
// refusals with custom descriptions (such as ID-JAG's
// client_authentication_required) are left untouched. The error is copied
// before the status is changed, so the provider's value is never mutated.
func normalizeMissingCredentialsError(req *http.Request, err error) error {
	rfcErr, ok := oauth2.AsRFC6749Error(err)
	if !ok ||
		rfcErr.ErrorField != oauth2.ErrInvalidClient.ErrorField ||
		rfcErr.CodeField != http.StatusUnauthorized ||
		rfcErr.DescriptionField != oauth2.ErrInvalidClient.DescriptionField {
		return err
	}
	if hasTokenRequestClientCredentials(req) {
		return err
	}
	normalized := *rfcErr
	normalized.CodeField = http.StatusBadRequest
	return &normalized
}

// hasTokenRequestClientCredentials reports whether req carried an Authorization
// header or any non-empty client authentication form parameter.
func hasTokenRequestClientCredentials(req *http.Request) bool {
	if req == nil || len(req.Header.Values("Authorization")) > 0 {
		return true
	}
	for _, field := range []string{"client_id", "client_secret", "client_assertion", "client_assertion_type"} {
		if slices.ContainsFunc(req.PostForm[field], func(v string) bool { return v != "" }) {
			return true
		}
	}
	return false
}

// applySubjectIdentifier removes stale sub_id and upstream subject claims from
// every grant, then adds both claims only when the current runtime policy
// permits the final login-token audience.
func (h *Handler) applySubjectIdentifier(request oauth2.AccessRequester) {
	stored := request.GetSession()
	if stored == nil {
		return
	}
	// Clone is the copy-before-mutate step: the stored session must not be modified in place.
	cloned := stored.Clone()
	sess, ok := cloned.(*session.Session)
	if !ok {
		return
	}
	request.SetSession(cloned)
	sess.ClearSubjectIdentifier()

	loginGrant := request.GetGrantTypes().HasOneOf(
		oauthproto.GrantTypeAuthorizationCode, oauthproto.GrantTypeRefreshToken, oauthproto.GrantTypeDeviceCode)
	if !loginGrant || !sess.VerifiedUpstream.IsComplete() {
		return
	}

	// On authorization_code redemption fosite copies the authorized granted audience
	// only inside NewAccessResponse, after this runs, and applyResourceAudience only
	// validates a matching resource without granting it, so the granted audience is
	// usually still empty here. writeAuthorizationResponse sets requested and granted
	// audience to the same pending.Resource, so the requested audience is equivalent.
	// Only authorization_code may fall back: for device_code the requested audience is
	// the caller's unvalidated audience form field, and refresh copies it forward from
	// the original request. Those grants already carry their granted audience here.
	audiences := request.GetGrantedAudience()
	if len(audiences) == 0 && request.GetGrantTypes().ExactOne(oauthproto.GrantTypeAuthorizationCode) {
		audiences = request.GetRequestedAudience()
	}
	if len(audiences) == 0 {
		return
	}
	for _, audience := range audiences {
		if !subjectIdentifierAudienceEnabled(h.config.SubjectIdentifierAudiences, audience) {
			return
		}
	}
	sess.SetSubjectIdentifier(sess.VerifiedUpstream)
}

func subjectIdentifierAudienceEnabled(configured []string, audience string) bool {
	return audience != "" && slices.Contains(configured, audience)
}

// applyResourceAudience applies the RFC 8707 resource parameter to the access
// request's granted audience. It returns the error to answer the request with
// when the resource parameter is refused.
func (h *Handler) applyResourceAudience(accessRequest oauth2.AccessRequester) error {
	// RFC 8707: Handle resource parameter for audience claim.
	// The resource parameter allows clients to specify which protected resource (MCP server)
	// the token is intended for. This value becomes the "aud" claim in the JWT.
	//
	// Note: RFC 8707 allows multiple resource parameters, but we explicitly reject them
	// for security reasons (simpler audience model, clearer token scope).
	resources := accessRequest.GetRequestForm()["resource"]
	if requested := accessRequest.GetRequestedAudience(); len(requested) > 0 &&
		(accessRequest.GetGrantTypes().ExactOne("authorization_code") || accessRequest.GetGrantTypes().ExactOne("refresh_token")) {
		// Fosite restores the authorized audience on code redemption and refresh;
		// other grants (notably token exchange) may request audiences independently.
		if len(requested) != 1 || len(resources) > 1 || (len(resources) == 1 && resources[0] != requested[0]) {
			return server.ErrInvalidTarget.WithHint("Resource differs from authorized audience")
		}
	} else if len(resources) > 1 {
		slog.Debug("multiple resource parameters not supported", //nolint:gosec // G706: count is an integer
			"count", len(resources),
		)
		return server.ErrInvalidTarget.WithHint("Multiple resource parameters are not supported")
	} else if len(resources) == 1 && resources[0] != "" {
		resource := resources[0]
		// Validate URI format per RFC 8707
		if err := server.ValidateAudienceURI(resource); err != nil {
			slog.Debug("invalid resource URI format", //nolint:gosec // G706: resource URI from token request
				"resource", resource,
				"error", err,
			)
			return err
		}

		// Validate against allowed audiences list
		if err := server.ValidateAudienceAllowed(resource, h.config.AllowedAudiences); err != nil {
			slog.Debug("resource not in allowed audiences", //nolint:gosec // G706: resource URI from token request
				"resource", resource,
				"error", err,
			)
			return err
		}

		slog.Debug("granting audience from resource parameter", //nolint:gosec // G706: resource URI from token request
			"resource", resource,
		)
		accessRequest.GrantAudience(resource)
	} else if accessRequest.GetGrantTypes().ExactOne("authorization_code") && len(h.config.AllowedAudiences) == 1 {
		// No resource parameter provided (or provided as empty) during an authorization_code
		// exchange; default to the sole allowed audience. The len == 1 guard makes the
		// intended audience unambiguous and the index access safe. We restrict this defaulting
		// to authorization_code grants: for refresh_token grants, fosite already carries the
		// originally-granted audience forward through the session, so re-granting here would
		// conflict with fosite's audience matching strategy.
		slog.Debug("no resource parameter, defaulting to sole allowed audience",
			"audience", h.config.AllowedAudiences[0],
		)
		accessRequest.GrantAudience(h.config.AllowedAudiences[0])
	}
	return nil
}
