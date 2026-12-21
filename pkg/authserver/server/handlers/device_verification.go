// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	serveridentity "github.com/stacklok/toolhive/pkg/authserver/identity"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
)

// normalizeUserCode uppercases and strips whitespace/dashes from a
// user-submitted code, then re-inserts the canonical "XXXX-XXXX" grouping
// (see userCodeGroupLength, device_authorization.go) when the result is the
// expected length. A malformed submission is returned as-is and simply fails
// the LoadDeviceRequestByUserCode lookup, surfacing as "invalid or expired".
func normalizeUserCode(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' {
			return -1
		}
		return r
	}, s)
	if len(s) == userCodeGroupLength*2 {
		return s[:userCodeGroupLength] + "-" + s[userCodeGroupLength:]
	}
	return s
}

// DeviceVerificationHandler handles GET /oauth/device requests: it renders
// the form the human uses to enter/confirm a device flow user_code, issuing
// the anti-forgery token the POST requires (see browser_binding.go). See
// DeviceVerificationSubmitHandler for what happens next.
func (h *Handler) DeviceVerificationHandler(w http.ResponseWriter, req *http.Request) {
	userCode := normalizeUserCode(req.URL.Query().Get("user_code"))
	h.renderVerifyForm(w, req, http.StatusOK, userCode, "")
}

// DeviceVerificationSubmitHandler handles POST /oauth/device: it validates
// the submitted user_code against a pending DeviceRequest and, on success,
// redirects to the first configured upstream IDP to authenticate the human --
// mirroring AuthorizeHandler's redirect-to-upstream step (authorize.go), but
// without any of the OAuth-client-specific machinery (no fosite
// AuthorizeRequester, no client redirect_uri): the device flow's
// verification page has no client_id/redirect_uri of its own.
func (h *Handler) DeviceVerificationSubmitHandler(w http.ResponseWriter, req *http.Request) {
	ctx := req.Context()

	req.Body = http.MaxBytesReader(w, req.Body, MaxDCRBodySize)
	if err := req.ParseForm(); err != nil {
		h.renderVerifyForm(w, req, http.StatusBadRequest, "", "Could not read the submitted form.")
		return
	}

	userCode := normalizeUserCode(req.PostForm.Get("user_code"))

	// A submission must come from a form this server rendered to this browser:
	// otherwise a cross-site page could submit an attacker's user_code from the
	// victim's browser and have that browser bound to the attacker's login.
	if err := h.verifyDeviceFormToken(req); err != nil {
		slog.Warn("device verification: rejected form submission", "reason", err.Error())
		h.renderVerifyForm(w, req, http.StatusBadRequest, userCode,
			"This form has expired. Please enter the code again.")
		return
	}

	if userCode == "" {
		h.renderVerifyForm(w, req, http.StatusBadRequest, "", "Please enter the code shown on your device.")
		return
	}

	device, err := h.deviceStorage.LoadDeviceRequestByUserCode(ctx, userCode)
	if err != nil && !isNotFoundOrExpired(err) {
		slog.Error("device verification: failed to look up user_code", "error", err)
		renderError(w, http.StatusInternalServerError, "Something went wrong. Please try again.")
		return
	}
	if err != nil || device.Status != storage.DeviceRequestStatusPending {
		slog.Debug("device verification: invalid or expired user_code", "error", err)
		h.renderVerifyForm(w, req, http.StatusBadRequest, userCode,
			"That code is invalid or has expired. Please check your device and try again.")
		h.auditInvalidUserCode(req)
		return
	}

	if h.rejectUnresolvableDeviceClient(ctx, w, device.ClientID) {
		return
	}

	// Device flow has no client_id/redirect_uri of its own to route on (see
	// this function's doc comment), so it cannot pick the upstream
	// appropriate for device.ClientID the way AuthorizeHandler's per-client
	// IDP routing does. Rather than silently defaulting to h.upstreams[0] --
	// which would authenticate against whichever upstream happens to be
	// configured first in a multi-upstream deployment, exactly the kind of
	// IDP mix-up these servers otherwise defend against -- require exactly
	// one configured upstream so that limitation is a loud startup-time-visible
	// error, not a silent routing decision made per request.
	if len(h.upstreams) != 1 {
		slog.Error("device verification: device flow requires exactly one configured upstream",
			"upstream_count", len(h.upstreams))
		renderError(w, http.StatusInternalServerError, "This server is not configured for device-flow sign-in.")
		return
	}

	// Spend a token only now, when every check has passed and a pending
	// login is about to be stored, so rejected submissions do not drain the
	// per-process bucket.
	if h.deviceLoginLimiter != nil && !h.deviceLoginLimiter.Allow() {
		w.Header().Set("Retry-After", "1")
		renderError(w, http.StatusTooManyRequests, "Too many sign-in attempts right now. Please wait a moment and try again.")
		return
	}

	secrets := newUpstreamAuthSecrets()
	binding := newBrowserBinding()
	pending := &storage.PendingDeviceLogin{
		DeviceCode:           device.DeviceCode,
		UserCode:             device.UserCode,
		UpstreamPKCEVerifier: secrets.PKCEVerifier,
		UpstreamNonce:        secrets.Nonce,
		BrowserBindingHash:   binding.hash,
		UpstreamProviderName: h.upstreams[0].Name,
		CreatedAt:            time.Now(),
	}
	if err := h.storage.StorePendingDeviceLogin(ctx, secrets.State, pending); err != nil {
		slog.Error("device verification: failed to store pending login", "error", err)
		renderError(w, http.StatusInternalServerError, "Something went wrong. Please try again.")
		return
	}

	var authOpts []upstream.AuthorizationOption
	if secrets.Nonce != "" {
		authOpts = append(authOpts, upstream.WithAdditionalParams(map[string]string{"nonce": secrets.Nonce}))
	}
	upstreamURL, err := h.upstreams[0].Provider.AuthorizationURL(secrets.State, secrets.PKCEChallenge, authOpts...)
	if err != nil {
		slog.Error("device verification: failed to build upstream authorization URL", "error", err)
		_ = h.storage.DeletePendingDeviceLogin(ctx, secrets.State)
		renderError(w, http.StatusInternalServerError, "Something went wrong. Please try again.")
		return
	}

	// Bind the login to this browser exactly as AuthorizeHandler does: only the
	// browser that submitted the user_code may complete the upstream callback,
	// so a user_code holder cannot hand the upstream URL to someone else and
	// have that person's identity land on the device. See browser_binding.go.
	h.setBrowserBindingCookie(w, secrets.State, binding.value)
	http.Redirect(w, req, upstreamURL, http.StatusFound)
}

// tryCompleteDeviceLogin attempts to treat internalState as a device-flow
// login rather than an OAuth-client authorization: it is CallbackHandler's
// fallback when internalState does not match a PendingAuthorization, kept as
// a separate function so CallbackHandler's own branching stays simple. See
// completeDeviceLogin's doc comment for why /oauth/callback is shared between
// the two flows.
//
// Returns deviceLoginNotFound (no response written) when internalState
// genuinely does not match a pending device login either, so the caller
// falls through to its own not-found handling. Returns deviceLoginStorageError
// (response already written) when the lookup failed for a reason other than
// not-found/expired -- a real backend error must not be silently
// reinterpreted as "not a device login" and reported to the client as an
// ordinary 400. Returns deviceLoginRejected (response already written) when
// req does not carry the browser-binding cookie the verification page set
// for internalState; the login is consumed so the state cannot be retried.
// It also returns deviceLoginRejected, without consuming the login, when req
// is not a response from the login's upstream (see
// callbackFromPendingUpstream). The device flow runs only with exactly one
// upstream, where that check is skipped; it stays in place in case that ever
// changes.
func (h *Handler) tryCompleteDeviceLogin(
	ctx context.Context, w http.ResponseWriter, req *http.Request, internalState, code string,
) deviceLoginOutcome {
	devicePending, err := h.storage.LoadPendingDeviceLogin(ctx, internalState)
	if err != nil {
		if isNotFoundOrExpired(err) {
			return deviceLoginNotFound
		}
		slog.Error("failed to load pending device login", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return deviceLoginStorageError
	}
	if !h.callbackFromPendingUpstream(w, req, devicePending.UpstreamProviderName, "device") {
		return deviceLoginRejected
	}
	if delErr := h.storage.DeletePendingDeviceLogin(ctx, internalState); delErr != nil {
		slog.Warn("failed to delete pending device login", "error", delErr)
	}
	if bindErr := h.verifyBrowserBinding(req, internalState, devicePending.BrowserBindingHash); bindErr != nil {
		writeUnboundCallbackRejection(w, bindErr, "flow", "device", "upstream_provider", devicePending.UpstreamProviderName)
		h.auditLoginRefusal(req, h.deviceClientID(ctx, devicePending.UserCode),
			devicePending.UpstreamProviderName, reasonStateMismatch)
		return deviceLoginRejected
	}
	h.completeDeviceLogin(ctx, w, req, devicePending, code)
	return deviceLoginCompleted
}

// tryDenyDeviceLoginOnUpstreamError handles an upstream IDP error (the
// "error" query parameter on /oauth/callback, e.g. the human clicked "Deny"
// at the upstream login screen, or the IDP itself failed) for a device-flow
// login: handleUpstreamError's fallback when internalState does not match a
// PendingAuthorization either. Without this, an upstream error for a
// device-flow login left the DeviceRequest Pending forever (until the
// device_code itself expired) instead of surfacing the denial immediately,
// since nothing else ever calls MarkDeviceRequestDenied for this path.
//
// Returns false (no response written) when internalState does not match a
// pending device login either, so the caller falls through to its own
// generic error page. A browser that does not present the login's binding
// cookie gets a 400 and the login is consumed, but the DeviceRequest is left
// pending: that browser did not start the login and may not decide it. A
// response that is not from the login's upstream gets a 400 and leaves both
// in place (see callbackFromPendingUpstream).
func (h *Handler) tryDenyDeviceLoginOnUpstreamError(
	ctx context.Context, w http.ResponseWriter, req *http.Request, internalState string,
) bool {
	devicePending, err := h.storage.LoadPendingDeviceLogin(ctx, internalState)
	if err != nil {
		return false
	}
	if !h.callbackFromPendingUpstream(w, req, devicePending.UpstreamProviderName, "device") {
		return true
	}
	if delErr := h.storage.DeletePendingDeviceLogin(ctx, internalState); delErr != nil {
		slog.Warn("failed to delete pending device login", "error", delErr)
	}
	clientID := h.deviceClientID(ctx, devicePending.UserCode)
	if bindErr := h.verifyBrowserBinding(req, internalState, devicePending.BrowserBindingHash); bindErr != nil {
		writeUnboundCallbackRejection(w, bindErr, "flow", "device", "upstream_provider", devicePending.UpstreamProviderName)
		h.auditLoginRefusal(req, clientID, devicePending.UpstreamProviderName, reasonStateMismatch)
		return true
	}
	h.auditLoginRefusal(req, clientID, devicePending.UpstreamProviderName, reasonUpstreamError)
	if err := h.deviceStorage.MarkDeviceRequestDenied(ctx, devicePending.DeviceCode); err != nil {
		slog.Warn("device verification: failed to mark device request denied after upstream error", "error", err)
	} else {
		h.auditDeviceDeniedOnUpstreamError(req, devicePending.DeviceCode, clientID)
	}
	renderDenied(w, "Sign-in failed",
		"The identity provider reported an error, so this device's request was denied. You may close this window.")
	return true
}

// completeDeviceLogin finishes a device-flow verification-page login once
// the upstream IDP has redirected back to /oauth/callback (CallbackHandler
// dispatches here after determining internalState matches a
// PendingDeviceLogin rather than a PendingAuthorization -- see that
// function's doc comment for why both flows share one callback endpoint).
// It resolves the canonical identity (mirroring CallbackHandler's first-leg
// resolution) and stores it server-side behind a fresh opaque token, then
// renders the Approve/Deny confirmation page. See PendingDeviceConfirmation's
// doc comment for why the resolved identity is never sent to the browser as
// editable form data.
func (h *Handler) completeDeviceLogin(
	ctx context.Context, w http.ResponseWriter, req *http.Request, pending *storage.PendingDeviceLogin, code string,
) {
	upstreamProvider, ok := h.upstreamByName(pending.UpstreamProviderName)
	if !ok {
		slog.Error("device verification: upstream provider not found", "provider", pending.UpstreamProviderName)
		renderError(w, http.StatusInternalServerError, "Something went wrong. Please try again.")
		return
	}

	// Time has passed during login: re-check the device request is still
	// pending/unexpired, and its client still resolves, before spending the
	// upstream code.
	device, err := h.deviceStorage.LoadDeviceRequestByUserCode(ctx, pending.UserCode)
	if err != nil && !isNotFoundOrExpired(err) {
		slog.Error("device verification: failed to re-check device request", "error", err)
		renderError(w, http.StatusInternalServerError, "Something went wrong. Please try again.")
		return
	}
	if err != nil || device.Status != storage.DeviceRequestStatusPending {
		slog.Debug("device verification: device request no longer pending", "error", err)
		renderError(w, http.StatusBadRequest,
			"This device request is no longer valid. Please try again from your device.")
		return
	}

	if h.rejectUnresolvableDeviceClient(ctx, w, device.ClientID) {
		return
	}

	result, err := upstreamProvider.ExchangeCodeForIdentity(ctx, code, pending.UpstreamPKCEVerifier, pending.UpstreamNonce)
	if err != nil {
		slog.Error("device verification: failed to exchange code or resolve identity", "error", err)
		renderError(w, http.StatusInternalServerError, "Sign-in failed. Please try again.")
		h.auditAnonymousLoginFailure(req, device.ClientID, pending.UpstreamProviderName,
			coreaudit.OutcomeError, reasonExchangeFailed)
		return
	}

	userID, userName, userEmail := result.Subject, result.Name, result.Email
	if !result.Synthetic {
		user, created, resolveErr := h.userResolver.resolveOrCreateUser(ctx, pending.UpstreamProviderName, result.Subject)
		if resolveErr != nil {
			status, msg := deviceResolveFailure(resolveErr, pending.UpstreamProviderName)
			renderError(w, status, msg)
			h.auditUserResolveFailure(req, device.ClientID, pending.UpstreamProviderName, resolveErr)
			return
		}
		userID = user.ID
		if created {
			h.auditUserCreate(req, user.ID, device.ClientID, pending.UpstreamProviderName)
		}
		h.userResolver.UpdateLastAuthenticated(ctx, pending.UpstreamProviderName, result.Subject)
	}
	h.auditUpstreamLogin(req, userID, device.ClientID, pending.UpstreamProviderName, legSignIn)

	token := rand.Text()
	verified := h.recordedUpstreamIdentity(result)
	confirmation := &storage.PendingDeviceConfirmation{
		DeviceCode:        device.DeviceCode,
		UserCode:          device.UserCode,
		ResolvedUserID:    userID,
		ResolvedUserName:  userName,
		ResolvedUserEmail: userEmail,
		VerifiedUpstream:  verified,
		// UserID/SessionExpiresAt are left zero here and filled in by
		// DeviceVerificationConfirmHandler once a session id exists -- see
		// PendingDeviceConfirmation.UpstreamTokens's doc comment.
		UpstreamTokens: &storage.UpstreamTokens{
			ProviderID:      pending.UpstreamProviderName,
			AccessToken:     result.Tokens.AccessToken,
			RefreshToken:    result.Tokens.RefreshToken,
			IDToken:         result.Tokens.IDToken,
			ExpiresAt:       result.Tokens.ExpiresAt,
			UpstreamSubject: result.Subject,
			ClientID:        device.ClientID,
		},
		Synthetic: result.Synthetic,
		CreatedAt: time.Now(),
	}
	if err := h.storage.StorePendingDeviceConfirmation(ctx, token, confirmation); err != nil {
		slog.Error("device verification: failed to store pending confirmation", "error", err)
		renderError(w, http.StatusInternalServerError, "Something went wrong. Please try again.")
		return
	}

	renderConfirm(w, confirmPageData{
		Name:         userName,
		Email:        userEmail,
		ClientID:     device.ClientID,
		Scopes:       device.Scopes,
		ConfirmToken: token,
	})
}

// DeviceVerificationConfirmHandler handles POST /oauth/device/confirm: the
// human's explicit Approve/Deny decision from the confirmation page rendered
// by DeviceVerificationCallbackHandler. It resolves confirm_token back to the
// server-side PendingDeviceConfirmation (single-use) and calls
// storage.MarkDeviceRequestAuthorized or MarkDeviceRequestDenied accordingly
// -- the same calls the device-flow integration test drives directly against
// storage to simulate this page.
func (h *Handler) DeviceVerificationConfirmHandler(w http.ResponseWriter, req *http.Request) {
	ctx := req.Context()

	req.Body = http.MaxBytesReader(w, req.Body, MaxDCRBodySize)
	if err := req.ParseForm(); err != nil {
		renderError(w, http.StatusBadRequest, "Could not read the submitted form.")
		return
	}

	token := req.PostForm.Get("confirm_token")
	action := req.PostForm.Get("action")
	if token == "" || (action != "approve" && action != "deny") {
		renderError(w, http.StatusBadRequest, "Invalid confirmation request.")
		return
	}

	confirmation, err := h.storage.LoadPendingDeviceConfirmation(ctx, token)
	if err != nil {
		slog.Warn("device verification: pending confirmation not found", "error", err)
		renderError(w, http.StatusBadRequest, "This confirmation request was not found or has expired.")
		return
	}
	// Delete immediately (single-use): a confirm_token authorizes exactly one decision.
	if err := h.storage.DeletePendingDeviceConfirmation(ctx, token); err != nil {
		slog.Warn("device verification: failed to delete pending confirmation", "error", err)
	}

	if action == "deny" {
		if err := h.deviceStorage.MarkDeviceRequestDenied(ctx, confirmation.DeviceCode); err != nil {
			slog.Warn("device verification: failed to mark device request denied", "error", err)
			renderError(w, http.StatusBadRequest,
				"This device request is no longer valid. Please try again from your device.")
			return
		}
		renderDenied(w, "Access denied", "You have denied this device's request. You may close this window.")
		h.auditDeviceApproval(req, confirmation, false)
		return
	}

	// The confirmation page does not carry the client, but the upstream tokens
	// captured at login do. A record without them is corrupt, not a removed client.
	if confirmation.UpstreamTokens == nil {
		slog.Error("device verification: pending confirmation has no upstream tokens")
		renderError(w, http.StatusInternalServerError, "Something went wrong. Please try again.")
		return
	}
	if h.rejectUnresolvableDeviceClient(ctx, w, confirmation.UpstreamTokens.ClientID) {
		return
	}

	sessionID := rand.Text()
	if err := h.persistDeviceSessionTokens(ctx, confirmation, sessionID); err != nil {
		logStoreFailure("device verification: failed to store upstream tokens", err)
		renderError(w, http.StatusInternalServerError, "Something went wrong. Please try again.")
		return
	}
	if err := h.deviceStorage.MarkDeviceRequestAuthorized(
		ctx, confirmation.DeviceCode,
		storage.DeviceAuthorization{
			UserID:           confirmation.ResolvedUserID,
			UserName:         confirmation.ResolvedUserName,
			UserEmail:        confirmation.ResolvedUserEmail,
			SessionID:        sessionID,
			VerifiedUpstream: confirmation.VerifiedUpstream,
		},
	); err != nil {
		slog.Error("device verification: failed to mark device request authorized", "error", err)
		renderError(w, http.StatusBadRequest,
			"This device request is no longer valid. Please try again from your device.")
		return
	}

	renderResult(w, "Device authorized", "You may now close this window and return to your device.")
	h.auditDeviceApproval(req, confirmation, true)
}

// persistDeviceSessionTokens stores the upstream tokens captured at login
// time (completeDeviceLogin) under the device grant's final session id.
// Device-flow sessions have no session id until this point -- unlike the
// OAuth-client authorization_code flow, where CallbackHandler stores tokens
// under a session id minted up front -- so completeDeviceLogin could only
// stash the tokens in the PendingDeviceConfirmation for this handler to
// persist once sessionID exists. Mirrors CallbackHandler's
// UserID/SessionExpiresAt population and refresh-token carry-forward.
func (h *Handler) persistDeviceSessionTokens(
	ctx context.Context, confirmation *storage.PendingDeviceConfirmation, sessionID string,
) error {
	if confirmation.UpstreamTokens == nil {
		return errors.New("pending device confirmation has no upstream tokens")
	}
	// Storage that keys rows by user reads the canonical user from the
	// context, as the browser callback does; no bearer exists yet, so only the
	// storage key is set, not a ToolHive identity.
	ctx = serveridentity.WithCanonicalUser(ctx, confirmation.ResolvedUserID)
	storageTokens := *confirmation.UpstreamTokens
	storageTokens.UserID = confirmation.ResolvedUserID
	storageTokens.SessionExpiresAt = time.Now().Add(h.config.RefreshTokenLifespan)

	return h.storeWithCarryForward(
		ctx, sessionID, &storageTokens, confirmation.ResolvedUserID, storageTokens.UpstreamSubject,
		storageTokens.ProviderID, confirmation.Synthetic, nil,
	)
}

// rejectUnresolvableDeviceClient looks up the device request's client in the
// admitted store and, when it no longer resolves, writes the error page and
// returns true: a client removed from configuration must not get an upstream
// login, a stored identity or an authorized device request. A lookup failure
// other than not-found is a 500. Like the callback, it uses callbackClient so a
// live CIMD client behind the fetch limiter still resolves.
func (h *Handler) rejectUnresolvableDeviceClient(ctx context.Context, w http.ResponseWriter, clientID string) bool {
	_, err := h.callbackClient(ctx, clientID)
	switch {
	case err == nil:
		return false
	case isUnresolvedClient(err):
		slog.Debug("device verification: client did not resolve", "client_id", clientID, "error", err)
		renderError(w, http.StatusBadRequest,
			"This device request is no longer valid. Please try again from your device.")
	default:
		slog.Error("device verification: failed to resolve client", "client_id", clientID, "error", err)
		renderError(w, http.StatusInternalServerError, "Something went wrong. Please try again.")
	}
	return true
}

// deviceResolveFailure logs a failed user resolution on the device flow and maps
// it to the status and message of the error page. A refused later upstream or a
// binding mismatch is a deliberate denial, not a server fault.
func deviceResolveFailure(err error, providerID string) (status int, msg string) {
	switch {
	case errors.Is(err, ErrUpstreamCannotCreateUsers):
		slog.Warn("device verification: refused user creation through a later upstream", "error", err)
	case errors.Is(err, ErrIdentityBindingMismatch):
		slog.Warn("device verification: refused sign-in: identity link was created under a different issuer "+
			"or subject claim", "provider_id", providerID)
	default:
		slog.Error("device verification: failed to resolve user", "error", err)
	}
	switch {
	case errors.Is(err, storage.ErrUserNotProvisioned):
		return http.StatusForbidden, "Your account is not provisioned to use this application."
	case errors.Is(err, ErrUpstreamCannotCreateUsers):
		return http.StatusForbidden, "This sign-in provider cannot create accounts for this application."
	case errors.Is(err, ErrIdentityBindingMismatch):
		return http.StatusForbidden, "Your account's identity link was created under a different issuer or subject claim."
	}
	return http.StatusInternalServerError, "Something went wrong. Please try again."
}

// deviceClientID returns the client of the device request userCode names, for
// an audit event about a device login whose pending record does not carry it,
// or "" when the request cannot be loaded.
func (h *Handler) deviceClientID(ctx context.Context, userCode string) string {
	device, err := h.deviceStorage.LoadDeviceRequestByUserCode(ctx, userCode)
	if err != nil {
		slog.Debug("device verification: device request not loaded for audit", "error", err)
		return ""
	}
	return device.ClientID
}
