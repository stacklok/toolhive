// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"time"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	serveridentity "github.com/stacklok/toolhive/pkg/authserver/identity"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
)

// ConnectPath is the path of the connect entry point.
const ConnectPath = "/oauth/connect"

const (
	connectedTitle      = "Connected"
	connectedMessage    = "Connected. Return to your application and try again."
	notConnectedTitle   = "Not connected"
	notConnectedMessage = "Not connected. Return to your application and try again."
)

// ConnectHandler handles GET /oauth/connect?provider=<name>. It starts an
// authorization that connects the named upstream provider for whoever signs in
// at the identity provider (the first upstream). The link is the same for every
// user. Only the provider parameter is read, and there is no redirect parameter.
// It answers 404 unless WithConnectEntryPoint is set and user-keyed upstream
// storage is on.
func (h *Handler) ConnectHandler(w http.ResponseWriter, req *http.Request) {
	if !h.connectEntryPoint || !h.userKeyedUpstreamStorage {
		http.NotFound(w, req)
		return
	}

	name := req.URL.Query().Get("provider")
	if !h.Connectable(name) {
		slog.Debug("connect: provider is not connectable")
		h.endConnect(w, req, false)
		return
	}
	// Spend a token only when the request stores a pending authorization, as
	// /oauth/authorize does, from this route's own limiter.
	if h.connectLimiter != nil && !h.connectLimiter.Allow() {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "Too many requests, retry later.", http.StatusTooManyRequests)
		h.auditConnectRefused(req, name, coreaudit.OutcomeDenied, reasonRateLimited)
		return
	}

	identity := h.upstreams[0]
	// The SessionID is only there because storage rejects an empty one; the
	// user-keyed wrapper ignores it. It still names this connect start on its
	// audit event, though no token ever carries it.
	pending := &storage.PendingAuthorization{
		UpstreamProviderName: identity.Name,
		SessionID:            rand.Text(),
		Connect:              &storage.ConnectTarget{Provider: name},
		CreatedAt:            time.Now(),
	}
	leg, _, err := h.startUpstreamLeg(req.Context(), identity.Provider, pending)
	if err != nil {
		// startUpstreamLeg has already logged the cause.
		h.endConnectFailure(w, req)
		h.auditConnectRefused(req, name, coreaudit.OutcomeError, reasonServerError)
		return
	}
	setConnectHeaders(w)
	h.setBrowserBindingCookie(w, leg.state, leg.bindingValue)
	http.Redirect(w, req, leg.redirectURL, http.StatusSeeOther)
	h.auditAuthorizationStarted(req, pending)
}

// connectCallback handles /oauth/callback for a connect record the caller has
// already consumed. It never reaches client-facing code: every ending is
// endConnect, or endConnectFailure for a failure on the server's side. Its own
// log lines carry a fixed reason, and upstream error detail, tokens and user
// IDs stay at DEBUG. An upstream error callback is still logged at WARN by the
// shared upstream-error handler, as for any flow.
func (h *Handler) connectCallback(
	ctx context.Context, w http.ResponseWriter, req *http.Request, pending *storage.PendingAuthorization, code string,
) {
	fail := func(reason string, attrs ...any) {
		// The reason is fixed; an upstream error, when passed, stays at DEBUG.
		args := append([]any{"reason", reason}, attrs...)
		slog.Debug("connect: callback ended not connected", args...)
		h.endConnect(w, req, false)
	}
	upstreamProvider, ok := h.upstreamByName(pending.UpstreamProviderName)
	if !ok {
		fail("provider_unavailable")
		return
	}
	if pending.SingleLeg {
		h.connectProviderLeg(ctx, w, req, pending, code, upstreamProvider, fail)
		return
	}
	if pending.UpstreamProviderName != h.upstreams[0].Name {
		fail("not_identity_provider")
		return
	}

	// The record may outlive a restart or a config change, so check it against
	// the current config.
	if !h.Connectable(pending.Connect.Provider) {
		fail("provider_unavailable")
		return
	}
	target, _ := h.upstreamByName(pending.Connect.Provider)

	result, err := upstreamProvider.ExchangeCodeForIdentity(ctx, code, pending.UpstreamPKCEVerifier, pending.UpstreamNonce)
	if err != nil {
		slog.Warn("connect: upstream code exchange failed", "upstream_provider", pending.UpstreamProviderName)
		h.auditPendingLoginFailure(req, pending, reasonExchangeFailed)
		fail("exchange_failed", "error", err)
		return
	}
	if result.Synthetic {
		fail("synthetic_subject")
		return
	}
	user, err := h.userResolver.LookupUser(ctx, pending.UpstreamProviderName, result.Subject)
	if err != nil {
		if errors.Is(err, ErrNoLinkedUser) {
			fail("no_linked_user")
		} else {
			slog.Error("connect: failed to look up linked user", "error", err)
			h.endConnectFailure(w, req)
		}
		return
	}
	h.userResolver.UpdateLastAuthenticated(ctx, pending.UpstreamProviderName, result.Subject)
	h.auditUpstreamLogin(req, user.ID, "", pending.UpstreamProviderName, legSignIn)

	next := &storage.PendingAuthorization{
		UpstreamProviderName: pending.Connect.Provider,
		SessionID:            pending.SessionID,
		SingleLeg:            true,
		ResolvedUserID:       user.ID,
		Connect:              &storage.ConnectTarget{Provider: pending.Connect.Provider},
		CreatedAt:            pending.CreatedAt,
	}
	leg, _, err := h.startUpstreamLeg(ctx, target, next)
	if err != nil {
		// startUpstreamLeg has already logged the cause.
		h.endConnectFailure(w, req)
		return
	}
	setConnectHeaders(w)
	h.setBrowserBindingCookie(w, leg.state, leg.bindingValue)
	http.Redirect(w, req, leg.redirectURL, http.StatusSeeOther)
}

// connectProviderLeg finishes the provider leg of a connect: it checks the
// record names a connectable provider, exchanges the code and stores the tokens.
func (h *Handler) connectProviderLeg(
	ctx context.Context, w http.ResponseWriter, req *http.Request, pending *storage.PendingAuthorization,
	code string, upstreamProvider upstream.OAuth2Provider, fail func(reason string, attrs ...any),
) {
	if !h.Connectable(pending.UpstreamProviderName) {
		fail("provider_unavailable")
		return
	}
	result, err := upstreamProvider.ExchangeCodeForIdentity(
		ctx, code, pending.UpstreamPKCEVerifier, pending.UpstreamNonce)
	if err != nil {
		slog.Warn("connect: upstream code exchange failed", "upstream_provider", pending.UpstreamProviderName)
		h.auditPendingLoginFailure(req, pending, reasonExchangeFailed)
		fail("exchange_failed", "error", err)
		return
	}
	if !result.Synthetic {
		h.userResolver.UpdateLastAuthenticated(ctx, pending.UpstreamProviderName, result.Subject)
	}
	carried, storeErr := h.storeConnectTokens(ctx, pending, result)
	if storeErr != nil {
		logStoreFailure("connect: failed to store upstream tokens", storeErr)
		if isUpstreamWriteConflict(storeErr) {
			h.endConnect(w, req, false)
		} else {
			h.endConnectFailure(w, req)
		}
		return
	}
	if carried {
		slog.Warn("connect: provider returned no refresh token; kept the stored one",
			"upstream_provider", pending.UpstreamProviderName,
			"hint", "if the stored refresh token is dead, set prompt=consent "+
				"(Google: access_type=offline) in the provider's additional_authorization_params")
	}
	h.auditUpstreamLogin(req, pending.ResolvedUserID, "", pending.UpstreamProviderName, legConnect)
	h.endConnect(w, req, true)
}

// storeConnectTokens stores the provider's tokens as the user's row for
// pending.UpstreamProviderName, the provider the leg checked and exchanged the
// code with, through the same write a sign-in uses (storeWithCarryForward). A
// provider that returns a refresh token replaces the row. One that returns none
// keeps the row's refresh token only when both the row and the connect carry the
// same stable upstream subject, since providers often send no refresh token on
// re-consent while the old grant is still live. A synthetic subject, a different
// account or a row without a refresh token is replaced by tokens without one.
// carried reports that the old refresh token was kept.
//
// A carried token that turns out dead is not absorbed by the remembered
// rejection, because the new access token changes the rejection's key: every
// connect costs a fresh refresh grant, and a dead token lasts until the access
// token expires. Only provider configuration (prompt=consent, or access_type=offline
// for Google) makes the provider return a new refresh token.
//
// When the provider returns no refresh token, the write is a compare-and-swap
// on the refresh token it read, so a refresh that rotated it in between is not
// overwritten with the old one; a new refresh token is a plain replace. A
// connect that loses a concurrent write to another upstream account, or loses a
// second compare-and-swap, ends not connected and leaves the winner's row.
func (h *Handler) storeConnectTokens(
	ctx context.Context, pending *storage.PendingAuthorization, result *upstream.Identity,
) (carried bool, err error) {
	ctx = serveridentity.WithCanonicalUser(ctx, pending.ResolvedUserID)
	providerID := pending.UpstreamProviderName
	tokens := &storage.UpstreamTokens{
		ProviderID:       providerID,
		AccessToken:      result.Tokens.AccessToken,
		RefreshToken:     result.Tokens.RefreshToken,
		IDToken:          result.Tokens.IDToken,
		ExpiresAt:        result.Tokens.ExpiresAt,
		SessionExpiresAt: time.Now().Add(h.config.RefreshTokenLifespan),
		UserID:           pending.ResolvedUserID,
		UpstreamSubject:  result.Subject,
	}
	write := &connectWrite{}
	err = h.storeWithCarryForward(
		ctx, pending.SessionID, tokens, pending.ResolvedUserID, result.Subject, providerID, result.Synthetic, write,
	)
	return write.carried, err
}

// endConnect ends a connect: a 303 to the embedder's return URL carrying only
// the result, else a fixed page that carries no data.
func (h *Handler) endConnect(w http.ResponseWriter, req *http.Request, connected bool) {
	setConnectHeaders(w)
	target := h.notConnectedURL
	if connected {
		target = h.connectedURL
	}
	if target != "" {
		http.Redirect(w, req, target, http.StatusSeeOther)
		return
	}
	if connected {
		renderResult(w, connectedTitle, connectedMessage)
		return
	}
	renderDenied(w, notConnectedTitle, notConnectedMessage)
}

// endConnectFailure ends a connect that failed on the server side: a 500 on a
// plain page when no return URL is set, so an outage is not shown as a user
// outcome, else the same 303 with result=not_connected as a user-level failure.
func (h *Handler) endConnectFailure(w http.ResponseWriter, req *http.Request) {
	if h.notConnectedURL == "" {
		setConnectHeaders(w)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	h.endConnect(w, req, false)
}

func setConnectHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

// Connectable reports whether name is a provider the connect entry point can
// connect: WithConnectEntryPoint is set, user-keyed upstream storage is on, and
// name is a configured upstream other than the identity provider (the first
// upstream). It is the single rule behind the connect route, its callback and
// the link the auth server hands out.
//
// It does not apply UpstreamFilter. That is safe only because Config.Validate
// refuses UpstreamFilter together with user-keyed storage; whoever lifts that
// refusal must apply the filter to the identity-leg user here.
func (h *Handler) Connectable(name string) bool {
	if !h.connectEntryPoint || !h.userKeyedUpstreamStorage || len(h.upstreams) == 0 || name == h.upstreams[0].Name {
		return false
	}
	_, ok := h.upstreamByName(name)
	return ok
}
