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

	"github.com/stacklok/toolhive/pkg/authserver/storage"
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
		return
	}

	identity := h.upstreams[0]
	// The SessionID is only there because storage rejects an empty one; the
	// user-keyed wrapper ignores it.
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
		return
	}
	setConnectHeaders(w)
	h.setBrowserBindingCookie(w, leg.state, leg.bindingValue)
	http.Redirect(w, req, leg.redirectURL, http.StatusSeeOther)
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
		// TODO: exchange the code and store the provider's tokens.
		fail("provider_leg_unimplemented")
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
