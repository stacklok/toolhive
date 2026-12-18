// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/oauth2"

	serveridentity "github.com/stacklok/toolhive/pkg/authserver/identity"
	"github.com/stacklok/toolhive/pkg/authserver/server/session"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
)

// isNotFoundOrExpired reports whether err is a genuine "no such record"
// result -- storage.ErrNotFound or storage.ErrExpired (or an error wrapping
// either, e.g. via fosite's notFoundRFC6749Error) -- as opposed to a
// transient backend failure (a Redis timeout, a marshal error, etc.). Callers
// use this to avoid conflating the two: a real storage error must be reported
// as a server error and logged loudly, never silently reinterpreted as "not
// found" or used to trigger a fallback lookup.
func isNotFoundOrExpired(err error) bool {
	return errors.Is(err, storage.ErrNotFound) || errors.Is(err, storage.ErrExpired)
}

// deviceLoginOutcome is tryCompleteDeviceLogin's result: whether internalState
// matched a pending device login, was genuinely not found, or the lookup hit
// a real storage error (in which case a response has already been written).
type deviceLoginOutcome int

const (
	// deviceLoginNotFound means internalState does not match a pending device
	// login either; no response has been written and the caller should fall
	// through to its own not-found handling.
	deviceLoginNotFound deviceLoginOutcome = iota
	// deviceLoginCompleted means the device login was found and completeDeviceLogin
	// has already written a response.
	deviceLoginCompleted
	// deviceLoginStorageError means the lookup failed for a reason other than
	// not-found/expired; a response has already been written.
	deviceLoginStorageError
	// deviceLoginRejected means the device login was found but the response
	// arrived on the wrong callback route (the login is left in place) or the
	// calling browser did not present its binding cookie (the login has been
	// consumed); a 400 response has already been written either way.
	deviceLoginRejected
)

// loadPendingOrCompleteDeviceLogin loads the pending OAuth-client
// authorization for internalState, verifies its browser binding and deadline,
// then deletes it (single-use) and builds its
// AuthorizeRequester. The upstream IDP's redirect_uri is fixed per upstream
// at construction (see upstream.OAuth2Config.RedirectURI / AuthCodeURL), so
// the device flow's verification-page login (DeviceVerificationSubmitHandler)
// reuses the upstream's callback route rather than a distinct one --
// there is no way to register a second redirect_uri per call. Accordingly,
// when internalState genuinely does not match a pending OAuth-client
// authorization (not found/expired -- never a backend error, see
// isNotFoundOrExpired), this falls back to completing a pending device-flow
// login instead of failing outright.
//
// A pending OAuth-client authorization is only released to the browser that
// started it: req must carry the browser-binding cookie /oauth/authorize (or
// the previous chain leg) set for internalState, see browser_binding.go. The
// check runs only after the record loads, so the device-flow fallback, whose
// browser never visited /oauth/authorize, is unaffected.
//
// Before anything else touches a loaded record, of either flow, req must be a
// response from the upstream the record was sent to: it must arrive on that
// upstream's callback route and carry a matching iss where one is due (see
// callbackFromPendingUpstream). Any other response is refused with a 400 and
// leaves the record in place.
//
// The bool return is false whenever a response has already been written
// (either the connect callback, the device-login completion, a storage error,
// a response from another upstream, a browser-binding failure, a
// not-found/corrupted error, or a failed lookup of the pending authorization's
// client) and the caller must return immediately without doing anything
// further.
//
// A connect record (pending.Connect != nil) has no client and no consent stage.
// It is checked for binding and deadline, consumed, and handed to
// connectCallback here, before any client-facing code runs.
func (h *Handler) loadPendingOrCompleteDeviceLogin(
	ctx context.Context, w http.ResponseWriter, req *http.Request, internalState, code string,
) (*storage.PendingAuthorization, oauth2.AuthorizeRequester, bool) {
	pending, err := h.storage.LoadPendingAuthorization(ctx, internalState)
	if err != nil {
		if !isNotFoundOrExpired(err) {
			// A genuine backend failure must not be silently reinterpreted as
			// "maybe this is a device login" and reported to the client as an
			// ordinary 400 -- that would mask an infra outage as client error.
			slog.Error("failed to load pending authorization", "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return nil, nil, false
		}
		switch h.tryCompleteDeviceLogin(ctx, w, req, internalState, code) {
		case deviceLoginCompleted, deviceLoginStorageError, deviceLoginRejected:
			return nil, nil, false
		case deviceLoginNotFound:
			slog.Warn("pending authorization not found", "error", err)
			http.Error(w, "authorization request not found or expired", http.StatusBadRequest)
			h.auditLoginRefusal(req, "", "", reasonStateMismatch)
			return nil, nil, false
		}
	}

	if !h.callbackFromPendingUpstream(w, req, pending.UpstreamProviderName, pendingFlow(pending)) {
		return nil, nil, false
	}

	if pending.Connect != nil {
		// A connect record has no client and no consent stage: keep the binding,
		// deadline and single-use checks, then hand it to connectCallback, which
		// writes the response. Nothing client-facing runs for it.
		if h.consumeBoundPending(ctx, w, req, internalState, pending) == "" {
			h.connectCallback(ctx, w, req, pending, code)
		}
		return nil, nil, false
	}

	if h.validateAndConsumePending(ctx, w, req, internalState, pending, storage.ConsentStageApproved) != "" {
		return nil, nil, false
	}

	ar, err := h.buildAuthorizeRequesterFromPending(ctx, pending)
	if err != nil {
		writePendingClientError(w, pending.ClientID, err)
		return nil, nil, false
	}
	if ar == nil {
		// Stored redirect URI was corrupt - cannot redirect, show error page
		http.Error(w, "authorization request data corrupted", http.StatusInternalServerError)
		return nil, nil, false
	}
	return pending, ar, true
}

// validateAndConsumePending checks the required consent stage, browser binding
// and absolute deadline before consuming the flow. Unbound or unapproved
// requests never invalidate the owner's state. It returns "" when it consumed
// the record, and otherwise, having written the response, the reason it
// refused it: see consumeBoundPending, and reasonInvalidRequest for a record
// at another consent stage.
func (h *Handler) validateAndConsumePending(
	ctx context.Context, w http.ResponseWriter, req *http.Request, state string, pending *storage.PendingAuthorization, stage string,
) string {
	if pending.ConsentStage != stage {
		http.Error(w, "authorization request not found or expired", http.StatusBadRequest)
		return reasonInvalidRequest
	}
	return h.consumeBoundPending(ctx, w, req, state, pending)
}

// consumeBoundPending checks browser binding and the absolute deadline, then
// consumes the pending record exactly once. It does not look at the consent
// stage; validateAndConsumePending checks that first. It returns "" when it
// consumed the record, and otherwise, having written the response, the reason
// it refused it: reasonStateMismatch for a browser that did not start the
// flow, reasonInvalidRequest for an expired or already consumed record, and
// reasonServerError when the record could not be deleted.
func (h *Handler) consumeBoundPending(
	ctx context.Context, w http.ResponseWriter, req *http.Request, state string, pending *storage.PendingAuthorization,
) string {
	if bindErr := h.verifyBrowserBinding(req, state, pending.BrowserBindingHash); bindErr != nil {
		writeUnboundCallbackRejection(w, bindErr,
			"flow", pendingFlow(pending),
			"client_id", pending.ClientID,
			"upstream_provider", pending.UpstreamProviderName,
		)
		// A record still awaiting consent is checked by the consent form, not
		// by an upstream callback, so only a callback's mismatch is audited
		// here; the consent handler audits its own.
		if pending.ConsentStage != storage.ConsentStageAwaiting {
			h.auditLoginRefusal(req, pending.ClientID, pending.UpstreamProviderName, reasonStateMismatch)
		}
		return reasonStateMismatch
	}
	if pending.CreatedAt.IsZero() || !time.Now().Before(pending.CreatedAt.Add(storage.DefaultPendingAuthorizationTTL)) {
		http.Error(w, "authorization request not found or expired", http.StatusBadRequest)
		return reasonInvalidRequest
	}
	if err := h.storage.DeletePendingAuthorization(ctx, state); err != nil {
		if isNotFoundOrExpired(err) {
			// A concurrent request consumed the record first; single use held.
			slog.Debug("pending authorization already consumed", "error", err)
			http.Error(w, "authorization request not found or expired", http.StatusBadRequest)
			return reasonInvalidRequest
		}
		slog.Error("failed to delete pending authorization", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return reasonServerError
	}
	return ""
}

// writeUnboundCallbackRejection logs and answers a browser-binding failure for
// either flow that shares /oauth/callback. The pending record is left intact so
// the browser that started the flow can still complete it. The response is a plain 400
// rather than a redirect: the browser making this request is by definition not
// the one that started the flow, so sending it to the client's redirect URI
// would hand a victim to whoever registered that client. attrs are extra slog
// key/value pairs identifying the flow; callers must not pass the cookie
// value, the stored hash, or device or user codes.
func writeUnboundCallbackRejection(w http.ResponseWriter, bindErr error, attrs ...any) {
	logAttrs := append([]any{"reason", bindErr.Error()}, attrs...)
	slog.Warn("rejected upstream callback: browser binding check failed", //nolint:gosec // G706 - server-side identifiers
		logAttrs...)
	http.Error(w,
		"sign-in must be completed in the browser that started it; cookies for this host must be enabled",
		http.StatusBadRequest)
}

// CallbackPath is the callback route an upstream's redirect_uri points at
// unless it names a per-upstream route, CallbackPath+"/{name}".
const CallbackPath = "/oauth/callback"

// CallbackRoute returns the callback route that redirectURI points at, the
// value NamedUpstream.CallbackRoute takes: CallbackPath+"/"+seg when the URI's
// path, as RoutingPath reads it, ends in /oauth/callback/{seg}, otherwise
// CallbackPath. Only the tail of the path counts, so a redirect_uri under an
// issuer path prefix that a reverse proxy strips resolves to the route the
// handler serves. A path that names no callback route (one a reverse proxy
// rewrites) resolves to CallbackPath, the only route such a URI could reach
// before per-upstream routes existed. The path is read as for the request in
// callbackRouteMatches, so an encoded slash stays inside its segment.
func CallbackRoute(redirectURI string) string {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return CallbackPath
	}
	if route, ok := callbackRouteOf(RoutingPath(u)); ok {
		return route
	}
	return CallbackPath
}

// CallbackRouteWithTrailingSlash reports whether the path of redirectURI is a
// per-upstream callback route followed by a slash (.../oauth/callback/{seg}/).
// The router does not serve it, and the URI resolves to CallbackPath (see
// CallbackRoute), so a browser sent there never reaches the route it names.
// A plain .../oauth/callback/ is not reported: it resolves to CallbackPath,
// which a proxy that strips the slash reaches.
func CallbackRouteWithTrailingSlash(redirectURI string) bool {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return false
	}
	p := RoutingPath(u)
	if !strings.HasSuffix(p, "/") {
		return false
	}
	route, ok := callbackRouteOf(strings.TrimSuffix(p, "/"))
	return ok && route != CallbackPath
}

// RoutingPath returns the path of u as the router matches routes against it:
// u.RawPath when it is set, otherwise u.EscapedPath(). chi matches on RawPath
// whenever the request carries one. EscapedPath alone is not enough: it drops
// a RawPath that holds a byte it would escape (such as | or ^) and re-escapes
// the decoded Path, turning each %2F back into a slash. The decoded Path is
// never used, because an encoded slash would then split a segment the router
// treats as one, and a route such as /oauth/callback/my%20saas would no
// longer match its redirect URI.
func RoutingPath(u *url.URL) string {
	if u.RawPath != "" {
		return u.RawPath
	}
	return u.EscapedPath()
}

// callbackRouteOf returns the callback route that the URL path p ends in:
// CallbackPath when p ends in /oauth/callback, CallbackPath+"/"+seg when it
// ends in /oauth/callback/{seg}, and false otherwise. Only the tail counts, so
// a handler mounted under a path prefix sees the same route as one mounted at
// the root. p must be read with RoutingPath: in the decoded path an encoded
// slash would split a segment the router treats as one.
func callbackRouteOf(p string) (string, bool) {
	if strings.HasSuffix(p, CallbackPath) {
		return CallbackPath, true
	}
	dir, seg := path.Split(p)
	if seg != "" && strings.HasSuffix(dir, CallbackPath+"/") {
		return CallbackPath + "/" + seg, true
	}
	return "", false
}

// pendingFlow names the flow of a pending authorization for log lines.
func pendingFlow(pending *storage.PendingAuthorization) string {
	if pending.Connect != nil {
		return "connect"
	}
	return "authorization_code"
}

// callbackFromPendingUpstream reports whether req is a response from
// upstreamName, the upstream the pending record sent the browser to. The
// pending record says only where ToolHive sent the browser, not which upstream
// answered. Without this check a code one upstream issued, delivered with the
// state of a leg sent to another upstream, is redeemed at that other upstream
// (RFC 9700 section 4.4). Two things identify the upstream that
// answered: the callback route the response arrived on (callbackRouteMatches)
// and, for an upstream that sends it, the RFC 9207 iss parameter
// (callbackIssuerMatches). The route alone is not enough when upstreams share
// it, or when an upstream accepts a wildcard or subpath redirect_uri: it can
// then be made to send its response to another upstream's route, but its iss,
// when it sends one, still names it. Upstreams that share a route and send no
// iss cannot be told apart; the auth server logs such layouts at startup.
//
// The route check assumes each identity provider matches redirect_uri exactly
// against the URI registered with it. One that matches by string prefix
// (accepting .../oauth/callback/corp2 for .../oauth/callback/corp) or by
// subdirectory, as GitHub does (accepting .../oauth/callback/corp/../saas,
// which the browser resolves before sending it), can deliver its response to
// another upstream's route. Nothing in the request shows that, so only iss
// can catch it: the response is refused when the upstream that owns that
// route promises iss, and accepted otherwise.
//
// On a mismatch it logs the cause at WARN, writes a plain 400 and returns
// false; the caller must then return without consuming the pending record or
// contacting any upstream. The log line names the pending upstream, never the
// code, the state or any other value the request carries.
//
// With fewer than two upstreams there is no other upstream to mix up with, so
// both checks are skipped and the callback behaves exactly as before
// per-upstream routes existed. That keeps a single upstream whose redirect_uri
// a reverse proxy rewrites to /oauth/callback (say .../oauth/callback/mcp)
// working, and keeps the existing answers for a pending record naming an
// upstream that is no longer configured.
func (h *Handler) callbackFromPendingUpstream(
	w http.ResponseWriter, req *http.Request, upstreamName, flow string,
) bool {
	if len(h.upstreams) < 2 {
		return true
	}
	return h.callbackRouteMatches(w, req, upstreamName, flow) &&
		h.callbackIssuerMatches(w, req, upstreamName, flow)
}

// callbackRouteMatches accepts req only when the route the request path ends
// in (see callbackRouteOf) is the callback route of upstreamName. An honest
// upstream redirects only to its registered redirect_uri, so the route says
// which upstream answered, or, when upstreams share it, narrows it to them;
// callbackIssuerMatches then requires iss. See callbackFromPendingUpstream
// for what a mismatch does.
func (h *Handler) callbackRouteMatches(w http.ResponseWriter, req *http.Request, upstreamName, flow string) bool {
	// The router matches {upstream} on the raw path when the request carries
	// one, so the route is read the same way (RoutingPath): a segment such as
	// corp%2Foauth%2Fcallback%2Fsaas, or corp|%2Foauth%2Fcallback%2Fsaas, is
	// one segment to both, owned by nobody.
	route, isCallback := callbackRouteOf(RoutingPath(req.URL))
	var owners []string
	expectedRoute := ""
	for i := range h.upstreams {
		if isCallback && h.upstreams[i].callbackRoute() == route {
			owners = append(owners, h.upstreams[i].Name)
		}
		if h.upstreams[i].Name == upstreamName {
			expectedRoute = h.upstreams[i].callbackRoute()
		}
	}
	if slices.Contains(owners, upstreamName) {
		return true
	}
	reason := "the route belongs to a different upstream"
	if len(owners) == 0 {
		reason = "no upstream's redirect_uri points at this route"
	}
	// The request path is not logged: it is caller-controlled and unbounded.
	// The pending upstream's route and the upstreams owning the request's
	// route say the same within the configuration.
	slog.Warn("rejected upstream callback: route does not match the upstream the sign-in was sent to",
		"reason", reason,
		"flow", flow,
		"pending_upstream", upstreamName,
		"pending_upstream_route", expectedRoute,
		"route_upstreams", owners,
	)
	http.Error(w, "sign-in response arrived on the wrong callback route", http.StatusBadRequest)
	return false
}

// callbackIssuerMatches checks the RFC 9207 iss parameter of req against
// upstreamName, the upstream the pending record sent the browser to. It
// refuses a response that
//   - carries a code but no iss although that upstream promises iss (see
//     upstream.ResponseIssuerReporter);
//   - carries more than one iss;
//   - carries an iss that differs (simple string comparison, RFC 9207 section
//     2.4) from the issuer that upstream reports;
//   - carries an iss equal to the issuer of another upstream, unless that is
//     also the pending upstream's issuer, or both upstreams redeem codes at
//     the same token endpoint (two clients at one authorization server: a
//     code is bound to the client it was issued to).
//
// An error response (error set) without iss is not refused: it redeems no
// code, and ends only the leg whose state it carries, which the upstream that
// leg was sent to could end just the same. Any other response passes,
// including one without iss from an upstream that does not promise iss, and
// one whose iss cannot be compared because no configured upstream reports
// that issuer. See callbackFromPendingUpstream for what a mismatch does.
func (h *Handler) callbackIssuerMatches(w http.ResponseWriter, req *http.Request, upstreamName, flow string) bool {
	query := req.URL.Query()
	values, present := query["iss"]
	expected, promised := "", false
	if provider, ok := h.upstreamByName(upstreamName); ok {
		if reporter, ok := provider.(upstream.ResponseIssuerReporter); ok {
			expected, promised = reporter.AuthorizationResponseIssuer()
		}
	}
	if !present {
		if !promised || query.Get("error") != "" {
			return true
		}
		slog.Warn("rejected upstream callback: iss is missing",
			"reason", "the upstream promises iss (authorization_response_iss_parameter_supported, "+
				"or a configured issuer) but the response has no iss",
			"flow", flow,
			"pending_upstream", upstreamName,
		)
		http.Error(w, "sign-in response is missing the iss parameter its identity provider is configured to send",
			http.StatusBadRequest)
		return false
	}
	reason := ""
	switch {
	case len(values) != 1:
		reason = "the response has more than one iss"
	case expected != "" && values[0] != expected:
		reason = "iss is not the issuer of the upstream the sign-in was sent to"
	case h.isOtherUpstreamIssuer(upstreamName, expected, values[0]):
		reason = "iss is the issuer of a different upstream"
	}
	if reason == "" {
		return true
	}
	slog.Warn("rejected upstream callback: iss does not match the upstream the sign-in was sent to",
		"reason", reason,
		"flow", flow,
		"pending_upstream", upstreamName,
	)
	http.Error(w, "sign-in response came from a different identity provider", http.StatusBadRequest)
	return false
}

// isOtherUpstreamIssuer reports whether iss is the issuer that an upstream
// other than upstreamName reports (see upstream.ResponseIssuerReporter).
// Upstreams that are clients at the same authorization server as upstreamName
// are skipped, because the code goes back to the server that issued it, which
// binds it to the client it was issued to. Two upstreams count as clients at
// one authorization server when the other upstream reports pendingIssuer, the
// issuer of upstreamName, or when both report the same non-empty token
// endpoint (upstream.TokenEndpointReporter): an OIDC upstream and an OAuth 2.0
// upstream without issuer at one authorization server, whose responses both
// carry the OIDC upstream's issuer. The token endpoint is compared, not the
// issuer's or the authorization endpoint's origin, because it is where the
// code is redeemed.
func (h *Handler) isOtherUpstreamIssuer(upstreamName, pendingIssuer, iss string) bool {
	pendingTokenEndpoint := ""
	if provider, ok := h.upstreamByName(upstreamName); ok {
		pendingTokenEndpoint = tokenEndpointOf(provider)
	}
	for i := range h.upstreams {
		if h.upstreams[i].Name == upstreamName {
			continue
		}
		reporter, ok := h.upstreams[i].Provider.(upstream.ResponseIssuerReporter)
		if !ok {
			continue
		}
		issuer, _ := reporter.AuthorizationResponseIssuer()
		if issuer == "" || issuer == pendingIssuer || issuer != iss {
			continue
		}
		if pendingTokenEndpoint != "" && tokenEndpointOf(h.upstreams[i].Provider) == pendingTokenEndpoint {
			continue
		}
		return true
	}
	return false
}

// tokenEndpointOf returns the token endpoint provider reports through
// upstream.TokenEndpointReporter, or "" when it does not implement it.
func tokenEndpointOf(provider upstream.OAuth2Provider) string {
	if reporter, ok := provider.(upstream.TokenEndpointReporter); ok {
		return reporter.TokenEndpointURL()
	}
	return ""
}

// CallbackHandler handles GET /oauth/callback and GET /oauth/callback/{upstream}.
// It exchanges the upstream authorization code and issues our own authorization
// code. The request must come from the upstream the leg was sent to (see
// callbackFromPendingUpstream) and carry the browser-binding cookie
// set when the flow started; see loadPendingOrCompleteDeviceLogin and
// browser_binding.go.
// A connect record is handed to connectCallback there and never reaches the
// code below.
func (h *Handler) CallbackHandler(w http.ResponseWriter, req *http.Request) {
	ctx := req.Context()

	// Do not forward the upstream identity provider as the Referer when the
	// browser follows the final redirect to a native client's loopback listener.
	w.Header().Set("Referrer-Policy", "no-referrer")

	// Parse query parameters
	code := req.URL.Query().Get("code")
	internalState := req.URL.Query().Get("state")
	errorParam := req.URL.Query().Get("error")
	errorDescription := req.URL.Query().Get("error_description")

	// Handle upstream errors
	if errorParam != "" {
		h.handleUpstreamError(ctx, w, req, internalState, errorParam, errorDescription)
		return
	}

	// Validate required parameters - use http.Error for early errors without valid pending
	if internalState == "" {
		slog.Warn("callback missing state parameter")
		http.Error(w, "missing state parameter", http.StatusBadRequest)
		return
	}

	if code == "" {
		slog.Warn("callback missing code parameter")
		http.Error(w, "missing code parameter", http.StatusBadRequest)
		return
	}

	// Load and delete pending authorization (single-use), falling back to
	// completing a device-flow login when internalState doesn't match one.
	pending, ar, ok := h.loadPendingOrCompleteDeviceLogin(ctx, w, req, internalState, code)
	if !ok {
		return
	}

	// Look up the upstream provider this leg was sent to. pending.UpstreamProviderName
	// records only where the browser was sent, not which upstream answered; the check
	// that the right upstream answered is callbackFromPendingUpstream, which
	// loadPendingOrCompleteDeviceLogin ran before consuming the pending record.
	upstreamProvider, ok := h.upstreamByName(pending.UpstreamProviderName)
	if !ok {
		slog.Error("upstream provider not found", "provider", pending.UpstreamProviderName)
		h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrServerError.WithHint("upstream provider not configured"))
		return
	}

	// Exchange code and resolve identity in a single atomic operation.
	// This ensures OIDC nonce validation cannot be accidentally skipped.
	result, err := upstreamProvider.ExchangeCodeForIdentity(ctx, code, pending.UpstreamPKCEVerifier, pending.UpstreamNonce)
	if err != nil {
		h.handleExchangeFailure(ctx, w, req, ar, pending, err)
		return
	}

	idpTokens := result.Tokens
	providerSubject := result.Subject

	// Use the logical upstream name as the provider identifier for storage and identity lookups.
	// This ensures write-side (StoreUpstreamTokens) and read-side (GetUpstreamTokens) keys match.
	providerID := pending.UpstreamProviderName

	// Use the session ID from the pending authorization.
	// This was generated in authorize.go and will be reused across all legs of the chain.
	sessionID := pending.SessionID

	rememberedUser, rejected := h.resolveRememberedUser(ctx, w, ar, pending, result, providerID)
	if rejected {
		return
	}

	// Determine identity: first leg resolves from upstream, subsequent legs
	// carry from pending. Synthetic identities (see upstream.Identity.Synthetic)
	// bypass UserResolver — the synthesized subject rotates per re-auth and
	// would otherwise grow `users` monotonically. We use the synthesized value
	// directly as an ephemeral session key and skip the LastAuthenticated
	// update (no provider_identities row to bump).
	var subject, userName, userEmail string
	leg := legConnect
	if pending.ResolvedUserID == "" {
		// First leg — this is the identity provider
		leg = legSignIn
		if result.Synthetic {
			subject = result.Subject
		} else {
			user, created, ok := h.resolveFirstLegUser(ctx, w, req, ar, pending.ClientID, providerID, providerSubject,
				rememberedUser)
			if !ok {
				return
			}
			subject = user.ID
			if created {
				h.auditUserCreate(req, user.ID, pending.ClientID, providerID)
			}
			if pending.RememberConsent {
				clone := *pending
				clone.FirstProviderSubject = providerSubject
				pending = &clone
			}
			h.userResolver.UpdateLastAuthenticated(ctx, providerID, providerSubject)
		}
		userName = result.Name
		userEmail = result.Email
	} else {
		// Subsequent leg — use identity carried from first leg
		subject = pending.ResolvedUserID
		userName = pending.ResolvedUserName
		userEmail = pending.ResolvedUserEmail
		if !h.acceptCarriedUserLogin(ctx, w, ar, providerID, result, subject) {
			return
		}
	}

	// Capture provenance only on the callback that establishes the local ToolHive user.
	pending = carryFirstUpstreamIdentity(pending, h.recordedUpstreamIdentity(result))

	// Place the resolved canonical user in the request context so callback storage
	// calls that carry no tokens argument — GetAllUpstreamTokens during chain
	// consistency, DeleteUpstreamTokensForProvider on cleanup — can resolve the user
	// from context. The authserver-owned helper does not create a ToolHive identity:
	// no bearer has been issued, so there is no authenticated identity to assert —
	// only the canonical user for storage keying. (Without user-keyed storage
	// StoreUpstreamTokens keys off tokens.UserID below; with it, the storage
	// wrapper requires this context value for writes too.)
	ctx = serveridentity.WithCanonicalUser(ctx, subject)

	// Convert IDP tokens to storage tokens with binding fields.
	// SessionExpiresAt is set unconditionally as the Fosite session bound. Storage
	// backends use it as a fallback storage lifetime when ExpiresAt is zero (a
	// non-expiring upstream token). Setting it on every write — even when ExpiresAt
	// is non-zero — protects the refresh path: if the upstream provider stops
	// asserting expires_in on a later refresh, the carried-forward SessionExpiresAt
	// still bounds the storage lifetime instead of leaving the row indefinitely.
	storageTokens := &storage.UpstreamTokens{
		ProviderID:       providerID,
		AccessToken:      idpTokens.AccessToken,
		RefreshToken:     idpTokens.RefreshToken,
		IDToken:          idpTokens.IDToken,
		ExpiresAt:        idpTokens.ExpiresAt,
		SessionExpiresAt: time.Now().Add(h.config.RefreshTokenLifespan),
		ClientID:         pending.ClientID,
		UserID:           subject,         // Internal ToolHive user ID
		UpstreamSubject:  providerSubject, // Upstream IDP's subject claim
	}

	if err := h.storeWithCarryForward(
		ctx, sessionID, storageTokens, subject, providerSubject, providerID, result.Synthetic, nil,
	); err != nil {
		logStoreFailure("failed to store upstream tokens", err)
		// Do NOT clean up upstream tokens here: the store for this attempt just failed, so
		// this attempt wrote nothing. Under a (gateway, user)-keyed storage decorator the
		// only row at this provider is a credential from an earlier successful
		// authorization (e.g. a re-connect whose fresh store failed), and deleting it would
		// disconnect that already-connected account. Earlier legs are likewise the user's
		// own valid tokens. Leave them all; the pending is single-use and errors out below.
		h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrServerError.WithHint("failed to store session"))
		return
	}
	h.auditUpstreamLogin(req, subject, pending.ClientID, providerID, leg)

	// Build the credential-free principal for the optional upstream filter, keyed on
	// the identity the first leg just established. providerSubject is the claim-mapped
	// upstream subject; subject is the canonical ToolHive user ID. On subsequent legs
	// the filter is not consulted, so this only drives filtering for upstreams[0].
	// result.Claims carries the ID-token/userinfo claims (nil for synthetic upstreams).
	principal := filterPrincipal{
		subject:         providerSubject,
		canonicalUserID: subject,
		name:            userName,
		email:           userEmail,
		claims:          result.Claims,
	}

	h.continueChainOrComplete(ctx, w, req, ar, pending, sessionID, principal, nil)
}

// acceptCarriedUserLogin checks a later leg's login before any token write and,
// when it is accepted, updates the login's last-authenticated time. A synthetic
// login has no linked account and is accepted as is.
//
// nextMissingUpstream sends the browser back to the first upstream when its
// stored token expired and could not be refreshed. That leg carries the user
// the first leg resolved, so the account that signed in there must be linked to
// that user. Only the first upstream links accounts to users, so logins at other
// upstreams are not checked. The lookup never creates or replaces a user or a
// link. On refusal it has already answered the request: access_denied for an
// unlinked account or one linked to another user, server_error for a storage
// failure.
func (h *Handler) acceptCarriedUserLogin(ctx context.Context, w http.ResponseWriter,
	ar oauth2.AuthorizeRequester, providerID string, result *upstream.Identity, subject string) bool {
	if result.Synthetic {
		return true
	}
	if providerID == h.upstreams[0].Name {
		user, err := h.userResolver.LookupUser(ctx, providerID, result.Subject)
		switch {
		case err == nil && user.ID == subject:
			// The carried user's own account.
		case err == nil || errors.Is(err, ErrNoLinkedUser):
			slog.Warn("refused chain leg: the account at the first upstream is not linked to the carried user",
				"provider_id", providerID)
			h.provider.WriteAuthorizeError(ctx, w, ar,
				oauth2.ErrAccessDenied.WithHint("signed in with a different account than the one this authorization started with"))
			return false
		default:
			slog.Error("failed to look up the linked user for a chain leg", "error", err)
			h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrServerError)
			return false
		}
	}
	h.userResolver.UpdateLastAuthenticated(ctx, providerID, result.Subject)
	return true
}

// resolveRememberedUser handles a remembered approval before any token write. It
// reads the provider identity once, through a lookup that never creates or
// replaces a user or a link, and returns the expected user. It returns nil user
// and false when the callback is not a remembered first leg; the caller then
// resolves the user normally. When it returns rejected it has already answered
// the request: access_denied (the consent session deleted) for a changed
// account, server_error for a storage failure or an inconsistent pending
// authorization.
func (h *Handler) resolveRememberedUser(ctx context.Context, w http.ResponseWriter, ar oauth2.AuthorizeRequester,
	pending *storage.PendingAuthorization, result *upstream.Identity, providerID string) (user *storage.User, rejected bool) {
	if pending.ResolvedUserID != "" {
		return nil, false
	}
	if pending.ExpectedUserID == "" {
		if pending.ConsentSessionDigest != "" {
			h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrServerError)
			return nil, true
		}
		return nil, false
	}
	if pending.ConsentSessionDigest == "" || h.rememberedStorage == nil {
		h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrServerError)
		return nil, true
	}
	if result.Synthetic || result.Subject != pending.ExpectedProviderSubject {
		h.revokeRememberedSession(ctx, w, ar, pending.ConsentSessionDigest)
		return nil, true
	}
	user, err := h.userResolver.ResolveExpectedUser(ctx, providerID, result.Subject, pending.ExpectedUserID)
	switch {
	case err == nil:
		return user, false
	case errors.Is(err, ErrRememberedIdentityMismatch):
		h.revokeRememberedSession(ctx, w, ar, pending.ConsentSessionDigest)
	default:
		slog.Error("failed to verify remembered identity", "error", err)
		h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrServerError)
	}
	return nil, true
}

// revokeRememberedSession deletes the originating consent session and answers
// access_denied, or server_error when the revocation itself fails.
func (h *Handler) revokeRememberedSession(ctx context.Context, w http.ResponseWriter,
	ar oauth2.AuthorizeRequester, digest string) {
	if err := h.rememberedStorage.DeleteConsentSession(ctx, digest); err != nil {
		slog.Error("failed to revoke mismatched consent session", "error", err)
		h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrServerError)
		return
	}
	h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrAccessDenied)
}

// maybeCarryForwardRefreshToken preserves a prior refresh token when the upstream IdP
// omits refresh_token on re-authorization (a common behavior, e.g. Google without
// prompt=consent). Without this, the new row would be written with an empty RefreshToken,
// orphaning the previously-issued RT and forcing the next refresh attempt to fail.
// Mirrors the preservation pattern in upstreamTokenRefresher.RefreshAndStore.
//
// The UpstreamSubject == providerSubject guard is defense-in-depth against account-linking
// edge cases where one internal user might have two distinct upstream subjects on the
// same provider. It is skipped for synthetic providers: a synthetic identity (OAuth2 with
// no userinfo/identity config) mints a fresh rotating subject every flow, so the equality
// can never hold and would block carry-forward entirely. There is no stable upstream
// subject to link by in that case, so the guard protects nothing — gating on a non-empty
// prior refresh token is sufficient.
//
// storageTokens is mutated in-place only when a carry-forward is warranted.
func (h *Handler) maybeCarryForwardRefreshToken(
	ctx context.Context,
	storageTokens *storage.UpstreamTokens,
	subject, providerSubject, providerID string,
	synthetic bool,
) {
	if storageTokens.RefreshToken != "" {
		return
	}
	prior, err := h.storage.GetLatestUpstreamTokensForUser(ctx, subject, providerID)
	switch {
	case err == nil:
		// Defensive: the contract returns ErrNotFound (handled below) on a miss
		// rather than a nil row, but guard anyway so a (nil, nil) return — or an
		// empty prior refresh token — can never be carried forward or panic. This
		// runs before the synthetic branch precisely so "synthetic" can never imply
		// "carry forward from a non-existent prior row".
		if prior == nil || prior.RefreshToken == "" {
			return
		}
		// Non-synthetic: defense-in-depth account-linking guard requires the prior
		// row's upstream subject to match. Synthetic providers mint a fresh rotating
		// subject every flow, so that equality can never hold and there is no stable
		// subject to link by — skip the guard and rely on the prior RT alone.
		if priorMatches(prior, providerSubject, synthetic) {
			storageTokens.RefreshToken = prior.RefreshToken
			slog.Debug("preserved upstream refresh token from prior row",
				"user_id", subject, "provider_id", providerID, "synthetic", synthetic,
			)
		}
	case errors.Is(err, storage.ErrNotFound):
		// First authorization for this user/provider — nothing to preserve.
	default:
		// Storage error — log and continue with empty RT. Failing the callback
		// would be a worse user experience than the (already broken) status quo.
		slog.Warn("failed to look up prior upstream tokens for RT preservation",
			"error", err, "user_id", subject, "provider_id", providerID,
		)
	}
}

// errUpstreamAccountConflict marks a sign-in that lost a concurrent write to a
// login of a different upstream account of the same user.
var errUpstreamAccountConflict = errors.New("a concurrent login stored a different upstream account")

// errConnectLostWrite marks a connect that lost a second concurrent write.
var errConnectLostWrite = errors.New("a concurrent write won twice")

// logStoreFailure logs a failed upstream token write at ERROR, except an
// account conflict or a connect's lost write, which storeWithCarryForward
// already logged at WARN.
func logStoreFailure(msg string, err error) {
	if !isUpstreamWriteConflict(err) {
		slog.Error(msg, "error", err)
	}
}

// isUpstreamWriteConflict reports whether a failed write lost to a concurrent
// one, as opposed to failing in storage.
func isUpstreamWriteConflict(err error) bool {
	return errors.Is(err, errUpstreamAccountConflict) || errors.Is(err, errConnectLostWrite)
}

// priorMatches reports whether prior may donate its refresh token: the
// upstream subject must match unless the provider is synthetic (see
// maybeCarryForwardRefreshToken).
func priorMatches(prior *storage.UpstreamTokens, providerSubject string, synthetic bool) bool {
	return synthetic || prior.UpstreamSubject == providerSubject
}

// connectWrite marks a storeWithCarryForward call as the connect entry point's
// write and reports whether it kept the stored refresh token. A nil
// *connectWrite is a sign-in or device login, which keeps priorMatches' rules.
// A connect differs in two ways. A synthetic subject is never an account to
// carry a refresh token for, since its subject changes every flow: only two
// equal stable subjects match, and any other prior row is replaced. And a write
// that loses a compare-and-swap twice fails, because the connect has not stored
// the provider's tokens.
type connectWrite struct {
	carried bool
}

func (c *connectWrite) priorMatches(prior *storage.UpstreamTokens, providerSubject string, synthetic bool) bool {
	if c == nil {
		return priorMatches(prior, providerSubject, synthetic)
	}
	return !synthetic && prior.UpstreamSubject == providerSubject
}

func (c *connectWrite) markCarried() {
	if c != nil {
		c.carried = true
	}
}

// storeWithCarryForward writes storageTokens for the login, first preserving a
// prior refresh token when the IdP returned none. With user-keyed storage it
// never modifies storageTokens; without it, the carried token is written into
// storageTokens in place (maybeCarryForwardRefreshToken).
//
// With user-keyed storage the row is shared by every client of the user, so
// the prior row is read through the storage wrapper (the canonical user in ctx
// selects only that user's row; a pre-existing session-keyed row is never
// consulted) and every write that could replace a refresh token is a
// compare-and-swap on the token that was read: the carried token for a prior
// row of the same upstream account, the prior token itself for a row of a
// different account (which the login replaces), and "" when there is nothing
// to carry.
//
// Every lost compare-and-swap re-reads the winning row and compares its
// upstream account with the login's (synthetic providers always match). A
// winner of the same account is merged: the login's access token, ID token and
// expiry are written with the winner's refresh token in one more
// compare-and-swap, and if that also loses the winner is kept and the login
// succeeds (a connect fails with errConnectLostWrite instead). A winner of a
// different account (a concurrent login of the same user connected another
// upstream account) is kept, but the login fails with
// errUpstreamAccountConflict, logged once at WARN, so it does not report
// success while requests use the other account; a retry then replaces the
// row. A winner that cannot be read also fails the login, since the stored
// account is unknown. If the row vanished, the login's tokens are the only
// ones and are written over the empty slot (the write is retried once).
//
// A prior row that cannot be read (a storage error) is treated like a prior
// row without a refresh token. Without user-keyed storage the behavior is
// unchanged: latest row for the user, unconditional store.
//
// connect is nil for a sign-in or device login. For the connect entry point it
// changes the matching rule and the second lost write, as connectWrite
// describes, and reports whether the stored refresh token was kept.
func (h *Handler) storeWithCarryForward(
	ctx context.Context,
	sessionID string,
	storageTokens *storage.UpstreamTokens,
	subject, providerSubject, providerID string,
	synthetic bool,
	connect *connectWrite,
) error {
	if !h.userKeyedUpstreamStorage {
		h.maybeCarryForwardRefreshToken(ctx, storageTokens, subject, providerSubject, providerID, synthetic)
		return h.storage.StoreUpstreamTokens(ctx, sessionID, providerID, storageTokens)
	}
	if storageTokens.RefreshToken != "" {
		return h.storage.StoreUpstreamTokens(ctx, sessionID, providerID, storageTokens)
	}

	prior, err := h.storage.GetUpstreamTokens(ctx, sessionID, providerID)
	switch {
	case err == nil || errors.Is(err, storage.ErrExpired):
		// An expired access token does not make the refresh token useless.
	case errors.Is(err, storage.ErrNotFound):
		return h.storeOverRowWithoutRefreshToken(
			ctx, sessionID, storageTokens, subject, providerSubject, providerID, synthetic, connect,
		)
	case errors.Is(err, storage.ErrInvalidBinding):
		// Practically unreachable: the wrapper writes the row with the user in ctx.
		slog.Error("replacing upstream token row owned by another user", "provider_id", providerID)
		return h.storage.StoreUpstreamTokens(ctx, sessionID, providerID, storageTokens)
	default:
		slog.Warn("failed to look up prior upstream tokens for RT preservation",
			"error", err, "user_id", subject, "provider_id", providerID,
		)
		return h.storeOverRowWithoutRefreshToken(
			ctx, sessionID, storageTokens, subject, providerSubject, providerID, synthetic, connect,
		)
	}
	if prior == nil || prior.RefreshToken == "" {
		return h.storeOverRowWithoutRefreshToken(
			ctx, sessionID, storageTokens, subject, providerSubject, providerID, synthetic, connect,
		)
	}

	tokens := storageTokens
	carry := connect.priorMatches(prior, providerSubject, synthetic)
	if carry {
		carried := *storageTokens
		carried.RefreshToken = prior.RefreshToken
		tokens = &carried
	}
	err = h.storage.CompareAndSwapUpstreamTokens(ctx, sessionID, providerID, prior.RefreshToken, tokens)
	if !errors.Is(err, storage.ErrConcurrentRefresh) {
		if err == nil && carry {
			connect.markCarried()
		}
		return err
	}
	// The row moved past the token we read.
	winner, getErr := h.storage.GetUpstreamTokens(ctx, sessionID, providerID)
	if errors.Is(getErr, storage.ErrNotFound) {
		return h.storeOverRowWithoutRefreshToken(
			ctx, sessionID, storageTokens, subject, providerSubject, providerID, synthetic, connect,
		)
	}
	return h.resolveLostWrite(
		ctx, sessionID, storageTokens, winner, getErr, subject, providerSubject, providerID, synthetic, connect,
	)
}

// storeOverRowWithoutRefreshToken writes tokens, which carry no refresh token,
// only where the stored row has none (absent, or empty refresh token), so a
// refresh token another client holds is never wiped. When the swap loses and
// the row is gone by the re-read, the swap is retried once; otherwise the
// result follows resolveLostWrite.
func (h *Handler) storeOverRowWithoutRefreshToken(
	ctx context.Context, sessionID string, tokens *storage.UpstreamTokens,
	subject, providerSubject, providerID string, synthetic bool, connect *connectWrite,
) error {
	err := h.storage.CompareAndSwapUpstreamTokens(ctx, sessionID, providerID, "", tokens)
	if !errors.Is(err, storage.ErrConcurrentRefresh) {
		return err
	}
	winner, getErr := h.storage.GetUpstreamTokens(ctx, sessionID, providerID)
	if errors.Is(getErr, storage.ErrNotFound) {
		err = h.storage.CompareAndSwapUpstreamTokens(ctx, sessionID, providerID, "", tokens)
		if !errors.Is(err, storage.ErrConcurrentRefresh) {
			return err
		}
		winner, getErr = h.storage.GetUpstreamTokens(ctx, sessionID, providerID)
	}
	return h.resolveLostWrite(
		ctx, sessionID, tokens, winner, getErr, subject, providerSubject, providerID, synthetic, connect,
	)
}

// resolveLostWrite decides a sign-in that lost a compare-and-swap, given the
// re-read of the winning row. A winner that cannot be read (including a
// missing row) fails the login. A winner of a different account is kept and
// the login fails with errUpstreamAccountConflict. A winner of the same
// account is kept, with the login's access token, ID token and expiry merged
// in by one compare-and-swap on the winner's refresh token; if that swap
// loses too, the newer winner stays and the login succeeds; a connect fails
// with errConnectLostWrite, logged once at WARN. A connect for a synthetic
// subject cannot tell whether the winner is the same account, so any lost write
// fails it the same way, without the merge.
func (h *Handler) resolveLostWrite(
	ctx context.Context, sessionID string, tokens, winner *storage.UpstreamTokens, getErr error,
	subject, providerSubject, providerID string, synthetic bool, connect *connectWrite,
) error {
	if getErr != nil && !errors.Is(getErr, storage.ErrExpired) {
		return fmt.Errorf("re-reading upstream tokens after a lost write: %w", getErr)
	}
	if winner == nil {
		return errors.New("re-reading upstream tokens after a lost write: no row returned")
	}
	if connect != nil && synthetic {
		slog.Warn("connect lost a concurrent write and kept the stored row", "provider_id", providerID)
		return fmt.Errorf("%w for provider %q", errConnectLostWrite, providerID)
	}
	if !connect.priorMatches(winner, providerSubject, synthetic) {
		slog.Warn("kept upstream row of a different account over a login that lost a concurrent write",
			"provider_id", providerID,
		)
		slog.Debug("login lost to a different upstream account", "user_id", subject, "provider_id", providerID)
		return fmt.Errorf("%w for provider %q", errUpstreamAccountConflict, providerID)
	}
	merged := *tokens
	merged.RefreshToken = winner.RefreshToken
	err := h.storage.CompareAndSwapUpstreamTokens(ctx, sessionID, providerID, winner.RefreshToken, &merged)
	if err != nil && !errors.Is(err, storage.ErrConcurrentRefresh) {
		return err
	}
	if connect != nil && errors.Is(err, storage.ErrConcurrentRefresh) {
		slog.Warn("connect lost a second concurrent write and kept the stored row", "provider_id", providerID)
		return fmt.Errorf("%w for provider %q", errConnectLostWrite, providerID)
	}
	if winner.RefreshToken != "" {
		connect.markCarried()
	}
	slog.Debug("merged login tokens into concurrently written upstream row",
		"user_id", subject, "provider_id", providerID, "merged", err == nil,
	)
	return nil
}

// callbackClient resolves the client for /oauth/callback, the consent step
// (which reaches it through buildAuthorizeRequesterFromPending), the
// upstream-error branch (handleUpstreamError) and device verification. If the
// CIMD fetch limiter refuses the lookup (ErrCIMDRateLimited means no cached
// entry within the decorator's MaxStale could be served, e.g. a cold cache
// after a restart or an LRU eviction), it reads the persisted row through
// h.continuationFallback instead. That fallback is the storage below the CIMD
// decorator (behind client admission when the chain has it), selected once by
// NewHandler and kept on the handler, so request handling does not walk the
// decorators. The pending authorization was already consumed, so a 429 here
// would make the login unrecoverable.
//
// This is safe because the base row was written by the same fetch that
// /oauth/authorize validated against, and the pending authorization lives at
// most DefaultPendingAuthorizationTTL. /oauth/authorize may itself have been
// served a stale cache entry, so the snapshot is bounded by that lifetime plus
// the CIMD cache TTL plus the decorator's MaxStale, and does not depend on the
// row's own TTL.
//
// Device verification callers use the lookup only as a yes/no gate, because the
// resolved client is not used to issue anything. At device submit nothing has
// been consumed yet, but at login completion and at confirm the single-use
// pending record is already deleted, so, as on the callback, a 429 there would
// make the flow unrecoverable.
//
// The device request was created only after /oauth/device_authorization resolved
// the client, so the stale-row window there is bounded by the device code
// lifetime plus the CIMD cache TTL plus MaxStale.
//
// The base-row fallback is still needed even with stale serving, which only
// covers entries already cached in this process (not a cold cache). The shape
// guard used when CIMD is disabled returns plain not-found and never
// ErrCIMDRateLimited, so it cannot be bypassed this way. The base lookup's
// error is returned as-is.
func (h *Handler) callbackClient(ctx context.Context, id string) (oauth2.Client, error) {
	client, err := h.storage.GetClient(ctx, id)
	if errors.Is(err, storage.ErrCIMDRateLimited) {
		return h.continuationFallback.GetClient(ctx, id)
	}
	return client, err
}

// resolveFirstLegUser resolves the local user for the first-leg login through
// providerID, for the authorization request ar of the client clientID. A non-nil
// remembered user, already verified by resolveRememberedUser, is returned as is.
// On failure it writes the authorize error and its audit event, and returns
// false.
//
// Only the first upstream creates users and identity links (see WithCreateOnlyFor).
// A pending authorization that reaches user resolution through any other upstream,
// for example a SingleLeg authorization against a later upstream, still resolves
// through an existing link. With no link it is refused, because creating one would
// give one person a second user.
func (h *Handler) resolveFirstLegUser(
	ctx context.Context,
	w http.ResponseWriter,
	req *http.Request,
	ar oauth2.AuthorizeRequester,
	clientID, providerID, providerSubject string,
	remembered *storage.User,
) (user *storage.User, created, ok bool) {
	if remembered != nil {
		return remembered, false, true
	}
	user, created, err := h.userResolver.resolveOrCreateUser(ctx, providerID, providerSubject)
	if err != nil {
		// A refused later upstream is a deliberate denial, not a server fault.
		switch {
		case errors.Is(err, ErrUpstreamCannotCreateUsers):
			slog.Warn("refused user creation through a later upstream", "error", err)
		case errors.Is(err, ErrIdentityBindingMismatch):
			slog.Warn("refused sign-in: identity link was created under a different issuer or subject claim",
				"provider_id", providerID)
		default:
			slog.Error("failed to resolve user", "error", err)
		}
		// A UserStorage that deliberately refuses to auto-provision this
		// identity (e.g. SCIM-only provisioning), or a later upstream that may
		// not create users, is a client-facing denial, not a server fault —
		// every other resolution failure keeps the generic server_error mapping.
		resolveErr := oauth2.ErrServerError.WithHint("failed to resolve user")
		switch {
		case errors.Is(err, storage.ErrUserNotProvisioned):
			resolveErr = oauth2.ErrAccessDenied.WithHint("user not provisioned")
		case errors.Is(err, ErrUpstreamCannotCreateUsers):
			resolveErr = oauth2.ErrAccessDenied.WithHint("this upstream cannot create users")
		case errors.Is(err, ErrIdentityBindingMismatch):
			resolveErr = oauth2.ErrAccessDenied.WithHint(
				"the account's identity link was created under a different issuer or subject claim")
		}
		h.provider.WriteAuthorizeError(ctx, w, ar, resolveErr)
		h.auditUserResolveFailure(req, clientID, providerID, err)
		return nil, false, false
	}
	return user, created, true
}

// carryFirstUpstreamIdentity stores provenance only when this callback establishes the local user.
// SingleLeg authorizations connect one backend and never establish the user, so the
// upstream they authenticate against must not become the token's sub_id source.
func carryFirstUpstreamIdentity(
	pending *storage.PendingAuthorization,
	verified session.UpstreamSubject,
) *storage.PendingAuthorization {
	if pending.ResolvedUserID != "" || pending.SingleLeg {
		return pending
	}
	if !verified.IsComplete() {
		return pending
	}
	clone := *pending
	clone.VerifiedUpstream = verified
	return &clone
}

// recordedUpstreamIdentity returns the identity a login stores for later sub_id
// disclosure, or the zero value when SubjectIdentifierAudiences is empty. It decides
// whether the login records the identity at all: that needs only a non-empty list,
// while token.go still requires every audience of a token to be listed before it
// discloses. Do not share a predicate with token.go's per-audience check.
func (h *Handler) recordedUpstreamIdentity(result *upstream.Identity) session.UpstreamSubject {
	if len(h.config.SubjectIdentifierAudiences) == 0 {
		return session.UpstreamSubject{}
	}
	return verifiedUpstreamIdentity(result)
}

// verifiedUpstreamIdentity returns the validated upstream identity, or the zero
// value when the identity is synthetic or any member is missing.
func verifiedUpstreamIdentity(identity *upstream.Identity) session.UpstreamSubject {
	if identity.Synthetic {
		return session.UpstreamSubject{}
	}
	verified := session.UpstreamSubject{
		Issuer:      identity.VerifiedIssuer,
		Subject:     identity.VerifiedSubject,
		StableClaim: identity.VerifiedStableClaim,
		StableValue: identity.VerifiedStableValue,
	}
	if !verified.IsComplete() {
		return session.UpstreamSubject{}
	}
	return verified
}

// writeAuthorizationResponse generates an authorization code and writes the redirect response.
// This uses fosite's WriteAuthorizeResponse for RFC 6749 compliant redirects with proper
// status codes (303 See Other) and cache headers.
func (h *Handler) writeAuthorizationResponse(
	ctx context.Context,
	w http.ResponseWriter,
	req *http.Request,
	pending *storage.PendingAuthorization,
	sessionID string,
	subject string,
	name string,
	email string,
) error {
	if pending.ConsentStage != storage.ConsentStageApproved {
		return errors.New("authorization has not been approved")
	}
	// Get the client from storage
	fositeClient, err := h.callbackClient(ctx, pending.ClientID)
	if err != nil {
		return err
	}

	// Create the session with IDP session reference, client ID, and user profile claims
	sess := session.New(subject, sessionID, pending.ClientID, session.UserClaims{
		Name:  name,
		Email: email,
	})
	sess.VerifiedUpstream = pending.VerifiedUpstream

	// Set expiration times
	now := time.Now()
	sess.SetExpiresAt(oauth2.AuthorizeCode, now.Add(h.config.AuthorizeCodeLifespan))
	sess.SetExpiresAt(oauth2.AccessToken, now.Add(h.config.AccessTokenLifespan))
	sess.SetExpiresAt(oauth2.RefreshToken, now.Add(h.config.RefreshTokenLifespan))

	// Build the authorization request form
	form := url.Values{
		"redirect_uri":          {pending.RedirectURI},
		"code_challenge":        {pending.PKCEChallenge},
		"code_challenge_method": {pending.PKCEMethod},
	}

	// Create an authorize request using oauth2
	authorizeRequest := oauth2.NewAuthorizeRequest()
	authorizeRequest.Form = form
	authorizeRequest.Client = fositeClient
	authorizeRequest.Session = sess
	authorizeRequest.RequestedAt = now
	authorizeRequest.ResponseTypes = oauth2.Arguments{"code"}
	authorizeRequest.State = pending.State // Set state for inclusion in redirect
	if pending.Resource != "" {
		authorizeRequest.SetRequestedAudience(oauth2.Arguments{pending.Resource})
		authorizeRequest.GrantAudience(pending.Resource)
	}

	// Parse the redirect URI - this was validated during authorization,
	// so a parse error here indicates storage corruption
	redirectURI, err := url.Parse(pending.RedirectURI)
	if err != nil {
		return fmt.Errorf("stored redirect URI is invalid: %w", err)
	}
	authorizeRequest.RedirectURI = redirectURI

	// Grant only scopes that the client is registered for.
	// This prevents elevation if a tampered authorize request smuggled extra scopes
	// into the pending authorization.
	clientScopes := fositeClient.GetScopes()
	for _, scope := range pending.Scopes {
		if oauth2.ExactScopeStrategy(clientScopes, scope) {
			authorizeRequest.RequestedScope = append(authorizeRequest.RequestedScope, scope)
			authorizeRequest.GrantedScope = append(authorizeRequest.GrantedScope, scope)
		} else {
			slog.Warn("filtered unregistered scope from authorization", //nolint:gosec // G706 - scope from server-side storage
				"scope", scope,
				"client_id", pending.ClientID,
			)
		}
	}

	// Generate the authorization response
	response, err := h.provider.NewAuthorizeResponse(ctx, authorizeRequest, sess)
	if err != nil {
		return err
	}

	// Only a successfully generated response may create a remembered browser session.
	h.maybeRememberConsent(ctx, w, pending, subject)

	// Write the redirect response using the provider's RFC 6749 compliant handler
	// This handles status code (303), cache headers, and URL building
	h.provider.WriteAuthorizeResponse(ctx, w, authorizeRequest, response)
	h.auditAuthCodeIssue(req, authorizeRequest, subject)
	return nil
}

// isUnresolvedClient reports whether a client lookup failed because the client
// could not be resolved, as opposed to a storage or transport failure. A
// transient CIMD fetch failure also surfaces as oauth2.ErrNotFound, so this does
// not mean the client was removed.
func isUnresolvedClient(err error) bool {
	return errors.Is(err, storage.ErrNotFound) || errors.Is(err, oauth2.ErrNotFound) ||
		errors.Is(err, oauth2.ErrInvalidClient)
}

// writePendingClientError answers a failed client lookup for a pending
// authorization: invalid_client for an unresolved client, 500 otherwise.
// This is a browser-facing endpoint, so the body is plain text rather than the
// JSON used on the token endpoints.
func writePendingClientError(w http.ResponseWriter, clientID string, err error) {
	if isUnresolvedClient(err) {
		slog.Debug("client for pending authorization could not be resolved", "client_id", clientID, "error", err)
		http.Error(w, "invalid_client: the client could not be resolved", http.StatusBadRequest)
		return
	}
	slog.Error("failed to resolve client for pending authorization", "client_id", clientID, "error", err)
	http.Error(w, "internal server error", http.StatusInternalServerError)
}

// buildAuthorizeRequesterFromPending creates the AuthorizeRequester for a pending
// authorization, used for error responses and to continue the authorization.
// It fails with the client lookup error instead of falling back to an empty
// client, so a removed client cannot go on to an upstream exchange. A nil
// requester with a nil error means the stored redirect URI is corrupt.
func (h *Handler) buildAuthorizeRequesterFromPending(
	ctx context.Context,
	pending *storage.PendingAuthorization,
) (oauth2.AuthorizeRequester, error) {
	client, err := h.callbackClient(ctx, pending.ClientID)
	if err != nil {
		return nil, err
	}
	ar := oauth2.NewAuthorizeRequest()
	ar.State = pending.State

	// Parse redirect URI - this was validated during authorization,
	// so failure indicates storage corruption
	redirectURI, err := url.Parse(pending.RedirectURI)
	if err != nil {
		slog.Error("stored redirect URI is invalid", //nolint:gosec // G706 - redirect URI from server-side storage
			"redirect_uri", pending.RedirectURI,
			"error", err,
		)
		return nil, nil
	}
	ar.RedirectURI = redirectURI

	ar.Client = client

	// ar.RedirectURI keeps the real dynamic-port URI from pending.RedirectURI.
	// fosite's own IsRedirectURIValid can't recognize "localhost" as loopback
	// any more than the original /authorize request could (see
	// rewriteLoopbackRedirectURI in authorize.go), so wrap here. Wrapping
	// unconditionally is safe because the wrapper's override only ever widens
	// validity (see loopbackAuthorizeRequester.IsRedirectURIValid), so a
	// non-loopback or confidential client keeps exactly the validity fosite
	// would have given it.
	return wrapLoopbackErrorRequester(ar, pending.RedirectURI), nil
}

// handleUpstreamError handles error responses from the upstream IDP.
// When the pending belongs to a non-first chain leg that canSkipCallbackLeg
// allows skipping (NonFatalSecondaryLegs), it records the leg as skipped and
// continues the walk (skipFailedCallbackLeg), which redirects to the next
// upstream or issues the authorization code. Otherwise it attempts to redirect
// the error to the client if possible, otherwise falls back to completing a
// pending device-flow login as denied (see tryDenyDeviceLoginOnUpstreamError),
// otherwise shows an error page.
func (h *Handler) handleUpstreamError(
	ctx context.Context,
	w http.ResponseWriter,
	req *http.Request,
	internalState string,
	errorParam string,
	errorDescription string,
) {
	slog.Warn("upstream IDP returned error", //nolint:gosec // G706: error params from upstream IDP response
		"error", errorParam,
		"error_description", errorDescription,
	)

	// Try to load pending authorization to redirect error to client
	if internalState != "" {
		pending, err := h.storage.LoadPendingAuthorization(ctx, internalState)
		switch {
		case err == nil && !h.callbackFromPendingUpstream(w, req, pending.UpstreamProviderName, pendingFlow(pending)):
			// An error response from another upstream must not end, or
			// consume, the leg of the upstream it was sent to (RFC 9207
			// section 2.4: do not assume it comes from the intended one).
			return
		case err == nil && pending.Connect != nil:
			// A connect ends on its own page, whatever the upstream said. Stored
			// tokens stay untouched, as for any other record.
			if h.consumeBoundPending(ctx, w, req, internalState, pending) == "" {
				slog.Debug("connect: upstream returned an error")
				h.auditPendingLoginFailure(req, pending, reasonUpstreamError)
				h.endConnect(w, req, false)
			}
			return
		case err == nil:
			// Delete only the single-use pending authorization. Deliberately do NOT touch
			// upstream tokens: the upstream IdP errored before this attempt exchanged a
			// code, so this attempt stored nothing. Under a (gateway, user)-keyed storage
			// decorator the only row at this provider is a credential from an earlier
			// successful authorization — e.g. canceling a re-connect (error=access_denied)
			// would otherwise disconnect the already-connected account — and earlier legs
			// are likewise the user's own valid tokens. Leave them all intact.
			if h.validateAndConsumePending(ctx, w, req, internalState, pending, storage.ConsentStageApproved) != "" {
				return
			}
			h.auditPendingLoginFailure(req, pending, reasonUpstreamError)
			ar, clientErr := h.buildAuthorizeRequesterFromPending(ctx, pending)
			if clientErr != nil {
				writePendingClientError(w, pending.ClientID, clientErr)
				return
			}
			if ar != nil && h.canSkipCallbackLeg(pending) {
				h.skipFailedCallbackLeg(ctx, w, req, ar, pending, legFailureIdPError)
				return
			}
			if ar != nil {
				// Use generic error hint to avoid exposing upstream IDP details to clients.
				// Detailed error information is logged above for server-side diagnostics.
				h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrAccessDenied.WithHint("upstream authentication failed"))
				return
			}
			// ar is nil means stored redirect URI was corrupt - fall through to error page
		case isNotFoundOrExpired(err):
			// internalState doesn't match a pending OAuth-client authorization --
			// it may belong to a device-flow login instead (e.g. the human clicked
			// "Deny" at the upstream IDP). See tryDenyDeviceLoginOnUpstreamError's
			// doc comment for why this fallback matters.
			if h.tryDenyDeviceLoginOnUpstreamError(ctx, w, req, internalState) {
				return
			}
		default:
			// A genuine backend failure must not be silently swallowed, even though
			// the response below is the same generic error either way.
			slog.Error("failed to load pending authorization on upstream error", "error", err)
		}
	}

	// Cannot redirect to client, show generic error page.
	// Detailed error information is logged above for server-side diagnostics.
	http.Error(w, "upstream authentication failed", http.StatusBadGateway)
}

// cleanupUpstreamTokens best-effort removes upstream tokens, one provider at a time. It
// is called from exactly one place: the confirmed identity-mismatch fail-closed, where
// the session's stored state is no longer trustworthy and the whole effective chain is
// torn down. Every other callback error path deliberately preserves upstream tokens — a
// transient storage/filter failure, a downstream response-write error, or a canceled
// leg does not invalidate the credentials collected so far, and under a storage
// decorator that re-keys tokens by (gateway, user) those credentials are the user's own
// live connector logins, not throwaway session state.
//
// It deletes per provider rather than calling the session-wide DeleteUpstreamTokens
// because that method carries no provider name: a (gateway, user)-keyed decorator cannot
// narrow a session-wide delete back to one chain and would delete every connector token
// the user holds on the gateway. Naming each provider lets such a decorator scope the
// delete to exactly the effective chain's providers, so a configured provider the filter
// excluded from the chain is never touched.
//
// Each name is checked against the configured upstream set before it is deleted, so a
// name that is not a configured upstream — e.g. from a corrupted or tampered pending
// row — is skipped rather than turned into a delete.
//
// providers is the effective chain whose upstream-token rows should be removed; empty
// entries and names outside the configured upstream set are skipped, and deleting an
// already-absent row is a no-op (the storage contract makes a missing-row delete
// non-fatal), so a repeated name is harmless. Errors are logged and swallowed — cleanup
// is best-effort and must not mask the original failure.
func (h *Handler) cleanupUpstreamTokens(ctx context.Context, sessionID string, providers []string) {
	for _, provider := range providers {
		if provider == "" {
			continue
		}
		// Only a configured upstream can legitimately have a stored token, so skip
		// anything else: it keeps a tampered chain entry from naming an arbitrary delete
		// target. The chain passed here is validateChain-checked, so this is a no-op in
		// normal operation — it is defense in depth for a corrupted pending row.
		if _, ok := h.upstreamByName(provider); !ok {
			continue
		}
		if err := h.storage.DeleteUpstreamTokensForProvider(ctx, sessionID, provider); err != nil {
			slog.Warn("failed to clean up upstream token for provider", //nolint:gosec // G706 - provider name from server-side chain state
				"provider", provider,
				"error", err,
			)
		}
	}
}

// continueChainOrComplete checks whether all upstream providers in the authorization
// chain have been satisfied. If so, it issues the authorization code and redirects
// to the client. If not, it redirects to the next upstream provider to continue
// the chain. Called after StoreUpstreamTokens succeeds for each leg, and, under
// NonFatalSecondaryLegs, after a non-first leg fails and is skipped (see
// skipFailedCallbackLeg). Legs in pending.SkippedUpstreams count as done.
//
// skip is non-nil only when the caller has just added a failed leg to
// pending.SkippedUpstreams; the skip is logged once the chain has validated, so a
// pending that is rejected leaves no skip record behind.
func (h *Handler) continueChainOrComplete(
	ctx context.Context,
	w http.ResponseWriter,
	req *http.Request,
	ar oauth2.AuthorizeRequester,
	pending *storage.PendingAuthorization,
	sessionID string,
	principal FilterPrincipal,
	skip *skippedLeg,
) {
	// subject is the canonical ToolHive user ID used for chain state, token keying,
	// and the cross-leg identity check. Note this is principal.GetCanonicalUserID(), NOT
	// principal.GetSubject() (which is the upstream provider's subject).
	subject := principal.GetCanonicalUserID()
	name := principal.GetName()
	email := principal.GetEmail()

	// SingleLeg authorizations intentionally bypass chain continuation: the caller
	// scoped this flow to one specific upstream (e.g. a UI-initiated "connect one
	// backend" request), so other configured-but-tokenless upstreams must not
	// hijack it into a full chain walk. Issue the authorization code immediately.
	//
	// On failure we deliberately do NOT delete the stored upstream tokens. The
	// leg's token was already fetched and stored validly before we got here; the
	// errors writeAuthorizationResponse can return are all server-side and
	// unrelated to that credential (client lookup, redirect-URI parse, or the provider
	// failing to mint the authorization code). Wiping a good upstream token would
	// force a needless re-auth on what is a retryable error, so we keep it and
	// just surface the failure to the client.
	if pending.SingleLeg {
		if err := h.writeAuthorizationResponse(ctx, w, req, pending, sessionID, subject, name, email); err != nil {
			slog.Error("failed to create authorization response", "error", err)
			h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrServerError.WithHint("failed to create authorization code"))
		}
		return
	}

	// Resolve the effective chain of upstreams to walk. The first leg computes it
	// (consulting the optional filter with this leg's request context); every
	// subsequent leg reuses the validated chain the first leg carried forward, so
	// the filter is not re-run per leg. A subsequent leg whose pending predates the
	// chain is rejected rather than recomputed against a later leg's context.
	chain, err := h.resolveChain(ctx, pending, principal)
	if err != nil {
		slog.Error("failed to resolve upstream chain", "error", err)
		// Preserve upstream tokens: a chain-resolution failure (a transient filter/Directory
		// blip, or a stale pending) does not invalidate the credentials collected so far, and
		// this is the issue's most-reachable trigger. Fail authorization without deleting.
		h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrServerError.WithHint("failed to determine authorization chain"))
		return
	}
	if skip != nil {
		logSkippedLeg(skip.provider, skip.failureClass)
	}

	// Walk to the next missing leg. A leg whose authorization URL cannot be built is
	// skipped when canSkipLeg allows it, and the walk moves on to the leg after it;
	// skipped only grows by distinct chain members, so the loop ends.
	skipped := slices.Clone(pending.SkippedUpstreams)
	for {
		nextProvider, err := h.nextMissingUpstream(ctx, sessionID, chain, skipped)
		if err != nil {
			slog.Error("failed to determine next upstream", "error", err)
			// Preserve upstream tokens: a transient chain-state read failure does not
			// invalidate the credentials collected so far. Fail authorization without deleting.
			h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrServerError.WithHint("failed to check authorization chain state"))
			return
		}
		if nextProvider == "" {
			h.completeChain(ctx, w, req, ar, pending, sessionID, chain, subject, name, email)
			return
		}
		if h.redirectToNextLeg(ctx, w, req, ar, pending, nextLeg{
			provider:  nextProvider,
			sessionID: sessionID,
			chain:     chain,
			skipped:   skipped,
			subject:   subject,
			name:      name,
			email:     email,
		}) {
			return
		}
		logSkippedLeg(nextProvider, legFailureAuthorizationURL)
		skipped = append(skipped, nextProvider)
	}
}

// completeChain runs once every leg of the chain is satisfied or skipped: it
// cross-checks the first leg's identity and issues the authorization code.
func (h *Handler) completeChain(
	ctx context.Context,
	w http.ResponseWriter,
	req *http.Request,
	ar oauth2.AuthorizeRequester,
	pending *storage.PendingAuthorization,
	sessionID string,
	chain []string,
	subject, name, email string,
) {
	if err := h.verifyChainIdentity(ctx, sessionID, chain, subject); err != nil {
		// verifyChainIdentity already logged the specific cause. It fails for two very
		// different reasons, and only one warrants deleting tokens:
		//   - a CONFIRMED identity mismatch: the session's stored state is no longer
		//     trustworthy, so fail closed and tear down the whole chain. This is the
		//     ONLY path in the callback that deletes upstream tokens.
		//   - a transient GetAllUpstreamTokens read failure: nothing is proven wrong,
		//     so preserve every credential and just fail this authorization.
		if errors.Is(err, errChainIdentityMismatch) {
			h.cleanupUpstreamTokens(ctx, sessionID, chain)
		}
		h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrServerError.WithHint("identity verification failed"))
		return
	}

	// Every leg is satisfied or skipped — issue authorization code
	if err := h.writeAuthorizationResponse(ctx, w, req, pending, sessionID, subject, name, email); err != nil {
		slog.Error("failed to create authorization response", "error", err)
		// Preserve upstream tokens: every leg is satisfied or skipped and the chain is
		// identity-verified, so the stored credentials are valid. Only the downstream
		// response write failed (client lookup / redirect parse / code generation),
		// which does not invalidate them —
		// matching the SingleLeg branch, which preserves tokens for this same class.
		h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrServerError.WithHint("failed to create authorization code"))
	}
}

// nextLeg is the chain state redirectToNextLeg carries into the next leg's
// pending authorization.
type nextLeg struct {
	provider  string
	sessionID string
	chain     []string
	skipped   []string
	subject   string
	name      string
	email     string
}

// redirectToNextLeg stores the pending authorization for next.provider and
// redirects the browser to that upstream. It returns true when it has written a
// response, either the redirect or an error. It returns false, having written
// nothing and left no pending behind, only when the leg's authorization URL could
// not be built and canSkipLeg allows skipping it; the caller then moves on.
func (h *Handler) redirectToNextLeg(
	ctx context.Context,
	w http.ResponseWriter,
	req *http.Request,
	ar oauth2.AuthorizeRequester,
	pending *storage.PendingAuthorization,
	next nextLeg,
) bool {
	// TODO: If the user abandons the flow here (closes browser), upstream tokens from
	// completed legs remain in storage until their TTL expires. Add cascading cleanup
	// when pending authorizations expire to also delete associated upstream tokens.
	secrets := newUpstreamAuthSecrets()
	binding := newBrowserBinding()
	nextPending := &storage.PendingAuthorization{
		// Carry client request fields
		ClientID:                pending.ClientID,
		RedirectURI:             pending.RedirectURI,
		State:                   pending.State,
		PKCEChallenge:           pending.PKCEChallenge,
		PKCEMethod:              pending.PKCEMethod,
		Scopes:                  pending.Scopes,
		Resource:                pending.Resource,
		ConsentStage:            pending.ConsentStage,
		RememberConsent:         pending.RememberConsent,
		FirstProviderSubject:    pending.FirstProviderSubject,
		ExpectedUserID:          pending.ExpectedUserID,
		ExpectedProviderSubject: pending.ExpectedProviderSubject,
		ConsentSessionDigest:    pending.ConsentSessionDigest,
		// Fresh per-leg secrets
		InternalState:        secrets.State,
		UpstreamPKCEVerifier: secrets.PKCEVerifier,
		UpstreamNonce:        secrets.Nonce,
		BrowserBindingHash:   binding.hash,
		// Chain state
		UpstreamProviderName: next.provider,
		SessionID:            next.sessionID,
		// Carry the effective chain forward so the filter is computed once, on the
		// first leg, and reused for every subsequent leg.
		ChainUpstreams: next.chain,
		// Carry the legs skipped so far so they are not prompted again.
		SkippedUpstreams: slices.Clone(next.skipped),
		// Carry resolved identity from first leg
		ResolvedUserID:    next.subject,
		ResolvedUserName:  next.name,
		ResolvedUserEmail: next.email,
		VerifiedUpstream:  pending.VerifiedUpstream,
		CreatedAt:         pending.CreatedAt,
	}

	if err := h.storage.StorePendingAuthorization(ctx, secrets.State, nextPending); err != nil {
		slog.Error("failed to store next chain leg", "error", err)
		// Preserve upstream tokens: failing to persist the next leg's pending does not
		// invalidate the credentials collected so far. Fail authorization without deleting.
		h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrServerError.WithHint("failed to continue authorization chain"))
		return true
	}

	// Build authorization URL for next upstream
	var authOpts []upstream.AuthorizationOption
	if secrets.Nonce != "" {
		authOpts = append(authOpts, upstream.WithAdditionalParams(map[string]string{"nonce": secrets.Nonce}))
	}
	nextUpstream, ok := h.upstreamByName(next.provider)
	if !ok {
		// Stays fatal on purpose: the chain names a provider that is not configured,
		// a chain/config inconsistency rather than a failure of the leg itself.
		slog.Error("next upstream provider not found", "provider", next.provider)
		_ = h.storage.DeletePendingAuthorization(ctx, secrets.State)
		// Preserve upstream tokens: a next-provider configuration error does not invalidate
		// the credentials collected so far. Fail authorization without deleting.
		h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrServerError.WithHint("upstream provider configuration error"))
		return true
	}
	nextURL, err := nextUpstream.AuthorizationURL(secrets.State, secrets.PKCEChallenge, authOpts...)
	if err != nil {
		// Best effort: the pending is unreachable without the URL that carries its
		// state, and storage expires it at its TTL if this delete fails.
		_ = h.storage.DeletePendingAuthorization(ctx, secrets.State)
		if h.canSkipLeg(pending, next.provider) {
			slog.Debug("skippable chain leg failed to build its authorization URL",
				"provider", next.provider, "error", err)
			return false
		}
		// Preserve upstream tokens: failing to build the next leg's authorization URL does
		// not invalidate the credentials collected so far, also when the next upstream is
		// an optional one that is still unavailable. Fail authorization without deleting.
		h.provider.WriteAuthorizeError(ctx, w, ar, authorizationURLError(next.provider, err))
		return true
	}

	// Fresh binding for the fresh state: the same browser must also complete
	// the next leg's callback. Set only once every failure path above is past,
	// so a failed leg leaves no cookie behind. The consumed leg's cookie is
	// left to expire.
	h.setBrowserBindingCookie(w, secrets.State, binding.value)
	http.Redirect(w, req, nextURL, http.StatusFound)
	return true
}

// Failure classes logged when a non-first chain leg is skipped under
// NonFatalSecondaryLegs.
const (
	// legFailureIdPError is an error the upstream IdP returned in place of a code.
	legFailureIdPError = "idp_error"
	// legFailureCodeExchange is a failed token request at the leg's callback.
	legFailureCodeExchange = "code_exchange"
	// legFailureIdentityResolution is a token response whose identity could not
	// be resolved or validated (for example an ID-token nonce or signature failure).
	legFailureIdentityResolution = "identity_resolution"
	// legFailureAuthorizationURL is a failure to build the leg's authorization URL.
	legFailureAuthorizationURL = "authorization_url"
)

// exchangeFailureClass names the failure class of an ExchangeCodeForIdentity
// error, telling a failed token request apart from a failed identity check.
func exchangeFailureClass(err error) string {
	if errors.Is(err, upstream.ErrIdentityResolutionFailed) {
		return legFailureIdentityResolution
	}
	return legFailureCodeExchange
}

// handleExchangeFailure answers a failed ExchangeCodeForIdentity on the
// callback for pending's leg: it skips the leg when canSkipCallbackLeg allows
// it, answers temporarily_unavailable when the leg's upstream is an optional
// one this replica has not resolved yet, and server_error otherwise.
func (h *Handler) handleExchangeFailure(
	ctx context.Context,
	w http.ResponseWriter,
	req *http.Request,
	ar oauth2.AuthorizeRequester,
	pending *storage.PendingAuthorization,
	err error,
) {
	h.auditPendingLoginFailure(req, pending, reasonExchangeFailed)
	if h.canSkipCallbackLeg(pending) {
		// The detail may echo the upstream's response, so it stays at DEBUG; the
		// skip itself is the operator-visible WARN, and its failure class says
		// whether the token request or the identity check failed.
		slog.Debug("skippable chain leg failed to exchange code or resolve identity",
			"provider", pending.UpstreamProviderName, "error", err)
		h.skipFailedCallbackLeg(ctx, w, req, ar, pending, exchangeFailureClass(err))
		return
	}
	// With shared storage, another replica may have sent the user to an
	// optional upstream that this replica has not resolved yet.
	if errors.Is(err, upstream.ErrUpstreamUnavailable) {
		h.provider.WriteAuthorizeError(ctx, w, ar, unavailableUpstreamError(pending.UpstreamProviderName))
		return
	}
	slog.Error("failed to exchange code or resolve identity",
		"error", err,
	)
	h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrServerError.WithHint("failed to exchange authorization code"))
}

// canSkipLeg reports whether a failure of provider may be skipped in the walk
// pending belongs to: NonFatalSecondaryLegs is set, the authorization is a chain
// walk rather than a SingleLeg one, and provider is not the first (identity)
// upstream. Checks that tie a callback to its browser run before any caller asks.
func (h *Handler) canSkipLeg(pending *storage.PendingAuthorization, provider string) bool {
	return h.config.NonFatalSecondaryLegs && !pending.SingleLeg &&
		len(h.upstreams) > 1 && provider != h.upstreams[0].Name
}

// canSkipCallbackLeg reports whether a failure on the callback for pending's own
// leg may be skipped. On top of canSkipLeg, the pending must belong to a
// subsequent leg (the first leg has resolved the user), so a callback that would
// establish the user is always fatal.
func (h *Handler) canSkipCallbackLeg(pending *storage.PendingAuthorization) bool {
	return pending.ResolvedUserID != "" && h.canSkipLeg(pending, pending.UpstreamProviderName)
}

// skipFailedCallbackLeg records pending's own leg as skipped and continues the
// walk from it, as a successful callback for that leg would, minus the token. The
// pending has already been loaded, bound to this browser, and consumed.
func (h *Handler) skipFailedCallbackLeg(
	ctx context.Context,
	w http.ResponseWriter,
	req *http.Request,
	ar oauth2.AuthorizeRequester,
	pending *storage.PendingAuthorization,
	failureClass string,
) {
	next := *pending
	next.SkippedUpstreams = append(slices.Clone(pending.SkippedUpstreams), pending.UpstreamProviderName)
	// Mirror CallbackHandler: chain-state storage reads resolve the user from context.
	ctx = serveridentity.WithCanonicalUser(ctx, pending.ResolvedUserID)
	h.continueChainOrComplete(ctx, w, req, ar, &next, pending.SessionID, filterPrincipal{
		canonicalUserID: pending.ResolvedUserID,
		name:            pending.ResolvedUserName,
		email:           pending.ResolvedUserEmail,
	}, &skippedLeg{provider: pending.UpstreamProviderName, failureClass: failureClass})
}

// skippedLeg names a leg skipped by skipFailedCallbackLeg and why, for the WARN
// continueChainOrComplete logs once the chain has validated.
type skippedLeg struct {
	provider     string
	failureClass string
}

// logSkippedLeg is the WARN line recording a skipped leg, logged once per leg. It
// names the provider and the failure class only: never a token, code, or user
// value. An IdP-error skip is also preceded by handleUpstreamError's existing
// "upstream IDP returned error" WARN, which runs before the pending is loaded.
func logSkippedLeg(provider, failureClass string) {
	slog.Warn("skipping failed upstream chain leg", //nolint:gosec // G706 - provider name from server-side chain state
		"provider", provider,
		"failure_class", failureClass,
	)
}

// errChainIdentityMismatch marks the defense-in-depth failure where a chain's first
// leg's stored token belongs to a different user than the one carried through the flow.
// verifyChainIdentity wraps it so the callback can distinguish a confirmed mismatch —
// the only condition that warrants deleting upstream tokens — from a transient storage
// read failure, which must preserve them.
var errChainIdentityMismatch = errors.New("chain identity mismatch")

// verifyChainIdentity is a defense-in-depth check run once every leg of the
// effective chain is satisfied. Despite the "chain" framing, it reconciles only
// the first leg: it confirms the identity provider's stored token (chain[0]) still
// belongs to the subject carried through the flow. Intermediate/later legs are
// deliberately NOT identity-checked — those are connect-this-backend flows whose
// upstream identity can legitimately differ from the first leg's user.
//
// subject MUST be the canonical ToolHive user ID resolved from the first leg's
// upstream via that provider's configured subject-claim mapping (the OIDC
// SubjectClaim, or the "sub" claim by default) and carried forward unchanged
// through PendingAuthorization.ResolvedUserID. The caller resolves it exactly once,
// on the first leg, from the claim-mapped upstream subject. This cross-checks it
// against firstTokens.UserID — the same canonical ID persisted when the first leg
// stored its tokens — so a first leg whose stored user disagrees with the carried
// subject is rejected.
//
// It gates on the effective chain rather than the raw config: chain[0] is always
// the first (required) upstream, so a chain the filter narrowed to just that
// upstream has no first-leg cross-check to run and the check is a no-op. Returns a
// non-nil error when the storage lookup fails or an identity mismatch is detected;
// the caller maps either to a server error.
func (h *Handler) verifyChainIdentity(ctx context.Context, sessionID string, chain []string, subject string) error {
	if len(chain) <= 1 {
		return nil
	}
	allTokens, err := h.storage.GetAllUpstreamTokens(ctx, sessionID)
	if err != nil {
		slog.Error("failed to load upstream tokens for chain identity check", "error", err)
		return fmt.Errorf("failed to load upstream tokens for identity check: %w", err)
	}
	firstProvider := chain[0]
	if firstTokens, ok := allTokens[firstProvider]; ok && firstTokens.UserID != subject {
		// Emit the mismatch as discrete slog fields — not folded into the returned
		// error string — so log pipelines can filter/alert on this defense-in-depth
		// check, matching the logging from before this check was extracted here.
		slog.Error("identity mismatch between chain state and stored tokens",
			"expected", subject,
			"got", firstTokens.UserID,
			"provider", firstProvider,
		)
		// Wrap the sentinel so the caller can tell a confirmed mismatch (tear down the
		// chain) apart from the storage-read failure above (preserve the tokens).
		return fmt.Errorf("%w on provider %q", errChainIdentityMismatch, firstProvider)
	}
	return nil
}
