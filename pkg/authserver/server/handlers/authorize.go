// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/oauth2"

	"github.com/stacklok/toolhive/pkg/authserver/internal/consentpolicy"
	"github.com/stacklok/toolhive/pkg/authserver/internal/oauth2jose"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/crypto"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// upstreamAuthSecrets holds cryptographic values needed for upstream IDP authorization.
type upstreamAuthSecrets struct {
	// State is the internal state for correlating the upstream callback.
	State string
	// PKCEVerifier is the code_verifier for upstream PKCE (RFC 7636).
	PKCEVerifier string
	// PKCEChallenge is the code_challenge derived from PKCEVerifier.
	PKCEChallenge string
	// Nonce is the OIDC nonce for ID token replay protection.
	Nonce string
}

// newUpstreamAuthSecrets generates all cryptographic secrets needed for upstream authorization.
func newUpstreamAuthSecrets() *upstreamAuthSecrets {
	verifier := crypto.GeneratePKCEVerifier()
	return &upstreamAuthSecrets{
		State:         rand.Text(),
		PKCEVerifier:  verifier,
		PKCEChallenge: crypto.ComputePKCEChallenge(verifier),
		Nonce:         rand.Text(),
	}
}

// MaxAuthorizeQueryLength is the longest raw query string /oauth/authorize
// accepts, in bytes. It bounds every attacker-supplied value the endpoint
// stores in a pending authorization, such as state and code_challenge. It
// matches the 8 KiB request-line limit common in reverse proxies (the nginx
// default), so a legitimate client cannot depend on a longer one.
const MaxAuthorizeQueryLength = 8 * 1024

// errAuthorizeRateLimited marks the error of a request the authorize limiter
// refused, so its audit event is a rate_limited refusal rather than the
// server error its 503 temporarily_unavailable answer would suggest.
var errAuthorizeRateLimited = errors.New("authorize rate limit exceeded")

// AuthorizeHandler handles GET /oauth/authorize requests.
// It validates the client's request, then displays ToolHive consent when required
// or redirects to an upstream provider for exempt or remembered requests.
func (h *Handler) AuthorizeHandler(w http.ResponseWriter, req *http.Request) {
	ctx := req.Context()

	// These checks do not look up the client, so they run first: running them
	// after a client-dependent rejection would answer differently for
	// configured and unknown clients.
	if h.rejectBeforeClientLookup(ctx, w, req) {
		return
	}
	// Back-channel-only clients must be indistinguishable from unknown clients
	// at this unauthenticated endpoint. This runs before redirect URI matching
	// (including the loopback matcher below), which would otherwise expose that
	// the client is configured through an invalid_request response.
	if h.rejectBackChannelOnlyAuthorizeClient(ctx, w, req) {
		return
	}

	// See rewriteLoopbackRedirectURI's doc comment for what this does and why.
	// Keep the parsed form before any rewrite so exemption checks can distinguish
	// an explicitly registered redirect from a rewritten or inferred value.
	var originalForm url.Values
	if err := req.ParseForm(); err == nil {
		originalForm = make(url.Values, len(req.Form))
		for key, values := range req.Form {
			originalForm[key] = slices.Clone(values)
		}
	}
	rewrittenFrom := h.rewriteLoopbackRedirectURI(ctx, req)

	// Let fosite validate everything: client_id, redirect_uri, response_type, PKCE, scopes
	ar, err := h.provider.NewAuthorizeRequest(ctx, req)
	// If the rewrite above fired, fosite validated (and stored) the
	// registered portless literal, not the dynamic port the client actually
	// requested. Wrapping ar restores the real listener as the error-redirect
	// target for every error path below -- see loopbackAuthorizeRequester's
	// doc comment for how -- not just a NewAuthorizeRequest failure.
	errAr := wrapLoopbackErrorRequester(ar, rewrittenFrom)
	if err != nil {
		h.writeAuthorizeRequestError(ctx, w, errAr, err)
		h.auditAuthorizeRefusal(req, err)
		return
	}

	// Extract validated data from the authorize request
	clientID := ar.GetClient().GetID()
	// Use the original requested redirect_uri (before the loopback rewrite above)
	// so the dynamic port survives into PendingAuthorization and everything
	// downstream. rewrittenFrom is only non-empty when a rewrite actually
	// happened; every other case falls through to ar.GetRedirectURI() unchanged.
	redirectURI := ar.GetRedirectURI().String()
	if rewrittenFrom != "" {
		redirectURI = rewrittenFrom
	}
	state := ar.GetState()
	codeChallenge := ar.GetRequestForm().Get("code_challenge")
	codeChallengeMethod := ar.GetRequestForm().Get("code_challenge_method")
	// Scope is a set (RFC 6749 section 3.3). Deduplicate so a repeated scope
	// cannot multiply the size of the stored pending authorization.
	scopes := registration.UnionScopes(ar.GetRequestedScopes(), nil)

	resource, err := h.admitAuthorization(ctx, ar)
	if err != nil {
		h.provider.WriteAuthorizeError(ctx, w, errAr, err)
		h.auditAuthorizeRefusal(req, err)
		return
	}

	slog.Debug("authorize request received",
		"client_id", clientID,
		"redirect_uri", redirectURI,
		"scope_count", len(scopes),
	)

	// Prepare the pending request before choosing the consent or upstream path;
	// beginUpstream persists its secret-bearing copy before redirecting.
	binding := newBrowserBinding()
	handle := rand.Text()
	pending := &storage.PendingAuthorization{
		ClientID: clientID, RedirectURI: redirectURI, State: state,
		PKCEChallenge: codeChallenge, PKCEMethod: codeChallengeMethod,
		Scopes: scopes, Resource: resource, ConsentStage: storage.ConsentStageAwaiting,
		BrowserBindingHash: binding.hash, UpstreamProviderName: h.upstreams[0].Name,
		SessionID: rand.Text(), CreatedAt: time.Now(),
	}
	promptConsent := promptRequiresConsent(ar.GetRequestForm())
	exempt := !promptConsent && h.consentExempt(ar, originalForm, rewrittenFrom)
	if len(h.consentExemptClientIDSet) > 0 {
		slog.Debug("consent exemption decision",
			"client_id", clientID,
			"exempt", exempt,
			"prompt_requires_consent", promptConsent,
		)
	}
	if !promptConsent {
		if exempt {
			pending.ConsentStage = storage.ConsentStageApproved
			if h.beginUpstream(ctx, w, req, errAr, pending) {
				h.auditAuthorizationStarted(req, pending)
			}
			return
		}
		if h.beginIfRemembered(ctx, w, req, errAr, pending, redirectURI, scopes, resource) {
			return
		}
	}
	if err := h.storage.StorePendingAuthorization(ctx, handle, pending); err != nil {
		slog.Error("failed to store pending authorization", "error", err)
		storeErr := oauth2.ErrServerError.WithHint("failed to store authorization request")
		h.provider.WriteAuthorizeError(ctx, w, errAr, storeErr)
		h.auditAuthorizeRefusal(req, storeErr)
		return
	}
	h.setBrowserBindingCookie(w, handle, binding.value)
	h.renderConsent(w, handle, pending, ar.GetClient())
	h.auditAuthorizationStarted(req, pending)
}

// admitAuthorization runs the last checks before a validated request stores a
// pending authorization, and returns the bound resource, or the error to
// answer the request with when one fails.
func (h *Handler) admitAuthorization(ctx context.Context, ar oauth2.AuthorizeRequester) (string, error) {
	// Token-only servers have no interactive authorization flow. Validation
	// before this deliberately still runs first, so client and redirect errors
	// retain their normal OAuth semantics.
	if h.tokenOnly {
		return "", oauth2.ErrUnsupportedResponseType
	}
	// Bind the resource while the client request is still being authorized.
	// Multi-audience deployments require an explicit choice before upstream login.
	resource, err := h.validateAuthorizationResource(ctx, ar)
	if err != nil {
		return "", err
	}
	// Spend a token only now, when every path below stores a pending
	// authorization: a request that failed validation stores nothing and must
	// not drain the bucket for legitimate users. The client and redirect_uri
	// are validated, so this is the RFC 6749 section 4.1.2.1 error redirect.
	if h.authorizeLimiter != nil && !h.authorizeLimiter.Allow() {
		return "", oauth2.ErrTemporarilyUnavailable.WithHint("Too many authorization requests, retry later.").
			WithWrap(errAuthorizeRateLimited)
	}
	return resource, nil
}

// validateAuthorizationResource resolves and validates the requested resource
// before authorization continues to consent or upstream authentication. It
// returns the error to answer the request with when the resource is refused.
func (h *Handler) validateAuthorizationResource(ctx context.Context, ar oauth2.AuthorizeRequester) (string, error) {
	resources := ar.GetRequestForm()["resource"]
	if len(resources) > 1 || (len(resources) == 1 && resources[0] == "") {
		return "", server.ErrInvalidTarget.WithHint("Exactly one non-empty resource is required")
	}
	resource := ""
	if len(resources) == 1 {
		resource = resources[0]
	} else if len(h.config.AllowedAudiences) == 1 {
		resource = h.config.AllowedAudiences[0]
	} else {
		return "", server.ErrInvalidTarget.WithHint("Specify one resource for this authorization")
	}
	if resource == "" {
		return "", server.ErrInvalidTarget.WithHint("No resource audience is configured")
	}
	if err := server.ValidateAudienceURI(resource); err != nil {
		return "", err
	}
	if err := server.ValidateAudienceAllowed(resource, h.config.AllowedAudiences); err != nil {
		return "", err
	}
	if err := server.ValidateClientAudience(resource, ar.GetClient(), h.config.GetAudienceStrategy(ctx)); err != nil {
		return "", err
	}
	return resource, nil
}

// beginIfRemembered skips the consent page when a covering server-side approval
// exists and reports whether it answered the request. Callers must apply
// promptRequiresConsent before reaching this remembered-consent lookup.
func (h *Handler) beginIfRemembered(ctx context.Context, w http.ResponseWriter, req *http.Request,
	errAr oauth2.AuthorizeRequester, pending *storage.PendingAuthorization,
	redirectURI string, scopes []string, resource string) bool {
	// Only a covering server-side approval can bypass the consent page.
	remembered, digest, err := h.coveringConsent(ctx, req, errAr.GetClient(), redirectURI, scopes, resource)
	if err != nil {
		slog.Error("failed to load remembered consent", "error", err)
		h.provider.WriteAuthorizeError(ctx, w, errAr, oauth2.ErrServerError)
		h.auditAuthorizeRefusal(req, oauth2.ErrServerError)
		return true
	}
	if remembered == nil {
		return false
	}
	pending.ConsentStage = storage.ConsentStageApproved
	pending.ExpectedUserID = remembered.UserID
	pending.ExpectedProviderSubject = remembered.ProviderSubject
	pending.ConsentSessionDigest = digest
	if h.beginUpstream(ctx, w, req, errAr, pending) {
		h.auditAuthorizationStarted(req, pending)
	}
	return true
}

// promptRequiresConsent reports whether any prompt parameter contains consent.
func promptRequiresConsent(form url.Values) bool {
	for _, prompt := range form["prompt"] {
		for _, token := range strings.Fields(prompt) {
			if token == "consent" {
				return true
			}
		}
	}
	return false
}

// consentExempt reports whether this authorization request meets every runtime
// exemption condition: the client is allowlisted, confidential, interactive,
// supports the authorization-code grant and code response type, and has a
// registered redirect; the request asks for exactly code, supplies exactly one
// non-empty redirect explicitly, that redirect is registered and equals Fosite's
// validated final redirect, and no loopback redirect rewrite occurred.
func (h *Handler) consentExempt(
	ar oauth2.AuthorizeRequester, originalForm url.Values, rewrittenFrom string,
) bool {
	client := ar.GetClient()
	if client == nil || !ar.GetResponseTypes().ExactOne(oauthproto.ResponseTypeCode) {
		return false
	}
	if _, ok := h.consentExemptClientIDSet[client.GetID()]; !ok || !consentpolicy.IsEligibleClient(client) {
		return false
	}
	redirectURIs := originalForm["redirect_uri"]
	return rewrittenFrom == "" && len(redirectURIs) == 1 && redirectURIs[0] != "" &&
		slices.Contains(client.GetRedirectURIs(), redirectURIs[0]) &&
		ar.GetRedirectURI().String() == redirectURIs[0]
}

// beginUpstream starts an approved request using fresh per-leg secrets. It
// reports whether it redirected the browser upstream; when it did not, it has
// already answered with the error.
func (h *Handler) beginUpstream(ctx context.Context, w http.ResponseWriter, req *http.Request,
	ar oauth2.AuthorizeRequester, pending *storage.PendingAuthorization,
) bool {
	provider, ok := h.upstreamByName(pending.UpstreamProviderName)
	if !ok {
		h.provider.WriteAuthorizeError(ctx, w, ar, oauth2.ErrServerError.WithHint("upstream provider not configured"))
		return false
	}
	leg, rfcErr, err := h.startUpstreamLeg(ctx, provider, pending)
	if err != nil {
		h.provider.WriteAuthorizeError(ctx, w, ar, rfcErr)
		return false
	}
	h.setBrowserBindingCookie(w, leg.state, leg.bindingValue)
	http.Redirect(w, req, leg.redirectURL, http.StatusSeeOther)
	return true
}

// upstreamLegStart is a stored pending authorization and the browser redirect
// that continues it.
type upstreamLegStart struct {
	state        string
	bindingValue string
	redirectURL  string
}

// startUpstreamLeg stores a copy of pending under fresh per-leg secrets and
// builds the upstream authorization URL. On failure it returns the error the
// caller shows, and nothing is left stored.
func (h *Handler) startUpstreamLeg(
	ctx context.Context, provider upstream.OAuth2Provider, pending *storage.PendingAuthorization,
) (*upstreamLegStart, *oauth2.RFC6749Error, error) {
	secrets := newUpstreamAuthSecrets()
	binding := newBrowserBinding()
	next := *pending
	next.InternalState = secrets.State
	next.UpstreamPKCEVerifier = secrets.PKCEVerifier
	next.UpstreamNonce = secrets.Nonce
	next.BrowserBindingHash = binding.hash
	if err := h.storage.StorePendingAuthorization(ctx, secrets.State, &next); err != nil {
		slog.Error("failed to store pending authorization", "error", err)
		return nil, oauth2.ErrServerError.WithHint("failed to store authorization request"), err
	}
	var authOpts []upstream.AuthorizationOption
	if secrets.Nonce != "" {
		authOpts = append(authOpts, upstream.WithAdditionalParams(map[string]string{"nonce": secrets.Nonce}))
	}
	upstreamURL, err := provider.AuthorizationURL(secrets.State, secrets.PKCEChallenge, authOpts...)
	if err != nil {
		_ = h.storage.DeletePendingAuthorization(ctx, secrets.State)
		return nil, authorizationURLError(pending.UpstreamProviderName, err), err
	}
	return &upstreamLegStart{state: secrets.State, bindingValue: binding.value, redirectURL: upstreamURL}, nil, nil
}

// authorizationURLError logs a failed AuthorizationURL for the named upstream
// and returns the error to send to the client: unavailableUpstreamError for an
// optional upstream that is still unavailable, server_error for anything else.
func authorizationURLError(upstreamName string, err error) *oauth2.RFC6749Error {
	if errors.Is(err, upstream.ErrUpstreamUnavailable) {
		return unavailableUpstreamError(upstreamName)
	}
	slog.Error("failed to build upstream authorization URL", "upstream", upstreamName, "error", err)
	return oauth2.ErrServerError.WithHint("failed to build authorization URL")
}

// unavailableUpstreamError returns the error for a request that reached an
// optional upstream whose provider is still unavailable after a failed
// startup discovery: temporarily_unavailable naming the upstream, so the
// client can tell a transient outage from a server fault. Every path that
// reaches the placeholder (the authorization URL of the first or a later leg,
// and the code exchange on the callback) answers the same way. It logs at
// DEBUG only: the outage is already logged at WARN at startup and
// periodically while it is retried, and a caller can trigger this line at
// request rate.
func unavailableUpstreamError(upstreamName string) *oauth2.RFC6749Error {
	slog.Debug("refused authorization through an unavailable optional upstream",
		"upstream", upstreamName)
	// The configured name, not DisplayName: names are validated DNS labels,
	// while DisplayName is free text that is only sanitized where the
	// consent page renders it.
	return oauth2.ErrTemporarilyUnavailable.WithHintf(
		"The upstream identity provider %q is temporarily unavailable.", upstreamName)
}

// writeAuthorizeRequestError answers a failed NewAuthorizeRequest: 429 when the
// CIMD fetch limiter refused the client lookup, the provider's error response
// otherwise.
func (h *Handler) writeAuthorizeRequestError(
	ctx context.Context, w http.ResponseWriter, ar oauth2.AuthorizeRequester, err error,
) {
	if errors.Is(err, storage.ErrCIMDRateLimited) {
		writeCIMDRateLimited(w)
		return
	}
	h.provider.WriteAuthorizeError(ctx, w, ar, err)
}

// rejectBackChannelOnlyAuthorizeClient rejects any client that has no
// interactive /authorize flow (see consentpolicy.IsBackChannelOnlyClient), which
// includes every client without the authorization_code grant, whether
// configured, DCR or CIMD, before the provider validates redirect_uri. It returns
// false for unknown clients so the provider retains responsibility for its normal
// client lookup and error handling.
//
// RFC 6749 section 4.1.2.1 would answer a known client that may not use this
// grant with unauthorized_client. invalid_client without a redirect is returned
// deliberately: it matches the answer for an unknown client, so the response
// does not reveal whether the client ID exists.
func (h *Handler) rejectBackChannelOnlyAuthorizeClient(ctx context.Context, w http.ResponseWriter, req *http.Request) bool {
	if err := req.ParseForm(); err != nil {
		return false
	}
	clientID := req.Form.Get("client_id")
	if clientID == "" {
		return false
	}
	client, err := h.storage.GetClient(ctx, clientID)
	if err != nil || client == nil || !consentpolicy.IsBackChannelOnlyClient(client) {
		return false
	}
	authorizeRequest := oauth2.NewAuthorizeRequest()
	authorizeRequest.Client = client
	refusal := oauth2.ErrInvalidClient.WithHint("The requested OAuth 2.0 Client does not exist.")
	h.provider.WriteAuthorizeError(ctx, w, authorizeRequest, refusal)
	h.auditAuthorizeRefusal(req, refusal)
	return true
}

// rejectUnsafeRequestObject refuses an OpenID Connect request object that
// oauth2jose.IsUnsafeJWS flags, before the OAuth2 provider parses it.
// Every value of a repeated request parameter is checked, and the check does
// not depend on the openid scope that the provider consults, so a difference in how
// the two read the form cannot let an unsafe value through. The error is
// written without a redirect because neither the client nor its redirect_uri
// has been validated yet.
func (h *Handler) rejectUnsafeRequestObject(ctx context.Context, w http.ResponseWriter, req *http.Request) bool {
	// ParseForm's error is ignored on purpose. net/http still fills req.Form
	// with every pair that parsed (e.g. "request" in "?request=a.b.c&x=%zz")
	// and returns only the first error. The provider never sees that error: its
	// ParseMultipartForm call skips ParseForm once req.Form is set, and it
	// reads those pairs. So the check must read them too.
	_ = req.ParseForm()
	if !slices.ContainsFunc(req.Form["request"], oauth2jose.IsUnsafeJWS) {
		return false
	}
	slog.Warn("rejected request object that is not a compact JWS with a short JSON header, a JSON payload and no embedded key")
	refusal := oauth2.ErrInvalidRequestObject.WithHintf(
		"The request object must be a compact JWS with a JSON header and payload, a protected header of at most %d "+
			"characters, and no embedded JSON Web Key.", oauthproto.MaxJWSHeaderLength)
	h.provider.WriteAuthorizeError(ctx, w, oauth2.NewAuthorizeRequest(), refusal)
	h.auditAuthorizeRefusal(req, refusal)
	return true
}

// rejectBeforeClientLookup runs the authorize checks that do not depend on
// the client and reports whether one of them answered the request. The query
// length is checked first, so a request object in the query is at most
// MaxAuthorizeQueryLength long when rejectUnsafeRequestObject decodes it.
func (h *Handler) rejectBeforeClientLookup(ctx context.Context, w http.ResponseWriter, req *http.Request) bool {
	return h.rejectOversizedAuthorizeQuery(ctx, w, req) || h.rejectUnsafeRequestObject(ctx, w, req)
}

// rejectOversizedAuthorizeQuery answers a request whose query exceeds
// MaxAuthorizeQueryLength with invalid_request and reports whether it did.
// It runs before the client is looked up, and the error is written directly
// rather than redirected: the client and redirect_uri are not yet
// validated, and redirecting would echo the oversized state.
func (h *Handler) rejectOversizedAuthorizeQuery(ctx context.Context, w http.ResponseWriter, req *http.Request) bool {
	if len(req.URL.RawQuery) <= MaxAuthorizeQueryLength {
		return false
	}
	// WARN on purpose although a caller can trigger it: this is a
	// request-shape rejection and the operator-visible signal, like the
	// multipart and request-object rejections. No request value is logged.
	slog.Warn("rejected authorization request with oversized query",
		"query_length", len(req.URL.RawQuery), "max", MaxAuthorizeQueryLength)
	refusal := oauth2.ErrInvalidRequest.WithHintf("The query string must not exceed %d bytes.", MaxAuthorizeQueryLength)
	h.provider.WriteAuthorizeError(ctx, w, oauth2.NewAuthorizeRequest(), refusal)
	h.auditAuthorizeRefusal(req, refusal)
	return true
}

// loopbackAuthorizeRequester wraps a fosite.AuthorizeRequester to make the
// client's real, dynamic-port loopback redirect_uri the error-redirect target
// for fosite's WriteAuthorizeError, instead of the registered portless
// literal that rewriteLoopbackRedirectURI substituted for validation.
//
// WriteAuthorizeError touches the requester only through the
// fosite.AuthorizeRequester interface (GetResponseMode, IsRedirectURIValid,
// GetRedirectURI, GetState, plus a G11NContext type-assertion covered below)
// -- it never type-asserts to the concrete *fosite.AuthorizeRequest -- so an
// embedding wrapper survives it intact.
//
// Overriding GetRedirectURI is the only way to restore the dynamic port:
// fosite.AuthorizeRequester has no SetRedirectURI method, and RedirectURI is
// a plain field on the concrete *fosite.AuthorizeRequest, so it can't be
// mutated back without a concrete-type assertion.
//
// Overriding IsRedirectURIValid is required alongside it: WriteAuthorizeError
// gates the redirect on this check, and fosite's own implementation cannot
// recognize "localhost" as loopback any more than the original /authorize
// request could -- it would reject the dynamic-port URI and fall back to a
// bare JSON body. The override only ever widens fosite's own answer with the
// loopback matcher's; see the method's doc comment for why it can't narrow.
//
// Known side effect: fosite's getLangFromRequester (i18n_helper.go) type-
// asserts the requester to fosite.G11NContext to read GetLang(), which lives
// on the embedded concrete *fosite.Request, not on the AuthorizeRequester
// interface -- so the wrapper always falls back to language.English. This is
// harmless here because no MessageCatalog is configured on the provider, but
// it's a real behavioural difference from an unwrapped requester.
type loopbackAuthorizeRequester struct {
	oauth2.AuthorizeRequester
	// redirectURI is the client's real, requested dynamic-port URI.
	redirectURI *url.URL
}

// wrapLoopbackErrorRequester wraps ar in loopbackAuthorizeRequester when
// rewrittenFrom is non-empty (i.e. rewriteLoopbackRedirectURI fired), so a
// later validation failure redirects the error to the client's real listener
// instead of the registered portless placeholder. Returns ar unwrapped when
// no rewrite happened, or when rewrittenFrom fails to parse.
func wrapLoopbackErrorRequester(ar oauth2.AuthorizeRequester, rewrittenFrom string) oauth2.AuthorizeRequester {
	if rewrittenFrom == "" {
		return ar
	}
	parsed, err := url.Parse(rewrittenFrom)
	if err != nil {
		return ar
	}
	return &loopbackAuthorizeRequester{AuthorizeRequester: ar, redirectURI: parsed}
}

// IsRedirectURIValid may only ever WIDEN what fosite considers a valid
// redirect target, never narrow it: it first defers to the embedded
// requester's own check, and falls back to the loopback matcher only when
// that check says no. Narrowing would stop WriteAuthorizeError from
// delivering an error to a client whose redirect_uri fosite's own logic
// would have accepted on its own -- degrading a proper error redirect to a
// bare JSON body.
//
// The fallback adds exactly the "localhost" dynamic-port case fosite's own
// matcher cannot recognize (see rewriteLoopbackRedirectURI). It cannot be
// the sole check: registration.RegisteredLoopbackRedirectURI is
// public-clients-only (it early-returns false for any confidential client),
// so relying on it alone would reject confidential clients that fosite's
// own check would have validated.
func (r *loopbackAuthorizeRequester) IsRedirectURIValid() bool {
	if r.AuthorizeRequester.IsRedirectURIValid() {
		return true
	}
	client := r.GetClient()
	if client == nil {
		return false
	}
	_, ok := registration.RegisteredLoopbackRedirectURI(client, r.redirectURI.String())
	return ok
}

// GetRedirectURI returns a copy of redirectURI, never the stored pointer:
// WriteAuthorizeError mutates the returned *url.URL in place (clearing
// Fragment, overwriting RawQuery), which would otherwise corrupt
// r.redirectURI on first use.
func (r *loopbackAuthorizeRequester) GetRedirectURI() *url.URL {
	u := *r.redirectURI
	return &u
}

// logClientLookupFailure logs a GetClient failure from rewriteLoopbackRedirectURI
// at a level determined by the error: Debug for a not-found client (an
// unknown client_id is ordinary traffic on this unauthenticated endpoint --
// any caller can send a random client_id alongside a localhost redirect_uri,
// so logging every one at Warn would make log flooding trivial) and Warn for
// any other error, which indicates an actual backend problem worth surfacing.
//
// Both storage.ErrNotFound and fosite.ErrNotFound are checked: an opaque
// DCR-issued client_id not-found comes back wrapping storage.ErrNotFound, but
// a CIMD client_id (an https:// URL resolved live via
// CIMDStorageDecorator.fetch) that fails to resolve wraps fosite.ErrNotFound
// instead -- the same log-flooding risk exists for a caller who sends a
// bogus or unreachable CIMD URL as client_id.
func logClientLookupFailure(ctx context.Context, clientID string, err error) {
	level := slog.LevelWarn
	if errors.Is(err, storage.ErrNotFound) || errors.Is(err, oauth2.ErrNotFound) {
		level = slog.LevelDebug
	}
	slog.Log(ctx, level, "failed to look up client for loopback redirect_uri rewrite",
		"client_id", clientID,
		"error", err,
	)
}

// rewriteLoopbackRedirectURI checks whether req's redirect_uri is a genuine
// RFC 8252 §7.3 loopback dynamic-port match against a client's registered
// redirect_uri (via registration.RegisteredLoopbackRedirectURI, so this works
// regardless of which concrete fosite.Client type the storage backend
// returns) and, if so, rewrites req.Form's redirect_uri to the registered
// (portless) literal so fosite's exact-match validation accepts it. It
// returns the original requested redirect_uri if a rewrite was made, or ""
// otherwise (including when req.Form can't be parsed, the client can't be
// resolved, isn't a loopback client, or the hostname is an IP literal --
// fosite's own validation and native loopback matching handle those cases
// as they do today).
//
// Why this rewrite exists at all: fosite has no client-side hook for
// "localhost" loopback matching (see registration.RegisteredLoopbackRedirectURI)
// -- it only matches redirect_uri by exact string equality against a client's registered
// URIs (checked first) or its own IP-literal-only loopback exception, so this
// rewrite is what makes fosite's exact-match branch accept a "localhost"
// dynamic-port request. See loopbackAuthorizeRequester above for how the
// error path recovers the dynamic port that this rewrite hides from fosite.
func (h *Handler) rewriteLoopbackRedirectURI(ctx context.Context, req *http.Request) string {
	if err := req.ParseForm(); err != nil {
		return ""
	}

	requestedRedirectURI := req.Form.Get("redirect_uri")
	clientID := req.Form.Get("client_id")
	if requestedRedirectURI == "" || clientID == "" {
		return ""
	}

	// Cheap, storage-free pre-check before doing a second client lookup (on top
	// of fosite's own internal one): a rewrite can only ever be needed for an
	// http redirect_uri whose hostname is "localhost" specifically. IP
	// literals (127.0.0.1, [::1]) are intentionally excluded: fosite's own
	// isMatchingAsLoopback already matches those natively, dynamic port and
	// all, on both success and error paths, so treating them as needing the
	// rewrite below would only add risk for no benefit. This also keeps the
	// extra storage lookup below off the common case (non-loopback
	// redirect_uris), narrowing its cost/availability impact to genuine
	// "localhost" loopback requests only.
	parsed, err := url.Parse(requestedRedirectURI)
	if err != nil || parsed.Scheme != "http" || !registration.IsLocalhostHostname(parsed.Hostname()) {
		return ""
	}

	// A lookup error here is not necessarily fatal to the request: fosite's
	// own independent lookup below can still succeed and validate the
	// (unrewritten) redirect_uri normally. It only becomes user-visible as a
	// generic "redirect_uri does not match any pre-registered redirect urls"
	// when BOTH lookups fail, or when this is a transient error (e.g. a
	// storage timeout) that fosite's second lookup doesn't hit -- in which
	// case the rewrite silently never happens. Log it so that case is
	// diagnosable; client_id is not a secret.
	client, err := h.storage.GetClient(ctx, clientID)
	if err != nil {
		logClientLookupFailure(ctx, clientID, err)
		return ""
	}

	registered, ok := registration.RegisteredLoopbackRedirectURI(client, requestedRedirectURI)
	if !ok || registered == requestedRedirectURI {
		return ""
	}

	req.Form.Set("redirect_uri", registered)
	return requestedRedirectURI
}
