// Copyright 2025 Stacklok, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package handlers

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/go-chi/chi/v5"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	"golang.org/x/time/rate"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/authserver/authaudit"
	"github.com/stacklok/toolhive/pkg/authserver/internal/consentpolicy"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
	"github.com/stacklok/toolhive/pkg/authserver/upstreamfilter"
)

// NamedUpstream pairs a logical provider name with its OAuth2Provider implementation.
// The name is used as the storage key and must be unique within the upstream slice.
type NamedUpstream struct {
	Name string
	// DisplayName is an optional human-readable label shown on the consent page.
	// It is display-only: never compared, stored, or used to route.
	DisplayName string
	Provider    upstream.OAuth2Provider
	// Issuer and SubjectClaim identify the upstream authority and subject
	// extraction rule bound onto provider-identity rows for this upstream.
	// Either both are set or both are empty.
	Issuer       string
	SubjectClaim string
	// CallbackRoute is the callback route this upstream's redirect_uri points
	// at, as CallbackRoute derives it: CallbackPath or CallbackPath+"/{name}".
	// Empty means CallbackPath; any other value matches no request, so that
	// upstream's legs never complete. With two or more upstreams,
	// CallbackHandler completes a leg only when the response arrives on the
	// route of the upstream it was sent to and its iss, if any, names no other
	// upstream (see callbackFromPendingUpstream).
	CallbackRoute string
}

// callbackRoute returns u.CallbackRoute, or CallbackPath when it is empty.
func (u *NamedUpstream) callbackRoute() string {
	if u.CallbackRoute == "" {
		return CallbackPath
	}
	return u.CallbackRoute
}

// Handler provides HTTP handlers for the OAuth authorization server endpoints.
type Handler struct {
	provider  oauth2.Provider
	config    *server.AuthorizationServerConfig
	storage   storage.Storage
	upstreams []NamedUpstream
	// continuationFallback is the client store below the CIMD decorator (the
	// client-admission layer when present, else the innermost store; see
	// storage.ClientStoreBelowCIMD), selected once at construction.
	// callbackClient reads it only when the CIMD fetch limiter refuses the
	// ordinary lookup.
	continuationFallback oauth2.ClientManager
	// tokenOnly is derived at construction from the absence of upstreams and is
	// the single source of truth for token-only capability behavior.
	tokenOnly    bool
	userResolver *UserResolver
	// refresher, when set, lets nextMissingUpstream transparently refresh an
	// expired upstream leg during chain evaluation instead of re-prompting. Nil
	// when no refresher is configured; an expired leg is then treated as missing.
	refresher storage.UpstreamTokenRefresher
	// userKeyedUpstreamStorage is derived from h.storage: set when it keys upstream rows by the
	// canonical user, so one row is shared by all of a user's clients. It
	// changes how a login preserves a prior refresh token (storeWithCarryForward).
	userKeyedUpstreamStorage bool
	// connectReturnURL is populated by WithConnectReturnURL until NewHandler
	// validates it and derives the two result URLs; endConnect redirects to
	// them instead of rendering a page when set.
	connectReturnURL string
	connectedURL     string
	notConnectedURL  string
	// connectEntryPoint is set by WithConnectEntryPoint; with user-keyed upstream
	// storage it opens the connect route (see Connectable).
	connectEntryPoint bool
	// filter, when set, narrows the authorization chain to a subset of the
	// configured upstreams once the first leg resolves. Nil when no filter is
	// configured; the chain then walks all configured upstreams as before.
	filter upstreamfilter.UpstreamFilter
	// consentExemptClientIDs is populated by WithConsentExemptClientIDs until
	// constructor validation builds consentExemptClientIDSet.
	consentExemptClientIDs   []string
	consentExemptClientIDSet map[string]struct{}
	// registerLimiter bounds the unauthenticated /oauth/register endpoint,
	// which mints persisted state on every call. Per-process, not per-IP: the
	// goal is to cap storage growth and log volume, not to be fair between
	// callers (per-IP limiting behind a shared NAT or proxy would either
	// under- or over-count, and X-Forwarded-For is attacker-controlled without
	// a trusted proxy list). Because the limit lives on this per-process field,
	// running N replicas multiplies the effective rate by N — size the
	// configured rate with replica count in mind. DefaultRegisterRate and
	// DefaultRegisterBurst unless WithRegisterRateLimit overrides them. Nil in
	// tests that construct Handler directly; OAuthRoutes tolerates nil by
	// skipping the gate.
	registerLimiter *rate.Limiter
	// authorizeLimiter bounds how fast /oauth/authorize stores pending
	// authorizations. AuthorizeHandler spends a token only on a request that
	// passed validation and is about to store one, so malformed or
	// unknown-client requests cannot drain it. Per-process for the same
	// reasons as registerLimiter, and because a per-process rate times
	// DefaultPendingAuthorizationTTL is a hard bound on the pending
	// authorizations one replica can create; a per-IP bucket gives no such
	// bound against a caller with many addresses. DefaultAuthorizeRate and
	// DefaultAuthorizeBurst unless WithAuthorizeRateLimit overrides them. Nil
	// in tests that construct Handler directly, which skips the limit.
	authorizeLimiter *rate.Limiter
	// connectLimiter bounds how fast /oauth/connect stores pending
	// authorizations. It is separate from authorizeLimiter because the route
	// needs no authentication before it stores a record, so sharing one bucket
	// would let anonymous GETs here starve sign-in at /oauth/authorize. It has
	// the same per-process semantics and the same default rate and burst.
	connectLimiter *rate.Limiter
	// meterProvider supplies dcrMetrics. otel.GetMeterProvider() unless
	// WithMeterProvider overrides it.
	meterProvider metric.MeterProvider
	// dcrMetrics counts DCR cap rejections and reports the live DCR client
	// count. Nil in tests that construct Handler directly; its methods
	// tolerate a nil receiver.
	dcrMetrics *dcrMetrics
	// capacityWarner logs DCR cap rejections at WARN, bounded by time. Nil in
	// tests that construct Handler directly; its methods tolerate a nil
	// receiver.
	capacityWarner *capacityWarner
	// deviceAuthorizationLimiter bounds the unauthenticated
	// /oauth/device_authorization endpoint, which mints persisted state
	// (a device_code/user_code pair) on every call, exactly like
	// /oauth/register. Same default rate and same per-process (not per-IP)
	// reasoning as registerLimiter. DeviceAuthorizationHandler refuses early
	// when the bucket is empty, but spends a token only on a request that
	// passed validation and is about to store a device request, so invalid
	// requests cannot drain it. Nil when device flow is
	// disabled, and in tests that construct Handler directly, which skips the
	// limit.
	deviceAuthorizationLimiter *rate.Limiter
	// deviceCodeInterval is the minimum time a device-flow client must wait
	// between polls of the token endpoint, and the value advertised in the
	// device authorization response's "interval" field. Set from
	// config.DeviceCodeInterval at construction, falling back to
	// server.DefaultDeviceCodeInterval when that is zero.
	deviceCodeInterval time.Duration
	// deviceStorage is storage's storage.DeviceCodeStorage capability,
	// resolved once via storage.Unwrap(stor).(storage.DeviceCodeStorage) at
	// construction time -- storage.Storage deliberately does NOT embed
	// DeviceCodeStorage (see that interface's contract there), and CIMD/SPIFFE
	// decorators only implement the narrower Storage interface they wrap, so
	// the unwrap is needed to reach a decorated backend's underlying
	// MemoryStorage/RedisStorage. DeviceAuthorizationHandler goes through this
	// field instead of storage directly. Nil when device flow is disabled;
	// OAuthRoutes never registers DeviceAuthorizationHandler in that case, so
	// it is never dereferenced.
	deviceStorage     storage.DeviceCodeStorage
	rememberedStorage storage.RememberedConsentStorage
	// deviceVerificationLimiter bounds the unauthenticated POST /oauth/device
	// endpoint (DeviceVerificationSubmitHandler), which looks up a
	// DeviceRequest by the human-entered user_code. RFC 8628 §5.4 requires
	// throttling this lookup: user_code is drawn from a bounded charset over a
	// fixed-length code with a 10-minute TTL, so an unthrottled endpoint is a
	// brute-force guessing oracle. Unlike registerLimiter, this IS per-IP
	// (see perIPLimiter's doc comment for why): this endpoint is a
	// human-facing login page, not a machine-driven one-shot call, so a
	// shared process-wide bucket would let one caller starve every other
	// concurrent device-flow login. Nil when device flow is disabled;
	// OAuthRoutes never registers the route in that case, so it is never
	// dereferenced.
	deviceVerificationLimiter *perIPLimiter
	// deviceLoginLimiter bounds how fast POST /oauth/device stores pending
	// device logins. DeviceVerificationSubmitHandler spends a token only on a
	// submission that passed every check and is about to store one. Each
	// stored login lives for storage.DefaultDeviceLoginTTL, so this per-process
	// rate times that TTL bounds how many one replica can hold, whatever
	// addresses the callers use; deviceVerificationLimiter alone gives no such
	// bound. Same default rate and burst as authorizeLimiter. Nil when device
	// flow is disabled, and in tests that construct Handler directly, which
	// skips the limit.
	deviceLoginLimiter *rate.Limiter
	// auditor writes the handlers' audit events. Nil, the default,
	// writes none. Set with WithAuditor.
	auditor authaudit.Auditor
}

// DefaultRegisterRate and DefaultRegisterBurst bound /oauth/register when no
// rate is configured: 1 registration/sec sustained, burst of 5. Generous for
// legitimate tooling (a client registers once, then reuses its client_id),
// tight enough that an unauthenticated caller cannot grow the client keyspace
// or the log stream faster than operators can react.
const (
	DefaultRegisterRate  rate.Limit = 1
	DefaultRegisterBurst int        = 5
)

// DefaultAuthorizeRate and DefaultAuthorizeBurst bound the pending
// authorizations /oauth/authorize stores: 10 per second sustained, burst of
// 20. A user starts one authorization per login, so this is well above
// legitimate traffic, while it keeps the pending authorizations a replica can
// hold within their 10-minute TTL to about 6000.
const (
	DefaultAuthorizeRate  rate.Limit = 10
	DefaultAuthorizeBurst int        = 20
)

// WithAuthorizeRateLimit overrides the rate (per second) and burst at which
// /oauth/authorize stores pending authorizations. The limit is per process:
// N replicas admit N times the rate. NewHandler rejects a non-positive rate
// or burst. It does not affect /oauth/connect, which has its own limiter at
// the default rate and burst.
func WithAuthorizeRateLimit(r rate.Limit, burst int) Option {
	return func(h *Handler) {
		h.authorizeLimiter = rate.NewLimiter(r, burst)
	}
}

// WithRegisterRateLimit overrides the /oauth/register rate (registrations per
// second) and burst. The limit is per process: N replicas admit N times the
// rate. NewHandler rejects a non-positive rate or burst.
func WithRegisterRateLimit(r rate.Limit, burst int) Option {
	return func(h *Handler) {
		h.registerLimiter = rate.NewLimiter(r, burst)
	}
}

// WithMeterProvider sets the meter provider for the DCR metrics. Without it,
// NewHandler uses the global otel.GetMeterProvider().
func WithMeterProvider(mp metric.MeterProvider) Option {
	return func(h *Handler) {
		h.meterProvider = mp
	}
}

// UpstreamFilter is a compatibility alias for upstreamfilter.UpstreamFilter.
// See that interface for the first-leg lifecycle and filtering contract.
type UpstreamFilter = upstreamfilter.UpstreamFilter

// Option configures optional Handler behavior at construction time.
type Option func(*Handler)

// WithUpstreamRefresher injects a refresher used by nextMissingUpstream to
// transparently refresh expired upstream tokens while evaluating the
// authorization chain. When unset, an expired leg is treated as missing and the
// user is re-prompted — the behavior before this option existed.
func WithUpstreamRefresher(r storage.UpstreamTokenRefresher) Option {
	return func(h *Handler) {
		h.refresher = r
	}
}

// WithUpstreamFilter injects a filter that narrows the authorization chain to a
// subset of the configured upstreams once the first leg resolves. When unset, the
// handler walks all configured upstreams — the behavior before this option
// existed. See UpstreamFilter for the contract.
func WithUpstreamFilter(f upstreamfilter.UpstreamFilter) Option {
	return func(h *Handler) {
		h.filter = f
	}
}

// WithConsentExemptClientIDs configures the client IDs preauthorized to skip
// ToolHive's consent page. Listing a client ID preauthorizes whatever registration
// currently holds that ID, for whichever user completes upstream authentication.
// It is not per-user consent, and runtime eligibility checks do not prove where
// the registration came from. The embedder must control registration writes for
// exempt IDs; replacement or permission expansion transfers or broadens
// preauthorization. Removing an ID affects new requests only and does not revoke
// tokens or cancel already-approved flows. Upstream authentication still runs.
// The IDs are copied when the option is created, and repeated options replace the
// list.
func WithConsentExemptClientIDs(ids []string) Option {
	clientIDs := slices.Clone(ids)
	return func(h *Handler) {
		h.consentExemptClientIDs = slices.Clone(clientIDs)
	}
}

// WithConnectReturnURL sets the URL the connect entry point redirects to when a
// connect ends, with only result=connected or result=not_connected added. Empty
// keeps the fixed pages. NewHandler returns an error for a URL that is not
// https (http is allowed on a loopback host) or that has no host, userinfo or
// a fragment.
func WithConnectReturnURL(u string) Option {
	return func(h *Handler) { h.connectReturnURL = u }
}

// WithConnectEntryPoint serves GET /oauth/connect. The route also needs
// user-keyed upstream storage; without it the route answers 404 and Connectable
// reports false. The route is unauthenticated: anyone who can reach it can start
// a connect for a provider and sign in at the identity provider.
func WithConnectEntryPoint() Option {
	return func(h *Handler) { h.connectEntryPoint = true }
}

// WithAuditor makes the handler write audit events through auditor. Without
// it the handler writes no events. Pass only a non-nil auditor, since a nil
// pointer held in the interface is not nil.
func WithAuditor(auditor authaudit.Auditor) Option {
	return func(h *Handler) {
		h.auditor = auditor
	}
}

// NewHandler creates a new Handler with the given dependencies.
// upstreams defines the ordered sequence of upstream providers consulted
// during multi-upstream authorization flows (e.g., sequential token acquisition).
//
// Returns an error if config is nil, if config's embedded *oauth2.Config is
// nil, if the connect return URL is invalid, or if any entry has an empty name,
// a nil provider, or a duplicate name.
// Upstream names must be unique: upstreamByName returns the
// first match, tokens are keyed by name, and the authorization chain is keyed by
// name — a duplicate would silently shadow a provider. Catching misconfiguration
// here is far easier to diagnose than a nil-deref panic or a shadowed provider
// deep inside an HTTP handler at request time.
func NewHandler(
	provider oauth2.Provider,
	config *server.AuthorizationServerConfig,
	stor storage.Storage,
	upstreams []NamedUpstream,
	opts ...Option,
) (*Handler, error) {
	if config == nil || config.Config == nil {
		return nil, fmt.Errorf(
			"handlers: AuthorizationServerConfig with embedded *oauth2.Config must be non-nil")
	}
	if err := validateNamedUpstreams(upstreams); err != nil {
		return nil, err
	}
	h := &Handler{
		provider:                 provider,
		config:                   config,
		storage:                  stor,
		userKeyedUpstreamStorage: storage.IsUserKeyed(stor),
		upstreams:                upstreams,
		tokenOnly:                len(upstreams) == 0,
		userResolver:             newUserResolver(stor, upstreams),
		continuationFallback:     storage.ClientStoreBelowCIMD(stor),
		registerLimiter:          rate.NewLimiter(DefaultRegisterRate, DefaultRegisterBurst),
		authorizeLimiter:         rate.NewLimiter(DefaultAuthorizeRate, DefaultAuthorizeBurst),
		connectLimiter:           rate.NewLimiter(DefaultAuthorizeRate, DefaultAuthorizeBurst),
		meterProvider:            otel.GetMeterProvider(),
		deviceCodeInterval:       deviceCodeInterval(config.DeviceCodeInterval),
	}
	if config.DeviceFlowEnabled {
		// Same rate as registerLimiter's default: this gate protects the same kind of
		// unauthenticated persisted-state minting, just reached through
		// /oauth/device_authorization instead of /oauth/register.
		h.deviceAuthorizationLimiter = rate.NewLimiter(rate.Limit(1), 5)
		// Same rate as deviceAuthorizationLimiter, but per-IP rather than
		// per-process -- see deviceVerificationLimiter's field doc comment
		// and perIPLimiter's doc comment for why.
		h.deviceVerificationLimiter = newPerIPLimiter(rate.Limit(1), 5)
		h.deviceLoginLimiter = rate.NewLimiter(DefaultAuthorizeRate, DefaultAuthorizeBurst)
		deviceStorage, ok := storage.Unwrap(stor).(storage.DeviceCodeStorage)
		if !ok {
			return nil, fmt.Errorf(
				"handlers: device flow enabled but storage backend %T does not implement storage.DeviceCodeStorage", stor)
		}
		h.deviceStorage = deviceStorage
	}
	if base, err := url.Parse(config.GetAuthorizationEndpointBaseURL()); err == nil && base.Scheme == "https" {
		h.rememberedStorage, _ = storage.Unwrap(stor).(storage.RememberedConsentStorage)
	}
	for _, o := range opts {
		o(h)
	}
	if err := validateLimiter("register", h.registerLimiter); err != nil {
		return nil, err
	}
	if err := validateLimiter("authorize", h.authorizeLimiter); err != nil {
		return nil, err
	}
	if err := h.initConnect(); err != nil {
		return nil, err
	}
	if err := h.initConsentExemptions(); err != nil {
		return nil, err
	}
	// Registered last: the gauge callback outlives a failed constructor.
	metrics, err := newDCRMetrics(h.meterProvider, stor)
	if err != nil {
		return nil, fmt.Errorf("handlers: %w", err)
	}
	h.dcrMetrics = metrics
	h.capacityWarner = newCapacityWarner(stor)
	return h, nil
}

// Close releases what NewHandler registered outside the Handler: the DCR
// client gauge's callback, which holds the storage. Call it when the server
// shuts down so a rebuilt server in the same process does not leave a
// callback reading closed storage.
func (h *Handler) Close() error {
	return h.dcrMetrics.close()
}

// deviceCodeInterval returns configured, falling back to
// server.DefaultDeviceCodeInterval when configured is zero. A zero interval
// would defeat the interval's purpose of bounding poll frequency, so it is
// never used as the enforced minimum.
func deviceCodeInterval(configured time.Duration) time.Duration {
	if configured <= 0 {
		return server.DefaultDeviceCodeInterval
	}
	return configured
}

// Routes returns a router with all OAuth/OIDC endpoints registered.
// Optional middleware is installed before registering routes.
func (h *Handler) Routes(middlewares ...func(http.Handler) http.Handler) http.Handler {
	r := chi.NewRouter()
	r.Use(middlewares...)
	h.OAuthRoutes(r)
	h.WellKnownRoutes(r)
	return r
}

// OAuthRoutes registers OAuth endpoints (authorize, consent, callback, token, register,
// and the device flow's device_authorization/verification routes when enabled)
// on the provided router.
func (h *Handler) OAuthRoutes(r chi.Router) {
	r.Get("/oauth/authorize", rejectMultipartAuthorizeBody(h.AuthorizeHandler))
	r.Post("/oauth/consent", h.ConsentHandler)
	// Each upstream returns to the callback route its redirect_uri points at:
	// /oauth/callback (the first upstream's default) or
	// /oauth/callback/{upstream}. CallbackHandler accepts a response only on
	// the route of the upstream the leg was sent to, which, with iss where
	// upstreams share a route, is what tells it which upstream answered (see
	// callbackFromPendingUpstream). A route is shared by
	// the OAuth-client authorization_code flow and (when device flow is
	// enabled) the verification page's upstream login -- an upstream's
	// redirect_uri is fixed per upstream at construction, so there is no way
	// to register a second callback path for the device flow. CallbackHandler
	// dispatches between the two based on which pending record the state
	// parameter matches. An OAuth-client authorization additionally requires
	// the browser-binding cookie that /oauth/authorize set, so it must be
	// served on the same host (see browser_binding.go).
	r.Get(CallbackPath, h.CallbackHandler)
	r.Get(CallbackPath+"/{upstream}", h.CallbackHandler)
	r.Get(ConnectPath, h.ConnectHandler)
	r.Post(server.TokenEndpointPath, h.TokenHandler)
	r.Post("/oauth/register", h.rateLimitRegister(h.RegisterClientHandler))
	if h.config.DeviceFlowEnabled {
		r.Post("/oauth/device_authorization", h.DeviceAuthorizationHandler)
		r.Get("/oauth/device", h.DeviceVerificationHandler)
		r.Post("/oauth/device", h.rateLimitDeviceVerification(h.DeviceVerificationSubmitHandler))
		r.Post("/oauth/device/confirm", h.DeviceVerificationConfirmHandler)
	}
}

// rateLimitRegister gates the unauthenticated registration endpoint: over the
// limit it returns 429 with a Retry-After hint rather than minting persisted
// state. RFC 7591 has no DCR-specific rate-limit response, so this uses the
// plain HTTP semantics; well-behaved DCR clients retry.
func (h *Handler) rateLimitRegister(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if h.registerLimiter != nil && !h.registerLimiter.Allow() {
			w.Header().Set("Retry-After", strconv.Itoa(limiterRetryAfterSeconds(h.registerLimiter)))
			http.Error(w, "rate limit exceeded, retry later", http.StatusTooManyRequests)
			h.auditRegistrationRefused(req, coreaudit.OutcomeDenied, reasonRateLimited)
			return
		}
		next(w, req)
	}
}

// validateLimiter rejects the named endpoint's limiter without a finite
// positive rate and a positive burst. rate.Inf (math.MaxFloat64, not +Inf)
// would silently disable limiting, and NaN passes a plain <= 0 check.
func validateLimiter(name string, l *rate.Limiter) error {
	lim := float64(l.Limit())
	if math.IsNaN(lim) || math.IsInf(lim, 0) || l.Limit() == rate.Inf || lim <= 0 || l.Burst() <= 0 {
		return fmt.Errorf("handlers: %s rate limit must have a finite positive rate and positive burst, got %v/s burst %d",
			name, l.Limit(), l.Burst())
	}
	return nil
}

// initConnect validates the connect entry point's settings: its rate limiter
// and the return URL set by WithConnectReturnURL, from which it derives the two
// result URLs before clearing the raw value.
func (h *Handler) initConnect() error {
	if err := validateLimiter("connect", h.connectLimiter); err != nil {
		return err
	}
	if h.connectReturnURL == "" {
		return nil
	}
	var err error
	if h.connectedURL, h.notConnectedURL, err = connectResultURLs(h.connectReturnURL); err != nil {
		return fmt.Errorf("handlers: connect return URL: %w", err)
	}
	h.connectReturnURL = ""
	return nil
}

// initConsentExemptions validates the consent-exempt client IDs set by
// WithConsentExemptClientIDs and indexes them for lookup.
func (h *Handler) initConsentExemptions() error {
	if err := consentpolicy.Validate(
		h.consentExemptClientIDs,
		h.config.GetAuthorizationEndpointBaseURL(),
		h.config.GetAccessTokenIssuer(),
		len(h.upstreams),
	); err != nil {
		return fmt.Errorf("handlers: %w", err)
	}
	h.consentExemptClientIDSet = make(map[string]struct{}, len(h.consentExemptClientIDs))
	for _, id := range h.consentExemptClientIDs {
		h.consentExemptClientIDSet[id] = struct{}{}
	}
	h.consentExemptClientIDs = nil
	return nil
}

// validateNamedUpstreams checks that every upstream entry has a unique non-empty
// name, a non-nil provider, and either both or neither binding fields set.
func validateNamedUpstreams(upstreams []NamedUpstream) error {
	seen := make(map[string]struct{}, len(upstreams))
	for _, u := range upstreams {
		if u.Name == "" {
			return fmt.Errorf("handlers: upstream entry has empty name")
		}
		if u.Provider == nil {
			return fmt.Errorf("handlers: upstream %q has nil provider", u.Name)
		}
		if (u.Issuer == "") != (u.SubjectClaim == "") {
			return fmt.Errorf("handlers: upstream %q must set both Issuer and SubjectClaim or neither", u.Name)
		}
		if _, dup := seen[u.Name]; dup {
			return fmt.Errorf("handlers: duplicate upstream name %q", u.Name)
		}
		seen[u.Name] = struct{}{}
	}
	return nil
}

// newUserResolver builds the resolver for the configured upstreams. Only the
// first upstream creates users. Every login chain starts there, and later
// upstreams carry the user it resolved, so a later upstream's identity may resolve
// through an existing link but never creates a user or link.
func newUserResolver(stor storage.UserStorage, upstreams []NamedUpstream) *UserResolver {
	if len(upstreams) == 0 {
		return NewUserResolver(stor)
	}
	opts := make([]ResolverOption, 0, 1+len(upstreams))
	opts = append(opts, WithCreateOnlyFor(upstreams[0].Name))
	for _, u := range upstreams {
		if u.Issuer != "" && u.SubjectClaim != "" {
			opts = append(opts, WithIdentityBinding(u.Name, u.Issuer, u.SubjectClaim))
		}
	}
	return NewUserResolver(stor, opts...)
}

// limiterRetryAfterSeconds returns the Retry-After value for a request l
// refused: 1/rate seconds, the longest the limiter can take to refill one
// token, rounded up and at least 1. A partly refilled bucket frees a token
// sooner, so this is an upper bound. A rate below 1/s therefore advertises a
// wait longer than a second, so a
// client honouring the header does not retry into further 429s. The result
// is clamped to math.MaxInt32 so a vanishingly small rate cannot overflow int.
func limiterRetryAfterSeconds(l *rate.Limiter) int {
	return int(min(max(math.Ceil(1/float64(l.Limit())), 1), math.MaxInt32))
}

// rejectMultipartAuthorizeBody prevents Fosite from accepting multipart GET
// bodies on /oauth/authorize. The endpoint's parameters must come from the query
// string; otherwise client_id could bypass the client-hiding checks that use
// ParseForm, which do not read multipart GET bodies.
func rejectMultipartAuthorizeBody(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		mediaType, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
		if err == nil && strings.HasPrefix(mediaType, "multipart/") {
			// WARN on purpose although a caller can trigger it: this is a
			// request-shape rejection and the operator-visible signal. Only the
			// media type and path are logged, never client_id or other input.
			slog.WarnContext(req.Context(), "rejected multipart request body on authorize endpoint",
				"media_type", mediaType, "path", req.URL.Path)
			http.Error(w, "multipart request bodies are not supported", http.StatusBadRequest)
			return
		}
		next(w, req)
	}
}

// writeCIMDRateLimited writes the plain-text 429 for a client lookup refused by
// the CIMD storage decorator's fetch limiter, matching rateLimitRegister's
// response. It is used only by the authorize endpoint: the client is unresolved
// there, so its redirect_uri cannot be trusted (RFC 6749 section 4.1.2.1) and
// no OAuth error can be redirected to it.
func writeCIMDRateLimited(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	http.Error(w, "rate limit exceeded, retry later", http.StatusTooManyRequests)
}

// writeCIMDRateLimitedOAuth writes the 429 for a CIMD client lookup refused by
// the fetch limiter as an RFC 6749 section 5.2 JSON error. It is used by the
// token and device authorization endpoints only. The status stays 429 and the
// code is temporarily_unavailable: section 5.2 has no rate-limit code and
// defines temporarily_unavailable only for the authorization endpoint, so this
// is an extension that clients tolerate (fosite defines the same code).
func writeCIMDRateLimitedOAuth(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable",
		"client metadata fetch rate limit exceeded, retry later")
}

// rateLimitDeviceVerification gates the unauthenticated POST /oauth/device
// endpoint: over the limit it returns 429 with a Retry-After hint rather than
// running another user_code lookup. Per-IP (see perIPLimiter's doc comment
// for why this endpoint differs from deviceAuthorizationLimiter's
// per-process bucket), and like it, a nil limiter (device flow disabled)
// skips the limit.
func (h *Handler) rateLimitDeviceVerification(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if h.deviceVerificationLimiter != nil && !h.deviceVerificationLimiter.allow(clientIP(req)) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "rate limit exceeded, retry later", http.StatusTooManyRequests)
			return
		}
		next(w, req)
	}
}

// WellKnownRoutes registers well-known endpoints (JWKS, OAuth/OIDC discovery) on the provided router.
// Both discovery endpoints are registered per the MCP specification requirement to provide
// at least one discovery mechanism, with both supported for maximum interoperability:
// - /.well-known/oauth-authorization-server (RFC 8414) for OAuth-only clients
// - /.well-known/openid-configuration (OIDC Discovery 1.0) for OIDC clients
//
// The wildcard variants (/.well-known/oauth-authorization-server/*) handle RFC 8414
// Section 3.1 path-based issuers, where clients insert /.well-known/ before the
// issuer's path component (e.g., /.well-known/oauth-authorization-server/inject-test
// for issuer https://example.com/inject-test).
func (h *Handler) WellKnownRoutes(r chi.Router) {
	r.Get("/.well-known/jwks.json", h.JWKSHandler)
	r.Get("/.well-known/oauth-authorization-server", h.OAuthDiscoveryHandler)
	r.Get("/.well-known/oauth-authorization-server/*", h.OAuthDiscoveryHandler)
	r.Get("/.well-known/openid-configuration", h.OIDCDiscoveryHandler)
	r.Get("/.well-known/openid-configuration/*", h.OIDCDiscoveryHandler)
}

// nextMissingUpstream returns the name of the next upstream provider in the
// authorization chain that the user must (re-)authenticate with for this session.
// It walks the provided chain — the effective, possibly filtered, ordered set of
// upstream names for this authorization (see computeChain) — rather than the raw
// configured list, so a leg the filter dropped is never prompted for. Returns
// empty string if all legs in the chain are satisfied, or an error if the storage
// lookup fails.
//
// A leg is satisfied when it has a stored token that is live (or asserts no
// expiry). A present-but-expired token is NOT treated as satisfied by presence
// alone: the leg is refreshed transparently (mirroring upstreamtoken
// InProcessService.GetAllUpstreamCredentials) and only counts as satisfied if the refresh
// succeeds. If refresh is impossible or fails, the leg is reported as missing so
// the user is re-prompted up front, rather than the stale token surfacing as a
// runtime auth error later at MCP-request token-swap time.
//
// skipped names legs that failed earlier in this walk and were skipped under
// NonFatalSecondaryLegs (see PendingAuthorization.SkippedUpstreams). They are
// never returned, so a skipped leg is not prompted again in the same walk even
// though it still has no satisfying token.
func (h *Handler) nextMissingUpstream(ctx context.Context, sessionID string, chain, skipped []string) (string, error) {
	stored, err := h.storage.GetAllUpstreamTokens(ctx, sessionID)
	if err != nil {
		return "", fmt.Errorf("failed to check upstream token state: %w", err)
	}
	for _, name := range chain {
		if slices.Contains(skipped, name) {
			continue
		}
		tokens, ok := stored[name]
		if !ok || tokens == nil {
			// No token stored for this leg — prompt.
			return name, nil
		}
		// A live token (or one with no asserted expiry) satisfies the leg.
		if tokens.ExpiresAt.IsZero() || !tokens.IsExpired(time.Now()) {
			continue
		}
		// Expired — attempt a transparent refresh; prompt now if it can't be done.
		if !h.refreshExpiredLeg(ctx, sessionID, name, tokens) {
			return name, nil
		}
	}
	return "", nil
}

// computeChain returns the ordered, effective set of upstream names this
// authorization must walk. The first configured upstream always leads the chain
// and is never filtered out. When no filter is configured, the chain is the full
// configured list in order (the behavior before the filter hook existed). When a
// filter is configured, it is consulted with the names of the non-first upstreams
// (in configured order) and the chain becomes the first upstream plus the kept
// subset. Configured order is preserved and any returned name that is not a
// non-first configured upstream is ignored, so the filter can only narrow — never
// reorder or extend — the chain.
//
// A filter error is returned to the caller so the authorization fails cleanly; it
// never silently falls back to walking every upstream.
//
// principal is the first upstream's resolved identity, passed through to the filter
// (see UpstreamFilter); it is unused when no filter is configured.
func (h *Handler) computeChain(ctx context.Context, principal FilterPrincipal) ([]string, error) {
	chain := []string{h.upstreams[0].Name}
	rest := h.upstreams[1:]
	if len(rest) == 0 {
		return chain, nil
	}

	restNames := make([]string, len(rest))
	for i := range rest {
		restNames[i] = rest[i].Name
	}

	if h.filter == nil {
		return append(chain, restNames...), nil
	}

	keep, err := h.filter.FilterUpstreams(ctx, principal, restNames)
	if err != nil {
		return nil, fmt.Errorf("upstream filter failed: %w", err)
	}

	keepSet := make(map[string]struct{}, len(keep))
	for _, name := range keep {
		keepSet[name] = struct{}{}
	}
	// Iterate configured order (not the filter's return order) so the chain
	// preserves the operator-defined sequence and silently drops any name the
	// filter returned that is not a non-first configured upstream.
	for i := range rest {
		if _, ok := keepSet[rest[i].Name]; ok {
			chain = append(chain, rest[i].Name)
		}
	}
	return chain, nil
}

// resolveChain returns the effective upstream chain for the leg that just
// completed. A true first leg — identified by an as-yet-unresolved user
// (pending.ResolvedUserID == "") — computes the chain now, consulting the optional
// filter with this leg's request context. A subsequent leg reuses the chain the
// first leg carried forward in the pending authorization, after validating it
// against the configured upstreams.
//
// A subsequent leg whose pending carries no chain (e.g. one written before the
// ChainUpstreams field existed, a possible rolling-upgrade window on a persistent
// backend) is a hard error rather than a silent recompute: the filter's contract
// is to run once, with the first leg's context, so recomputing here with a later
// leg's context could narrow the chain against the wrong request. Failing closed
// forces a fresh authorization that starts cleanly at the first leg.
//
// principal is the identity resolved by the leg that just completed; it is passed
// to computeChain (and thus the filter) only on the first leg, where it reflects
// the identity provider. Subsequent legs reuse the stored chain and ignore it.
//
// A first leg carries neither a chain nor skipped legs, so a pending that names
// either is stale or tampered and is rejected. A subsequent leg's skipped set is
// validated against the chain it carries (see validateSkipped).
func (h *Handler) resolveChain(
	ctx context.Context,
	pending *storage.PendingAuthorization,
	principal FilterPrincipal,
) ([]string, error) {
	if pending.ResolvedUserID == "" {
		if len(pending.ChainUpstreams) > 0 || len(pending.SkippedUpstreams) > 0 {
			return nil, fmt.Errorf("first chain leg carries a chain or skipped upstreams (stale or tampered pending authorization)")
		}
		// True first leg — compute with this (the first) leg's request context.
		return h.computeChain(ctx, principal)
	}
	if len(pending.ChainUpstreams) == 0 {
		return nil, fmt.Errorf("subsequent chain leg is missing its computed upstream chain (stale pending authorization)")
	}
	if err := h.validateChain(pending.ChainUpstreams); err != nil {
		return nil, fmt.Errorf("stored upstream chain is invalid: %w", err)
	}
	if err := validateSkipped(pending.ChainUpstreams, pending.SkippedUpstreams); err != nil {
		return nil, fmt.Errorf("stored skipped upstreams are invalid: %w", err)
	}
	return pending.ChainUpstreams, nil
}

// validateSkipped rejects a skipped-leg set loaded from storage that the chain
// does not admit: every entry must be a member of chain other than its first
// (identity) upstream, with no duplicates. A pending that breaks this is stale or
// tampered; honouring it could skip the identity leg.
func validateSkipped(chain, skipped []string) error {
	if len(skipped) == 0 {
		return nil
	}
	if len(chain) == 0 {
		return fmt.Errorf("skipped upstreams set on an empty chain")
	}
	for i, name := range skipped {
		if name == chain[0] {
			return fmt.Errorf("the first upstream %q cannot be skipped", name)
		}
		if !slices.Contains(chain[1:], name) {
			return fmt.Errorf("skipped upstream %q is not a non-first member of the chain", name)
		}
		if slices.Contains(skipped[:i], name) {
			return fmt.Errorf("skipped upstream %q is duplicated", name)
		}
	}
	return nil
}

// validateChain rejects an upstream chain loaded from storage that does not agree
// with the configured upstreams. A valid chain is a non-empty, in-order,
// duplicate-free subsequence of the configured upstreams led by the required
// first upstream. This guards the reuse path against a corrupt or tampered
// PendingAuthorization row shrinking or reordering an in-flight chain to skip legs
// — which would also silently disable the cross-leg identity check, since
// verifyChainIdentity is a no-op for a single-element chain.
//
// Note: this validates that each name is currently configured, not that the name
// still points at the same provider it did when the chain was computed. A name
// rebound to a different IdP mid-flight (a rolling config change) still validates;
// the frozen subject and the pending TTL bound that exposure.
func (h *Handler) validateChain(chain []string) error {
	if len(chain) == 0 {
		return fmt.Errorf("chain is empty")
	}
	if chain[0] != h.upstreams[0].Name {
		return fmt.Errorf("chain must lead with the first configured upstream %q, got %q",
			h.upstreams[0].Name, chain[0])
	}
	// Walk both, advancing the config cursor past each match. A name that never
	// matches — unconfigured, out of order, or a duplicate of an already-consumed
	// entry — is rejected, so the stored chain is a faithful narrowing of the config.
	ci := 0
	for _, name := range chain {
		for ci < len(h.upstreams) && h.upstreams[ci].Name != name {
			ci++
		}
		if ci >= len(h.upstreams) {
			return fmt.Errorf("chain entry %q is unconfigured, out of order, or duplicated", name)
		}
		ci++ // consume the matched upstream so it cannot be reused
	}
	return nil
}

// refreshExpiredLeg attempts to refresh an expired upstream token for one chain
// leg. It returns true when the leg can be treated as authenticated (refresh
// succeeded) and false when the user must be re-prompted: no refresher configured,
// no refresh token on the row, or the refresh itself failed (expired/revoked
// refresh token, provider error). Mirrors the refresh-then-classify behavior in
// upstreamtoken.InProcessService.GetAllUpstreamCredentials.
func (h *Handler) refreshExpiredLeg(
	ctx context.Context,
	sessionID, providerName string,
	expired *storage.UpstreamTokens,
) bool {
	if h.refresher == nil || expired.RefreshToken == "" {
		return false
	}
	// RefreshAndStore persists the refreshed token to storage as its side effect;
	// the token-swap path re-reads it from storage at MCP-request time, so the
	// returned *UpstreamTokens is intentionally discarded here.
	if _, err := h.refresher.RefreshAndStore(ctx, sessionID, expired); err != nil {
		slog.WarnContext(ctx, "upstream token refresh failed during chain evaluation; re-prompting",
			"session_id", sessionID,
			"provider", providerName,
			"error", err,
		)
		return false
	}
	slog.DebugContext(ctx, "refreshed expired upstream token during chain evaluation",
		"session_id", sessionID,
		"provider", providerName,
	)
	return true
}

// upstreamByName returns the upstream provider with the given name.
// It follows the (value, bool) convention: the second return value is false
// if no upstream with that name exists.
func (h *Handler) upstreamByName(name string) (upstream.OAuth2Provider, bool) {
	for i := range h.upstreams {
		if h.upstreams[i].Name == name {
			return h.upstreams[i].Provider, true
		}
	}
	return nil, false
}

// issuer returns the authorization-server issuer URL. NewHandler enforces
// that h.config and h.config.Config are non-nil, so this method does not
// re-validate.
func (h *Handler) issuer() string {
	return h.config.Issuer
}
