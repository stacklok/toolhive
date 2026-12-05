// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package runner provides integration between the proxy runner and the auth server.
package runner

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/stacklok/toolhive-core/redisconn"
	"github.com/stacklok/toolhive/pkg/auth/dcr"
	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/authserver/authorizationdetails"
	servercrypto "github.com/stacklok/toolhive/pkg/authserver/server/crypto"
	"github.com/stacklok/toolhive/pkg/authserver/server/keys"
	"github.com/stacklok/toolhive/pkg/authserver/server/tokenexchange"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
	"github.com/stacklok/toolhive/pkg/authserver/upstreamfilter"
	"github.com/stacklok/toolhive/pkg/oauthproto"
	"github.com/stacklok/toolhive/pkg/redisconfig"
)

const (
	// TLSListenerPort is the fixed port of the auth server TLS listener. It is
	// part of the issuer URL, so the listener never falls back to another port.
	TLSListenerPort        = 8443
	tlsListenerStopTimeout = 5 * time.Second
)

// Redis ACL credential environment variable names.
// These are set by the operator when Redis storage is configured.
const (
	// RedisUsernameEnvVar is the environment variable for the Redis ACL username.
	// #nosec G101 -- This is an environment variable name, not a hardcoded credential
	RedisUsernameEnvVar = "TOOLHIVE_AUTH_SERVER_REDIS_USERNAME"

	// RedisPasswordEnvVar is the environment variable for the Redis ACL password.
	// #nosec G101 -- This is an environment variable name, not a hardcoded credential
	RedisPasswordEnvVar = "TOOLHIVE_AUTH_SERVER_REDIS_PASSWORD"
)

// EmbeddedAuthServerOption configures an EmbeddedAuthServer.
type EmbeddedAuthServerOption func(*embeddedAuthServerOptions)

type embeddedAuthServerOptions struct {
	consentExemptClientIDs       []string
	subjectIdentifierAudiences   []string
	accessTokenType              string
	listenerHost                 string
	authorizationDetailsRegistry *authorizationdetails.Registry
	actorTokenValidators         map[string]tokenexchange.ActorValidatorRegistration
	userKeyedUpstreamStorage     bool
	nonFatalSecondaryLegs        bool
	connectEntryPoint            bool
	connectReturnURL             string
}

// WithUserKeyedUpstreamStorage stores upstream tokens keyed by the canonical
// user instead of by session, so one user's logins from several clients share
// one set of upstream tokens. It applies only to NewEmbeddedAuthServerWithStorage;
// NewEmbeddedAuthServer builds its own storage and refuses the option. It is not
// part of RunConfig. The server refuses it when RunConfig sets upstream_filter,
// because the read side does not apply the filter per user yet. It does not open
// the connect route: that is separate and off unless WithConnectEntryPoint is set.
//
// The bearer validator loads upstream tokens for a user only when it is bound
// to the embedded issuer (auth.WithEmbeddedAuthServerIssuer equal to its
// issuer), verifies tokens with the in-process key provider
// (auth.WithKeyProvider), and has an audience configured. auth.NewTokenValidator
// refuses to start without all three when its upstream token reader reports
// user-keyed storage (upstreamtoken.UserKeyedReader): an InProcessService over
// IDPTokenStorage() does, and a reader that wraps another must forward it.
// Behind a reader that does not report it, a validator bound to the embedded
// issuer that lacks the key provider or an audience loads no upstream tokens
// and serves the request without them, and a validator not bound to the
// embedded issuer fails the load with a 503.
//
// The server refuses storage that already contains the in-tree user-keyed layer.
// Do not use it over another decorator that keys rows by user: the server cannot
// detect it, rows would be keyed twice and deletes would find nothing. The server wraps the storage it is given,
// so an InProcessService built over the raw storage handle, rather than over
// IDPTokenStorage(), bypasses the wrapper and reads session-keyed rows.
//
// Neither the refresher nor the refresh guard deletes a user's row: when the
// refresher cannot save a rotated refresh token it only clears the dead refresh
// token from the row. A row for a token that never expires has no storage lifetime and stays
// until the embedder deletes it. The embedder must offer disconnect and user deletion. To disconnect
// a provider, call DeleteUpstreamTokensForProvider on IDPTokenStorage() with
// the user set on the context (WithCanonicalUser in pkg/authserver/identity);
// the session ID argument is ignored. To remove a user and their rows, call
// DeleteUser on IDPTokenStorage(), which is the user-keyed layer and implements
// storage.UserStorage (assert to that interface). Only the layer removes the
// user's row index on Redis; DeleteUser on the storage handle passed in, which
// sits below the layer, removes the rows but leaves that index behind.
//
// Before enabling it, go through "Adopting user-keyed storage in an embedder"
// in docs/arch/11-auth-server-storage.md.
func WithUserKeyedUpstreamStorage() EmbeddedAuthServerOption {
	return func(options *embeddedAuthServerOptions) { options.userKeyedUpstreamStorage = true }
}

// WithAuthorizationDetailsRegistry configures the embedded authorization server
// to pass the registry to its RFC 8693 token-exchange handlers, including the
// one that mints ID-JAGs and signs the granted entries into them, and to its
// ID-JAG redemption handler, which processes an ID-JAG's signed
// authorization_details claim with it.
func WithAuthorizationDetailsRegistry(registry *authorizationdetails.Registry) EmbeddedAuthServerOption {
	return func(options *embeddedAuthServerOptions) { options.authorizationDetailsRegistry = registry }
}

// WithActorTokenValidators registers the actor-token validators an embedder
// supplies for ID-JAG issuance, keyed by the name a delegate client's
// actor_profile.validator selects. Each registration pairs a validator with the
// ActIssuer ToolHive writes as act.iss for the agents it accepts. Each validator
// must be safe for concurrent use. The map is copied into the server's Config;
// names that start with "toolhive." are reserved, and an ActIssuer must pass the
// checks of authserver.Config.ActorTokenValidators. The server reads the map
// only at startup. The input is copied when the option is created; repeated
// options replace the map.
func WithActorTokenValidators(
	validators map[string]tokenexchange.ActorValidatorRegistration,
) EmbeddedAuthServerOption {
	copied := maps.Clone(validators)
	return func(options *embeddedAuthServerOptions) {
		options.actorTokenValidators = maps.Clone(copied)
	}
}

// WithListenerHost sets the address the TLS listener binds. Callers pass the
// same host as their MCP listener. There is no default.
func WithListenerHost(host string) EmbeddedAuthServerOption {
	return func(options *embeddedAuthServerOptions) { options.listenerHost = host }
}

// WithConsentExemptClientIDs preauthorizes listed clients to skip ToolHive's
// consent page. Listing a client ID preauthorizes whatever registration currently
// holds that ID, for whichever user completes upstream authentication. It is not
// per-user consent, and runtime eligibility checks do not prove where the
// registration came from. The caller must control registration writes for exempt
// IDs; replacing a registration or expanding its permissions transfers or broadens
// preauthorization. Removing an ID affects new requests only and does not revoke
// tokens or cancel already-approved flows. Upstream authentication still runs.
// The input is copied when the option is created, and repeated options replace the
// list.
func WithConsentExemptClientIDs(ids []string) EmbeddedAuthServerOption {
	copiedIDs := slices.Clone(ids)
	return func(options *embeddedAuthServerOptions) {
		options.consentExemptClientIDs = slices.Clone(copiedIDs)
	}
}

// WithSubjectIdentifierAudiences enables the RFC 9493 sub_id claim and the
// https://toolhive.dev/upstream_subject claim on access tokens from authorization-code
// and device-flow logins, and their refreshes, when every audience of the token is in
// this list. sub_id carries the issuer and subject of the validated upstream OIDC ID
// token. The second claim carries the issuer and the value of the claim the upstream
// keys users on (its subject_claim, or sub). With subject_claim: oid on Entra ID it
// discloses the tenant-wide oid, so list only first-party resource servers. Each
// entry must be an exact member of the RunConfig's allowed_audiences, or server
// construction fails. An empty list disables both claims, and logins then do not
// record the upstream identity. Going from an empty list to a non-empty one adds the
// claims only for sessions whose login happened while the list was non-empty; other
// users get them from their next login. Adding an audience to a non-empty list
// applies at the next refresh. The setting never grants an audience. It is
// deliberately not a RunConfig field, so config files and operator CRDs cannot
// set it. The input is copied when the option is created, and repeated options
// replace the list.
func WithSubjectIdentifierAudiences(audiences []string) EmbeddedAuthServerOption {
	copied := slices.Clone(audiences)
	return func(options *embeddedAuthServerOptions) {
		options.subjectIdentifierAudiences = slices.Clone(copied)
	}
}

// WithAccessTokenType sets the JOSE "typ" header on the JWT access tokens the
// embedded server issues. The value may be empty or "JWT" (the default), or
// "at+jwt" (RFC 9068). Some resource servers reject at+jwt by default, such as
// Java ones built on Nimbus JOSE+JWT's default type verifier, including Spring
// Security before 6.5, so enable it only when every resource server accepts it.
// Any other value makes server construction fail. It is deliberately not a
// RunConfig field yet, so config files and operator CRDs cannot set it. Repeated
// options replace the value.
func WithAccessTokenType(typ string) EmbeddedAuthServerOption {
	return func(options *embeddedAuthServerOptions) { options.accessTokenType = typ }
}

// WithConnectEntryPoint serves GET /oauth/connect, which connects one upstream
// provider for whoever signs in at the identity provider. It requires
// WithUserKeyedUpstreamStorage; server construction fails without it. The route
// is unauthenticated and rate limited on its own. It is deliberately not a
// RunConfig field. See "Connecting one provider" in
// docs/arch/11-auth-server-storage.md.
func WithConnectEntryPoint() EmbeddedAuthServerOption {
	return func(options *embeddedAuthServerOptions) { options.connectEntryPoint = true }
}

// WithConnectReturnURL sets where the connect entry point (GET /oauth/connect)
// sends the browser when a connect ends: a 303 to u with only result=connected
// or result=not_connected added. Without it the entry point ends on a fixed
// auth-server page. u must be absolute https (http only on a loopback host),
// with a host, no userinfo, no fragment and a query that parses, or server
// construction fails. It also fails without WithConnectEntryPoint. It is
// deliberately not a RunConfig field.
func WithConnectReturnURL(u string) EmbeddedAuthServerOption {
	return func(options *embeddedAuthServerOptions) { options.connectReturnURL = u }
}

// WithNonFatalSecondaryLegs makes a failed or cancelled leg after the first in a
// multi-upstream authorization chain non-fatal: the leg is skipped, the walk goes
// on to the next missing leg, and the authorization code is issued without that
// provider. It sets [authserver.Config.NonFatalSecondaryLegs], which lists the
// failures that can be skipped and those that stay fatal. A server with one
// upstream, and a SingleLeg authorization, is unaffected. It is deliberately not
// a RunConfig field, so config files and operator CRDs cannot set it.
//
// Enable it only when the embedder can offer a missing provider to the user
// later, for example by answering a tool call with a connect link. The issued
// code does not say which provider was skipped: the embedder sees it as a
// missing credential when it reads that provider's token, and the next full
// sign-in prompts the leg again. The walk stores no token for the skipped leg.
// With storage that keeps upstream tokens across authorizations
// (WithUserKeyedUpstreamStorage, or injected storage that keys rows by user), a
// token stored earlier is kept; if it cannot be refreshed, the issued token is
// unusable until the token is replaced, because a validator that loads all
// upstream credentials answers 401.
//
// Older replicas drop the record of skipped legs, so upgrade every replica that
// shares the storage before enabling it. Before rolling back, turn it off on every
// replica and let in-flight authorizations complete or expire (a pending
// authorization lives 10 minutes). See "Non-fatal secondary chain legs" in
// docs/arch/11-auth-server-storage.md.
func WithNonFatalSecondaryLegs() EmbeddedAuthServerOption {
	return func(options *embeddedAuthServerOptions) { options.nonFatalSecondaryLegs = true }
}

// EmbeddedAuthServer wraps the authorization server for integration with the proxy runner.
// It handles configuration transformation from authserver.RunConfig to authserver.Config,
// manages resource lifecycle, and provides HTTP handlers for OAuth/OIDC endpoints.
//
// The DCR credential store is borrowed by the underlying authserver.Server and
// reached via DCRStore(); see that accessor's doc for SECURITY and lifecycle
// notes. Storing it twice on this struct would create a drift window with
// the server's copy, so we delegate through e.server.DCRStore() instead.
type EmbeddedAuthServer struct {
	server       authserver.Server
	ownedStorage storage.Storage
	keyProvider  keys.KeyProvider
	tlsListener  *tlsListener
	listenerHost string
	// dcrRechecks are the RegistrationProbeInterval loops; stopDCRRechecks
	// stops them, and Close calls it before closing the server they update.
	dcrRechecks     []*dcrRecheck
	stopDCRRechecks func()
	closeOnce       sync.Once
	closeErr        error
	issuer          string
}

func resolveEmbeddedAuthServerOptions(opts []EmbeddedAuthServerOption) embeddedAuthServerOptions {
	var options embeddedAuthServerOptions
	for _, opt := range opts {
		opt(&options)
	}
	return options
}

// NewEmbeddedAuthServer creates an EmbeddedAuthServer from authserver.RunConfig.
// It loads signing keys from files, reads HMAC secrets from files, resolves
// upstream and delegate-client secret references from files or environment
// variables, and initializes all auth server components.
//
// The cfg parameter contains file paths and environment variable names that are
// resolved at runtime to build the underlying authserver.Config.
// This constructor owns its storage: it closes it on construction failure or
// during Close, after runtime shutdown, even when runtime cleanup fails.
func NewEmbeddedAuthServer(
	ctx context.Context,
	cfg *authserver.RunConfig,
	opts ...EmbeddedAuthServerOption,
) (*EmbeddedAuthServer, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config is required")
	}
	options := resolveEmbeddedAuthServerOptions(opts)
	if options.userKeyedUpstreamStorage {
		return nil, fmt.Errorf(
			"the runner-built storage does not support user-keyed upstream storage: " +
				"use NewEmbeddedAuthServerWithStorage with WithUserKeyedUpstreamStorage " +
				"(the server wraps the storage itself; do not pass storage that is already user-keyed)")
	}
	if err := validateConsentPolicyForRunConfig(cfg, options); err != nil {
		return nil, fmt.Errorf("invalid consent policy: %w", err)
	}

	// Fail loudly on operator-supplied misconfiguration (e.g. a baseline
	// scope absent from scopes_supported) BEFORE touching storage or any
	// other side-effecting work, so a bad config never reaches the network
	// or filesystem. NewEmbeddedAuthServerWithStorage re-validates for callers
	// that invoke it directly; this earlier check keeps the failure ahead of
	// createStorage on this path.
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid run config: %w", err)
	}
	if err := validateTLSListenerHost(cfg, options.listenerHost); err != nil {
		return nil, err
	}
	// A pure config check, like the validations above, so a misconfigured
	// registry never reaches storage creation.
	if err := validateAuthorizationDetailsRegistryForRunConfig(cfg, options); err != nil {
		return nil, err
	}
	if err := validateActorProfilesForRunConfig(cfg, options); err != nil {
		return nil, err
	}
	// Create the storage backend FIRST so the DCR resolver and the auth
	// server share the same persistence. Both MemoryStorage and RedisStorage
	// satisfy storage.DCRCredentialStore (verified by package-level var _
	// checks in pkg/authserver/storage), so an explicit type assertion at
	// the boundary is provably safe and keeps the wider Storage interface
	// from advertising secret-bearing DCR methods to every consumer. This
	// is the wiring change that lets a Redis-backed authserver reuse RFC
	// 7591 client registrations across replicas and restarts.
	stor, err := createStorage(ctx, cfg.Storage)
	if err != nil {
		return nil, fmt.Errorf("failed to create storage: %w", err)
	}
	return newOwnedEmbeddedAuthServer(ctx, cfg, stor, options)
}

func newOwnedEmbeddedAuthServer(
	ctx context.Context, cfg *authserver.RunConfig, stor storage.Storage, options embeddedAuthServerOptions,
) (_ *EmbeddedAuthServer, retErr error) {
	defer closeStorageOnError(stor, &retErr)
	e, err := newEmbeddedAuthServerWithStorage(ctx, cfg, stor, nil, options)
	if err != nil {
		return nil, err
	}
	e.ownedStorage = stor
	return e, nil
}

// NewEmbeddedAuthServerWithStorage is the exported core constructor that
// builds an EmbeddedAuthServer around a caller-supplied storage backend. It
// lets external composition (e.g. an enterprise build) inject a decorated
// storage.Storage aggregate.
//
// What the injection does NOT solve: the supplied storage is the sole
// persistence boundary for this server instance. Injecting a shared backend
// (e.g. Redis) lets replicas share persisted state — DCR registrations,
// pending authorizations, upstream tokens — but it does not provide
// cross-replica message delivery or fan-out, and it does not establish session
// affinity. A request must still reach a replica that can resolve its session
// from the shared store; pinning a session to a replica (or ensuring all
// session state is in the shared store) remains the caller's responsibility,
// typically at the load balancer.
//
// The supplied storage MUST also implement storage.DCRCredentialStore (both
// OSS MemoryStorage and RedisStorage do); the constructor returns an error if
// it does not. It also validates cfg, so direct callers get the same
// fail-loud config check NewEmbeddedAuthServer performs before dispatch. Optional
// Go-only settings, such as the token-exchange authorization-details registry,
// are supplied through EmbeddedAuthServerOption and are not part of RunConfig.
//
// Resource ownership: stor is borrowed on both success and failure. The caller
// must close it after all servers and other users have stopped. Close releases
// this instance's listener, DCR re-check loops, and underlying server resources,
// but never the supplied storage.
func NewEmbeddedAuthServerWithStorage(
	ctx context.Context,
	cfg *authserver.RunConfig,
	stor storage.Storage,
	opts ...EmbeddedAuthServerOption,
) (*EmbeddedAuthServer, error) {
	return newEmbeddedAuthServerWithStorage(ctx, cfg, stor, nil, resolveEmbeddedAuthServerOptions(opts))
}

func warnDeprecatedInboundGrantFields(fields []authserver.DeprecatedFieldPath) {
	if len(fields) == 0 {
		return
	}
	paths := make([]string, len(fields))
	for i, field := range fields {
		paths[i] = field.Path + " -> " + field.Replacement
	}
	slog.Warn("deprecated inbound grant configuration; migrate to canonical fields", "paths", strings.Join(paths, ", "))
}

func prepareInboundGrantConfiguration(
	cfg *authserver.RunConfig,
	delegateClients []authserver.DelegateClient,
) (*authserver.NormalizedInboundGrants, []authserver.DelegateClient, *authserver.SPIFFETrustConfig, error) {
	normalized, err := authserver.NormalizeInboundGrants(cfg)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("normalize inbound grants: %w", err)
	}
	warnDeprecatedInboundGrantFields(normalized.DeprecatedFields)

	if delegateClients == nil && len(normalized.DelegateClients) > 0 {
		delegateClients, err = resolveDelegateClients(normalized.DelegateClients)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	// SPIFFE client authentication is independent of the legacy/canonical
	// token-exchange projection above: it is read straight from cfg.InboundGrants,
	// never through NormalizedInboundGrants, so authentication method and
	// grant-family enablement stay separately configurable.
	spiffeTrust, err := authserver.NewSPIFFETrustConfig(
		cfg.SPIFFETrustDomains, cfg.InboundGrants, cfg.ScopesSupported, cfg.AllowedAudiences,
	)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("build SPIFFE trust config: %w", err)
	}
	return normalized, delegateClients, spiffeTrust, nil
}

// buildUpstreamFilter constructs an upstreamfilter.UpstreamFilter from the RunConfig,
// if one is configured. It returns an untyped nil (not a typed-nil interface
// value) when cfg.UpstreamFilter is unset so authserver.Config.UpstreamFilter
// remains truly nil and the handler walks all configured upstreams —
// preserving behavior from before the filter hook existed.
//
// RunConfig.Validate has already applied the same static-invariant checks the
// filter constructor runs here (unknown provider references, mandatory-first
// references, fewer-than-two upstreams, etc.), so a Validate-passing cfg will
// not fail here in practice. The second construction is cheap and acts as a
// belt-and-suspenders guard for consumers that bypassed Validate.
func buildUpstreamFilter(cfg *authserver.RunConfig) (upstreamfilter.UpstreamFilter, error) {
	if cfg.UpstreamFilter == nil {
		return nil, nil
	}
	configured := make([]string, len(cfg.Upstreams))
	for i := range cfg.Upstreams {
		configured[i] = cfg.Upstreams[i].Name
	}
	f, err := upstreamfilter.NewGroupBasedFilter(*cfg.UpstreamFilter, configured)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// newEmbeddedAuthServerWithStorage assembles the auth server from a RunConfig
// in a strict ordered sequence: validate inputs, derive crypto bits, resolve
// upstream providers and inbound grants, build the handler Config, construct
// the server. Each step is a required stage with its own error-return and
// cannot be reordered, so the function's cyclomatic complexity sits above the
// package lint ceiling by design rather than from avoidable branching. The
// shape mirrors the "sequential boot" exceptions elsewhere in the repository
// (CLI command handlers, reconcile loops) and is preferred over splitting the
// chain into helpers whose only purpose would be to spread the error checks
// across functions without clarifying the boot order.
//
//nolint:gocyclo // Sequential auth-server bootstrap; see function docstring.
func newEmbeddedAuthServerWithStorage(
	ctx context.Context,
	cfg *authserver.RunConfig,
	stor storage.Storage,
	delegateClients []authserver.DelegateClient,
	options embeddedAuthServerOptions,
) (*EmbeddedAuthServer, error) {
	if err := validateEmbeddedAuthServerInputs(cfg, stor); err != nil {
		return nil, err
	}

	// Validate consent prerequisites before upstream resolution, which may
	// perform discovery and DCR network I/O.
	if err := validateConsentPolicyForRunConfig(cfg, options); err != nil {
		return nil, fmt.Errorf("invalid consent policy: %w", err)
	}

	// Validate cfg here too. NewEmbeddedAuthServer validates before
	// createStorage, but direct callers of this exported constructor would
	// otherwise skip the check.
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid run config: %w", err)
	}
	if err := validateTLSListenerHost(cfg, options.listenerHost); err != nil {
		return nil, err
	}
	normalized, delegateClients, spiffeTrust, err := prepareInboundGrantConfiguration(cfg, delegateClients)
	if err != nil {
		return nil, err
	}
	if options.authorizationDetailsRegistry != nil &&
		!authserver.AuthorizationDetailsRegistryReachable(normalized.Capabilities.TokenExchange, normalized.TrustedIssuers) {
		return nil, authserver.ErrAuthorizationDetailsRegistryUnreachable
	}
	// Refuse a required_subject_claims that cannot be satisfied before upstream
	// resolution, which may register this server at an upstream via DCR.
	if err := authserver.ValidateIDJAGSubjectClaimAudiences(delegateClients, options.subjectIdentifierAudiences); err != nil {
		return nil, err
	}
	if err := validateActorProfilesForRunConfig(cfg, options); err != nil {
		return nil, err
	}

	if err := authserver.PreflightSPIFFEStaticClientCollisions(ctx, stor, spiffeTrust); err != nil {
		return nil, fmt.Errorf("preflight SPIFFE static client collisions: %w", err)
	}

	// 1. Create key provider from RunConfig.SigningKeyConfig
	keyProvider, err := createKeyProvider(cfg.SigningKeyConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create key provider: %w", err)
	}

	// 2. Load HMAC secrets from files
	hmacSecrets, err := loadHMACSecrets(cfg.HMACSecretFiles)
	if err != nil {
		return nil, fmt.Errorf("failed to load HMAC secrets: %w", err)
	}

	// 3. Parse token lifespans
	accessLifespan, refreshLifespan, authCodeLifespan, err := parseTokenLifespans(cfg.TokenLifespans)
	if err != nil {
		return nil, fmt.Errorf("failed to parse token lifespans: %w", err)
	}

	// 4. Type-assert to the DCR-capable handle for the resolver. The
	// per-backend `var _ DCRCredentialStore = (*MemoryStorage)(nil)` /
	// `(*RedisStorage)(nil)` checks make this provably safe for production
	// backends; surfacing a non-DCR backend as a constructor error keeps
	// misconfiguration fail-loud at boot rather than at first DCR resolve.
	dcrStore, ok := stor.(storage.DCRCredentialStore)
	if !ok {
		return nil, fmt.Errorf("storage backend %T does not implement storage.DCRCredentialStore", stor)
	}

	// 5. Build upstream configurations. The DCR resolver caches RFC 7591
	// resolutions in dcrStore so re-entrant boot/reload paths reuse
	// previously-registered upstream clients instead of re-registering.
	upstreams, dcrRechecks, err := buildUpstreamConfigs(
		ctx, cfg.Upstreams, cfg.Issuer, dcr.NewStorageBackedStore(dcrStore), cfg.InsecureAllowHTTP,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to build upstream configs: %w", err)
	}

	// 6. Parse delegation token lifespan if configured.
	delegationLifespan, err := parseOptionalDuration(cfg.DelegationTokenLifespan, "delegation token lifespan")
	if err != nil {
		return nil, err
	}

	// 7. Build the resolved Config.
	//
	// Defensive copies of the scope/audience slices: cfg is operator-supplied
	// input that may be retained or mutated by the caller (e.g. tests, a
	// future hot-reload path). The DCR handler reads these slices on every
	// request, so a mid-request mutation of the original would race. Cloning
	// here once at the boundary lets all downstream stages share by reference
	// safely. Cost is negligible — each slice is bounded by validation (≤10
	// for BaselineClientScopes, low cardinality in practice for the others).
	cimdEnabled, cimdCacheMaxSize, cimdCacheFallbackTTL := resolveCIMDConfig(cfg.CIMD)

	trustedIssuers, err := tokenexchange.ResolveJWTBearerGrantPolicies(normalized.TrustedIssuers)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve JWT-bearer grant policies: %w", err)
	}

	upstreamFilter, err := buildUpstreamFilter(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to build upstream filter: %w", err)
	}

	resolvedCfg := authserver.Config{
		Issuer:                                    cfg.Issuer,
		AuthorizationEndpointBaseURL:              cfg.AuthorizationEndpointBaseURL,
		KeyProvider:                               keyProvider,
		HMACSecrets:                               hmacSecrets,
		AccessTokenLifespan:                       accessLifespan,
		RefreshTokenLifespan:                      refreshLifespan,
		AuthCodeLifespan:                          authCodeLifespan,
		DelegationTokenLifespan:                   delegationLifespan,
		Upstreams:                                 upstreams,
		ConsentExemptClientIDs:                    slices.Clone(options.consentExemptClientIDs),
		ActorTokenValidators:                      maps.Clone(options.actorTokenValidators),
		ScopesSupported:                           slices.Clone(cfg.ScopesSupported),
		BaselineClientScopes:                      slices.Clone(cfg.BaselineClientScopes),
		AllowedAudiences:                          slices.Clone(cfg.AllowedAudiences),
		SubjectIdentifierAudiences:                slices.Clone(options.subjectIdentifierAudiences),
		AccessTokenType:                           options.accessTokenType,
		CIMDEnabled:                               cimdEnabled,
		CIMDCacheMaxSize:                          cimdCacheMaxSize,
		CIMDCacheFallbackTTL:                      cimdCacheFallbackTTL,
		InsecureAllowHTTP:                         cfg.InsecureAllowHTTP,
		AllowConfidentialClientRegistration:       cfg.AllowConfidentialClientRegistration,
		AllowPrivateKeyJWTRegistration:            cfg.AllowPrivateKeyJWTRegistration,
		ForceConfidentialRedirectURIs:             slices.Clone(cfg.ForceConfidentialRedirectURIs),
		InsecureAllowConfidentialOverLoopbackHTTP: cfg.InsecureAllowConfidentialOverLoopbackHTTP,
		RegistrationRateLimit:                     cfg.RegistrationRateLimit,
		// slices.Clone is shallow: each TrustedIssuer's own AllowedActors
		// slice is still shared with cfg. NewMultiIssuerTokenValidator's
		// constructor clones AllowedActors per issuer before use, so the
		// authorization-critical data is protected without a deep copy here.
		TrustedIssuers:  trustedIssuers,
		DelegateClients: delegateClients,
		// Capabilities.TokenExchange already accounts for SPIFFE associations
		// that list the token-exchange grant (see NormalizeInboundGrants).
		DisableTokenExchange:         !normalized.Capabilities.TokenExchange,
		AuthorizationDetailsRegistry: options.authorizationDetailsRegistry,
		SPIFFETrust:                  spiffeTrust,
		DeviceFlowEnabled:            cfg.DeviceFlowEnabled,
		UpstreamFilter:               upstreamFilter,
		UserKeyedUpstreamStorage:     options.userKeyedUpstreamStorage,
		NonFatalSecondaryLegs:        options.nonFatalSecondaryLegs,
		ConnectEntryPoint:            options.connectEntryPoint,
		ConnectReturnURL:             options.connectReturnURL,
	}

	listenerKeyPair, err := loadTLSListenerKeyPair(cfg)
	if err != nil {
		return nil, err
	}

	// 8. Create the auth server. authserver.New also asserts the DCR
	// capability internally so its DCRStore() accessor returns the same
	// asserted handle this constructor used for buildUpstreamConfigs.
	server, err := authserver.New(ctx, resolvedCfg, stor)
	if err != nil {
		return nil, fmt.Errorf("failed to create auth server: %w", err)
	}

	e := &EmbeddedAuthServer{
		server:          server,
		keyProvider:     keyProvider,
		listenerHost:    options.listenerHost,
		dcrRechecks:     dcrRechecks,
		stopDCRRechecks: startDCRRechecks(server, dcrRechecks),
		issuer:          resolvedCfg.Issuer,
	}
	e.attachTLSListener(cfg, listenerKeyPair)
	return e, nil
}

// closeStorageOnError closes stor when the constructor is returning an error.
//
// Both errors are passed through dcr.SanitizeErrorForLog before being
// recorded: closeErr for symmetry with retErr, retErr because the
// most common cause of reaching this gate is a wrapped DCR failure
// whose error chain may inline several KiB of the upstream's raw
// /register response body — that body is attacker-influenced and may
// contain URL components that carry credentials (userinfo, query,
// fragment). The existing dcr.LogStepError boundary log routes
// through the same sanitiser; keep the two log paths consistent so
// the cleanup log cannot regress to a less-defended state. The
// "cause" key matches the package-wide vocabulary for the
// triggering error.
func closeStorageOnError(stor storage.Storage, retErr *error) {
	if *retErr == nil {
		return
	}
	if closeErr := stor.Close(); closeErr != nil {
		slog.Warn("failed to close storage on NewEmbeddedAuthServer error path",
			"error", dcr.SanitizeErrorForLog(closeErr),
			"cause", dcr.SanitizeErrorForLog(*retErr),
		)
	}
}

// loadTLSListenerKeyPair loads and validates the TLS listener certificate. It
// returns nil when no listener is configured.
func loadTLSListenerKeyPair(cfg *authserver.RunConfig) (*tlsKeyPairCache, error) {
	if cfg.TLSListener == nil {
		return nil, nil
	}
	keyPair, err := newTLSKeyPairCache(cfg.TLSListener.CertFile, cfg.TLSListener.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load auth server TLS listener certificate: %w", err)
	}
	if err := validateTLSListenerIssuer(cfg, keyPair.leaf); err != nil {
		return nil, err
	}
	return keyPair, nil
}

// attachTLSListener builds the TLS listener when one is configured.
func (e *EmbeddedAuthServer) attachTLSListener(cfg *authserver.RunConfig, keyPair *tlsKeyPairCache) {
	if cfg.TLSListener == nil {
		return
	}
	authorities := func() []*x509.Certificate {
		certs, _ := authserver.SPIFFEX509Authorities(e.server)
		return certs
	}
	e.tlsListener = newTLSListenerWithCache(
		e.listenerHost, keyPair, e.Routes(), authorities, cfg.HasSPIFFEX509ClientAuth(),
	)
}

// ConnectURL returns the fixed link that connects provider for whoever opens it
// and signs in at the identity provider. It returns authserver.ErrConnectUnavailable
// when the provider is unknown or is the identity provider (the first upstream),
// or when WithConnectEntryPoint or user-keyed upstream storage is off. It is not
// part of authserver.Server.
//
// # Stability
//
// This API is experimental. It is ready to use, but it may change in a minor
// release while ToolHive gains its first embedders. ToolHive lists each change in
// the release notes. Binding the link to the requesting user may add a new
// function next to this one.
func (e *EmbeddedAuthServer) ConnectURL(provider string) (string, error) {
	return authserver.ConnectURL(e.server, provider)
}

// Issuer returns the issuer URL of the embedded auth server. It is not part of
// authserver.Server.
func (e *EmbeddedAuthServer) Issuer() string {
	return e.issuer
}

// Handler returns the HTTP handler for OAuth/OIDC endpoints.
// The handler uses internal chi routing and serves all endpoints:
//   - /oauth/authorize, /oauth/callback, /oauth/token, /oauth/register
//   - /oauth/connect (only with WithConnectEntryPoint and user-keyed upstream storage; otherwise 404)
//   - /.well-known/jwks.json, /.well-known/oauth-authorization-server, /.well-known/openid-configuration
//
// The underlying authserver.Server rejects bodies with a declared Content-Length
// over 64 KiB early with HTTP 413. Bodies with unknown or understated lengths are
// limited to 64 KiB when downstream handlers read them.
func (e *EmbeddedAuthServer) Handler() http.Handler {
	return e.server.Handler()
}

// Start binds Host:TLSListenerPort synchronously and serves in a goroutine.
// No-op when cfg.TLSListener is nil. Returns an error when cfg.TLSListener is
// set but no host was given with WithListenerHost. A bind failure is returned,
// never retried on another port.
func (e *EmbeddedAuthServer) Start() error {
	if e.tlsListener == nil {
		return nil
	}
	if e.listenerHost == "" {
		return fmt.Errorf("auth server TLS listener host is required")
	}
	return e.tlsListener.start()
}

// Close releases instance-owned runtime resources, then storage only if it was
// acquired by NewEmbeddedAuthServer. Caller-supplied storage is never closed.
// Stop and drain HTTP serving outside this instance's TLS listener first.
// Concurrent and repeated calls return the same joined shutdown errors.
func (e *EmbeddedAuthServer) Close() error {
	e.closeOnce.Do(func() {
		if e.stopDCRRechecks != nil {
			e.stopDCRRechecks()
		}
		var listenerErr error
		if e.tlsListener != nil {
			ctx, cancel := context.WithTimeout(context.Background(), tlsListenerStopTimeout)
			listenerErr = e.tlsListener.shutdown(ctx)
			cancel()
		}
		runtimeErr := errors.Join(listenerErr, e.server.Close())
		var storageErr error
		if e.ownedStorage != nil {
			storageErr = e.ownedStorage.Close()
		}
		e.closeErr = errors.Join(runtimeErr, storageErr)
	})
	return e.closeErr
}

// CloseIdleConnections releases the idle keep-alive connections pooled by the
// underlying server's upstream IDP providers, without touching storage. See
// authserver.CloseIdleConnections for when to use this rather than Close. It
// does not stop the RegistrationProbeInterval re-check loops; Close does.
func (e *EmbeddedAuthServer) CloseIdleConnections() {
	authserver.CloseIdleConnections(e.server)
}

// OptionalUpstreams returns the state of every optional upstream, in
// configured order, or nil when none is configured.
func (e *EmbeddedAuthServer) OptionalUpstreams() []authserver.UpstreamAvailability {
	return authserver.OptionalUpstreams(e.server)
}

// IDPTokenStorage returns storage for upstream IDP tokens.
// Returns nil if no upstream IDP is configured.
// This is used by the upstream swap middleware to exchange ToolHive JWTs
// for upstream IDP tokens. With WithUserKeyedUpstreamStorage it returns the
// user-keyed layer, and every call needs the canonical user on the context
// (identity.WithCanonicalUser).
func (e *EmbeddedAuthServer) IDPTokenStorage() storage.UpstreamTokenStorage {
	return e.server.IDPTokenStorage()
}

// UpstreamTokenRefresher returns a refresher that can refresh expired upstream
// tokens using the upstream provider's refresh token grant. With
// WithUserKeyedUpstreamStorage it works over the user-keyed layer, and every
// call needs the canonical user on the context (identity.WithCanonicalUser).
func (e *EmbeddedAuthServer) UpstreamTokenRefresher() storage.UpstreamTokenRefresher {
	return e.server.UpstreamTokenRefresher()
}

// KeyProvider returns the signing key provider used by the authorization server.
// This enables in-process JWKS key lookups, eliminating the need for
// self-referential HTTP calls when the token validator runs in the same process.
func (e *EmbeddedAuthServer) KeyProvider() keys.KeyProvider {
	return e.keyProvider
}

// DCRStore returns the persistent DCR credential store the authorization
// server is wired against. This delegates to the underlying authserver.Server
// so this struct does not hold a redundant copy that could drift if the
// server ever swaps backends. See authserver.Server.DCRStore for SECURITY
// and lifecycle notes — the returned interface surfaces raw client_secret
// and registration_access_token values and MUST NOT be logged or rendered.
func (e *EmbeddedAuthServer) DCRStore() storage.DCRCredentialStore {
	return e.server.DCRStore()
}

// Routes returns the authorization server's HTTP route map.
//
// The /.well-known/ paths are registered explicitly because that namespace is shared:
// the vMCP server owns /.well-known/oauth-protected-resource (RFC 9728) on the same
// mux. Adding a new AS /.well-known/ endpoint therefore requires an explicit entry here.
//
// Discovery paths are registered with both exact and trailing-slash (prefix) patterns.
// The trailing-slash variants support RFC 8414 Section 3.1 path-based issuers, where
// the client constructs /.well-known/oauth-authorization-server/{issuer-path}.
//
// The /oauth/ subtree is registered as a prefix, so new /oauth/* endpoints added to
// the chi router are picked up automatically without changes to this method.
func (e *EmbeddedAuthServer) Routes() map[string]http.Handler {
	handler := e.Handler()
	return map[string]http.Handler{
		"/.well-known/openid-configuration":        handler,
		"/.well-known/openid-configuration/":       handler,
		"/.well-known/oauth-authorization-server":  handler,
		"/.well-known/oauth-authorization-server/": handler,
		"/.well-known/jwks.json":                   handler,
		"/oauth/":                                  handler,
	}
}

// RegisterHandlers registers the authorization server's HTTP routes on the given mux.
func (e *EmbeddedAuthServer) RegisterHandlers(mux *http.ServeMux) {
	for pattern, handler := range e.Routes() {
		mux.Handle(pattern, handler)
	}
}

func validateConsentPolicyForRunConfig(cfg *authserver.RunConfig, options embeddedAuthServerOptions) error {
	return authserver.ValidateConsentPolicy(
		options.consentExemptClientIDs,
		cfg.AuthorizationEndpointBaseURL,
		cfg.Issuer,
		len(cfg.Upstreams),
	)
}

func validateAuthorizationDetailsRegistryForRunConfig(cfg *authserver.RunConfig, options embeddedAuthServerOptions) error {
	if options.authorizationDetailsRegistry == nil {
		return nil
	}
	normalized, err := authserver.NormalizeInboundGrants(cfg)
	if err != nil {
		return fmt.Errorf("normalize inbound grants: %w", err)
	}
	if !authserver.AuthorizationDetailsRegistryReachable(normalized.Capabilities.TokenExchange, normalized.TrustedIssuers) {
		return authserver.ErrAuthorizationDetailsRegistryUnreachable
	}
	return nil
}

// validateActorProfilesForRunConfig runs authserver.ValidateActorProfilesForRunConfig
// on the registered validators. It fails before upstream work in both constructors,
// and in NewEmbeddedAuthServer also before storage creation.
func validateActorProfilesForRunConfig(cfg *authserver.RunConfig, options embeddedAuthServerOptions) error {
	return authserver.ValidateActorProfilesForRunConfig(cfg, options.actorTokenValidators)
}

func validateTLSListenerIssuer(cfg *authserver.RunConfig, leaf *x509.Certificate) error {
	if !cfg.HasSPIFFEX509ClientAuth() {
		return nil
	}
	issuer, err := authserver.ValidateSPIFFEX509Issuer(cfg.Issuer)
	if err != nil {
		return err
	}
	port := issuer.Port()
	if port == "" {
		port = "443"
	}
	if port != fmt.Sprintf("%d", TLSListenerPort) {
		slog.Warn("auth server issuer port differs from TLS listener port", "issuer", cfg.Issuer, "port", port)
	}
	if leaf != nil {
		if err := leaf.VerifyHostname(issuer.Hostname()); err != nil {
			slog.Warn("auth server TLS listener certificate does not match issuer hostname",
				"issuer", cfg.Issuer, "hostname", issuer.Hostname())
		}
	}
	return nil
}

func validateTLSListenerHost(cfg *authserver.RunConfig, listenerHost string) error {
	if cfg.TLSListener != nil && listenerHost == "" {
		return fmt.Errorf("auth server TLS listener host is required; configure it with WithListenerHost")
	}
	return nil
}

// validateEmbeddedAuthServerInputs rejects required inputs before construction
// can dereference cfg or install cleanup that closes stor.
func validateEmbeddedAuthServerInputs(cfg *authserver.RunConfig, stor storage.Storage) error {
	if cfg == nil {
		return fmt.Errorf("config is required")
	}
	if stor == nil {
		return fmt.Errorf("storage is required")
	}
	return nil
}

// createKeyProvider creates a KeyProvider from SigningKeyRunConfig.
// Returns a GeneratingProvider if config is nil or empty (development mode).
func createKeyProvider(cfg *authserver.SigningKeyRunConfig) (keys.KeyProvider, error) {
	if cfg == nil || cfg.SigningKeyFile == "" {
		// Development mode: use ephemeral key
		return keys.NewGeneratingProvider(keys.DefaultAlgorithm), nil
	}

	keyCfg := keys.Config{
		KeyDir:           cfg.KeyDir,
		SigningKeyFile:   cfg.SigningKeyFile,
		FallbackKeyFiles: cfg.FallbackKeyFiles,
	}

	return keys.NewFileProvider(keyCfg)
}

// loadHMACSecrets reads HMAC secrets from files.
// Returns nil if no files are configured (development mode - authserver will generate ephemeral secret).
func loadHMACSecrets(files []string) (*servercrypto.HMACSecrets, error) {
	if len(files) == 0 {
		// Development mode: let authserver generate ephemeral secret
		return nil, nil
	}

	// Read current (first) secret
	// #nosec G304 - file path is from configuration, not user input
	current, err := os.ReadFile(files[0])
	if err != nil {
		return nil, fmt.Errorf("failed to read HMAC secret from %s: %w", files[0], err)
	}

	// HMAC secrets are raw binary (see MCPExternalAuthConfig.HMACSecretRefs doc) — do not
	// trim; any byte, including whitespace-valued ones, may be genuine key material.
	if len(current) < servercrypto.MinSecretLength {
		return nil, fmt.Errorf("HMAC secret in %s is %d bytes, but must be at least %d bytes",
			files[0], len(current), servercrypto.MinSecretLength)
	}

	secrets := &servercrypto.HMACSecrets{
		Current: current,
	}

	// Read rotated secrets (remaining files)
	for _, file := range files[1:] {
		if file == "" {
			continue // Skip empty paths
		}
		// #nosec G304 - file path is from configuration, not user input
		secret, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("failed to read rotated HMAC secret from %s: %w", file, err)
		}
		if len(secret) < servercrypto.MinSecretLength {
			return nil, fmt.Errorf("rotated HMAC secret in %s is %d bytes, but must be at least %d bytes",
				file, len(secret), servercrypto.MinSecretLength)
		}
		secrets.Rotated = append(secrets.Rotated, secret)
	}

	return secrets, nil
}

func parseOptionalDuration(value, name string) (time.Duration, error) {
	if value == "" {
		return 0, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("invalid %s: %w", name, err)
	}
	return duration, nil
}

// parseTokenLifespans parses duration strings from TokenLifespanRunConfig.
// Returns zero values for unset durations (defaults applied by authserver).
func parseTokenLifespans(cfg *authserver.TokenLifespanRunConfig) (access, refresh, authCode time.Duration, err error) {
	if cfg == nil {
		return 0, 0, 0, nil
	}

	if cfg.AccessTokenLifespan != "" {
		access, err = time.ParseDuration(cfg.AccessTokenLifespan)
		if err != nil {
			return 0, 0, 0, fmt.Errorf("invalid access token lifespan: %w", err)
		}
	}

	if cfg.RefreshTokenLifespan != "" {
		refresh, err = time.ParseDuration(cfg.RefreshTokenLifespan)
		if err != nil {
			return 0, 0, 0, fmt.Errorf("invalid refresh token lifespan: %w", err)
		}
	}

	if cfg.AuthCodeLifespan != "" {
		authCode, err = time.ParseDuration(cfg.AuthCodeLifespan)
		if err != nil {
			return 0, 0, 0, fmt.Errorf("invalid auth code lifespan: %w", err)
		}
	}

	return access, refresh, authCode, nil
}

// buildUpstreamConfigs converts UpstreamRunConfig slice to UpstreamConfig slice.
// It preserves the provider type so the factory can create the correct provider
// (OIDCProviderImpl for OIDC, BaseOAuth2Provider for OAuth2).
//
// For OAuth2 upstreams configured with DCRConfig, buildUpstreamConfigs performs
// RFC 7591 Dynamic Client Registration against the upstream authorization
// server (hitting the network on first call, using dcrStore on subsequent
// calls) and overlays the resulting ClientID / ClientSecret onto the output
// config via consumeResolution + applyResolutionToOAuth2Config (see
// dcr_adapter.go). The caller's runConfigs slice is not mutated: in-place
// mutation of caller-provided values surprises callers and can cause data
// races, so each element is cloned before applying DCR resolution.
//
// Error logging: this function is the boundary for DCR errors — on any
// failure from dcr.ResolveCredentials it emits exactly one structured
// slog.Error via dcr.LogStepError and returns the wrapped error to the
// caller without logging further. The resolver itself does not log
// errors, which avoids the log-and-return double-reporting pattern.
//
// It also returns one dcrRecheck per DCR upstream that sets
// RegistrationProbeInterval, seeded with the resolution applied here.
func buildUpstreamConfigs(
	ctx context.Context,
	runConfigs []authserver.UpstreamRunConfig,
	issuer string,
	dcrStore dcr.CredentialStore,
	insecureAllowHTTP bool,
) ([]authserver.UpstreamConfig, []*dcrRecheck, error) {
	configs := make([]authserver.UpstreamConfig, 0, len(runConfigs))
	var rechecks []*dcrRecheck

	for _, rc := range runConfigs {
		cfg, recheck, err := buildOneUpstreamConfig(ctx, rc, issuer, dcrStore, insecureAllowHTTP)
		if err != nil {
			return nil, nil, err
		}
		configs = append(configs, *cfg)
		if recheck != nil {
			rechecks = append(rechecks, recheck)
		}
	}

	return configs, rechecks, nil
}

// buildOneUpstreamConfig validates rc, resolves DCR credentials if required,
// and builds the resulting authserver.UpstreamConfig. Split out of
// buildUpstreamConfigs to keep the per-upstream steps (validate, resolve,
// build, apply) independently testable and under the complexity limit.
func buildOneUpstreamConfig(
	ctx context.Context,
	rc authserver.UpstreamRunConfig,
	issuer string,
	dcrStore dcr.CredentialStore,
	insecureAllowHTTP bool,
) (*authserver.UpstreamConfig, *dcrRecheck, error) {
	// Shallow copy of the outer UpstreamRunConfig so DCR resolution never
	// mutates the caller's slice element.
	rcCopy := rc

	if err := validateUpstreamRunConfig(&rcCopy); err != nil {
		return nil, nil, fmt.Errorf("upstream %q: %w", rc.Name, err)
	}

	req, resolution, err := resolveUpstreamDCR(ctx, &rcCopy, issuer, dcrStore)
	if err != nil {
		return nil, nil, fmt.Errorf("upstream %q: %w", rc.Name, err)
	}

	cfg, err := buildUpstreamConfig(&rcCopy, insecureAllowHTTP)
	if err != nil {
		return nil, nil, fmt.Errorf("upstream %q: %w", rc.Name, err)
	}

	recheck, err := newDCRRecheck(&rc, req, resolution, dcrStore)
	if err != nil {
		return nil, nil, fmt.Errorf("upstream %q: %w", rc.Name, err)
	}

	// Apply the DCR-resolved ClientSecret and TokenEndpointAuthMethod to the
	// built provider config. The split between consumeResolution /
	// consumeOIDCResolution (run-config fields) and applyResolutionTo*Config
	// (inline-only fields) is documented in dcr_adapter.go — both calls must
	// be paired to produce a fully-resolved DCR client.
	applyDCRResolutionToConfig(cfg, rcCopy.Type, resolution)

	return cfg, recheck, nil
}

// validateUpstreamRunConfig enforces that rc carries the sub-config matching
// its declared Type and that the sub-config's own invariants hold.
func validateUpstreamRunConfig(rc *authserver.UpstreamRunConfig) error {
	switch rc.Type {
	case authserver.UpstreamProviderTypeOIDC:
		if rc.OIDCConfig == nil {
			return fmt.Errorf("oidc_config required")
		}
		return rc.OIDCConfig.Validate()
	case authserver.UpstreamProviderTypeOAuth2:
		if rc.OAuth2Config == nil {
			return fmt.Errorf("oauth2_config required")
		}
		return rc.OAuth2Config.Validate()
	}
	return nil
}

// resolveUpstreamDCR performs Dynamic Client Registration for rc when
// required, folding the result back into rc's sub-config in place. It
// returns the request it resolved and the Resolution, both nil when rc has a
// pre-provisioned client and no DCR is needed.
func resolveUpstreamDCR(
	ctx context.Context,
	rc *authserver.UpstreamRunConfig,
	issuer string,
	dcrStore dcr.CredentialStore,
) (*dcr.Request, *dcr.Resolution, error) {
	req, err := newDCRRequest(rc, issuer)
	if err != nil {
		return nil, nil, err
	}
	if req == nil {
		return nil, nil, nil
	}

	resolution, err := dcr.ResolveCredentials(ctx, req, dcrStore)
	if err != nil {
		dcr.LogStepError(rc.Name, err)
		return nil, nil, err
	}

	switch rc.Type {
	case authserver.UpstreamProviderTypeOIDC:
		resolved := consumeOIDCResolution(*rc.OIDCConfig, resolution)
		rc.OIDCConfig = &resolved
	case authserver.UpstreamProviderTypeOAuth2:
		resolved := consumeResolution(*rc.OAuth2Config, resolution)
		rc.OAuth2Config = &resolved
	}
	return req, resolution, nil
}

// applyDCRResolutionToConfig overlays the DCR-resolved ClientSecret and
// TokenEndpointAuthMethod onto the built provider config. No-op when
// resolution is nil (no DCR was performed).
func applyDCRResolutionToConfig(
	cfg *authserver.UpstreamConfig,
	upstreamType authserver.UpstreamProviderType,
	resolution *dcr.Resolution,
) {
	if resolution == nil {
		return
	}
	switch upstreamType {
	case authserver.UpstreamProviderTypeOIDC:
		if cfg.OIDCConfig != nil {
			applied := applyResolutionToOIDCConfig(*cfg.OIDCConfig, resolution)
			cfg.OIDCConfig = &applied
		}
	case authserver.UpstreamProviderTypeOAuth2:
		if cfg.OAuth2Config != nil {
			applied := applyResolutionToOAuth2Config(*cfg.OAuth2Config, resolution)
			cfg.OAuth2Config = &applied
		}
	}
}

// buildUpstreamConfig builds an authserver.UpstreamConfig from UpstreamRunConfig.
// It preserves the provider type and builds the appropriate config.
func buildUpstreamConfig(rc *authserver.UpstreamRunConfig, insecureAllowHTTP bool) (*authserver.UpstreamConfig, error) {
	switch rc.Type {
	case authserver.UpstreamProviderTypeOIDC:
		oidcCfg, err := buildOIDCConfig(rc, insecureAllowHTTP)
		if err != nil {
			return nil, err
		}
		return &authserver.UpstreamConfig{
			Name:        rc.Name,
			DisplayName: rc.DisplayName,
			Type:        authserver.UpstreamProviderTypeOIDC,
			Required:    rc.Required,
			OIDCConfig:  oidcCfg,
		}, nil

	case authserver.UpstreamProviderTypeOAuth2:
		oauth2Cfg, err := buildPureOAuth2Config(rc, insecureAllowHTTP)
		if err != nil {
			return nil, err
		}
		return &authserver.UpstreamConfig{
			Name:         rc.Name,
			DisplayName:  rc.DisplayName,
			Type:         authserver.UpstreamProviderTypeOAuth2,
			Required:     rc.Required,
			OAuth2Config: oauth2Cfg,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported upstream type: %s", rc.Type)
	}
}

// buildOIDCConfig builds an upstream.OIDCConfig for an OIDC provider.
// Discovery is deferred to the provider factory - we only resolve secrets here.
//
// Note: OIDCUpstreamRunConfig.UserInfoOverride is intentionally NOT propagated.
// OIDC providers resolve user identity from the ID token's "sub" claim (validated
// by OIDCProviderImpl.ExchangeCodeForIdentity), not from the UserInfo endpoint.
// The UserInfo endpoint may still be discovered via OIDC discovery for other
// purposes, but it is not used for identity resolution.
func buildOIDCConfig(rc *authserver.UpstreamRunConfig, insecureAllowHTTP bool) (*upstream.OIDCConfig, error) {
	if rc.OIDCConfig == nil {
		return nil, fmt.Errorf("oidc_config required for OIDC provider")
	}

	oidc := rc.OIDCConfig
	if err := oidc.Validate(); err != nil {
		return nil, err
	}

	// Warn if UserInfoOverride is configured but won't be used
	if oidc.UserInfoOverride != nil {
		slog.Warn("userinfo_override is configured for OIDC provider but will not be used; "+
			"OIDC providers resolve identity from the ID token, not the UserInfo endpoint",
			"upstream", rc.Name,
		)
	}

	clientSecret, err := resolveSecret(oidc.ClientSecretFile, oidc.ClientSecretEnvVar)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve OIDC client secret: %w", err)
	}

	// Default scopes if not specified. The default includes offline_access
	// (standard OIDC mechanism for refresh tokens). Providers like Google that
	// use access_type=offline instead should specify explicit scopes in their
	// config to avoid sending both mechanisms.
	scopes := oidc.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "offline_access"}
	}

	return &upstream.OIDCConfig{
		CommonOAuthConfig: upstream.CommonOAuthConfig{
			ClientID:                      oidc.ClientID,
			ClientSecret:                  clientSecret,
			RedirectURI:                   oidc.RedirectURI,
			Scopes:                        scopes,
			AdditionalAuthorizationParams: oidc.AdditionalAuthorizationParams,
			AdditionalTokenParams:         oidc.AdditionalTokenParams,
			OmitScopeOnRefresh:            oidc.OmitScopeOnRefresh,
		},
		Issuer:            oidc.IssuerURL,
		SubjectClaim:      oidc.SubjectClaim,
		AllowPrivateIPs:   oidc.AllowPrivateIPs,
		CAFilePath:        oidc.CAFilePath,
		InsecureAllowHTTP: insecureAllowHTTP || oidc.InsecureAllowHTTP,
	}, nil
}

// buildPureOAuth2Config builds an upstream.OAuth2Config for a pure OAuth2 provider.
//
// Run-config-specific invariants (e.g. ClientID/DCRConfig mutual exclusion) are
// enforced here via OAuth2UpstreamRunConfig.Validate before secrets are
// resolved, since the downstream upstream.OAuth2Config validator only sees the
// flattened runtime shape and cannot observe DCR fields.
func buildPureOAuth2Config(rc *authserver.UpstreamRunConfig, insecureAllowHTTP bool) (*upstream.OAuth2Config, error) {
	if rc.OAuth2Config == nil {
		return nil, fmt.Errorf("oauth2_config required for OAuth2 provider")
	}

	oauth2 := rc.OAuth2Config
	if err := oauth2.Validate(); err != nil {
		return nil, err
	}
	clientSecret, err := resolveSecret(oauth2.ClientSecretFile, oauth2.ClientSecretEnvVar)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve OAuth2 client secret: %w", err)
	}

	authMethod := oauth2.TokenEndpointAuthMethod
	if isConfidentialAuthMethod(authMethod) && clientSecret == "" {
		return nil, fmt.Errorf(
			"oauth2 upstream: token_endpoint_auth_method %q requires a non-empty client secret, "+
				"but the configured secret resolved to an empty value", authMethod)
	}

	cfg := &upstream.OAuth2Config{
		CommonOAuthConfig: upstream.CommonOAuthConfig{
			ClientID:                      oauth2.ClientID,
			ClientSecret:                  clientSecret,
			RedirectURI:                   oauth2.RedirectURI,
			Scopes:                        oauth2.Scopes,
			AdditionalAuthorizationParams: oauth2.AdditionalAuthorizationParams,
			AdditionalTokenParams:         oauth2.AdditionalTokenParams,
			OmitScopeOnRefresh:            oauth2.OmitScopeOnRefresh,
		},
		AuthorizationEndpoint:   oauth2.AuthorizationEndpoint,
		TokenEndpoint:           oauth2.TokenEndpoint,
		TokenEndpointAuthMethod: authMethod,
		UserInfo:                convertUserInfoConfig(oauth2.UserInfo),
		CAFilePath:              oauth2.CAFilePath,
		AllowPrivateIPs:         oauth2.AllowPrivateIPs,
		InsecureAllowHTTP:       insecureAllowHTTP || oauth2.InsecureAllowHTTP,
	}

	if oauth2.TokenResponseMapping != nil {
		cfg.TokenResponseMapping = &upstream.TokenResponseMapping{
			AccessTokenPath:  oauth2.TokenResponseMapping.AccessTokenPath,
			ScopePath:        oauth2.TokenResponseMapping.ScopePath,
			RefreshTokenPath: oauth2.TokenResponseMapping.RefreshTokenPath,
			ExpiresInPath:    oauth2.TokenResponseMapping.ExpiresInPath,
		}
	}

	if oauth2.IdentityFromToken != nil {
		cfg.IdentityFromToken = &upstream.IdentityFromTokenConfig{
			SubjectPath: oauth2.IdentityFromToken.SubjectPath,
			NamePath:    oauth2.IdentityFromToken.NamePath,
			EmailPath:   oauth2.IdentityFromToken.EmailPath,
		}
	}

	return cfg, nil
}

// isConfidentialAuthMethod reports whether method requires a client secret to
// be presented at the token endpoint. Used to catch a secret file that reads
// successfully but is empty after trimming -- a case OAuth2UpstreamRunConfig.Validate
// cannot see, since it only knows whether a secret source is configured, not
// what that source resolves to.
func isConfidentialAuthMethod(method string) bool {
	switch method {
	case oauthproto.TokenEndpointAuthMethodClientSecretBasic, oauthproto.TokenEndpointAuthMethodClientSecretPost:
		return true
	default:
		return false
	}
}

// resolveSecret reads a secret from file or environment variable.
// File takes precedence over env var. Returns an error if file is specified but
// unreadable, or if envVar is specified but not set. Returns empty string with
// no error if neither file nor envVar is specified.
func resolveSecret(file, envVar string) (string, error) {
	if file != "" {
		// #nosec G304 - file path is from configuration, not user input
		data, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("failed to read secret file %q: %w", file, err)
		}
		return string(bytes.TrimSpace(data)), nil
	}
	if envVar != "" {
		value := os.Getenv(envVar)
		if value == "" {
			return "", fmt.Errorf("environment variable %q is not set", envVar)
		}
		return value, nil
	}
	slog.Debug("no client secret configured (neither file nor env var specified)")
	return "", nil
}

// loadJWKSFile reads a public JWKS document. Key contents are validated later
// by the shared configured-client validator.
func loadJWKSFile(path string) (*jose.JSONWebKeySet, error) {
	// #nosec G304 - file path is from configuration, not user input
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read jwks file %q: %w", path, err)
	}
	jwks, err := oauthproto.UnmarshalJWKS(data)
	if err != nil {
		return nil, fmt.Errorf("failed to parse jwks file %q: %w", path, err)
	}
	return jwks, nil
}

// resolveDelegateClients resolves secret and JWKS file references and copies
// authorization permissions before configuration crosses into the running
// authorization server.
func resolveDelegateClients(clients []authserver.DelegateClientRunConfig) ([]authserver.DelegateClient, error) {
	resolved := make([]authserver.DelegateClient, len(clients))
	for i, client := range clients {
		lifespan, err := client.AccessTokenLifespanDuration()
		if err != nil {
			return nil, err
		}
		resolved[i] = authserver.DelegateClient{
			ClientID:                    client.ClientID,
			Scopes:                      slices.Clone(client.Scopes),
			Audiences:                   slices.Clone(client.Audiences),
			TokenEndpointAuthMethod:     client.TokenEndpointAuthMethod,
			TokenEndpointAuthSigningAlg: client.TokenEndpointAuthSigningAlg,
			GrantTypes:                  slices.Clone(client.GrantTypes),
			RedirectURIs:                slices.Clone(client.RedirectURIs),
			TokenExchange:               client.TokenExchange.Clone(),
			AccessTokenLifespan:         lifespan,
		}
		if client.TokenEndpointAuthMethod == oauthproto.TokenEndpointAuthMethodPrivateKeyJWT {
			jwks, err := loadJWKSFile(client.JWKSFile)
			if err != nil {
				return nil, fmt.Errorf("delegate client %q: %w", client.ClientID, err)
			}
			resolved[i].JSONWebKeys = jwks
			continue
		}
		secret, err := resolveSecret(client.ClientSecretFile, client.ClientSecretEnvVar)
		if err != nil {
			return nil, fmt.Errorf("delegate client %q: %w", client.ClientID, err)
		}
		if secret == "" {
			return nil, fmt.Errorf("delegate client %q: resolved client secret is empty", client.ClientID)
		}
		resolved[i].ClientSecret = secret
	}
	return resolved, nil
}

// convertUserInfoConfig converts UserInfoRunConfig to upstream.UserInfoConfig.
func convertUserInfoConfig(rc *authserver.UserInfoRunConfig) *upstream.UserInfoConfig {
	if rc == nil {
		return nil
	}
	return &upstream.UserInfoConfig{
		EndpointURL:       rc.EndpointURL,
		HTTPMethod:        rc.HTTPMethod,
		AdditionalHeaders: rc.AdditionalHeaders,
		FieldMapping:      convertFieldMapping(rc.FieldMapping),
	}
}

// convertFieldMapping converts UserInfoFieldMappingRunConfig to upstream.UserInfoFieldMapping.
func convertFieldMapping(rc *authserver.UserInfoFieldMappingRunConfig) *upstream.UserInfoFieldMapping {
	if rc == nil {
		return nil
	}
	return &upstream.UserInfoFieldMapping{
		SubjectFields: rc.SubjectFields,
		NameFields:    rc.NameFields,
		EmailFields:   rc.EmailFields,
	}
}

// createStorage creates the appropriate storage backend based on configuration.
func createStorage(ctx context.Context, cfg *storage.RunConfig) (storage.Storage, error) {
	maxDCRClients, err := cfg.ResolvedMaxDCRClients()
	if err != nil {
		return nil, err
	}
	if cfg == nil || cfg.Type == "" || cfg.Type == string(storage.TypeMemory) {
		return storage.NewMemoryStorage(storage.WithMaxDCRClients(maxDCRClients)), nil
	}
	if cfg.Type == string(storage.TypeRedis) {
		redisCfg, err := convertRedisRunConfig(cfg.RedisConfig)
		if err != nil {
			return nil, fmt.Errorf("invalid Redis config: %w", err)
		}
		return storage.NewRedisStorage(ctx, redisCfg, cfg.RedisConfig.KeyPrefix,
			storage.WithRedisMaxDCRClients(maxDCRClients))
	}
	return nil, fmt.Errorf("unsupported storage type: %s", cfg.Type)
}

// convertRedisRunConfig converts a serializable RedisRunConfig to a runtime
// redisconn.Config. It resolves ACL credentials from environment variables and
// parses duration strings. Connection-mode topology and defaulting are handled
// by the shared toolhive-core redisconn package when the client is constructed.
//
// An ACL config is not required: a nil rc.ACLUserConfig produces a no-auth
// connection (for a Redis/Valkey instance running without authentication) and
// emits one startup WARN naming the store. A populated ACL config whose
// password resolves to empty is still rejected — see convertRedisACLConfig.
func convertRedisRunConfig(rc *storage.RedisRunConfig) (redisconn.Config, error) {
	if rc == nil {
		return redisconn.Config{}, fmt.Errorf("redis config is required when storage type is redis")
	}

	// AuthType declares authenticated intent. If it selects ACL-user auth, a
	// nil ACLUserConfig is a misconfiguration, not a no-auth request: fail
	// loudly rather than silently downgrading to an unauthenticated connection.
	// An empty AuthType with a nil ACLUserConfig remains a valid no-auth config.
	if rc.AuthType == storage.AuthTypeACLUser && rc.ACLUserConfig == nil {
		return redisconn.Config{}, fmt.Errorf(
			"auth_type %q requires acl_user_config; omit auth_type for a no-auth connection", rc.AuthType)
	}

	cfg := redisconn.Config{
		Addr:        rc.Addr,
		ClusterMode: rc.ClusterMode,
	}

	if rc.SentinelConfig != nil {
		cfg.SentinelConfig = &redisconn.SentinelConfig{
			MasterName:    rc.SentinelConfig.MasterName,
			SentinelAddrs: rc.SentinelConfig.SentinelAddrs,
		}
		cfg.DB = rc.SentinelConfig.DB
	}

	acl, err := convertRedisACLConfig(rc.ACLUserConfig)
	if err != nil {
		return redisconn.Config{}, fmt.Errorf("failed to convert ACL config: %w", err)
	}
	cfg.Username = acl.username
	cfg.Password = acl.password

	if err := applyRedisTimeouts(rc, &cfg); err != nil {
		return redisconn.Config{}, fmt.Errorf("failed to apply redis timeouts: %w", err)
	}

	tlsCfg, err := convertRedisTLSRunConfig(rc.TLS)
	if err != nil {
		return redisconn.Config{}, fmt.Errorf("master TLS config: %w", err)
	}
	cfg.TLS = tlsCfg

	// SentinelTLS only applies in Sentinel mode
	if rc.SentinelConfig != nil {
		sentinelTLSCfg, err := convertRedisTLSRunConfig(rc.SentinelTLS)
		if err != nil {
			return redisconn.Config{}, fmt.Errorf("sentinel TLS config: %w", err)
		}
		cfg.SentinelTLS = sentinelTLSCfg
	}

	// A nil ACL config resolves to a no-auth connection. Emit exactly one
	// startup WARN naming the store so an unintended downgrade (e.g. a caller
	// that constructed a RedisRunConfig without an ACL config) is visible in
	// logs rather than silent. Logged only after the fallible timeout/TLS steps
	// succeed, so the message describes a config that will actually be used to
	// connect. A populated-but-empty config already returned an error in
	// convertRedisACLConfig, so reaching here without credentials means no
	// credential was intended.
	if rc.ACLUserConfig == nil {
		slog.Warn("Redis storage connecting without authentication (no acl_user_config configured)",
			"store", redisStoreName(rc), "key_prefix", rc.KeyPrefix)
	}

	return cfg, nil
}

// redisACLCredentials carries resolved Redis ACL credentials between
// convertRedisACLConfig and its caller. Named fields prevent positional
// swaps of two same-typed strings at the call site.
type redisACLCredentials struct {
	username string
	password string
}

// convertRedisACLConfig resolves ACL user credentials from environment variables.
//
// A nil rc is a valid no-auth configuration: it returns empty credentials with
// no error, and go-redis then connects without AUTH. The split between no-auth
// and misconfiguration is on presence of the config block, not on whether the
// resolved password happens to be empty — a populated block whose PasswordEnvVar
// resolves to empty is a misconfiguration (mis-keyed secret, wrong-namespace
// secret, unsynced external-secrets store) and is rejected, because silently
// booting unauthenticated against a store holding sensitive rows (OAuth clients,
// DCR registrations, session data) would be a downgrade, not a choice.
//
// When UsernameEnvVar is empty, no username is resolved; go-redis then sends
// HELLO with "default" as the username (or falls back to legacy AUTH <password>
// for servers that do not support HELLO). This is required for managed Redis
// tiers without ACL users (e.g. GCP Memorystore Basic/Standard HA, Azure Cache
// for Redis).
func convertRedisACLConfig(rc *storage.ACLUserRunConfig) (redisACLCredentials, error) {
	if rc == nil {
		return redisACLCredentials{}, nil
	}
	var username string
	if rc.UsernameEnvVar != "" {
		var err error
		username, err = resolveEnvVar(rc.UsernameEnvVar)
		if err != nil {
			return redisACLCredentials{}, fmt.Errorf("failed to resolve Redis username: %w", err)
		}
	}
	// A populated ACL config with no password_env_var is a misconfiguration.
	// Guard it explicitly so the message matches the empty-resolved-password
	// case below, rather than resolveEnvVar's generic "name is empty" error.
	if rc.PasswordEnvVar == "" {
		return redisACLCredentials{}, fmt.Errorf(
			"populated ACL user config has no password_env_var; " +
				"omit acl_user_config for a no-auth connection")
	}
	password, err := resolveEnvVar(rc.PasswordEnvVar)
	if err != nil {
		return redisACLCredentials{}, fmt.Errorf("failed to resolve Redis password: %w", err)
	}
	// A populated ACL config that resolves to an empty password is a
	// misconfiguration, not a request for no-auth. Fail loudly rather than
	// downgrading silently; omit acl_user_config entirely for a no-auth
	// connection.
	if password == "" {
		return redisACLCredentials{}, fmt.Errorf(
			"resolved Redis password is empty for a populated ACL user config; " +
				"omit acl_user_config for a no-auth connection")
	}
	return redisACLCredentials{username: username, password: password}, nil
}

// redisStoreName produces a human-readable identifier for the Redis store a
// config points at, for use in startup logs. It prefers the Sentinel master
// name when Sentinel mode is configured (Addr is empty in that mode) and
// otherwise returns the standalone/cluster address.
func redisStoreName(rc *storage.RedisRunConfig) string {
	if rc.SentinelConfig != nil {
		return "sentinel:" + rc.SentinelConfig.MasterName
	}
	return rc.Addr
}

// applyRedisTimeouts parses and applies optional timeout duration strings to cfg.
func applyRedisTimeouts(rc *storage.RedisRunConfig, cfg *redisconn.Config) error {
	if rc.DialTimeout != "" {
		d, err := time.ParseDuration(rc.DialTimeout)
		if err != nil {
			return fmt.Errorf("invalid dial timeout: %w", err)
		}
		cfg.DialTimeout = d
	}
	if rc.ReadTimeout != "" {
		d, err := time.ParseDuration(rc.ReadTimeout)
		if err != nil {
			return fmt.Errorf("invalid read timeout: %w", err)
		}
		cfg.ReadTimeout = d
	}
	if rc.WriteTimeout != "" {
		d, err := time.ParseDuration(rc.WriteTimeout)
		if err != nil {
			return fmt.Errorf("invalid write timeout: %w", err)
		}
		cfg.WriteTimeout = d
	}
	return nil
}

// convertRedisTLSRunConfig converts a RedisTLSRunConfig to a runtime
// redisconn.TLSConfig. A configured CA certificate file must be readable and
// contain valid certificates; errors never fall back to system roots.
func convertRedisTLSRunConfig(rc *storage.RedisTLSRunConfig) (*redisconn.TLSConfig, error) {
	if rc == nil {
		return nil, nil
	}
	// Preserve the auth server's existing snake_case serialization while sharing
	// CA loading and validation with the session storage configuration.
	return (&redisconfig.TLSConfig{
		InsecureSkipVerify: rc.InsecureSkipVerify,
		CACertFile:         rc.CACertFile,
	}).Load()
}

// resolveCIMDConfig extracts CIMD settings from a CIMDRunConfig.
// Returns zero values when cfg is nil (CIMD disabled).
// The CacheFallbackTTL string is parsed to time.Duration; callers must ensure
// CIMDRunConfig.Validate() has already been called so the string is well-formed.
func resolveCIMDConfig(cfg *authserver.CIMDRunConfig) (enabled bool, cacheMaxSize int, cacheFallbackTTL time.Duration) {
	if cfg == nil {
		return false, 0, 0
	}
	var ttl time.Duration
	if cfg.CacheFallbackTTL != "" {
		var err error
		ttl, err = time.ParseDuration(cfg.CacheFallbackTTL)
		if err != nil {
			// Should not happen when called after CIMDRunConfig.Validate().
			slog.Warn("invalid cimd cache_fallback_ttl, zero will be replaced by default",
				"value", cfg.CacheFallbackTTL, "err", err)
		}
	}
	return cfg.Enabled, cfg.CacheMaxSize, ttl
}

// resolveEnvVar reads a value from the named environment variable.
// An empty value is returned without error — empty credentials are valid for
// unauthenticated backends (e.g. a no-auth Redis where the operator injects a
// blank password from a Kubernetes Secret).
func resolveEnvVar(envVar string) (string, error) {
	if envVar == "" {
		return "", fmt.Errorf("environment variable name is empty")
	}
	value, ok := os.LookupEnv(envVar)
	if !ok {
		return "", fmt.Errorf("environment variable %q is not set", envVar)
	}
	return value, nil
}
