// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"golang.org/x/time/rate"

	"github.com/stacklok/toolhive/pkg/authserver/authaudit"
	"github.com/stacklok/toolhive/pkg/authserver/internal/consentpolicy"
	oauthserver "github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/clientcredentials"
	"github.com/stacklok/toolhive/pkg/authserver/server/deviceflow"
	"github.com/stacklok/toolhive/pkg/authserver/server/handlers"
	"github.com/stacklok/toolhive/pkg/authserver/server/keys"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authserver/server/tokenexchange"
	spiffeauth "github.com/stacklok/toolhive/pkg/authserver/spiffe"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/subject"
	"github.com/stacklok/toolhive/pkg/authserver/subjectresolver"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
	"github.com/stacklok/toolhive/pkg/authserver/upstreamfilter"
	"github.com/stacklok/toolhive/pkg/bodylimit/httplimit"
	"github.com/stacklok/toolhive/pkg/oauthproto"
	"github.com/stacklok/toolhive/pkg/recovery"
)

// server is the internal implementation of the Server interface.
type server struct {
	closeOnce sync.Once
	closeErr  error
	handler   http.Handler
	// oauthHandler is the handler behind handler, kept so Close can release
	// the metric callback it registered.
	oauthHandler *handlers.Handler
	// storage is the active storage backend, potentially wrapped by decorators
	// such as CIMDStorageDecorator. Code that needs the concrete type must walk
	// the Unwrap() chain rather than asserting directly.
	storage storage.Storage
	// dcrStore is the same storage.Storage value asserted to
	// storage.DCRCredentialStore. The assertion runs once at construction
	// (newServer) so DCRStore() is a field read rather than re-asserting on
	// every call, and a backend that does not implement DCRCredentialStore
	// is rejected at boot rather than at first DCR resolve.
	dcrStore storage.DCRCredentialStore
	// upstreamRefresher is the single shared refresher instance constructed in
	// newServer, nil when there are no upstreams. It is kept as the concrete
	// type so a client registration switch can bump its generation; consumers
	// of the storage.UpstreamTokenRefresher interface get it through
	// refresherInterface.
	upstreamRefresher *upstreamTokenRefresher
	upstreams         []handlers.NamedUpstream
	// optionalRetries retries the optional upstreams that were unavailable at
	// startup; nil when there are none. Close stops it.
	optionalRetries *optionalRetries
	// trustedIssuerValidator is the single MultiIssuerTokenValidator shared by
	// the token-exchange and JWT-bearer handlers, built in buildProvider when
	// TrustedIssuers are configured (nil otherwise). Held here so Close can shut
	// down its per-issuer JWKS refresh worker pools; nothing else releases them.
	trustedIssuerValidator *tokenexchange.MultiIssuerTokenValidator
	// spiffeBundleSource supplies both X.509 and JWT bundles and owns the
	// refresh workers for the server lifetime.
	spiffeBundleSource *spiffeMultiDomainBundleSource
	// connectBaseURL is the base of the links ConnectURL builds.
	connectBaseURL string
}

// DefaultUpstreamFactory creates the production upstream provider based on type.
// For OIDC providers, it creates an OIDCProviderImpl with discovery and ID token
// validation. For OAuth2 providers, it creates a BaseOAuth2Provider.
//
// It is exported so a Config.UpstreamFactory implementation can delegate to the
// built-in behavior for the upstreams it does not want to handle itself.
func DefaultUpstreamFactory(ctx context.Context, cfg *UpstreamConfig) (upstream.OAuth2Provider, error) {
	switch cfg.Type {
	case UpstreamProviderTypeOIDC:
		return upstream.NewOIDCProvider(ctx, cfg.OIDCConfig)
	case UpstreamProviderTypeOAuth2:
		return upstream.NewOAuth2Provider(cfg.OAuth2Config)
	default:
		return nil, fmt.Errorf("unsupported upstream type: %s", cfg.Type)
	}
}

// effectiveUpstreamConfig returns an upstream config with the server-wide
// InsecureAllowHTTP flag ORed into the provider-specific config, matching
// validateUpstreamType. It returns a shallow copy when the flag needs to be
// promoted so the caller's Config.Upstreams slice and nested configs are never
// mutated.
func effectiveUpstreamConfig(up *UpstreamConfig, insecureAllowHTTP bool) *UpstreamConfig {
	if !insecureAllowHTTP {
		return up
	}
	upCopy := *up
	if upCopy.OIDCConfig != nil && !upCopy.OIDCConfig.InsecureAllowHTTP {
		c := *upCopy.OIDCConfig
		c.InsecureAllowHTTP = true
		upCopy.OIDCConfig = &c
	}
	if upCopy.OAuth2Config != nil && !upCopy.OAuth2Config.InsecureAllowHTTP {
		c := *upCopy.OAuth2Config
		c.InsecureAllowHTTP = true
		upCopy.OAuth2Config = &c
	}
	return &upCopy
}

// buildUpstreams constructs the ordered upstream provider list using
// cfg.UpstreamFactory, or DefaultUpstreamFactory when the caller supplied none.
// A required upstream that fails to construct aborts the whole list — but the
// providers already built have live connection pools, so they are drained
// before the error is returned. An optional upstream keeps its slot even when
// it fails to construct; see buildOneUpstream and UpstreamConfig.Required.
// Each entry carries the callback route its redirect_uri points at, which the
// callback handler uses to tell which upstream answered.
func buildUpstreams(ctx context.Context, cfg Config) ([]handlers.NamedUpstream, error) {
	factory := cfg.UpstreamFactory
	if factory == nil {
		factory = DefaultUpstreamFactory
	}
	upstreams := make([]handlers.NamedUpstream, 0, len(cfg.Upstreams))
	for i := range cfg.Upstreams {
		upCfg := effectiveUpstreamConfig(&cfg.Upstreams[i], cfg.InsecureAllowHTTP)
		slog.Debug("creating upstream IDP provider",
			"type", upCfg.Type, "name", upCfg.Name, "required", upCfg.IsRequired())
		provider, err := buildOneUpstream(ctx, factory, upCfg)
		if err != nil {
			closeUpstreamIdleConnections(upstreams)
			return nil, err
		}
		issuer, subjectClaim := upstreamIdentityBinding(upCfg)
		upstreams = append(upstreams, handlers.NamedUpstream{
			Name: upCfg.Name, DisplayName: upCfg.DisplayName, Provider: provider,
			Issuer: issuer, SubjectClaim: subjectClaim,
			CallbackRoute: handlers.CallbackRoute(upCfg.redirectURI()),
		})
		slog.Debug("upstream IDP provider configured", "type", upCfg.Type, "name", upCfg.Name)
	}
	return upstreams, nil
}

// upstreamIdentityBinding returns the (issuer, subjectClaim) stamped onto
// provider-identity rows for upCfg. Every valid upstream gets a non-empty pair
// so stamped rows are always distinct from legacy unstamped rows:
//   - OIDC: the exact configured Issuer URL and SubjectClaim (default "sub"),
//     matching the validated ID token. Config.signInUpstream and
//     the run-config validation derive the same pair through oidcIdentityBinding.
//   - Plain OAuth 2.0: "oauth2:<mode>:sha256:<hex>", where mode is token,
//     userinfo or synthetic and the hash covers the lower-cased hostname of
//     the endpoint that defines the subject (the token endpoint for token
//     and synthetic, the userinfo endpoint for userinfo), plus the port only
//     when it is not the scheme's default (443 for https, 80 for http). The
//     subject claim is the extraction rule: "token:<path>",
//     "userinfo:<json-fields>" (field order matters, the first non-empty field
//     wins) or "synthetic".
//
// Only the host is hashed so that a change to the path, query, trailing slash,
// host case, a written-out default port or a same-host endpoint move does not
// give users new accounts, while moving to another host or a non-default port
// does. Hashing keeps endpoint addresses out of storage and logs. The mode
// prefix keeps plain OAuth 2.0 rows disjoint from OIDC issuers
// and detects mode changes on the same upstream name. Synthesis mode sets
// Identity.Synthetic=true and bypasses UserResolver, so it never writes
// provider-identity rows; populating a distinct pair keeps the mapping total
// across all valid configs.
//
// Returns ("", "") for unpopulated test-stub configs, or when the endpoint
// cannot be parsed or has no host.
func upstreamIdentityBinding(upCfg *UpstreamConfig) (issuer, subjectClaim string) {
	if upCfg == nil {
		return "", ""
	}
	switch {
	case upCfg.OIDCConfig != nil && upCfg.OIDCConfig.Issuer != "":
		return oidcIdentityBinding(upCfg.OIDCConfig.Issuer, upCfg.OIDCConfig.SubjectClaim)
	case upCfg.OAuth2Config != nil:
		oa := upCfg.OAuth2Config
		mode, endpoint, claim := func() (string, string, string) {
			switch {
			case oa.IdentityFromToken != nil && oa.TokenEndpoint != "" && oa.IdentityFromToken.SubjectPath != "":
				return "token", oa.TokenEndpoint, "token:" + oa.IdentityFromToken.SubjectPath
			case oa.UserInfo != nil && oa.UserInfo.EndpointURL != "":
				encoded, err := json.Marshal(oa.UserInfo.FieldMapping.GetSubjectFields())
				if err != nil {
					return "", "", ""
				}
				return "userinfo", oa.UserInfo.EndpointURL, "userinfo:" + string(encoded)
			case oa.TokenEndpoint != "":
				return "synthetic", oa.TokenEndpoint, "synthetic"
			}
			return "", "", ""
		}()
		if mode == "" {
			return "", ""
		}
		issuer = oauth2BindingIssuer(mode, endpoint)
		if issuer == "" {
			return "", ""
		}
		return issuer, claim
	}
	return "", ""
}

// oidcIdentityBinding is the binding an OIDC upstream stamps: its issuer and
// subject claim, which defaults to "sub". Stamping, the subject resolver and
// the run-config validation (whose issuer field is IssuerURL) all derive the
// binding here, so they cannot disagree on the default.
func oidcIdentityBinding(issuer, subjectClaim string) (string, string) {
	return issuer, cmp.Or(subjectClaim, upstream.DefaultSubjectClaim)
}

// defaultPorts maps a URL scheme to its default port, which the OAuth 2.0
// binding ignores.
var defaultPorts = map[string]string{"https": "443", "http": "80"}

// oauth2BindingIssuer builds the stamped issuer for a plain OAuth 2.0 upstream
// from the mode and the host of the endpoint that defines the subject. The
// hash covers the lower-cased hostname, plus the port only when it is not the
// scheme's default. It returns "" when the endpoint has no parseable host.
func oauth2BindingIssuer(mode, endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if port := u.Port(); port != "" && port != defaultPorts[strings.ToLower(u.Scheme)] {
		host = net.JoinHostPort(host, port)
	}
	sum := sha256.Sum256([]byte(host))
	return "oauth2:" + mode + ":sha256:" + hex.EncodeToString(sum[:])
}

// buildOneUpstream constructs the provider for one upstream. A nil provider
// would reach the authorization chain and panic on the first /oauth/authorize
// rather than failing at boot, so a custom factory cannot use one to drop an
// upstream; for an optional upstream it counts as a failed attempt.
func buildOneUpstream(
	ctx context.Context, factory UpstreamProviderFactory, upCfg *UpstreamConfig,
) (upstream.OAuth2Provider, error) {
	if upCfg.IsRequired() {
		provider, err := factory(ctx, upCfg)
		if err != nil {
			return nil, fmt.Errorf("failed to create upstream provider %q: %w", upCfg.Name, err)
		}
		if isNilProvider(provider) {
			return nil, fmt.Errorf("upstream factory returned a nil provider for upstream %q", upCfg.Name)
		}
		return provider, nil
	}
	attemptCtx, cancel := context.WithTimeout(ctx, optionalUpstreamStartupTimeout)
	defer cancel()
	provider, err := constructProvider(attemptCtx, factory, upCfg)
	if err != nil {
		// A cancelled or expired startup context abandons startup, as it does for
		// a required upstream; only a live one falls back to the placeholder.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("creating upstream %q: %w", upCfg.Name, ctxErr)
		}
		slog.Warn("optional upstream is unavailable at startup; starting without it and retrying in the background",
			"upstream", upCfg.Name, "error", err)
		return newOptionalUpstream(upCfg, factory, nil), nil
	}
	return newOptionalUpstream(upCfg, factory, provider), nil
}

// isNilProvider reports whether an OAuth2Provider is unusable — either a nil
// interface value or an interface holding a nil pointer.
func isNilProvider(provider upstream.OAuth2Provider) bool {
	if provider == nil {
		return true
	}
	v := reflect.ValueOf(provider)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// releaseOnConstructionError runs newServer's error-path cleanup: it drains the
// upstream idle connections and shuts down the trusted-issuer validator's JWKS
// worker pools (when one was built). Errors are logged, not returned — retErr is
// what the caller acts on, but a pool that fails to drain here would otherwise
// leave its goroutines running with no diagnostic.
func releaseOnConstructionError(upstreams []handlers.NamedUpstream, validator *tokenexchange.MultiIssuerTokenValidator) {
	closeUpstreamIdleConnections(upstreams)
	if validator != nil {
		if err := validator.Close(); err != nil {
			slog.Warn("failed to shut down trusted-issuer validator during server construction cleanup", "error", err)
		}
	}
}

// closeUpstreamIdleConnections drains the pooled idle connections of every
// upstream that implements the optional upstream.IdleConnectionCloser
// capability; see that interface for why it is optional and what it exempts.
func closeUpstreamIdleConnections(upstreams []handlers.NamedUpstream) {
	for _, u := range upstreams {
		if closer, ok := u.Provider.(upstream.IdleConnectionCloser); ok {
			slog.Debug("closing upstream idle connections", "name", u.Name)
			closer.CloseIdleConnections()
		}
	}
}

func closeSPIFFEBundleSourceOnConstructionError(source *spiffeMultiDomainBundleSource, retErr *error) {
	if *retErr == nil || source == nil {
		return
	}
	_ = source.Close()
}

func spiffeX509BundleSource(source *spiffeMultiDomainBundleSource) x509bundle.Source {
	if source == nil {
		return nil
	}
	return source
}

func spiffeJWTBundleSource(source *spiffeMultiDomainBundleSource) jwtbundle.Source {
	if source == nil {
		return nil
	}
	return source
}

// loadKeyMaterial returns the signing key and the public keys for the JWKS.
// Every key the provider reports (signing key plus any fallbacks configured
// for rotation) must reach the published JWKS, or promoting a fallback key to
// primary invalidates every outstanding token instead of opening the
// documented rotation overlap window (#6451).
func loadKeyMaterial(ctx context.Context, provider keys.KeyProvider) (*keys.SigningKeyData, []*keys.PublicKeyData, error) {
	signingKey, err := provider.SigningKey(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get signing key: %w", err)
	}
	publicKeys, err := provider.PublicKeys(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get public keys: %w", err)
	}
	return signingKey, publicKeys, nil
}

// authorizationServerParams maps cfg and the loaded key material onto the
// fosite provider parameters. newServer and the test provider builder both use
// it so handler selection cannot drift between them. spiffeRegistry and
// bundleSource may be nil.
func authorizationServerParams(
	cfg Config, signingKey *keys.SigningKeyData, additionalPublicKeys []*keys.PublicKeyData,
	spiffeRegistry *SPIFFEAssociationRegistry, bundleSource *spiffeMultiDomainBundleSource,
) *oauthserver.AuthorizationServerParams {
	return &oauthserver.AuthorizationServerParams{
		Issuer:                                    cfg.Issuer,
		AccessTokenLifespan:                       cfg.AccessTokenLifespan,
		RefreshTokenLifespan:                      cfg.RefreshTokenLifespan,
		AuthCodeLifespan:                          cfg.AuthCodeLifespan,
		HMACSecrets:                               cfg.HMACSecrets,
		SigningKeyID:                              signingKey.KeyID,
		SigningKeyAlgorithm:                       signingKey.Algorithm,
		SigningKey:                                signingKey.Key,
		AdditionalPublicKeys:                      additionalPublicKeys,
		ScopesSupported:                           cfg.ScopesSupported,
		BaselineClientScopes:                      cfg.BaselineClientScopes,
		AllowedAudiences:                          cfg.AllowedAudiences,
		SubjectIdentifierAudiences:                cfg.SubjectIdentifierAudiences,
		AccessTokenType:                           cfg.AccessTokenType,
		AuthorizationEndpointBaseURL:              cfg.AuthorizationEndpointBaseURL,
		CIMDEnabled:                               cfg.CIMDEnabled,
		AllowConfidentialClientRegistration:       cfg.AllowConfidentialClientRegistration,
		AllowPrivateKeyJWTRegistration:            cfg.AllowPrivateKeyJWTRegistration,
		HasStaticConfidentialClients:              cfg.hasStaticConfidentialClients(),
		HasStaticSecretClients:                    hasSecretDelegateClient(cfg.DelegateClients),
		InsecureAllowHTTP:                         cfg.InsecureAllowHTTP,
		InsecureAllowConfidentialOverLoopbackHTTP: cfg.InsecureAllowConfidentialOverLoopbackHTTP,
		ForceConfidentialRedirectURIs:             cfg.ForceConfidentialRedirectURIs,
		HasStaticPrivateKeyJWTClients:             hasPrivateKeyJWTDelegateClient(cfg.DelegateClients),
		SupportsSPIFFEX509ClientAuthentication:    cfg.SPIFFETrust.permitsMethod(SPIFFEAuthenticationMethodX509),
		SupportsSPIFFEJWTClientAuthentication:     cfg.SPIFFETrust.permitsMethod(SPIFFEAuthenticationMethodJWT),
		SupportsSPIFFEClientCredentialsGrant:      cfg.SPIFFETrust.permitsGrant(oauthproto.GrantTypeClientCredentials),
		DisableTokenExchange:                      cfg.DisableTokenExchange,
		JWTBearerGrantEnabled:                     JWTBearerGrantEnabled(cfg.TrustedIssuers),
		AuthorizationGrantProfiles:                authorizationGrantProfiles(cfg.TrustedIssuers),
		DeviceFlowEnabled:                         cfg.DeviceFlowEnabled,
		NonFatalSecondaryLegs:                     cfg.NonFatalSecondaryLegs,
		DeviceCodeInterval:                        cfg.DeviceCodeInterval,
		SPIFFEClientResolver:                      newSPIFFEClientResolver(spiffeRegistry),
		SPIFFEX509BundleSource:                    spiffeX509BundleSource(bundleSource),
		SPIFFEX509ClientMatcher:                   newSPIFFEX509ClientMatcher(spiffeRegistry),
		SPIFFEJWTBundleSource:                     spiffeJWTBundleSource(bundleSource),
	}
}

// newServer creates a new OAuth authorization server.
// The opts parameter allows injecting dependencies for testing.
func newServer(ctx context.Context, cfg Config, stor storage.Storage) (_ *server, retErr error) {
	slog.Debug("initializing OAuth authorization server")

	// Apply defaults to config
	if err := cfg.applyDefaults(); err != nil {
		return nil, fmt.Errorf("failed to apply config defaults: %w", err)
	}

	// Validate config
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	logConfidentialClientStartup(cfg.AllowConfidentialClientRegistration)
	logUpstreamRedirectURIs(cfg.Upstreams)

	stor, dcrStore, bundleSource, spiffeRegistry, err := prepareServerStorageAndRegisterClients(ctx, cfg, stor)
	if err != nil {
		return nil, err
	}
	defer closeSPIFFEBundleSourceOnConstructionError(bundleSource, &retErr)

	slog.Debug("creating OAuth2 configuration")

	signingKey, additionalPublicKeys, err := loadKeyMaterial(ctx, cfg.KeyProvider)
	if err != nil {
		return nil, err
	}

	oauthParams := authorizationServerParams(cfg, signingKey, additionalPublicKeys, spiffeRegistry, bundleSource)
	authServerConfig, err := oauthserver.NewAuthorizationServerConfig(oauthParams)
	if err != nil {
		return nil, fmt.Errorf("failed to create OAuth2 config: %w", err)
	}

	slog.Debug("oauth2 configuration created",
		"access_token_lifespan", cfg.AccessTokenLifespan,
		"refresh_token_lifespan", cfg.RefreshTokenLifespan,
		"auth_code_lifespan", cfg.AuthCodeLifespan,
	)

	// Build ordered upstream provider list from all configured upstreams.
	upstreams, err := buildUpstreams(ctx, cfg)
	if err != nil {
		return nil, err
	}
	warnExposedCallbackRoutes(cfg.Upstreams, upstreams)
	// trustedIssuerValidator is assigned from buildProvider below; the deferred
	// cleanup captures it by reference so a failure after it is built releases
	// its per-issuer JWKS worker pools rather than leaking them.
	var trustedIssuerValidator *tokenexchange.MultiIssuerTokenValidator
	// Defense in depth: the failure returns below would otherwise abandon
	// upstream providers holding a live pool, or the trusted-issuer validator's
	// JWKS worker pools. The upstream drain is not reachable today (Validate
	// covers every precondition they check) — it is here so a future step that
	// fails after touching the network, or a new error return added above it, is
	// covered by default; the validator shutdown covers the reachable failure
	// between buildProvider and the return below.
	defer func() {
		if retErr != nil {
			releaseOnConstructionError(upstreams, trustedIssuerValidator)
		}
	}()

	// Run one-shot bulk migration of legacy data before handler construction.
	// TODO(migration): Remove once all deployments have upgraded past this version.
	if err := runLegacyMigration(ctx, stor, cfg.Upstreams); err != nil {
		return nil, err
	}

	// Give the handler a refresher so the authorization chain can transparently
	// refresh an expired upstream leg during login instead of skipping it and
	// failing later at MCP-request token-swap time. The same instance is stored
	// on the server so UpstreamTokenRefresher() returns the identical object,
	// and handed to the upstream refresh guard, ensuring every path shares one
	// process-local singleflight.Group keyed by opaque storage-row identity.
	refresher := newUpstreamTokenRefresher(upstreams, stor, cfg.RefreshTokenLifespan)
	if refresher != nil {
		failures, failuresErr := newRefreshFailureAudit(refreshFailureAuditMaxEntries, refreshFailureAuditWindow, time.Now)
		if failuresErr != nil {
			// Only reachable if the refreshFailureAudit* constants are changed to invalid values.
			panic(failuresErr)
		}
		refresher.audit = upstreamAudit{auditor: cfg.Auditor, issuer: cfg.Issuer, failures: failures}
	}
	refresherIface := refresherInterface(refresher)

	// Create fosite provider with the configured storage decorators.
	slog.Debug("creating fosite OAuth2 provider")
	fositeProvider, trustedIssuerValidator, err := buildProvider(cfg, authServerConfig, stor, refresherIface, upstreams)
	if err != nil {
		return nil, fmt.Errorf("failed to create fosite OAuth2 provider: %w", err)
	}

	handlerInstance, err := handlers.NewHandler(fositeProvider, authServerConfig, stor, upstreams,
		buildHandlerOptions(refresherIface, cfg.UpstreamFilter, cfg.RegistrationRateLimit, cfg.ConsentExemptClientIDs,
			cfg.ConnectEntryPoint, cfg.ConnectReturnURL, cfg.Auditor)...)
	if err != nil {
		return nil, fmt.Errorf("failed to create handler: %w", err)
	}

	// Every endpoint, for direct embedders as well as runner-hosted servers,
	// gets a request ID on its context, panic recovery and a capped body. The
	// request ID is first so recovery runs with it on the context (it can only
	// panic if crypto/rand fails); recovery wraps everything else, as the hosts
	// mount this handler outside their own middleware chains.
	router := handlerInstance.Routes(
		requestIDMiddleware,
		recovery.Middleware,
		httplimit.Middleware(handlers.MaxDCRBodySize),
	)

	slog.Debug("oauth authorization server initialized",
		"issuer", cfg.Issuer,
		"consent_exemption_enabled", len(cfg.ConsentExemptClientIDs) > 0,
		"consent_exempt_client_count", len(cfg.ConsentExemptClientIDs),
	)

	return &server{
		handler:           router,
		oauthHandler:      handlerInstance,
		storage:           stor,
		dcrStore:          dcrStore,
		upstreams:         upstreams,
		upstreamRefresher: refresher,
		// Started last, once nothing below can fail, so a failed construction
		// leaves no retry goroutine behind.
		optionalRetries:        startOptionalRetries(upstreams),
		trustedIssuerValidator: trustedIssuerValidator,
		spiffeBundleSource:     bundleSource,
		connectBaseURL:         cmp.Or(cfg.AuthorizationEndpointBaseURL, cfg.Issuer),
	}, nil
}

// prepareServerStorageAndRegisterClients decorates storage, builds the delegate
// clients, validates configured consent-exempt clients, and then registers the
// delegate clients, before returning the storage handles used by server
// construction. A configured login client is checked as built, so it need not
// be stored yet, and a bad consent-exempt ID aborts startup before any
// delegate row is written to shared storage.
func prepareServerStorageAndRegisterClients(
	ctx context.Context, cfg Config, stor storage.Storage,
) (prepared storage.Storage, dcrStore storage.DCRCredentialStore,
	bundleSource *spiffeMultiDomainBundleSource, spiffeRegistry *SPIFFEAssociationRegistry, retErr error,
) {
	if stor == nil {
		return nil, nil, nil, nil, fmt.Errorf("storage is required")
	}
	if storage.IsUserKeyed(stor) {
		return nil, nil, nil, nil, errors.New("storage already contains the user-keyed upstream storage layer: " +
			"the server adds it itself when UserKeyedUpstreamStorage is set, so pass storage without it")
	}

	// Storage no longer embeds DCRCredentialStore (the embed widened secret
	// reach to every Storage consumer); obtain the DCR-capable handle via an
	// explicit assertion at the boundary. The per-backend
	// `var _ DCRCredentialStore = (*MemoryStorage)(nil)` /
	// `var _ DCRCredentialStore = (*RedisStorage)(nil)` checks make this
	// provably safe for the production backends; surfacing a bad backend as
	// a constructor error keeps misconfiguration fail-loud at boot rather
	// than at first DCR resolve.
	baseStore := storage.Unwrap(stor)
	var ok bool
	dcrStore, ok = baseStore.(storage.DCRCredentialStore)
	if !ok {
		return nil, nil, nil, nil, fmt.Errorf("storage backend %T does not implement storage.DCRCredentialStore", baseStore)
	}

	bundleSource, retErr = newSPIFFEMultiDomainBundleSource(ctx, cfg.SPIFFETrust)
	if retErr != nil {
		return nil, nil, nil, nil, fmt.Errorf("create SPIFFE bundle source: %w", retErr)
	}
	defer closeSPIFFEBundleSourceOnConstructionError(bundleSource, &retErr)

	admitted, err := newClientAdmissionStorage(cfg, stor)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	prepared, spiffeRegistry, retErr = decorateStorageForSPIFFE(ctx, cfg, admitted)
	if retErr != nil {
		return nil, nil, nil, nil, retErr
	}
	delegates, err := buildDelegateClients(cfg.DelegateClients)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if retErr = validateConsentExemptClients(ctx, prepared, delegates, cfg.ConsentExemptClientIDs); retErr != nil {
		return nil, nil, nil, nil, retErr
	}
	if retErr = registerDelegateClients(ctx, prepared, delegates); retErr != nil {
		return nil, nil, nil, nil, retErr
	}
	warnBlanketSelfIssuedExchange(cfg.DelegateClients, idJAGRedeemable(cfg.TrustedIssuers))
	if cfg.UserKeyedUpstreamStorage {
		// Outermost, so every consumer of the returned storage (refresher,
		// handlers, fosite stores) reads and writes upstream rows by user.
		wrapped, err := storage.NewUserKeyedUpstreamStorage(prepared)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		prepared = wrapped
	}
	return prepared, dcrStore, bundleSource, spiffeRegistry, nil
}

// delegateClientIDs returns the client IDs of the configured delegate clients.
func delegateClientIDs(delegateClients []DelegateClient) []string {
	ids := make([]string, len(delegateClients))
	for i, c := range delegateClients {
		ids[i] = c.ClientID
	}
	return ids
}

// explicitGrantClientIDs lists the IDs of delegate clients that set
// grant_types explicitly. See idJAGExplicitGrantClientIDs for the full set the
// ID-JAG handler gates on the jwt-bearer grant.
func explicitGrantClientIDs(clients []DelegateClient) []string {
	var ids []string
	for _, c := range clients {
		if len(c.GrantTypes) > 0 {
			ids = append(ids, c.ClientID)
		}
	}
	return ids
}

// delegateAccessTokenLifespans maps each delegate client that sets its own
// access-token lifespan to that lifespan. It is nil when none does.
func delegateAccessTokenLifespans(clients []DelegateClient) map[string]time.Duration {
	var lifespans map[string]time.Duration
	for _, c := range clients {
		if c.AccessTokenLifespan == 0 {
			continue
		}
		if lifespans == nil {
			lifespans = make(map[string]time.Duration)
		}
		lifespans[c.ClientID] = c.AccessTokenLifespan
	}
	return lifespans
}

// idJAGExplicitGrantClientIDs lists the clients whose registered grant_types
// the ID-JAG handler enforces: delegate clients that set grant_types
// explicitly, and every configured SPIFFE association client. SPIFFE
// associations are gated too because their static clients carry only the
// grants the association declares, never jwt-bearer; without this, a
// jwt-bearer ID-JAG bound to such a client_id would redeem despite the
// association's grant policy. DCR and CIMD clients
// are deliberately not in the set and are not held to their grant types.
func idJAGExplicitGrantClientIDs(cfg Config) []string {
	ids := explicitGrantClientIDs(cfg.DelegateClients)
	for _, association := range cfg.SPIFFETrust.Associations() {
		ids = append(ids, association.ClientID())
	}
	return ids
}

// newClientAdmissionStorage wraps stor so a configured client is served only
// while cfg declares it. Consent-exempt IDs deliberately do not vouch. It must
// sit below the CIMD decorator: the continuation fallback NewHandler selects
// (ClientStoreBelowCIMD) and CIMD's persisted-row fallback read below that
// decorator and must still pass admission.
func newClientAdmissionStorage(cfg Config, stor storage.Storage) (storage.Storage, error) {
	admission, err := storage.NewClientAdmissionStorage(stor, delegateClientIDs(cfg.DelegateClients))
	if err != nil {
		return nil, fmt.Errorf("create client admission storage: %w", err)
	}
	return admission, nil
}

// hasSecretDelegateClient reports whether any delegate client authenticates
// with a client secret, which is every method other than private_key_jwt.
func hasSecretDelegateClient(clients []DelegateClient) bool {
	return slices.ContainsFunc(clients, func(c DelegateClient) bool {
		return c.TokenEndpointAuthMethod != oauthproto.TokenEndpointAuthMethodPrivateKeyJWT
	})
}

// hasPrivateKeyJWTDelegateClient reports whether any delegate client
// authenticates with private_key_jwt.
func hasPrivateKeyJWTDelegateClient(clients []DelegateClient) bool {
	return slices.ContainsFunc(clients, func(c DelegateClient) bool {
		return c.TokenEndpointAuthMethod == oauthproto.TokenEndpointAuthMethodPrivateKeyJWT
	})
}

// validateConsentExemptClients checks that every consent-exempt ID names a
// client that can be preauthorized. A configured delegate client is checked as
// built, before it is written, so a bad ID aborts startup without leaving new
// delegate rows in shared storage; any other ID is read from stor.
func validateConsentExemptClients(
	ctx context.Context, stor storage.Storage, delegates []oauth2.Client, clientIDs []string,
) error {
	byID := make(map[string]oauth2.Client, len(delegates))
	for _, delegate := range delegates {
		byID[delegate.GetID()] = delegate
	}
	for _, clientID := range clientIDs {
		client, ok := byID[clientID]
		if !ok {
			var err error
			if client, err = stor.GetClient(ctx, clientID); err != nil {
				return fmt.Errorf("failed to resolve consent-exempt client %q: %w", clientID, err)
			}
		}
		if !consentpolicy.IsEligibleClient(client) {
			return fmt.Errorf("consent-exempt client %q is missing or ineligible", clientID)
		}
	}
	return nil
}

// buildDelegateClients builds the configured delegate clients in memory
// without touching storage.
func buildDelegateClients(delegateClients []DelegateClient) ([]oauth2.Client, error) {
	clients := make([]oauth2.Client, 0, len(delegateClients))
	for _, delegateClient := range delegateClients {
		client, err := registration.NewStaticDelegateClient(registration.Config{
			ID:                                delegateClient.ClientID,
			Secret:                            delegateClient.ClientSecret,
			TokenEndpointAuthMethod:           delegateClient.TokenEndpointAuthMethod,
			TokenEndpointAuthSigningAlgorithm: delegateClient.TokenEndpointAuthSigningAlg,
			JSONWebKeys:                       delegateClient.JSONWebKeys,
			GrantTypes:                        delegateClient.GrantTypes,
			RedirectURIs:                      delegateClient.RedirectURIs,
			Scopes:                            delegateClient.Scopes,
			Audience:                          delegateClient.Audiences,
		})
		if err != nil {
			return nil, fmt.Errorf("failed to create delegate client %q: %w", delegateClient.ClientID, err)
		}
		clients = append(clients, client)
	}
	return clients, nil
}

// registerDelegateClients writes the built delegate clients to stor, replacing
// any stored row at the same ID.
func registerDelegateClients(ctx context.Context, stor storage.Storage, clients []oauth2.Client) error {
	for _, client := range clients {
		if err := stor.ReconcileConfiguredClient(ctx, client); err != nil {
			return fmt.Errorf("failed to register delegate client %q: %w", client.GetID(), err)
		}
	}
	return nil
}

// warnBlanketSelfIssuedExchange logs a startup WARN for every delegate client
// that may exchange any user's self-issued token, i.e. one whose token_exchange
// block does not restrict self_issued_subject_tokens. idJAGRedeemable reports
// whether a trusted issuer accepts id_jag assertions.
func warnBlanketSelfIssuedExchange(delegateClients []DelegateClient, idJAGRedeemable bool) {
	for _, delegateClient := range delegateClients {
		if delegateClient.TokenExchange.Restricted() {
			continue
		}
		attrs := []any{
			"client_id", delegateClient.ClientID, "scopes", delegateClient.Scopes, "audiences", delegateClient.Audiences,
		}
		// A client with grant_types or private_key_jwt must declare its mode,
		// so reaching here means it chose any explicitly. A client without
		// grant_types can also redeem an ID-JAG when a trusted issuer accepts
		// id_jag assertions, minting its own self-issued tokens to exchange.
		if trustModeRequired(delegateClient.GrantTypes, delegateClient.TokenEndpointAuthMethod) {
			attrs = append(attrs, "explicit_any", true)
		}
		if len(delegateClient.GrantTypes) == 0 && idJAGRedeemable {
			attrs = append(attrs, "redeems_id_jag", true)
		}
		slog.Warn("delegate client has blanket self-issued token exchange rights: "+
			"it may exchange any user's self-issued ToolHive token for a delegated token, "+
			"with no per-subject binding to the client that originally obtained that token",
			attrs...)
	}
}

// decorateStorageForSPIFFE resolves the immutable association registry from the
// validated SPIFFE trust model and installs the static overlay outside CIMD.
// The registry is nil when no SPIFFE trust is configured or the trust config has
// no associations, and the storage chain is then left unchanged. The returned
// registry is also wired onto the fosite client-authentication strategy by the
// caller (see newSPIFFEClientResolver).
func decorateStorageForSPIFFE(
	ctx context.Context, cfg Config, stor storage.Storage,
) (storage.Storage, *SPIFFEAssociationRegistry, error) {
	registry, err := NewSPIFFEAssociationRegistry(cfg.SPIFFETrust)
	if err != nil {
		return nil, nil, fmt.Errorf("create SPIFFE association registry: %w", err)
	}

	// Install dynamic CIMD lookup before the static SPIFFE overlay so configured
	// clients always take precedence over remotely resolved HTTPS client IDs.
	stor, err = decorateStorageForCIMD(cfg, stor)
	if err != nil {
		return nil, nil, err
	}
	stor, err = storage.NewSPIFFEStorageDecorator(ctx, stor, registry.staticClients())
	if err != nil {
		return nil, nil, fmt.Errorf("initialize SPIFFE client overlay: %w", err)
	}
	return stor, registry, nil
}

// newSPIFFEClientResolver returns the resolver the SPIFFE client-authentication
// strategy uses to turn a verified SPIFFE identity into its configured OAuth
// client. Both credential types resolve through this one function so that an
// X.509-SVID and a JWT-SVID for the same association cannot reach different
// authorization outcomes.
//
// It returns a nil resolver when no SPIFFE trust or no SPIFFE association is
// configured. Returning a non-nil func closing over a nil registry would make
// the strategy's resolver != nil check pass when nothing is actually
// configured.
//
// Method uses the shared leaf-package type because package server cannot
// import authserver (authserver imports server). Package authserver aliases
// that type, so both sides share one set of method values.
func newSPIFFEClientResolver(registry *SPIFFEAssociationRegistry) oauthserver.SPIFFEClientResolver {
	if registry == nil {
		return nil
	}
	return func(
		_ context.Context, spiffeID, clientID string, method spiffeauth.SPIFFEAuthenticationMethod,
		credentialExpiry time.Time,
	) (oauth2.Client, error) {
		client, err := registry.Resolve(spiffeID, clientID, method, credentialExpiry)
		if err != nil {
			return nil, err
		}
		return client, nil
	}
}

// newSPIFFEX509ClientMatcher returns the matcher the client-authentication
// strategy uses to select the X.509 arm, or nil when no SPIFFE trust or no
// SPIFFE association is configured, like newSPIFFEClientResolver. A method
// value on a nil registry would be non-nil.
func newSPIFFEX509ClientMatcher(registry *SPIFFEAssociationRegistry) oauthserver.SPIFFEX509ClientMatcher {
	if registry == nil {
		return nil
	}
	return registry.usesX509
}

// decorateStorageForCIMD wraps stor with the CIMD decorator when CIMD is
// enabled, so GetClient calls for HTTPS client_id values are intercepted at
// the fosite level (not just the handler level).
//
// When CIMD is disabled, stor is instead wrapped with
// storage.NewCIMDShapeGuardStorage so that a URL-shaped client_id can never
// resolve from a stale row a prior CIMD-enabled period may have
// write-through persisted (see cimdShapeGuardStorage's doc comment for why
// disabling CIMD alone does not evict or invalidate such a row).
func decorateStorageForCIMD(cfg Config, stor storage.Storage) (storage.Storage, error) {
	if !cfg.CIMDEnabled {
		return storage.NewCIMDShapeGuardStorage(stor), nil
	}
	if len(cfg.BaselineClientScopes) > 0 {
		slog.Warn("CIMD is enabled with baseline_client_scopes configured; "+
			"any third-party client resolved via CIMD will also receive these scopes — "+
			"ensure they are scopes you would grant by default to any unknown client",
			"baseline_client_scopes", cfg.BaselineClientScopes)
	}
	decorated, err := storage.NewCIMDStorageDecorator(stor, storage.CIMDDecoratorConfig{
		Enabled:      true,
		CacheMaxSize: cfg.CIMDCacheMaxSize,
		FallbackTTL:  cfg.CIMDCacheFallbackTTL,
		// A refresh arrives about one access-token lifetime after the client's
		// last use, so any smaller bound never covers a refresh: on defaults the
		// cache entry is ~55m past its 5m expiry when the refresh arrives.
		MaxStale:             cfg.AccessTokenLifespan,
		ScopesSupported:      cfg.ScopesSupported,
		BaselineClientScopes: cfg.BaselineClientScopes,
		AllowedAudiences:     cfg.AllowedAudiences,
		AllowHTTPLoopback:    isHTTPLoopbackIssuer(cfg.Issuer),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to initialize CIMD storage decorator: %w", err)
	}
	return decorated, nil
}

// isHTTPLoopbackIssuer reports whether issuer is a plain-http URL on a loopback
// host, i.e. this server is a local development or test instance. Only then
// may CIMD fetch plain-http loopback client_id URLs: the exception exists so
// local setups can serve metadata documents from httptest servers without TLS.
// An https issuer, or an http issuer on any other host (insecure_allow_http),
// keeps the exception off, because on such a server the loopback interface is
// shared with other services (for example sidecars in the same pod) that a
// client-chosen URL must not reach.
func isHTTPLoopbackIssuer(issuer string) bool {
	parsed, err := url.Parse(issuer)
	return err == nil && parsed.Scheme == "http" && oauthproto.IsLoopbackHost(parsed.Hostname())
}

// JWTBearerGrantEnabled reports whether any trusted issuer has the RFC 7523
// JWT-bearer grant configured.
func JWTBearerGrantEnabled(trustedIssuers []tokenexchange.TrustedIssuer) bool {
	for _, issuer := range trustedIssuers {
		if issuer.JWTBearerGrant != nil {
			return true
		}
	}
	return false
}

// idJAGRedeemable reports whether any trusted issuer accepts id_jag assertions.
func idJAGRedeemable(trustedIssuers []tokenexchange.TrustedIssuer) bool {
	return len(tokenexchange.IssuersAcceptingAssertionType(
		trustedIssuers, tokenexchange.JWTBearerAssertionTypeIDJAG)) > 0
}

// authorizationGrantProfiles returns the grant profile URNs advertised in metadata
// when any trusted issuer accepts the corresponding assertion type. The profiles
// are returned in [id-jag, wag] order, or nil when neither is accepted.
func authorizationGrantProfiles(trustedIssuers []tokenexchange.TrustedIssuer) []string {
	var profiles []string
	if idJAGRedeemable(trustedIssuers) {
		profiles = append(profiles, oauthproto.GrantProfileIDJAG)
	}
	if len(tokenexchange.IssuersAcceptingAssertionType(
		trustedIssuers, tokenexchange.JWTBearerAssertionTypeWAG)) > 0 {
		profiles = append(profiles, oauthproto.GrantProfileWAG)
	}
	return profiles
}

// exchangeRefreshTokenCaps converts a delegate client's exchange_refresh_tokens
// block into the lifetime caps of its token-exchange policy, keyed by the
// token-type URN of the grant. A nil block gives nil; an empty cap is left out.
// Config validation has already checked the durations.
func exchangeRefreshTokenCaps(block *DelegateClientExchangeRefreshTokens) (map[string]time.Duration, error) {
	if block == nil {
		return nil, nil
	}
	caps := make(map[string]time.Duration, 2)
	if block.IDJAGMaxLifetime != "" {
		d, err := time.ParseDuration(block.IDJAGMaxLifetime)
		if err != nil {
			return nil, fmt.Errorf("token_exchange.exchange_refresh_tokens.id_jag_max_lifetime: %w", err)
		}
		caps[oauthproto.TokenTypeIDJAG] = d
	}
	if block.RefreshTokenMaxLifetime != "" {
		d, err := time.ParseDuration(block.RefreshTokenMaxLifetime)
		if err != nil {
			return nil, fmt.Errorf("token_exchange.exchange_refresh_tokens.refresh_token_max_lifetime: %w", err)
		}
		caps[oauthproto.TokenTypeRefreshToken] = d
	}
	return caps, nil
}

// configuredClientPolicies builds the token-exchange policy of every delegate
// client whose self_issued_subject_tokens is restricted, keyed by client_id; an
// entry means restricted. A client with any, or without a token_exchange block,
// gets no entry and so keeps blanket trust of self-issued subject tokens. It binds
// each restricted client's actor_profile to its registered validator. It relies
// on Config.Validate having refused an unregistered or nil validator.
//
// It also logs once, at DEBUG, for every client that can hold ID-JAG grants
// but has no id_jag.targets. It runs once per start, unlike config validation,
// which can run on both the RunConfig and the Config path.
func configuredClientPolicies(
	clients []DelegateClient, validators map[string]tokenexchange.ActorValidatorRegistration,
) (map[string]tokenexchange.ConfiguredClientPolicy, error) {
	var policies map[string]tokenexchange.ConfiguredClientPolicy
	for _, c := range clients {
		if !c.TokenExchange.Restricted() {
			continue
		}
		if policies == nil {
			policies = make(map[string]tokenexchange.ConfiguredClientPolicy)
		}
		refreshCaps, err := exchangeRefreshTokenCaps(c.TokenExchange.ExchangeRefreshTokens)
		if err != nil {
			return nil, fmt.Errorf("delegate client %q: %w", c.ClientID, err)
		}
		idJAGTargets, err := idJAGTargetPolicies(c.TokenExchange.IDJAG)
		if err != nil {
			return nil, fmt.Errorf("delegate client %q: %w", c.ClientID, err)
		}
		if _, holdsIDJAGGrants := refreshCaps[oauthproto.TokenTypeIDJAG]; holdsIDJAGGrants && len(idJAGTargets) == 0 {
			slog.Debug("delegate client can hold ID-JAG grants but has no id_jag.targets; it cannot mint ID-JAGs",
				"client_id", c.ClientID)
		}
		policies[c.ClientID] = tokenexchange.ConfiguredClientPolicy{
			AllowedSourceClients:  slices.Clone(c.TokenExchange.AllowedSourceClients),
			SubjectTokenAudiences: slices.Clone(c.TokenExchange.SubjectTokenAudiences),
			ExchangeRefreshTokens: refreshCaps,
			IDJAGTargets:          idJAGTargets,
			ActorProfile:          resolveActorProfile(c.TokenExchange.ActorProfile, validators),
		}
	}
	return policies, nil
}

// idJAGTargetPolicies builds the runtime targets of an id_jag block, keyed by
// the issuer exactly as configured, with the default lifetime applied. A nil block gives nil.
func idJAGTargetPolicies(block *DelegateClientIDJAG) (map[string]tokenexchange.IDJAGTarget, error) {
	if block == nil {
		return nil, nil
	}
	targets := make(map[string]tokenexchange.IDJAGTarget, len(block.Targets))
	for i, target := range block.Targets {
		lifetime, err := idJAGTargetLifetime(target.Lifetime)
		if err != nil {
			return nil, fmt.Errorf("token_exchange.id_jag.targets[%d]: %w", i, err)
		}
		targets[target.Issuer] = tokenexchange.IDJAGTarget{
			Issuer:                target.Issuer,
			ClientID:              target.ClientID,
			Resources:             slices.Clone(target.Resources),
			Lifetime:              lifetime,
			RequiredSubjectClaims: slices.Clone(target.RequiredSubjectClaims),
		}
	}
	return targets, nil
}

// resolveActorProfile binds a client's actor_profile to its registration, which
// carries the validator and the ActIssuer. It returns nil for a client without a
// profile. It does not check that the registration exists: Config.Validate has
// already refused a profile naming a missing or nil validator.
func resolveActorProfile(
	profile *DelegateClientActorProfile, validators map[string]tokenexchange.ActorValidatorRegistration,
) *tokenexchange.ActorProfile {
	if profile == nil {
		return nil
	}
	return &tokenexchange.ActorProfile{
		Name:                       profile.Validator,
		ActorTokenType:             profile.ActorTokenType,
		ActorValidatorRegistration: validators[profile.Validator],
	}
}

// discoverExchangeGrantStorage finds the optional ExchangeGrantStorage
// capability of stor. A backend without it is fine until a client sets
// exchange_refresh_tokens, which then fails startup rather than the first
// request. The result is nil when the capability is absent.
func discoverExchangeGrantStorage(
	clients []DelegateClient, stor storage.Storage,
) (storage.ExchangeGrantStorage, error) {
	store, ok := storage.Unwrap(stor).(storage.ExchangeGrantStorage)
	if ok {
		return store, nil
	}
	for _, c := range clients {
		if c.TokenExchange != nil && c.TokenExchange.ExchangeRefreshTokens != nil {
			return nil, fmt.Errorf(
				"delegate client %q sets exchange_refresh_tokens but storage backend %T does not implement storage.ExchangeGrantStorage",
				c.ClientID, storage.Unwrap(stor))
		}
	}
	return nil, nil
}

// buildProvider assembles the fosite OAuth2 provider, registering the RFC 8693
// token-exchange handler, the RFC 7523 JWT-bearer handler, and the SPIFFE
// client-credentials handler as extension grants alongside the standard
// grants -- each registered only when cfg enables it (token exchange can be
// disabled via canonical inbound grants configuration; JWT-bearer is enabled
// per JWTBearerGrantEnabled; client credentials when a SPIFFE association
// permits it, see SPIFFETrustConfig.permitsGrant).
//
// refresher is the server's shared upstream token refresher (nil without
// upstreams) and upstreams are the resolved upstreams it refreshes, both used
// by the built-in upstream refresh guard.
//
// It returns the shared MultiIssuerTokenValidator (nil when no TrustedIssuers
// are configured, or when neither enabled grant would use it) so newServer
// can hold it and release its per-issuer JWKS worker pools on shutdown. On
// its own error paths it shuts that validator down before returning, since
// the caller never receives it.
func buildProvider(
	cfg Config, authServerConfig *oauthserver.AuthorizationServerConfig, stor storage.Storage,
	refresher storage.UpstreamTokenRefresher, upstreams []handlers.NamedUpstream,
) (_ oauth2.Provider, _ *tokenexchange.MultiIssuerTokenValidator, retErr error) {
	delegateIDs := delegateClientIDs(cfg.DelegateClients)
	clientPolicies, policyErr := configuredClientPolicies(cfg.DelegateClients, cfg.ActorTokenValidators)
	if policyErr != nil {
		return nil, nil, policyErr
	}
	jwtBearerEnabled := authServerConfig.JWTBearerGrantEnabled
	exchangeGrantStore, storeErr := discoverExchangeGrantStorage(cfg.DelegateClients, stor)
	if storeErr != nil {
		return nil, nil, storeErr
	}

	// Built once, up front, and handed to whichever factories below actually
	// need it: otherwise each factory closure would build its own
	// MultiIssuerTokenValidator over the same trusted issuers at
	// fosite-compose time, doubling every issuer's JWKS cache and background
	// refresh goroutines — and, buried in a handler, leaving them unreachable
	// for shutdown. authServerConfig is the exact *AuthorizationServerConfig
	// each factory closure would otherwise receive at call time (see
	// createProvider/NewAuthorizationServer), so building it here first is
	// equivalent. Skipped entirely (shared stays nil) when neither grant that
	// consumes it is enabled -- trusted issuers configured with token
	// exchange disabled and JWT-bearer not enabled is a reachable, if
	// pointless, configuration, and building the validator anyway would
	// start live per-issuer JWKS refresh goroutines with no consumer for the
	// life of the server. NewSharedTrustedIssuerValidator itself also
	// returns nil when there are no trusted issuers.
	var shared *tokenexchange.MultiIssuerTokenValidator
	if !cfg.DisableTokenExchange || jwtBearerEnabled {
		var err error
		shared, err = tokenexchange.NewSharedTrustedIssuerValidator(authServerConfig, cfg.TrustedIssuers)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to create shared trusted-issuer validator: %w", err)
		}
	}
	// Release the validator's JWKS worker pools if we fail before returning it
	// to newServer, which otherwise owns its shutdown.
	defer func() {
		if retErr != nil {
			if err := shared.Close(); err != nil {
				slog.Warn("failed to shut down trusted-issuer validator during provider build cleanup", "error", err)
			}
		}
	}()

	signer := oauthserver.NewSigner(authServerConfig.SigningKey)
	factories := make([]oauthserver.Factory, 0, 4)
	tokenExchangeFactories, err := buildTokenExchangeFactories(
		cfg, delegateIDs, clientPolicies, shared, exchangeGrantStore, signer)
	if err != nil {
		return nil, nil, err
	}
	factories = append(factories, tokenExchangeFactories...)
	if jwtBearerEnabled {
		jwtBearerFactories, err := buildJWTBearerFactoriesForConfig(cfg, shared, stor)
		if err != nil {
			return nil, nil, err
		}
		factories = append(factories, jwtBearerFactories...)
	}
	if cfg.DeviceFlowEnabled {
		deviceFlowFactory, err := buildDeviceFlowFactory(cfg, stor)
		if err != nil {
			return nil, nil, err
		}
		factories = append(factories, deviceFlowFactory)
	}
	factories = append(factories, buildSPIFFEGrantFactories(authServerConfig.SupportsSPIFFEClientCredentialsGrant)...)
	// Refresh-grant validators go last so each runs after the built-in refresh
	// handler has validated the grant.
	validators, err := refreshGrantValidatorChain(cfg, stor, refresher, upstreams)
	if err != nil {
		return nil, nil, err
	}
	factories = append(factories, refreshGrantHandlerFactories(validators)...)
	provider, err := createProvider(authServerConfig, stor, signer, factories...)
	if err != nil {
		return nil, nil, err
	}
	return provider, shared, nil
}

// buildSPIFFEGrantFactories returns the grant factories SPIFFE associations
// need beyond token exchange: the client_credentials handler, only when an
// association grants it.
func buildSPIFFEGrantFactories(clientCredentials bool) []oauthserver.Factory {
	if !clientCredentials {
		return nil
	}
	return []oauthserver.Factory{clientcredentials.Factory()}
}

// buildTokenExchangeFactories builds the RFC 8693 token-exchange factory
// together with the factory that issues refresh tokens through token exchange.
// It returns none when token exchange is disabled.
func buildTokenExchangeFactories(
	cfg Config, delegateIDs []string, clientPolicies map[string]tokenexchange.ConfiguredClientPolicy,
	shared *tokenexchange.MultiIssuerTokenValidator, exchangeGrantStore storage.ExchangeGrantStorage,
	signer *oauthserver.Signer,
) ([]oauthserver.Factory, error) {
	if cfg.DisableTokenExchange {
		return nil, nil
	}
	tokenExchangeFactory, err := tokenexchange.FactoryWithSharedTrustedIssuerValidator(
		cfg.DelegationTokenLifespan, cfg.TrustedIssuers, delegateIDs, clientPolicies, shared,
		tokenexchange.WithAuthorizationDetailsRegistry(cfg.AuthorizationDetailsRegistry),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create token exchange factory: %w", err)
	}

	// Registered with token exchange so a request for a refresh token
	// always reaches it, even for a client that has not enabled the feature.
	refreshTokenFactory, err := tokenexchange.RefreshTokenFactory(
		clientPolicies, signer, tokenexchange.WithExchangeGrantStorage(exchangeGrantStore),
		tokenexchange.WithIDJAGAuthorizationDetailsRegistry(cfg.AuthorizationDetailsRegistry))
	if err != nil {
		return nil, fmt.Errorf("failed to create refresh token exchange factory: %w", err)
	}
	return []oauthserver.Factory{tokenExchangeFactory, refreshTokenFactory}, nil
}

// refreshGrantValidatorChain returns the refresh-grant validators in run
// order: the built-in upstream refresh guard (unless disabled or there is no
// refresher, because no upstreams are configured), then the embedder's
// Config.RefreshGrantHandlers. The guard's set of configured providers comes
// from upstreams, the same resolved list the refresher was built from. With
// user-keyed storage (stor is, or decorates, the user-keyed layer) the guard
// checks only the first upstream, the identity provider.
func refreshGrantValidatorChain(
	cfg Config, stor storage.Storage, refresher storage.UpstreamTokenRefresher, upstreams []handlers.NamedUpstream,
) ([]oauth2.TokenEndpointHandler, error) {
	if cfg.DisableUpstreamRefreshGuard || refresher == nil {
		return cfg.RefreshGrantHandlers, nil
	}
	upstreamNames := make([]string, len(upstreams))
	for i, u := range upstreams {
		upstreamNames[i] = u.Name
	}
	newGuard := newUpstreamRefreshGuard
	if storage.IsUserKeyed(stor) {
		newGuard = newUserKeyedUpstreamRefreshGuard
	}
	guard, err := newGuard(stor, refresher, upstreamNames)
	if err != nil {
		return nil, fmt.Errorf("failed to create upstream refresh guard: %w", err)
	}
	guard.audit = upstreamAudit{auditor: cfg.Auditor, issuer: cfg.Issuer}
	return append([]oauth2.TokenEndpointHandler{guard}, cfg.RefreshGrantHandlers...), nil
}

// buildJWTBearerFactoriesForConfig builds the JWT-bearer and ID-JAG factories
// for cfg, giving the ID-JAG factory the subject resolver when a trusted
// issuer has subject_mode resolve, and the authorization details registry.
func buildJWTBearerFactoriesForConfig(
	cfg Config, shared *tokenexchange.MultiIssuerTokenValidator, stor storage.Storage,
) ([]oauthserver.Factory, error) {
	resolver, err := newSubjectResolver(cfg, stor)
	if err != nil {
		return nil, err
	}
	return buildJWTBearerFactories(cfg.TrustedIssuers, shared, idJAGExplicitGrantClientIDs(cfg), resolver,
		tokenexchange.WithClientAccessTokenLifespans(delegateAccessTokenLifespans(cfg.DelegateClients)),
		tokenexchange.WithAuthorizationDetailsRegistry(cfg.AuthorizationDetailsRegistry))
}

// buildJWTBearerFactories builds the RFC 7523 JWT-bearer factory together
// with the bound ID-JAG factory. Both handlers are always registered with
// JWT-bearer enabled, each tolerating an empty per-issuer policy map: an
// assertion from an issuer that excludes its form gets the precise "issuer is
// not enabled for this grant" rejection instead of falling through to fosite's
// generic invalid_request. Both ride the same per-issuer JWT-bearer policy,
// split by JOSE typ (plain assertions to JWTBearerHandler, oauth-id-jag+jwt to
// IDJAGHandler). explicitGrantClientIDs names the clients whose registered
// grant_types the ID-JAG handler enforces. resolver and idJAGOptions go to the
// ID-JAG factory only.
func buildJWTBearerFactories(
	trustedIssuers []tokenexchange.TrustedIssuer, shared *tokenexchange.MultiIssuerTokenValidator,
	explicitGrantClientIDs []string, resolver subject.Resolver, idJAGOptions ...tokenexchange.FactoryOption,
) ([]oauthserver.Factory, error) {
	jwtBearerFactory, err := tokenexchange.JWTBearerIssuanceFactory(trustedIssuers, shared)
	if err != nil {
		return nil, fmt.Errorf("failed to create JWT-bearer factory: %w", err)
	}
	idJAGFactory, err := tokenexchange.IDJAGIssuanceFactory(trustedIssuers, shared, explicitGrantClientIDs, resolver,
		idJAGOptions...)
	if err != nil {
		return nil, fmt.Errorf("failed to create ID-JAG factory: %w", err)
	}
	return []oauthserver.Factory{jwtBearerFactory, idJAGFactory}, nil
}

// newSubjectResolver builds the resolver for resolve issuers from the first
// (sign-in) upstream: its issuer and subject claim are the only upstream_subject
// values the resolver accepts. It returns a nil interface, not a nil
// *subjectresolver.Resolver, when no trusted issuer has subject_mode resolve.
// It logs once, at WARN, when the subject claim is sub on an Okta custom
// authorization server.
func newSubjectResolver(cfg Config, store subjectresolver.IdentityStore) (subject.Resolver, error) {
	if !tokenexchange.HasResolveIssuer(cfg.TrustedIssuers) {
		return nil, nil
	}
	signIn := cfg.signInUpstream()
	if signIn == nil {
		return nil, errors.New(
			"subject_mode resolve needs an OIDC identity provider as the first upstream")
	}
	providers := map[string]subjectresolver.Provider{
		signIn.issuer: {
			Name:         ResolveUpstreamName(cfg.Upstreams[0].Name),
			SubjectClaim: signIn.subjectClaim,
		},
	}
	if err := validateSingleIssuerPerProvider(providers); err != nil {
		return nil, err
	}
	resolver, err := subjectresolver.New(providers, store)
	if err != nil {
		return nil, fmt.Errorf("failed to create subject resolver: %w", err)
	}
	if warning, err := subject.ValidateBindingClaim(signIn.issuer, signIn.subjectClaim); err == nil && warning != "" {
		slog.Warn(warning, "issuer", signIn.issuer, "subject_claim", signIn.subjectClaim)
	}
	return resolver, nil
}

// validateSingleIssuerPerProvider refuses a resolver mapping in which one
// provider name has more than one issuer. Rows are stamped with the sign-in
// issuer and the resolver compares them with the token's issuer, so a second
// issuer for the same provider would never match its rows.
func validateSingleIssuerPerProvider(providers map[string]subjectresolver.Provider) error {
	issuersByProvider := make(map[string][]string, len(providers))
	for issuer, p := range providers {
		issuersByProvider[p.Name] = append(issuersByProvider[p.Name], issuer)
	}
	for _, name := range slices.Sorted(maps.Keys(issuersByProvider)) {
		issuers := issuersByProvider[name]
		if len(issuers) < 2 {
			continue
		}
		slices.Sort(issuers)
		return fmt.Errorf(
			"subject resolver: provider %q maps to more than one issuer (%s); "+
				"a second issuer for one provider is not supported yet because rows are stamped with the sign-in issuer",
			name, strings.Join(issuers, ", "))
	}
	return nil
}

// buildDeviceFlowFactory builds the RFC 8628 device authorization grant
// factory, validating that stor supports the device-code storage the grant
// requires.
func buildDeviceFlowFactory(cfg Config, stor storage.Storage) (oauthserver.Factory, error) {
	deviceStore, ok := storage.Unwrap(stor).(storage.DeviceCodeStorage)
	if !ok {
		return nil, fmt.Errorf("device flow enabled but storage backend %T does not implement storage.DeviceCodeStorage", stor)
	}
	interval := cfg.DeviceCodeInterval
	if interval <= 0 {
		interval = oauthserver.DefaultDeviceCodeInterval
	}
	return deviceflow.Factory(deviceStore, interval), nil
}

// buildHandlerOptions assembles the handlers.Option list for NewHandler: the
// refresher is always wired, the filter is added only when configured so a nil
// filter preserves walking every upstream, the register rate limit only when
// configured so a nil one keeps the handler default, and consent-exempt IDs
// only when the caller supplied a non-empty allowlist, the connect return
// URL only when set, and the auditor only when set.
func buildHandlerOptions(
	refresher storage.UpstreamTokenRefresher,
	filter upstreamfilter.UpstreamFilter,
	registrationRateLimit *RegistrationRateLimitRunConfig,
	consentExemptClientIDs []string,
	connectEntryPoint bool,
	connectReturnURL string,
	auditor authaudit.Auditor,
) []handlers.Option {
	opts := []handlers.Option{handlers.WithUpstreamRefresher(refresher)}
	if filter != nil {
		opts = append(opts, handlers.WithUpstreamFilter(filter))
	}
	if registrationRateLimit != nil {
		opts = append(opts, handlers.WithRegisterRateLimit(
			rate.Limit(registrationRateLimit.RequestsPerSecond), registrationRateLimit.Burst))
	}
	if len(consentExemptClientIDs) > 0 {
		opts = append(opts, handlers.WithConsentExemptClientIDs(consentExemptClientIDs))
	}
	if connectEntryPoint {
		opts = append(opts, handlers.WithConnectEntryPoint())
	}
	if connectReturnURL != "" {
		opts = append(opts, handlers.WithConnectReturnURL(connectReturnURL))
	}
	if auditor != nil {
		opts = append(opts, handlers.WithAuditor(auditor))
	}
	return opts
}

// Handler returns the HTTP handler that serves all OAuth/OIDC endpoints.
func (s *server) Handler() http.Handler {
	return s.handler
}

// IDPTokenStorage returns the IDP token storage interface.
func (s *server) IDPTokenStorage() storage.UpstreamTokenStorage {
	return s.storage
}

// DCRStore returns the persistent DCR credential store the server is wired
// against. See the Server interface doc for SECURITY and lifecycle notes.
func (s *server) DCRStore() storage.DCRCredentialStore {
	return s.dcrStore
}

// UpstreamTokenRefresher returns the single shared refresher constructed in
// newServer. Both the handler's chain-walk path and the runtime token-swap
// path use this instance, ensuring concurrent refreshes for the same logical
// upstream-token row are deduplicated by one process-local singleflight.Group.
func (s *server) UpstreamTokenRefresher() storage.UpstreamTokenRefresher {
	return refresherInterface(s.upstreamRefresher)
}

// refresherInterface returns r as the storage.UpstreamTokenRefresher interface,
// or a nil interface when r is nil. A plain conversion would wrap a nil
// pointer in a non-nil interface and defeat the `== nil` checks of consumers.
func refresherInterface(r *upstreamTokenRefresher) storage.UpstreamTokenRefresher {
	if r == nil {
		return nil
	}
	return r
}

// newUpstreamTokenRefresher builds a refresher over the given upstreams, or nil
// when there are none. Called once during newServer so the returned instance
// can be shared between the handler and the UpstreamTokenRefresher() accessor.
func newUpstreamTokenRefresher(
	upstreams []handlers.NamedUpstream,
	stor storage.UpstreamTokenStorage,
	refreshTokenLifespan time.Duration,
) *upstreamTokenRefresher {
	if len(upstreams) == 0 {
		return nil
	}
	providers := make(map[string]upstream.OAuth2Provider, len(upstreams))
	for _, u := range upstreams {
		providers[u.Name] = u.Provider
	}
	rejected, err := newRejectedRefreshes(rejectedRefreshesMaxEntries, rejectedRefreshesTTL, time.Now)
	if err != nil {
		// Only reachable if the rejectedRefreshes* constants are changed to invalid values.
		panic(err)
	}
	return &upstreamTokenRefresher{
		providers:            providers,
		storage:              stor,
		refreshTokenLifespan: refreshTokenLifespan,
		rejected:             rejected,
		userKeyed:            storage.IsUserKeyed(stor),
	}
}

// Compile-time check that the concrete server satisfies the capability the
// CloseIdleConnections function detects, so that call can never degrade to a
// no-op for a server built by New.
var _ idleConnectionCloser = (*server)(nil)
var _ spiffeX509AuthorityLister = (*server)(nil)

// SPIFFEX509Authorities returns the current X.509 authorities configured for
// SPIFFE client authentication.
func (s *server) SPIFFEX509Authorities() []*x509.Certificate {
	if s.spiffeBundleSource == nil {
		return nil
	}
	return s.spiffeBundleSource.SPIFFEX509Authorities()
}

// CloseIdleConnections drains the upstream providers' pooled connections; see
// the package-level CloseIdleConnections function for the contract.
func (s *server) CloseIdleConnections() {
	closeUpstreamIdleConnections(s.upstreams)
}

// OptionalUpstreams implements the capability behind the package-level
// OptionalUpstreams function.
func (s *server) OptionalUpstreams() []UpstreamAvailability {
	var out []UpstreamAvailability
	for _, u := range s.upstreams {
		if o, ok := u.Provider.(*optionalUpstream); ok {
			out = append(out, UpstreamAvailability{Name: u.Name, Available: o.available()})
		}
	}
	return out
}

// UpdateUpstreamClientCredentials implements UpstreamCredentialsUpdater.
//
// A switch must go through this method for the refresher to forget the
// refresh rejections it remembers: calling a provider's UpdateClientCredentials
// directly bypasses that, and a rejection received under the old client keeps
// being replayed until it expires.
func (s *server) UpdateUpstreamClientCredentials(name string, creds upstream.ClientCredentials) error {
	name = ResolveUpstreamName(name)
	for _, u := range s.upstreams {
		if u.Name != name {
			continue
		}
		updater, ok := u.Provider.(upstream.ClientCredentialsUpdater)
		if !ok {
			return fmt.Errorf("upstream %q cannot replace its client registration", name)
		}
		if err := updater.UpdateClientCredentials(creds); err != nil {
			return err
		}
		// Bump after the provider has swapped; see bumpClientGeneration.
		if s.upstreamRefresher != nil {
			s.upstreamRefresher.bumpClientGeneration()
		}
		return nil
	}
	return fmt.Errorf("unknown upstream %q", name)
}

// Close releases instance-owned resources, but never the borrowed storage.
// Concurrent and repeated calls return the same joined shutdown errors.
func (s *server) Close() error {
	s.closeOnce.Do(func() {
		slog.Debug("closing OAuth authorization server")
		// Stop the retries first, so no optional upstream publishes a provider
		// with a fresh connection pool after the drain below.
		s.optionalRetries.stop()
		s.CloseIdleConnections()
		var errs []error
		if s.oauthHandler != nil {
			if err := s.oauthHandler.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		if s.spiffeBundleSource != nil {
			if err := s.spiffeBundleSource.Close(); err != nil {
				errs = append(errs, fmt.Errorf("failed to shut down SPIFFE bundle source: %w", err))
			}
		}
		if s.trustedIssuerValidator != nil {
			if err := s.trustedIssuerValidator.Close(); err != nil {
				errs = append(errs, fmt.Errorf("failed to shut down trusted-issuer validator: %w", err))
			}
		}
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}

// createProvider creates a fosite OAuth2Provider configured for the authorization code flow.
//
// Fosite is an OAuth 2.0 framework that implements the protocol details. We use
// server.NewAuthorizationServer which accepts server.Factory functions to register
// grant type handlers. The standard compose factories are wrapped via wrapComposeFactory
// and any extra factories (e.g., token exchange) are appended.
//
// The provider is configured with:
//   - JWT strategy for access tokens (asymmetric signing, distributed validation via JWKS)
//   - HMAC strategy for authorization codes and refresh tokens (symmetric, internal only)
//   - Authorization code grant (RFC 6749 Section 4.1)
//   - Refresh token grant (RFC 6749 Section 6)
//   - PKCE (RFC 7636) for public client security
//   - Any extra factories passed in (e.g., RFC 8693 token exchange, or the
//     embedder's Config.RefreshGrantHandlers), registered after the built-ins
//
// signer is the server's signer, which supplies the access-token strategy.
func createProvider(
	authServerConfig *oauthserver.AuthorizationServerConfig,
	stor storage.Storage,
	signer *oauthserver.Signer,
	extraFactories ...oauthserver.Factory,
) (oauth2.Provider, error) {
	slog.Debug("configuring OAuth2 provider",
		"key_id", authServerConfig.SigningKey.KeyID,
		"algorithm", authServerConfig.SigningKey.Algorithm,
	)

	// Create a composed token strategy:
	// - JWT strategy (outer): signs access tokens as JWTs using the asymmetric signing key
	// - HMAC strategy (inner): signs authorization codes and refresh tokens using HMACSecret
	//
	// Access tokens are JWTs so resource servers can validate them without calling us.
	// Auth codes and refresh tokens are opaque HMAC tokens since only we validate them.
	jwtStrategy, err := signer.AccessTokenStrategy(
		authServerConfig.Config, authServerConfig.AccessTokenType == oauthserver.AccessTokenTypeATJWT)
	if err != nil {
		return nil, fmt.Errorf("failed to build the access token strategy: %w", err)
	}

	commonStrategy := &compose.CommonStrategy{CoreStrategy: jwtStrategy}

	// Wrap fosite's compose factories to match server.Factory signature.
	factories := []oauthserver.Factory{
		wrapComposeFactory(compose.OAuth2AuthorizeExplicitFactory), // Authorization code grant
		wrapComposeFactory(compose.OAuth2RefreshTokenGrantFactory), // Refresh token grant
		wrapComposeFactory(compose.OAuth2PKCEFactory),              // PKCE for public clients
	}
	factories = append(factories, extraFactories...)

	return oauthserver.NewAuthorizationServer(
		authServerConfig,
		stor,
		commonStrategy,
		factories...,
	)
}

// runLegacyMigration runs one-shot Redis data migrations before handlers are
// constructed. It is a no-op for non-Redis backends and passes through any
// decorator wrapping so the concrete type can be reached. The DCR client index
// backfill runs before /oauth/register is served, so the cap counts clients
// written before the index existed.
//
// A backfill failure is logged and startup continues, unlike a legacy upstream
// migration failure. Skipping the backfill only leaves the cap undercounting
// rows written before the index existed, which is how the server behaved
// before the cap, and the next start fills in whatever was missed (ZADD NX
// makes a rerun safe). Skipping an upstream migration would break existing
// data.
func runLegacyMigration(ctx context.Context, stor storage.Storage, upstreams []UpstreamConfig) error {
	base := storage.Unwrap(stor)
	rs, ok := base.(storage.LegacyDataMigrator)
	if !ok {
		return nil
	}
	if err := rs.BackfillDCRClientIndex(ctx); err != nil {
		slog.Warn("DCR client index backfill failed; the DCR client cap may undercount existing clients until the next restart",
			"error", err)
	}
	for i := range upstreams {
		upCfg := &upstreams[i]
		if err := rs.MigrateLegacyUpstreamData(ctx, upCfg.Name, string(upCfg.Type)); err != nil {
			return fmt.Errorf("legacy data migration failed for upstream %q: %w", upCfg.Name, err)
		}
	}
	return nil
}

// logConfidentialClientStartup emits an Info line naming the consequence of
// enabling confidential-client DCR. Combining it with cleartext HTTP is
// rejected by Config.Validate (see ValidateConfidentialClientTransport), so
// that combination can no longer reach this function.
func logConfidentialClientStartup(allowConfidentialClientRegistration bool) {
	if !allowConfidentialClientRegistration {
		return
	}
	slog.Info("confidential-client dynamic registration is enabled: " +
		"this server issues client secrets over unauthenticated dynamic registration")
}

// logUpstreamRedirectURIs logs, once at startup, the redirect URI every
// upstream sends when there are two or more, reduced to scheme, host and path
// (redirectURIForLog). Each of them returns to the callback route its
// redirect URI names, so this line is where an operator reads the URI
// registered at each upstream. A single upstream is not logged: its redirect
// URI is whatever was configured, as before per-upstream routes.
func logUpstreamRedirectURIs(upstreams []UpstreamConfig) {
	if len(upstreams) < 2 {
		return
	}
	uris := make([]string, 0, len(upstreams))
	for i := range upstreams {
		uris = append(uris, upstreams[i].Name+"="+redirectURIForLog(upstreams[i].redirectURI()))
	}
	slog.Info("upstreams return to the callback routes of their redirect URIs; "+
		"each redirect URI must be registered at its upstream",
		"redirect_uris", uris)
}

// wrapComposeFactory adapts a compose.Factory to a server.Factory.
// Compose factories take (oauth2.Configurator, any, any) while
// server factories take (*AuthorizationServerConfig, oauth2.Storage, any).
// The embedded *oauth2.Config satisfies oauth2.Configurator.
func wrapComposeFactory(cf compose.Factory) oauthserver.Factory {
	return func(config *oauthserver.AuthorizationServerConfig, storage oauth2.Storage, strategy any) (any, error) {
		return cf(config.Config, storage, strategy), nil
	}
}
