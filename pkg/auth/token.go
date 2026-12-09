// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package auth provides authentication and authorization utilities.
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v7"
	"github.com/golang-jwt/jwt/v5"
	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/jwx-go/jwkfetch/v4"
	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"golang.org/x/net/http/httpguts"

	"github.com/stacklok/toolhive-core/env"
	"github.com/stacklok/toolhive/pkg/auth/upstreamtoken"
	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
	"github.com/stacklok/toolhive/pkg/authserver/server/keys"
	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// TokenIntrospector defines the interface for token introspection providers
type TokenIntrospector interface {
	// Name returns the provider name
	Name() string

	// CanHandle returns true if this provider can handle the given introspection URL
	CanHandle(introspectURL string) bool

	// IntrospectToken introspects an opaque token and returns JWT claims
	IntrospectToken(ctx context.Context, token string) (jwt.MapClaims, error)
}

// Registry maintains a list of available token introspection providers
type Registry struct {
	providers []TokenIntrospector
}

// NewRegistry creates a new provider registry
func NewRegistry() *Registry {
	return &Registry{
		providers: []TokenIntrospector{},
	}
}

// GetIntrospector returns the appropriate provider for the given introspection URL
func (r *Registry) GetIntrospector(introspectURL string) TokenIntrospector {
	for _, provider := range r.providers {
		if provider.CanHandle(introspectURL) {
			//nolint:gosec // G706: provider name and URL are from server configuration
			slog.Debug("selected provider for introspection", "provider", provider.Name(), "url", introspectURL)
			return provider
		}
	}
	// Create a new fallback provider instance with the specific URL
	slog.Debug("using RFC7662 fallback provider for introspection", "url", introspectURL)
	return NewRFC7662Provider(introspectURL)
}

// AddProvider adds a new provider to the registry
func (r *Registry) AddProvider(provider TokenIntrospector) {
	r.providers = append(r.providers, provider)
}

// GoogleTokeninfoURL is the Google OAuth2 tokeninfo endpoint URL
const GoogleTokeninfoURL = "https://oauth2.googleapis.com/tokeninfo" //nolint:gosec

// GoogleProvider implements token introspection for Google's tokeninfo API
type GoogleProvider struct {
	client *http.Client
	url    string
}

// NewGoogleProvider creates a new Google token introspection provider
func NewGoogleProvider(introspectURL string) *GoogleProvider {
	return &GoogleProvider{
		client: http.DefaultClient,
		url:    introspectURL,
	}
}

// Name returns the provider name
func (*GoogleProvider) Name() string {
	return "google"
}

// CanHandle returns true if this provider can handle the given introspection URL
func (g *GoogleProvider) CanHandle(introspectURL string) bool {
	return introspectURL == g.url
}

// IntrospectToken introspects a Google opaque token and returns JWT claims
func (g *GoogleProvider) IntrospectToken(ctx context.Context, token string) (jwt.MapClaims, error) {
	slog.Debug("using Google tokeninfo provider for token introspection", "url", g.url)

	// Parse the URL and add query parameters
	u, err := url.Parse(g.url)
	if err != nil {
		return nil, fmt.Errorf("failed to parse introspection URL: %w", err)
	}

	// Add the access token as a query parameter
	query := u.Query()
	query.Set("access_token", token)
	u.RawQuery = query.Encode()

	// Create the GET request
	//nolint:gosec // G704 - URL from trusted OIDC discovery config
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create Google tokeninfo request: %w", err)
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", oauthproto.UserAgent)

	// Make the request
	resp, err := g.client.Do(req) // #nosec G704 -- URL is the configured OIDC introspection endpoint
	if err != nil {
		return nil, fmt.Errorf("google tokeninfo request failed: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			slog.Debug("failed to close response body", "error", err)
		}
	}()

	// Read the response with a reasonable limit to prevent DoS attacks
	const maxResponseSize = 64 * 1024 // 64KB should be more than enough for tokeninfo response
	limitedReader := io.LimitReader(resp.Body, maxResponseSize)
	body, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, fmt.Errorf("failed to read Google tokeninfo response: %w", err)
	}

	// Check for HTTP errors
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("google tokeninfo request failed with status %d: %s", resp.StatusCode, string(body))
	}

	// Parse the Google response and convert to JWT claims
	//nolint:gosec // G706: HTTP status code is not sensitive
	slog.Debug("successfully received Google tokeninfo response", "status", resp.StatusCode)
	return g.parseGoogleResponse(body)
}

// parseGoogleResponse parses Google's tokeninfo response and converts it to JWT claims
func (*GoogleProvider) parseGoogleResponse(body []byte) (jwt.MapClaims, error) {
	// Parse Google's response format
	var googleResp struct {
		// Standard OAuth fields
		Aud   string `json:"aud,omitempty"`
		Sub   string `json:"sub,omitempty"`
		Scope string `json:"scope,omitempty"`

		// Google returns Unix timestamp as string (RFC 7662 uses numeric)
		Exp string `json:"exp,omitempty"`

		// Google-specific fields
		Azp           string `json:"azp,omitempty"`
		ExpiresIn     string `json:"expires_in,omitempty"`
		Email         string `json:"email,omitempty"`
		EmailVerified string `json:"email_verified,omitempty"`
	}

	if err := json.Unmarshal(body, &googleResp); err != nil {
		return nil, fmt.Errorf("failed to decode Google tokeninfo JSON: %w", err)
	}

	// Convert to JWT MapClaims format
	claims := jwt.MapClaims{
		"iss": "https://accounts.google.com", // Default Google issuer
	}

	// Copy standard fields
	if googleResp.Sub != "" {
		claims["sub"] = googleResp.Sub
	}
	if googleResp.Aud != "" {
		claims["aud"] = googleResp.Aud
	}
	if googleResp.Scope != "" {
		claims["scope"] = googleResp.Scope
	}

	// Handle expiration - convert string timestamp to float64
	if googleResp.Exp != "" {
		expInt, err := strconv.ParseInt(googleResp.Exp, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid exp format: %w", err)
		}
		claims["exp"] = float64(expInt) // JWT expects float64

		// Check if token is expired and return error if so (consistent with RFC 7662 behavior)
		isActive := time.Now().Unix() < expInt
		claims["active"] = isActive
		if !isActive {
			return nil, ErrInvalidToken
		}
	} else {
		return nil, fmt.Errorf("missing exp field in Google response")
	}

	// Copy Google-specific fields
	if googleResp.Azp != "" {
		claims["azp"] = googleResp.Azp
	}
	if googleResp.ExpiresIn != "" {
		claims["expires_in"] = googleResp.ExpiresIn
	}
	if googleResp.Email != "" {
		claims["email"] = googleResp.Email
	}
	if googleResp.EmailVerified != "" {
		claims["email_verified"] = googleResp.EmailVerified
	}

	return claims, nil
}

// RFC7662Provider implements standard RFC 7662 OAuth 2.0 Token Introspection
type RFC7662Provider struct {
	client       *http.Client
	clientID     string
	clientSecret string
	url          string
}

// NewRFC7662Provider creates a new RFC 7662 token introspection provider
func NewRFC7662Provider(introspectURL string) *RFC7662Provider {
	return &RFC7662Provider{
		client: http.DefaultClient,
		url:    introspectURL,
	}
}

// NewRFC7662ProviderWithAuth creates a new RFC 7662 provider with client credentials
func NewRFC7662ProviderWithAuth(
	introspectURL, clientID, clientSecret, caCertPath, authTokenFile string, allowPrivateIP bool,
) (*RFC7662Provider, error) {
	// Create HTTP client with CA bundle and auth token support
	client, err := networking.NewHttpClientBuilder().
		WithCABundle(caCertPath).
		WithTokenFromFile(authTokenFile).
		WithPrivateIPs(allowPrivateIP).
		Build()
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP client: %w", err)
	}

	return &RFC7662Provider{
		client:       client,
		clientID:     clientID,
		clientSecret: clientSecret,
		url:          introspectURL,
	}, nil
}

// Name returns the provider name
func (*RFC7662Provider) Name() string {
	return "rfc7662"
}

// CanHandle returns true if this provider can handle the given introspection URL
// Returns true for any URL when no specific URL was configured (fallback behavior)
// or when the URL matches the configured URL
func (r *RFC7662Provider) CanHandle(introspectURL string) bool {
	// If no URL was configured, this is a fallback provider that handles everything
	if r.url == "" {
		return true
	}
	// Otherwise, only handle the specific configured URL
	return r.url == introspectURL
}

// IntrospectToken introspects a token using RFC 7662 standard
func (r *RFC7662Provider) IntrospectToken(ctx context.Context, token string) (jwt.MapClaims, error) {
	// Prepare form data for POST request
	formData := url.Values{}
	formData.Set("token", token)
	formData.Set("token_type_hint", "access_token")

	// Create POST request with form data
	//nolint:gosec // G704 - URL is configured introspection endpoint
	req, err := http.NewRequestWithContext(ctx, "POST", r.url, strings.NewReader(formData.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to create introspection request: %w", err)
	}

	// Set headers
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", oauthproto.UserAgent)
	req.Header.Set("Accept", "application/json")

	// Add client authentication if configured
	if r.clientID != "" && r.clientSecret != "" {
		req.SetBasicAuth(r.clientID, r.clientSecret)
	}

	// Make the request
	resp, err := r.client.Do(req) // #nosec G704 -- URL is the configured OIDC introspection endpoint
	if err != nil {
		return nil, fmt.Errorf("introspection request failed: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			slog.Debug("failed to close response body", "error", err)
		}
	}()

	// Read response body with a reasonable limit to prevent DoS attacks
	const maxResponseSize = 64 * 1024 // 64KB should be more than enough for introspection response
	limitedReader := io.LimitReader(resp.Body, maxResponseSize)
	body, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, fmt.Errorf("failed to read introspection response: %w", err)
	}

	// Check for HTTP errors
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusUnauthorized {
			return nil, fmt.Errorf("introspection unauthorized")
		}
		return nil, fmt.Errorf("introspection failed with status %d: %s", resp.StatusCode, string(body))
	}

	// Parse RFC 7662 response - use the existing parseIntrospectionClaims function
	return parseIntrospectionClaims(strings.NewReader(string(body)))
}

// Common errors
var (
	ErrNoToken                 = errors.New("no token provided")
	ErrInvalidToken            = errors.New("invalid token")
	ErrTokenExpired            = errors.New("token expired")
	ErrInvalidIssuer           = errors.New("invalid issuer")
	ErrInvalidAudience         = errors.New("invalid audience")
	ErrInvalidSubject          = errors.New("invalid subject")
	ErrMissingJWKSURL          = errors.New("missing JWKS URL")
	ErrFailedToFetchJWKS       = errors.New("failed to fetch JWKS")
	ErrFailedToDiscoverOIDC    = errors.New("failed to discover OIDC configuration")
	ErrMissingIssuerAndJWKSURL = errors.New("either issuer or JWKS URL must be provided")
)

// TokenValidator validates JWT or opaque tokens using OIDC configuration.
type TokenValidator struct {
	// OIDC configuration
	issuer            string
	audience          string
	requiredSubject   string // Optional exact "sub" match
	requiredSubPrefix string // Optional "sub" prefix match
	// rejectedSubjects bounds the WARN volume of subject rejections: each
	// rejected "sub" is logged at WARN at most once per
	// rejectedSubjectLogInterval. Nil when no subject restriction is set.
	rejectedSubjects  *expirable.LRU[string, struct{}]
	jwksURL           string
	clientID          string
	clientSecret      string // Optional client secret for introspection
	jwksClient        *jwkfetch.Cache
	introspectURL     string       // Optional introspection endpoint
	client            *http.Client // HTTP client for making requests
	resourceURL       string       // (RFC 9728)
	scopes            []string     // OAuth scopes to advertise in WWW-Authenticate (RFC 6750 §3)
	registry          *Registry    // Token introspection providers
	insecureAllowHTTP bool         // Allow HTTP (non-HTTPS) OIDC issuers for development/testing

	// tokenHeader is the header the token is read from; empty means Authorization.
	tokenHeader string

	// upstreamTokenReader loads upstream provider tokens for identity enrichment.
	// nil means no enrichment (no embedded auth server).
	upstreamTokenReader upstreamtoken.TokenReader

	// keyProvider provides in-process JWKS key lookups from the embedded auth
	// server's key provider. When set, getKeyFromJWKS resolves keys locally
	// before falling back to HTTP. Eliminates self-referential HTTP calls.
	// nil when no embedded auth server is configured.
	keyProvider keys.PublicKeyProvider

	// embeddedAuthServerIssuer binds session-less-grant provenance and the
	// admission route to tokens validated for this embedded authorization
	// server only.
	embeddedAuthServerIssuer string

	// expiredAdmission, when set, lets Middleware accept some requests whose
	// JWT has expired (WithExpiredTokenAdmission). nil keeps exp strict.
	expiredAdmission *expiredTokenAdmission

	// Lazy JWKS registration
	jwksRegistered      bool
	jwksRegistrationMu  sync.Mutex
	jwksRegistrationErr error

	// Lazy OIDC discovery - allows deferring discovery until first validation request.
	// This is needed when the OIDC provider (auth server) is the same pod and starts after
	// the token validator is created.
	// Uses mutex+flag instead of sync.Once so that failed discovery can be retried
	// on subsequent ValidateToken calls (transient failures should not be permanent).
	oidcDiscoveryMu  sync.Mutex
	oidcDiscovered   bool
	oidcDiscoveryErr error
}

// TokenValidatorConfig contains configuration for the token validator.
type TokenValidatorConfig struct {
	// Issuer is the OIDC issuer URL (e.g., https://accounts.google.com)
	Issuer string

	// Audience is the expected audience for the token
	Audience string

	// RequiredSubject, when non-empty, requires the token's "sub" claim to equal
	// this value exactly. Tokens with a missing or empty "sub" are rejected.
	// If RequiredSubjectPrefix is also set, both checks must pass.
	RequiredSubject string

	// RequiredSubjectPrefix, when non-empty, requires the token's "sub" claim to
	// start with this value. Tokens with a missing or empty "sub" are rejected.
	// If RequiredSubject is also set, both checks must pass.
	RequiredSubjectPrefix string

	// JWKSURL is the URL to fetch the JWKS from
	JWKSURL string

	// ClientID is the OIDC client ID
	ClientID string

	// ClientSecret is the optional OIDC client secret for introspection
	ClientSecret string // #nosec G117 -- not a hardcoded credential, populated at runtime from config

	// CACertPath is the path to the CA certificate bundle for HTTPS requests
	CACertPath string

	// AuthTokenFile is the path to file containing bearer token for authentication
	AuthTokenFile string

	// AllowPrivateIP allows JWKS/OIDC endpoints on private IP addresses
	AllowPrivateIP bool

	// InsecureAllowHTTP allows HTTP (non-HTTPS) OIDC issuers for development/testing
	// WARNING: This is insecure and should NEVER be used in production
	InsecureAllowHTTP bool

	// IntrospectionURL is the optional introspection endpoint for validating tokens
	IntrospectionURL string

	// Store http client with the right config
	httpClient *http.Client

	// ResourceURL is the explicit resource URL for OAuth discovery (RFC 9728)
	ResourceURL string

	// Scopes is the list of OAuth scopes to advertise in the well-known endpoint (RFC 9728)
	// If empty, defaults to ["openid"]
	Scopes []string

	// TokenHeader is the request header to read the token from. Empty or
	// "Authorization" reads a bearer token; any other header reads a raw JWT
	// forwarded by an identity-aware proxy. Requires Audience.
	TokenHeader string `json:",omitempty"`
}

// usesProxyTokenHeader reports whether the config reads tokens from a header
// other than Authorization.
func (c TokenValidatorConfig) usesProxyTokenHeader() bool {
	return !IsAuthorizationHeader(c.TokenHeader)
}

// validateProxyTokenHeaderConfig checks the request header tokens are read from
// when it is not Authorization. Audience is required so a proxy assertion for
// one application can't be replayed against another.
func validateProxyTokenHeaderConfig(config TokenValidatorConfig) error {
	if !config.usesProxyTokenHeader() {
		return nil
	}
	if !httpguts.ValidHeaderFieldName(config.TokenHeader) {
		return fmt.Errorf("token header %q is not a valid HTTP header name", config.TokenHeader)
	}
	if config.Audience == "" {
		return fmt.Errorf("an audience is required when reading tokens from header %q", config.TokenHeader)
	}
	if config.IntrospectionURL != "" {
		return fmt.Errorf("token introspection is not supported when reading tokens from header %q; "+
			"the proxy forwards a signed JWT", config.TokenHeader)
	}
	return nil
}

// discoverOIDCConfiguration discovers OIDC configuration from the issuer's well-known endpoint
func discoverOIDCConfiguration(
	ctx context.Context,
	issuer string,
	client *http.Client,
	insecureAllowHTTP bool,
) (*oauthproto.OIDCDiscoveryDocument, error) {
	// Validate issuer URL scheme
	if err := networking.ValidateEndpointURLWithInsecure(issuer, insecureAllowHTTP); err != nil {
		return nil, fmt.Errorf("invalid issuer URL: %w", err)
	}

	// Construct the well-known endpoint URL
	wellKnownURL := strings.TrimSuffix(issuer, "/") + oauthproto.WellKnownOIDCPath

	// Create HTTP request
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnownURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	// Set User-Agent header
	req.Header.Set("User-Agent", oauthproto.UserAgent)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req) // #nosec G704 -- URL is the configured OIDC issuer discovery endpoint
	if err != nil {
		return nil, fmt.Errorf("failed to fetch OIDC configuration: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			slog.Debug("failed to close response body", "error", err)
		}
	}()

	// Check response status
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC discovery endpoint returned status %d", resp.StatusCode)
	}

	// Parse the response
	var doc oauthproto.OIDCDiscoveryDocument
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("failed to decode OIDC configuration: %w", err)
	}

	// Validate that we got the required fields
	if doc.JWKSURI == "" {
		return nil, fmt.Errorf("OIDC configuration missing jwks_uri")
	}

	return &doc, nil
}

// registerIntrospectionProviders creates and configures the provider registry
// for token introspection based on the configuration.
func registerIntrospectionProviders(config TokenValidatorConfig, clientSecret string) (*Registry, error) {
	registry := NewRegistry()

	// Add Google provider if the introspection URL matches
	if config.IntrospectionURL == GoogleTokeninfoURL {
		slog.Debug("registering Google tokeninfo provider", "url", config.IntrospectionURL)
		registry.AddProvider(NewGoogleProvider(config.IntrospectionURL))
	}

	// Add GitHub provider if the introspection URL matches GitHub's API pattern
	if strings.Contains(config.IntrospectionURL, GitHubTokenCheckURL) {
		slog.Debug("registering GitHub token validation provider", "url", config.IntrospectionURL)
		githubProvider, err := NewGitHubProvider(
			config.IntrospectionURL,
			config.ClientID,
			clientSecret,
			config.CACertPath,
			config.AllowPrivateIP,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to create GitHub provider: %w", err)
		}
		registry.AddProvider(githubProvider)
	}

	// Add RFC7662 provider with auth if configured
	if config.ClientID != "" || clientSecret != "" {
		rfc7662Provider, err := NewRFC7662ProviderWithAuth(
			config.IntrospectionURL, config.ClientID, clientSecret,
			config.CACertPath, config.AuthTokenFile, config.AllowPrivateIP,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to create RFC7662 provider: %w", err)
		}
		registry.AddProvider(rfc7662Provider)
	}

	return registry, nil
}

// tokenValidatorOptions holds optional dependencies for NewTokenValidator.
type tokenValidatorOptions struct {
	envReader                env.Reader
	upstreamTokenReader      upstreamtoken.TokenReader
	keyProvider              keys.PublicKeyProvider
	embeddedAuthServerIssuer string
	expiredAdmission         *expiredTokenAdmission
}

// ExpiredToken is a JWT that passed every check of the validator except its
// exp: its signature, iss, aud, nbf and subject restriction all hold.
type ExpiredToken struct {
	// Claims are the token's validated claims. The admitter must not modify
	// them.
	Claims jwt.MapClaims
	// ExpiredAt is the token's exp.
	ExpiredAt time.Time
}

// ExpiredTokenAdmitter decides whether the validator accepts r, whose token has
// expired. It must decide from r's method, URL and headers and from the token;
// it must not read or replace r's body. It runs for every request that carries
// such a token, so it must be cheap and must not log at a level above DEBUG
// for a refusal.
type ExpiredTokenAdmitter func(r *http.Request, token ExpiredToken) bool

type expiredTokenAdmission struct {
	maxAge time.Duration
	admit  ExpiredTokenAdmitter
}

// WithExpiredTokenAdmission lets Middleware accept some requests whose JWT has
// expired: those admit reports true for. Without it, an expired token gets the
// 401 it always gets.
//
// The option applies only when validation fails because of exp alone. The
// token is then validated again with every check but exp: its signature, iss,
// aud, nbf and subject restriction. Its exp must be present and less than
// maxAge in the past. Only then is admit asked. An opaque token never
// qualifies. When admit reports false, or any of these checks fails, the
// request gets exactly the 401 it would get without the option.
//
// An identity accepted this way has Identity.AdmittedAfterExpiry set, and no
// upstream tokens are loaded for it. Consumers that grant anything new must
// refuse such an identity.
//
// NewTokenValidator refuses a maxAge that is not positive or a nil admit.
func WithExpiredTokenAdmission(maxAge time.Duration, admit ExpiredTokenAdmitter) TokenValidatorOption {
	return func(o *tokenValidatorOptions) {
		o.expiredAdmission = &expiredTokenAdmission{maxAge: maxAge, admit: admit}
	}
}

// WithStrictExpiry keeps exp strict: every expired token gets 401. That is
// the default. It undoes an earlier WithExpiredTokenAdmission, and lets a
// caller that only sometimes admits expired tokens say so explicitly.
func WithStrictExpiry() TokenValidatorOption {
	return func(o *tokenValidatorOptions) {
		o.expiredAdmission = nil
	}
}

// TokenValidatorOption is a functional option for NewTokenValidator.
type TokenValidatorOption func(*tokenValidatorOptions)

// WithEnvReader overrides the default environment variable reader.
// This is primarily used in tests to avoid process-wide env var manipulation.
func WithEnvReader(reader env.Reader) TokenValidatorOption {
	return func(o *tokenValidatorOptions) {
		o.envReader = reader
	}
}

// WithUpstreamTokenReader configures the token validator to enrich Identity
// with upstream provider tokens. When set, the Middleware extracts the token
// session ID (tsid) from JWT claims and loads all upstream tokens into
// Identity.UpstreamTokens (access tokens) and Identity.UpstreamIDTokens
// (ID tokens) before placing the Identity in the request context. A token
// session whose upstream access token cannot be refreshed, or that holds no
// usable upstream access token at all, is answered with 401 and a
// WWW-Authenticate challenge instead, so the client signs in again.
func WithUpstreamTokenReader(reader upstreamtoken.TokenReader) TokenValidatorOption {
	return func(o *tokenValidatorOptions) {
		o.upstreamTokenReader = reader
	}
}

// WithEmbeddedAuthServerIssuer binds session-less-grant provenance and the
// admission route (Identity.AdmissionRoute) to tokens validated for this
// embedded authorization server. A bound validator assigns a route only to
// tokens verified with the in-process key provider (WithKeyProvider), so one
// bound without WithKeyProvider never assigns a route, and its Middleware
// rejects every token carrying the delegated-access marker. This runtime-only value
// is deliberately separate from TokenValidatorConfig, which is user
// configuration.
func WithEmbeddedAuthServerIssuer(issuer string) TokenValidatorOption {
	return func(o *tokenValidatorOptions) {
		o.embeddedAuthServerIssuer = issuer
	}
}

// WithKeyProvider configures the token validator to use an in-process key
// provider for JWKS lookups instead of fetching keys over HTTP. This is used
// when the embedded auth server's key provider is available in the same process,
// eliminating self-referential HTTP calls and the need for insecureAllowHTTP
// and jwksAllowPrivateIP flags.
//
// Only PublicKeyProvider is required — the validator never signs tokens.
//
// Together with WithEmbeddedAuthServerIssuer, this is what lets the validator
// assign an admission route: a token verified only through the HTTP JWKS
// fallback gets no route, and on a bound validator Middleware rejects it with
// 401 if it carries the delegated-access marker.
func WithKeyProvider(provider keys.PublicKeyProvider) TokenValidatorOption {
	return func(o *tokenValidatorOptions) {
		o.keyProvider = provider
	}
}

// resolveClientSecret returns the client secret from the config, falling back
// to the TOOLHIVE_OIDC_CLIENT_SECRET environment variable if not set.
func resolveClientSecret(configSecret string, envReader env.Reader) string {
	if configSecret != "" {
		return configSecret
	}
	if envSecret := envReader.Getenv("TOOLHIVE_OIDC_CLIENT_SECRET"); envSecret != "" {
		return envSecret
	}
	return ""
}

// resolveJWKSDiscovery determines the JWKS URL to use, and whether lazy OIDC
// discovery is needed. Discovery is deferred when JWKS URL is not provided
// but issuer is, allowing the validator to start before the OIDC provider is
// ready; ensureOIDCDiscovered populates jwksURL on first use in that case.
func resolveJWKSDiscovery(config TokenValidatorConfig, o *tokenValidatorOptions) (string, error) {
	jwksURL := config.JWKSURL

	// Skip discovery if TOOLHIVE_SKIP_OIDC_DISCOVERY is set (for testing only)
	skipDiscovery := o.envReader.Getenv("TOOLHIVE_SKIP_OIDC_DISCOVERY") == "true"
	if skipDiscovery && config.Issuer != "" {
		if jwksURL == "" {
			return "", fmt.Errorf(
				"TOOLHIVE_SKIP_OIDC_DISCOVERY=true requires explicit JWKSURL in config. " +
					"This env var is for testing only and cannot guess provider-specific JWKS URLs",
			)
		}
		slog.Warn(
			"OIDC discovery skipped (TOOLHIVE_SKIP_OIDC_DISCOVERY=true)",
			"issuer", config.Issuer,
		)
	} else if jwksURL == "" && config.Issuer != "" {
		if o.keyProvider != nil {
			slog.Debug("OIDC discovery deferred - failure non-fatal with local key provider",
				"issuer", config.Issuer)
		} else {
			slog.Debug("OIDC discovery deferred - will discover on first validation request",
				"issuer", config.Issuer)
		}
	}

	// Ensure we have either an explicit JWKS URL, an issuer to discover from,
	// or a local key provider (embedded auth server).
	if jwksURL == "" && config.Issuer == "" && o.keyProvider == nil {
		return "", ErrMissingIssuerAndJWKSURL
	}

	return jwksURL, nil
}

// NewTokenValidator creates a new token validator.
func NewTokenValidator(ctx context.Context, config TokenValidatorConfig, opts ...TokenValidatorOption) (*TokenValidator, error) {
	// Apply functional options
	o := &tokenValidatorOptions{envReader: &env.OSReader{}}
	for _, opt := range opts {
		opt(o)
	}
	if a := o.expiredAdmission; a != nil && (a.maxAge <= 0 || a.admit == nil) {
		return nil, errors.New("expired token admission needs a positive maximum age and an admitter")
	}

	// Log warning if insecure HTTP is enabled
	if config.InsecureAllowHTTP {
		slog.Warn(
			"insecure HTTP is enabled - "+
				"HTTP OIDC URLs are allowed - this is INSECURE and should NEVER be used in production",
			"issuer", config.Issuer,
		)
	}

	jwksURL, err := resolveJWKSDiscovery(config, o)
	if err != nil {
		return nil, err
	}

	if err := validateGoogleTokeninfoAudience(config); err != nil {
		return nil, err
	}
	if err := validateProxyTokenHeaderConfig(config); err != nil {
		return nil, err
	}
	if err := validateUserKeyedReader(config, o); err != nil {
		return nil, err
	}

	// Create HTTP client with CA bundle and auth token support for JWKS
	httpClient, err := networking.NewHttpClientBuilder().
		WithCABundle(config.CACertPath).
		WithPrivateIPs(config.AllowPrivateIP).
		WithTokenFromFile(config.AuthTokenFile).
		WithInsecureAllowHTTP(config.InsecureAllowHTTP).
		Build()
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP client: %w", err)
	}
	config.httpClient = httpClient

	// Create a new JWKS client with auto-refresh.
	httprcClient := httprc.NewClient()
	cache, err := jwkfetch.NewCache(ctx, httprcClient, jwkfetch.WithHTTPClient(httpClient))
	if err != nil {
		return nil, fmt.Errorf("failed to create JWKS cache: %w", err)
	}

	// Skip synchronous JWKS registration - will be done lazily on first use

	// Resolve client secret from config or environment variable
	clientSecret := resolveClientSecret(config.ClientSecret, o.envReader)

	// Register introspection providers
	registry, err := registerIntrospectionProviders(config, clientSecret)
	if err != nil {
		return nil, err
	}

	validator := &TokenValidator{
		issuer:                   config.Issuer,
		audience:                 config.Audience,
		requiredSubject:          config.RequiredSubject,
		requiredSubPrefix:        config.RequiredSubjectPrefix,
		jwksURL:                  jwksURL,
		introspectURL:            config.IntrospectionURL,
		clientID:                 config.ClientID,
		clientSecret:             clientSecret,
		jwksClient:               cache,
		client:                   config.httpClient,
		resourceURL:              config.ResourceURL,
		scopes:                   config.Scopes,
		registry:                 registry,
		insecureAllowHTTP:        config.InsecureAllowHTTP,
		tokenHeader:              config.TokenHeader,
		upstreamTokenReader:      o.upstreamTokenReader,
		keyProvider:              o.keyProvider,
		embeddedAuthServerIssuer: o.embeddedAuthServerIssuer,
		expiredAdmission:         o.expiredAdmission,
	}

	if config.RequiredSubject != "" || config.RequiredSubjectPrefix != "" {
		validator.rejectedSubjects = expirable.NewLRU[string, struct{}](
			rejectedSubjectLogCacheSize, nil, rejectedSubjectLogInterval)
		slog.Debug("OIDC subject restriction enabled",
			"required_subject", config.RequiredSubject,
			"required_subject_prefix", config.RequiredSubjectPrefix)
	}

	return validator, nil
}

// validateGoogleTokeninfoAudience rejects a Google tokeninfo introspection
// config with no audience. Google's tokeninfo endpoint returns no iss claim -
// parseGoogleResponse synthesises iss locally, so a configured-issuer check
// against it is self-satisfying and proves nothing about which OAuth client
// the token was minted for. The only real binding to this deployment is the
// audience check, which is skipped when audience is empty. Without it, ANY
// valid Google access token (e.g. one minted for an attacker's own unrelated
// OAuth client) passes validation. Refuse the combination at startup instead
// of silently accepting cross-client tokens at runtime.
func validateGoogleTokeninfoAudience(config TokenValidatorConfig) error {
	if config.IntrospectionURL == GoogleTokeninfoURL && strings.TrimSpace(config.Audience) == "" {
		return fmt.Errorf("audience is required when using Google's tokeninfo endpoint for introspection: " +
			"without it any valid Google access token is accepted regardless of the OAuth client it was minted for")
	}
	return nil
}

// validateUserKeyedReader refuses a validator whose upstream token reader reads
// storage keyed by user (upstreamtoken.UserKeyedReader) unless the validator
// can classify a token as an interactive session: it must be bound to the
// embedded issuer (WithEmbeddedAuthServerIssuer equal to the configured
// issuer), verify with the in-process key provider (WithKeyProvider), and have
// an audience. Without all three no token is interactive, so the user-keyed
// storage never learns whose tokens to load: every request then loads nothing
// (bound validator) or fails with 503 (unbound), and a client that signs in
// again gets the same answer. Refusing at startup names the missing setting
// instead. A validator for a different issuer must not be given the embedded
// server's upstream token reader (WithUpstreamTokenReader).
func validateUserKeyedReader(config TokenValidatorConfig, o *tokenValidatorOptions) error {
	reader, ok := o.upstreamTokenReader.(upstreamtoken.UserKeyedReader)
	if !ok || !reader.UserKeyed() {
		return nil
	}
	var missing []string
	embeddedIssuer := strings.TrimSpace(o.embeddedAuthServerIssuer)
	if embeddedIssuer == "" || strings.TrimSpace(config.Issuer) != embeddedIssuer {
		missing = append(missing, "binding to the embedded authorization server issuer (WithEmbeddedAuthServerIssuer)")
	}
	if o.keyProvider == nil {
		missing = append(missing, "the in-process key provider (WithKeyProvider)")
	}
	if strings.TrimSpace(config.Audience) == "" {
		missing = append(missing, "an audience")
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("upstream token storage is keyed by user, so the token validator needs %s "+
		"(a validator for a different issuer should not be given the embedded server's upstream token reader, "+
		"WithUpstreamTokenReader)",
		strings.Join(missing, ", "))
}

// ensureJWKSRegistered ensures that the JWKS URL is registered with the cache.
// This is called lazily on first use to avoid blocking startup.
// On failure, registration is retried on subsequent calls (transient failures
// should not permanently disable the validator).
func (v *TokenValidator) ensureJWKSRegistered(ctx context.Context) error {
	v.jwksRegistrationMu.Lock()
	defer v.jwksRegistrationMu.Unlock()

	// Already registered successfully - nothing to do
	if v.jwksRegistered {
		return nil
	}

	// Create context with 5-second timeout for JWKS registration
	registrationCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	// The CA-aware client is configured on the cache so every fetch,
	// including background refreshes, uses the same transport policy.
	err := v.jwksClient.Register(registrationCtx, v.jwksURL)
	switch {
	case err == nil:
		// Registered and the first fetch succeeded.
	case errors.Is(err, httprc.ErrNotReady()):
		// The resource is registered and httprc will keep fetching it in the
		// background; only the first fetch has not completed within the
		// registration budget. Treat it as registered: Lookup returns a
		// not-ready error until a background fetch succeeds. Retrying Register
		// instead would fail with ErrResourceAlreadyExists forever.
		//nolint:gosec // G706: JWKS URL is from server configuration or OIDC discovery
		slog.Debug(
			"JWKS URL registered but first fetch not ready; fetching continues in background",
			"jwks_url", v.jwksURL, "error", err,
		)
	case errors.Is(err, httprc.ErrResourceAlreadyExists()):
		// The URL is already in httprc's resource map, e.g. a previous attempt
		// returned ErrNotReady before this state was tracked, or OIDC
		// re-discovery produced the same URL after resetting the flag.
	default:
		v.jwksRegistrationErr = fmt.Errorf("failed to register JWKS URL: %w", err)
		// Do NOT set jwksRegistered = true -- allow retry on next call
		return v.jwksRegistrationErr
	}

	v.jwksRegistered = true
	v.jwksRegistrationErr = nil
	return nil
}

// OIDC discovery retry configuration constants.
const (
	// oidcDiscoveryMaxAttempts is the maximum number of OIDC discovery attempts
	// (including the initial attempt). Set to 3 to allow sufficient time for
	// auth server startup (~3.5s with backoff).
	oidcDiscoveryMaxAttempts = 3

	// oidcDiscoveryInitialInterval is the starting delay for exponential backoff.
	oidcDiscoveryInitialInterval = 500 * time.Millisecond

	// oidcDiscoveryMaxInterval caps the maximum delay between retry attempts.
	oidcDiscoveryMaxInterval = 2 * time.Second

	// oidcDiscoveryAttemptTimeout is the timeout for each discovery attempt.
	oidcDiscoveryAttemptTimeout = 5 * time.Second
)

// ensureOIDCDiscovered performs lazy OIDC discovery with retry logic.
// This method is called on first token validation to discover the OIDC configuration
// (including JWKS URL) from the issuer. It uses exponential backoff to handle cases
// where the OIDC provider is starting up (e.g., same pod, load balancer warmup).
//
// Discovery is retried on each ValidateToken call until it succeeds. Once successful,
// subsequent calls return immediately. This allows recovery from transient failures
// (e.g., auth server not yet ready, temporary DNS issues, context cancellation).
func (v *TokenValidator) ensureOIDCDiscovered(ctx context.Context) error {
	// If there is no issuer to discover from, nothing to do.
	// v.issuer is immutable after construction, so this check is safe without a lock.
	if v.issuer == "" {
		return nil
	}

	v.oidcDiscoveryMu.Lock()
	defer v.oidcDiscoveryMu.Unlock()

	// Already discovered successfully (or JWKS URL was provided at construction) - return immediately.
	if v.oidcDiscovered || v.jwksURL != "" {
		return nil
	}

	// Configure exponential backoff with jitter (provided by the library)
	expBackoff := backoff.NewExponentialBackOff()
	expBackoff.InitialInterval = oidcDiscoveryInitialInterval
	expBackoff.MaxInterval = oidcDiscoveryMaxInterval
	expBackoff.Reset()

	// Define the discovery operation with per-attempt timeout
	operation := func() (*oauthproto.OIDCDiscoveryDocument, error) {
		attemptCtx, cancel := context.WithTimeout(ctx, oidcDiscoveryAttemptTimeout)
		defer cancel()

		return discoverOIDCConfiguration(
			attemptCtx,
			v.issuer,
			v.client,
			v.insecureAllowHTTP,
		)
	}

	// Execute with retry using cenkalti/backoff (consistent with ToolHive patterns)
	doc, err := backoff.Retry(ctx, operation,
		backoff.WithBackOff(expBackoff),
		backoff.WithMaxTries(oidcDiscoveryMaxAttempts),
		backoff.WithNotify(func(err error, duration time.Duration) {
			slog.Debug(
				"oidc discovery failed, retrying",
				"issuer", v.issuer, "retry_in", duration, "error", err,
			)
		}),
	)

	if err != nil {
		v.oidcDiscoveryErr = fmt.Errorf("%w: %w", ErrFailedToDiscoverOIDC, err)
		//nolint:gosec // G706: issuer is from server configuration
		slog.Error(
			"oidc discovery failed after retries",
			"issuer", v.issuer, "attempts", oidcDiscoveryMaxAttempts, "error", err,
		)
		// Do NOT set oidcDiscovered = true -- allow retry on next ValidateToken call
		return v.oidcDiscoveryErr
	}

	// Discovery succeeded - update the JWKS URL and mark as done
	v.jwksURL = doc.JWKSURI
	v.oidcDiscovered = true
	v.oidcDiscoveryErr = nil
	// Reset JWKS registration so it re-registers with the newly discovered URL.
	// Acquire jwksRegistrationMu to safely reset the flag, since ensureJWKSRegistered
	// reads it under that mutex. Lock ordering: oidcDiscoveryMu -> jwksRegistrationMu.
	v.jwksRegistrationMu.Lock()
	v.jwksRegistered = false
	v.jwksRegistrationMu.Unlock()
	//nolint:gosec // G706: issuer and JWKS URL are from OIDC discovery
	slog.Debug(
		"oidc discovery succeeded",
		"issuer", v.issuer, "jwks_url", doc.JWKSURI,
	)

	return nil
}

// validateTokenHeader checks the signing method is supported (RSA, ECDSA or
// EdDSA), refuses an ID-JAG typ, and extracts the key ID from the token header.
// Returns an error for unsupported methods, an ID-JAG typ or a missing kid claim.
//
// Only asymmetric methods are allowed, so a public key can never be used as an
// HMAC secret. Each allowed method's Verify in golang-jwt also refuses a key of
// the wrong Go type (*rsa.PublicKey for RS*, *ecdsa.PublicKey for ES*,
// ed25519.PublicKey for EdDSA), so the key resolved for the kid must match the
// alg in the header. golang-jwt does not check the ECDSA curve; a key on a
// different curve than the alg names fails signature verification instead.
func validateTokenHeader(token *jwt.Token) (string, error) {
	switch token.Method.(type) {
	case *jwt.SigningMethodRSA, *jwt.SigningMethodECDSA, *jwt.SigningMethodEd25519:
		// Supported signing methods
	default:
		return "", fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
	}

	// RFC 8725 Section 3.12: validation rules for different token types must
	// be mutually exclusive. An ID-JAG or WAG is not an access token. An issuer
	// that signs them with the same key as its access tokens (an external IdP
	// today, the embedded auth server once it issues ID-JAGs) would otherwise
	// get one accepted here when no audience is configured. This runs in the
	// key function, before the signature is verified; that is safe because the
	// check can only refuse a token.
	if typ, _ := token.Header["typ"].(string); oauthproto.IsAuthorizationGrantJWT(typ) {
		return "", errors.New("an authorization grant (ID-JAG or WAG) is not accepted as an access token")
	}

	kid, ok := token.Header["kid"].(string)
	if !ok {
		return "", fmt.Errorf("token header missing kid")
	}
	return kid, nil
}

// getKeyFromLocalProvider attempts to find a verification key from the local
// key provider (embedded auth server). Returns the key on success, a nil key
// to signal fallback to HTTP, or an error for hard failures. notFound reports
// that the provider's keys were read and none has the token's kid, as opposed
// to there being no provider or the provider failing.
func (v *TokenValidator) getKeyFromLocalProvider(
	ctx context.Context, token *jwt.Token,
) (key interface{}, notFound bool, err error) {
	if v.keyProvider == nil {
		return nil, false, nil
	}

	kid, err := validateTokenHeader(token)
	if err != nil {
		return nil, false, err
	}

	pubKeys, err := v.keyProvider.PublicKeys(ctx)
	if err != nil {
		slog.Debug("local JWKS provider failed, falling back to HTTP", "error", err)
		return nil, false, nil
	}

	for _, k := range pubKeys {
		if k.KeyID == kid {
			slog.Debug("resolved JWKS key from embedded auth server", "kid", kid)
			return k.PublicKey, false, nil
		}
	}

	// Key not found locally — fall back to HTTP JWKS
	slog.Debug("key not found in local JWKS provider, falling back to HTTP", "kid", kid)
	return nil, true, nil
}

// maxDisplayedKIDLen bounds a kid echoed in an error, which can reach the
// WWW-Authenticate header.
const maxDisplayedKIDLen = 64

// displayKID returns a kid taken from an unverified token in a form safe to
// put in an error description: printable ASCII only, at most
// maxDisplayedKIDLen bytes plus an ellipsis. It is for display, never for
// matching keys.
func displayKID(kid string) string {
	if len(kid) > maxDisplayedKIDLen {
		kid = kid[:maxDisplayedKIDLen] + "..."
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '?'
		}
		return r
	}, kid)
}

// getKeyFromJWKS gets the key from the JWKS. fromLocalProvider reports whether
// the key came from the in-process key provider rather than the HTTP JWKS.
func (v *TokenValidator) getKeyFromJWKS(
	ctx context.Context, token *jwt.Token,
) (key interface{}, fromLocalProvider bool, err error) {
	// Try local key provider first (embedded auth server in-process keys).
	// This avoids self-referential HTTP calls when the auth server and
	// token validator run in the same process.
	localKey, missedLocally, err := v.getKeyFromLocalProvider(ctx, token)
	if err != nil {
		return nil, false, err
	}
	if localKey != nil {
		return localKey, true, nil
	}
	notFoundLocally := func(err error) error {
		if !missedLocally {
			return err
		}
		kid, _ := token.Header["kid"].(string)
		return fmt.Errorf("key ID %s not found locally; remote JWKS lookup failed: %w", displayKID(kid), err)
	}

	// Fall through to HTTP-based JWKS lookup.
	// When a local key provider is present, OIDC discovery may have been
	// skipped entirely, so jwksURL can legitimately be empty.
	if v.jwksURL == "" {
		if v.keyProvider != nil {
			return nil, false, fmt.Errorf(
				"local key provider could not resolve key and no JWKS URL is available: %w",
				ErrMissingJWKSURL,
			)
		}
		return nil, false, ErrMissingJWKSURL
	}

	// Ensure JWKS is registered before attempting to use it
	if err := v.ensureJWKSRegistered(ctx); err != nil {
		return nil, false, notFoundLocally(fmt.Errorf("JWKS registration failed: %w", err))
	}

	kid, err := validateTokenHeader(token)
	if err != nil {
		return nil, false, err
	}

	// Get the key set from the JWKS.
	keySet, err := v.jwksClient.Lookup(ctx, v.jwksURL)
	if err != nil {
		return nil, false, notFoundLocally(fmt.Errorf("failed to lookup JWKS: %w", err))
	}

	// Get the key with the matching key ID
	jwkKey, found := keySet.LookupKeyID(kid)
	if !found {
		return nil, false, fmt.Errorf("key ID %s not found in JWKS", kid)
	}

	// Export the raw key.
	rawKey, err := jwk.Export[any](jwkKey)
	if err != nil {
		return nil, false, fmt.Errorf("failed to export raw key: %w", err)
	}

	return rawKey, false, nil
}

// validateClaims validates the claims in the token.
func (v *TokenValidator) validateClaims(claims jwt.MapClaims) error {
	if err := v.validateClaimsExceptExpiry(claims); err != nil {
		return err
	}

	// Validate the expiration time
	expirationTime, err := claims.GetExpirationTime()
	if err != nil || expirationTime == nil || expirationTime.Before(time.Now()) {
		return ErrTokenExpired
	}

	return nil
}

// validateClaimsExceptExpiry validates the issuer, audience and subject
// restriction of the claims.
func (v *TokenValidator) validateClaimsExceptExpiry(claims jwt.MapClaims) error {
	// Validate the issuer if provided
	if v.issuer != "" {
		issuerClaim, err := claims.GetIssuer()
		if err != nil {
			return fmt.Errorf("failed to get issuer from claims: %w", err)
		}
		if strings.TrimSpace(issuerClaim) != strings.TrimSpace(v.issuer) {
			return ErrInvalidIssuer
		}
	}
	// Validate the audience if provided
	if v.audience != "" {
		audiences, err := claims.GetAudience()
		if err != nil {
			return ErrInvalidAudience
		}

		found := false
		for _, aud := range audiences {
			if aud == v.audience {
				found = true
				break
			}
		}

		if !found {
			return ErrInvalidAudience
		}
	}
	return v.validateSubject(claims)
}

// validateSubject enforces the configured subject restrictions, if any.
// When both an exact subject and a prefix are configured, both must hold.
func (v *TokenValidator) validateSubject(claims jwt.MapClaims) error {
	if v.requiredSubject == "" && v.requiredSubPrefix == "" {
		return nil
	}
	sub, err := claims.GetSubject()
	if err != nil || sub == "" ||
		(v.requiredSubject != "" && sub != v.requiredSubject) ||
		(v.requiredSubPrefix != "" && !strings.HasPrefix(sub, v.requiredSubPrefix)) {
		v.logRejectedSubject(sub)
		return ErrInvalidSubject
	}
	return nil
}

const (
	// rejectedSubjectLogInterval is how long a rejected subject stays quiet at
	// WARN after it was logged.
	rejectedSubjectLogInterval = 5 * time.Minute
	// rejectedSubjectLogCacheSize caps the number of distinct rejected subjects
	// tracked for WARN deduplication.
	rejectedSubjectLogCacheSize = 256
)

// logRejectedSubject is the operator-visible signal for a subject rejection:
// callers that worked before the restriction was enforced surface here.
// Any workload that can mint a token for the audience can trigger it at
// request rate, so the WARN is bounded by a negative cache: each subject is
// logged at WARN once per rejectedSubjectLogInterval and at DEBUG otherwise.
// Adding WARN lines requires distinct subjects, which in Kubernetes means
// creating service accounts.
func (v *TokenValidator) logRejectedSubject(sub string) {
	if v.rejectedSubjects != nil {
		if v.rejectedSubjects.Contains(sub) {
			slog.Debug("token subject rejected by OIDC subject restriction", "sub", sub)
			return
		}
		v.rejectedSubjects.Add(sub, struct{}{})
	}
	slog.Warn("token subject rejected by OIDC subject restriction",
		"sub", sub,
		"required_subject", v.requiredSubject,
		"required_subject_prefix", v.requiredSubPrefix)
}

func parseIntrospectionClaims(r io.Reader) (jwt.MapClaims, error) {
	var j struct {
		Active bool        `json:"active"`
		Exp    *float64    `json:"exp,omitempty"`
		Sub    string      `json:"sub,omitempty"`
		Aud    interface{} `json:"aud,omitempty"`
		Scope  string      `json:"scope,omitempty"`
		Iss    string      `json:"iss,omitempty"`
	}
	var body json.RawMessage

	if err := json.NewDecoder(r).Decode(&body); err != nil {
		return nil, fmt.Errorf("failed to decode introspection JSON: %w", err)
	}
	if err := json.Unmarshal(body, &j); err != nil {
		return nil, fmt.Errorf("failed to decode introspection JSON: %w", err)
	}
	if !j.Active {
		return nil, ErrInvalidToken
	}

	claims := jwt.MapClaims{}
	var extra map[string]interface{}
	if err := json.Unmarshal(body, &extra); err != nil {
		return nil, fmt.Errorf("failed to decode introspection JSON: %w", err)
	}
	for k, v := range extra {
		switch k {
		case "active", "exp", "sub", "aud", "scope", "iss":
			continue
		default:
			claims[k] = v
		}
	}
	if j.Exp != nil {
		claims["exp"] = *j.Exp
	}
	if j.Sub != "" {
		claims["sub"] = strings.TrimSpace(j.Sub)
	}
	if j.Aud != nil {
		claims["aud"] = j.Aud
	}
	if j.Scope != "" {
		claims["scope"] = strings.TrimSpace(j.Scope)
	}
	if j.Iss != "" {
		claims["iss"] = strings.TrimSpace(j.Iss)
	}

	return claims, nil
}

// introspectOpaqueToken uses the provider pattern to introspect opaque tokens
func (v *TokenValidator) introspectOpaqueToken(ctx context.Context, tokenStr string) (jwt.MapClaims, error) {
	if v.introspectURL == "" {
		return nil, fmt.Errorf("no introspection endpoint available")
	}

	// Find appropriate provider for the introspection URL
	provider := v.registry.GetIntrospector(v.introspectURL)
	if provider == nil {
		return nil, fmt.Errorf("no provider available for introspection URL: %s", v.introspectURL)
	}

	// Use provider to introspect the token
	claims, err := provider.IntrospectToken(ctx, tokenStr)
	if err != nil {
		return nil, fmt.Errorf("%s introspection failed: %w", provider.Name(), err)
	}

	// Validate required claims (exp, iss, aud if configured)
	if err := v.validateClaims(claims); err != nil {
		return nil, err
	}

	return claims, nil
}

// ValidateToken validates a token.
func (v *TokenValidator) ValidateToken(ctx context.Context, tokenString string) (jwt.MapClaims, error) {
	claims, _, err := v.validateToken(ctx, tokenString)
	return claims, err
}

// tokenProvenance records how much a validator can vouch for the claims it
// returned.
type tokenProvenance int

const (
	// provenanceUnverified marks claims from an introspection response: the
	// introspection endpoint's word, not a token this validator saw signed.
	provenanceUnverified tokenProvenance = iota
	// provenanceSignedOther marks a JWT whose signature was verified with a key
	// from the HTTP JWKS (for example an operator-configured jwksUrl).
	provenanceSignedOther
	// provenanceSignedEmbeddedKey marks a JWT whose signature was verified with a
	// key from the in-process key provider, so the embedded authorization server
	// signed it.
	provenanceSignedEmbeddedKey
)

// signed reports whether the claims come from a JWT whose signature was verified.
func (p tokenProvenance) signed() bool {
	return p != provenanceUnverified
}

// validateToken validates a token and reports its provenance. Callers must not
// derive admission provenance from introspected claims, and a route requires the
// embedded server's own key.
func (v *TokenValidator) validateToken(ctx context.Context, tokenString string) (
	claims jwt.MapClaims, provenance tokenProvenance, err error,
) {
	// Ensure OIDC discovery is complete (lazy discovery with retry).
	// When a local key provider is configured (embedded auth server),
	// discovery failure is non-fatal — signing keys can be resolved
	// in-process and the issuer URL may not be reachable from within
	// the cluster. Mark discovery as done to avoid per-request retries.
	if err := v.ensureOIDCDiscovered(ctx); err != nil {
		if v.keyProvider == nil {
			return nil, provenanceUnverified, fmt.Errorf("OIDC discovery failed: %w", err)
		}
		slog.Warn("OIDC discovery failed, proceeding with local key provider",
			"issuer", v.issuer, "error", err)
		v.oidcDiscoveryMu.Lock()
		v.oidcDiscovered = true
		v.oidcDiscoveryMu.Unlock()
	}

	// Parse the token
	// keyFromLocalProvider is written only by this call's keyfunc, so concurrent
	// validations never share it.
	var keyFromLocalProvider bool
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (any, error) {
		key, fromLocal, err := v.getKeyFromJWKS(ctx, token)
		keyFromLocalProvider = fromLocal
		return key, err
	})

	if err != nil {
		if errors.Is(err, jwt.ErrTokenMalformed) {
			// check against introspection endpoint if available
			claims, err := v.introspectOpaqueToken(ctx, tokenString)
			if err != nil {
				return nil, provenanceUnverified, fmt.Errorf("failed to introspect opaque token: %w", err)
			}
			return claims, provenanceUnverified, nil
		}
		return nil, provenanceUnverified, fmt.Errorf("failed to parse token: %w", err)
	}

	// it is a jwt token
	// Check if the token is valid
	if !token.Valid {
		return nil, provenanceUnverified, ErrInvalidToken
	}

	// Get the claims
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, provenanceUnverified, fmt.Errorf("failed to get claims from token")
	}

	// Validate the claims
	if err := v.validateClaims(claims); err != nil {
		return nil, provenanceUnverified, err
	}

	if keyFromLocalProvider {
		return claims, provenanceSignedEmbeddedKey, nil
	}
	return claims, provenanceSignedOther, nil
}

// validateOrAdmit validates the token. A JWT refused for its exp alone may
// still be admitted (WithExpiredTokenAdmission); its exp is then returned as
// expiredAt. Otherwise expiredAt is zero, and a refused token returns
// validateToken's error.
func (v *TokenValidator) validateOrAdmit(r *http.Request, tokenString string) (
	claims jwt.MapClaims, provenance tokenProvenance, expiredAt time.Time, err error,
) {
	claims, provenance, err = v.validateToken(r.Context(), tokenString)
	if err == nil || v.expiredAdmission == nil || !errors.Is(err, jwt.ErrTokenExpired) {
		return claims, provenance, time.Time{}, err
	}
	admittedClaims, admittedProvenance, expiredAt, admitted := v.admitExpiredToken(r, tokenString)
	if !admitted {
		return nil, provenanceUnverified, time.Time{}, err
	}
	return admittedClaims, admittedProvenance, expiredAt, nil
}

// admitExpiredToken handles a JWT that validateToken refused for its exp, when
// WithExpiredTokenAdmission is set. It validates the token again with every
// check but exp, requires exp to be present and less than the maximum age in
// the past, and asks the admitter. It returns the token's claims, provenance
// and exp, and true only when the admitter accepts r. Why it refused is logged
// at DEBUG: a caller can trigger a refusal at request rate.
func (v *TokenValidator) admitExpiredToken(r *http.Request, tokenString string) (
	jwt.MapClaims, tokenProvenance, time.Time, bool,
) {
	refused := func(reason string) (jwt.MapClaims, tokenProvenance, time.Time, bool) {
		slog.DebugContext(r.Context(), "expired token not admitted", "reason", reason)
		return nil, provenanceUnverified, time.Time{}, false
	}
	var keyFromLocalProvider bool
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (any, error) {
		key, fromLocal, err := v.getKeyFromJWKS(r.Context(), token)
		keyFromLocalProvider = fromLocal
		return key, err
	}, jwt.WithoutClaimsValidation())
	if err != nil || !token.Valid {
		return refused("signature")
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return refused("claims")
	}
	// jwt.Parse checks nbf, with no leeway, when it validates claims; so does
	// this.
	now := time.Now()
	if nbf, err := claims.GetNotBefore(); err != nil || (nbf != nil && now.Before(nbf.Time)) {
		return refused("nbf")
	}
	if err := v.validateClaimsExceptExpiry(claims); err != nil {
		return refused("claims")
	}
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil || now.Before(exp.Time) {
		return refused("exp")
	}
	if now.Sub(exp.Time) >= v.expiredAdmission.maxAge {
		return refused("too_old")
	}
	if !v.expiredAdmission.admit(r, ExpiredToken{Claims: claims, ExpiredAt: exp.Time}) {
		return refused("admitter")
	}
	provenance := provenanceSignedOther
	if keyFromLocalProvider {
		provenance = provenanceSignedEmbeddedKey
	}
	return claims, provenance, exp.Time, true
}

// buildWWWAuthenticate builds a RFC 6750 / RFC 9728 compliant value for the
// WWW-Authenticate header from the validator's issuer, resource URL and scopes.
// See BearerChallenge.Header and BearerChallenge.ForTokenHeader.
func (v *TokenValidator) buildWWWAuthenticate(errorCode string, errDescription string) string {
	return BearerChallenge{Realm: v.issuer, ResourceURL: v.resourceURL, Scopes: v.scopes}.
		ForTokenHeader(v.tokenHeader).
		Header(errorCode, errDescription)
}

// BearerChallenge holds the parameters a protected resource puts on its Bearer
// WWW-Authenticate challenges (RFC 6750 §3, RFC 9728 §5.1). The token validator
// builds its challenges from it, and so can another component of the same
// resource that refuses a token, so that both challenges carry the same realm,
// resource metadata and scope.
type BearerChallenge struct {
	// Realm is the issuer the resource accepts tokens from. Empty omits realm.
	Realm string
	// ResourceURL is the protected resource's URL. When set, the challenge
	// carries the URL of its RFC 9728 metadata.
	ResourceURL string
	// Scopes are the scopes the resource asks for. Empty omits scope.
	Scopes []string
}

// ForTokenHeader returns the challenge a resource sends when it reads tokens
// from the named request header. For Authorization (or an empty name) it
// returns c unchanged. For any other header an identity-aware proxy owns
// sign-in, so it drops realm and resource metadata: a client seeing either
// would start an OAuth flow of its own against the resource.
func (c BearerChallenge) ForTokenHeader(header string) BearerChallenge {
	if IsAuthorizationHeader(header) {
		return c
	}
	c.Realm = ""
	c.ResourceURL = ""
	return c
}

// Header returns the WWW-Authenticate value. It includes realm and
// resource_metadata when they are set. When errorCode is non-empty ("invalid_request",
// "invalid_token", or "insufficient_scope"), it appends the error and optional
// error_description.
func (c BearerChallenge) Header(errorCode string, errDescription string) string {
	return c.header(errorCode, errDescription, "")
}

// header is Header with an optional reason auth-param after
// error_description, written only with an errorCode. RFC 6750 §3 allows
// auth-params beyond the ones it defines.
func (c BearerChallenge) header(errorCode, errDescription, reason string) string {
	var parts []string

	// realm (RFC 6750)
	if c.Realm != "" {
		parts = append(parts, fmt.Sprintf(`realm="%s"`, EscapeQuotes(c.Realm)))
	}

	// resource_metadata (RFC 9728)
	// Per RFC 9728 Section 3.1, the well-known URI is inserted between the host and path components
	// Example: https://resource.example.com/resource1 -> https://resource.example.com/.well-known/oauth-protected-resource/resource1
	if c.ResourceURL != "" {
		parsedURL, err := url.Parse(c.ResourceURL)
		if err == nil {
			// Per RFC 9728 Section 3.1, remove any terminating slash from path
			path := parsedURL.Path
			if path == "/" {
				path = ""
			}

			// Construct the metadata URL by inserting the well-known path between host and path
			metadataURL := fmt.Sprintf("%s://%s/.well-known/oauth-protected-resource%s",
				parsedURL.Scheme,
				parsedURL.Host,
				path)
			parts = append(parts, fmt.Sprintf(`resource_metadata="%s"`, EscapeQuotes(metadataURL)))
		}
	}

	// scope (RFC 6750 §3) - only when explicitly configured
	if len(c.Scopes) > 0 {
		parts = append(parts, fmt.Sprintf(`scope="%s"`, EscapeQuotes(strings.Join(c.Scopes, " "))))
	}

	// error fields (RFC 6750 §3)
	if errorCode != "" {
		parts = append(parts, fmt.Sprintf(`error="%s"`, EscapeQuotes(errorCode)))
		if errDescription != "" {
			parts = append(parts, fmt.Sprintf(`error_description="%s"`, EscapeQuotes(errDescription)))
		}
		if reason != "" {
			parts = append(parts, fmt.Sprintf(`reason="%s"`, EscapeQuotes(reason)))
		}
	}
	return "Bearer " + strings.Join(parts, ", ")
}

// WriteInvalidToken answers 401 with an invalid_token challenge and an RFC 6750
// error body, the way the token validator answers a token it refuses.
// description must not carry the token or other secrets.
func (c BearerChallenge) WriteInvalidToken(w http.ResponseWriter, description string) {
	c.WriteInvalidTokenReason(w, description, "")
}

// WriteInvalidTokenReason is WriteInvalidToken with a reason: a fixed,
// machine-readable code saying why the token is refused, for a client that
// must act on it without matching description. A non-empty reason is sent as
// a reason auth-param on the challenge and a reason member of the body; error
// stays invalid_token. reason must not carry request data or secrets.
func (c BearerChallenge) WriteInvalidTokenReason(w http.ResponseWriter, description, reason string) {
	w.Header().Set("WWW-Authenticate", c.header(OAuthErrInvalidToken, description, reason))
	writeOAuthErrorReason(w, OAuthErrInvalidToken, description, reason)
}

// RFC 6750 error code constants for Bearer token authentication.
const (
	OAuthErrInvalidRequest    = "invalid_request"
	OAuthErrInvalidToken      = "invalid_token"
	OAuthErrInsufficientScope = "insufficient_scope"
)

// upstreamReauthRequired is the error_description of the 401 the validator
// answers when a token session's upstream credential is unusable: the client's
// only cure is a new upstream login.
const upstreamReauthRequired = "upstream token is no longer valid; re-authentication required"

// RFC6750Error represents an RFC 6750 compliant OAuth error response body.
type RFC6750Error struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
	// Reason is a machine-readable code refining Error, omitted when empty.
	// See BearerChallenge.WriteInvalidTokenReason.
	Reason string `json:"reason,omitempty"`
}

// writeOAuthError writes an RFC 6750 compliant JSON error response.
func writeOAuthError(w http.ResponseWriter, errorCode, description string) {
	writeOAuthErrorReason(w, errorCode, description, "")
}

// writeOAuthErrorReason is writeOAuthError with a reason member, omitted when
// reason is empty.
func writeOAuthErrorReason(w http.ResponseWriter, errorCode, description, reason string) {
	body, err := json.Marshal(RFC6750Error{
		Error:            errorCode,
		ErrorDescription: description,
		Reason:           reason,
	})
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write(body)
}

// writeUpstreamReauthRequired answers 401 with the RFC 6750 invalid_token
// challenge for a token session whose upstream credential is unusable, so the
// client re-authenticates and the login writes fresh upstream rows.
func (v *TokenValidator) writeUpstreamReauthRequired(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", v.buildWWWAuthenticate(OAuthErrInvalidToken, upstreamReauthRequired))
	writeOAuthError(w, OAuthErrInvalidToken, upstreamReauthRequired)
}

// loadUpstreamTokens extracts the token session ID from claims and loads
// all upstream provider credentials (access + ID tokens) for that session.
// Returns (nil, nil, nil) if no tsid claim exists. Returns a non-nil error
// when a tsid claim is present but token loading fails due to an infrastructure
// error (storage unavailable). A non-empty failed map means one or more
// providers' tokens could not be refreshed; the caller should return HTTP 401
// to trigger re-authentication.
//
// On a validator bound to the embedded authorization server the canonical-user
// key of ctx is set from "sub" for an interactive route and shadowed with ""
// for any other, so user-keyed storage never reads a row on behalf of a token
// that did not log in through the embedded server. On a non-interactive route a
// storage ErrNoCanonicalUser then means "no session of the embedded server" and
// is not an error; on the interactive route it is one.
//
// An unbound validator leaves ctx untouched, so CanonicalUserFromContext keeps
// falling back to the Identity in ctx. ErrNoCanonicalUser is an error there like
// any other reader error: the fallback means it can only come from storage that
// reads just the authorization server's own key (the in-tree user-keyed wrapper)
// behind a validator not bound to the embedded issuer, a misconfiguration that
// must surface as a 503 rather than as "no upstream tokens".
func (v *TokenValidator) loadUpstreamTokens(
	ctx context.Context, claims jwt.MapClaims, route AdmissionRoute,
) (map[string]upstreamtoken.UpstreamCredential, map[string]error, error) {
	tsid, ok := claims[claimnames.TokenSessionIDKey].(string)
	if !ok || tsid == "" {
		return nil, nil, nil
	}

	interactive := route == AdmissionRouteInteractive
	if v.boundToEmbeddedIssuer() {
		if interactive {
			sub, _ := claims["sub"].(string)
			ctx = WithPlatformUser(ctx, sub)
		} else {
			ctx = context.WithValue(ctx, PlatformUserContextKey{}, "")
		}
	}

	creds, failed, err := v.upstreamTokenReader.GetAllUpstreamCredentials(ctx, tsid)
	if err != nil {
		if !interactive && v.boundToEmbeddedIssuer() && errors.Is(err, upstreamtoken.ErrNoCanonicalUser) {
			slog.DebugContext(ctx, "no upstream credentials loaded on a non-interactive route",
				"route", route)
			return nil, nil, nil
		}
		// Log tsid at DEBUG only — it is credential-adjacent and must not
		// leak into WARN-level logs or returned error strings.
		slog.DebugContext(ctx, "load upstream credentials failed", "tsid", tsid, "error", err)
		return nil, nil, fmt.Errorf("load upstream credentials: %w", err)
	}
	return creds, failed, nil
}

// isSessionlessGrant reports whether a validated token from the configured
// embedded authorization server affirmatively proves it was minted without an
// upstream session. A nil upstream-token map alone is never sufficient. Claims
// that did not come from a verified JWT (provenanceUnverified, e.g. an introspection
// response) never qualify, whatever they assert.
//
// The gate requires the validator's own issuer to be the embedded authorization
// server's, rather than trusting the token's "iss" claim on its own. validateClaims
// only verifies "iss" when v.issuer is set, so on a JWKS-only configuration the
// claim is unverified beyond the signature and would be a self-assertion. Binding
// to v.issuer makes "validated for the configured embedded authorization-server
// issuer" true by construction instead of by deployment convention, and leaves the
// claim comparison below as a redundant restatement of what validateClaims proved.
//
// With an upstream token reader configured, a token carrying a non-empty string
// "tsid" is never sessionless, even with a proof. The load then ran for that
// session and either filled UpstreamTokens or ended the request with a 401 or
// 503, except when a non-interactive load on a bound validator tolerated
// ErrNoCanonicalUser and left UpstreamTokens nil. Without this rule, a token with both a tsid and a proof
// (which the embedded server never mints) would pass that case as sessionless.
// Without a reader no load is attempted, so the rule does not apply.
func (v *TokenValidator) isSessionlessGrant(identity *Identity, claims jwt.MapClaims, provenance tokenProvenance) bool {
	if !provenance.signed() || !v.boundToEmbeddedIssuer() {
		return false
	}
	if identity.UpstreamTokens != nil {
		return false
	}
	if tsid, ok := claims[claimnames.TokenSessionIDKey].(string); ok && tsid != "" && v.upstreamTokenReader != nil {
		return false
	}
	issuer, ok := claims["iss"].(string)
	if !ok || strings.TrimSpace(issuer) != strings.TrimSpace(v.embeddedAuthServerIssuer) {
		return false
	}
	return sessionlessProof(identity, claims)
}

// boundToEmbeddedIssuer reports whether the validator's own issuer is the
// embedded authorization server's.
func (v *TokenValidator) boundToEmbeddedIssuer() bool {
	// Trim on both sides, as validateClaims does: an issuer configured with stray
	// whitespace must not silently turn this gate off, which would deny every
	// session-less grant and leave every route unspecified with no diagnostic.
	embeddedIssuer := strings.TrimSpace(v.embeddedAuthServerIssuer)
	return embeddedIssuer != "" && strings.TrimSpace(v.issuer) == embeddedIssuer
}

// sessionlessProof reports whether the token affirmatively proves it was minted
// without an upstream session: a well-formed act chain or the
// no-upstream-session marker.
func sessionlessProof(identity *Identity, claims jwt.MapClaims) bool {
	if chain := identity.DelegationChain; chain != nil && !chain.Malformed && len(chain.Chain) > 0 {
		return true
	}
	marker, ok := claims[claimnames.NoUpstreamSessionKey].(bool)
	return ok && marker
}

// classifyRoute derives the admission route from the raw validated claims.
//
// A token gets a route only when the validator is bound to the embedded
// authorization server and the JWT was verified with the in-process key
// provider (provenanceSignedEmbeddedKey). Introspected claims, and a JWT whose
// key came only from the HTTP JWKS fallback, are not proof this server minted
// the token. A validator bound without WithKeyProvider therefore never assigns
// a route. Both routes also require a configured audience: validateClaims checks
// "aud" only when one is set, so without it a token minted for another resource
// on the same authorization server would be admitted. Every token that is neither
// interactive nor delegated, including one carrying both a tsid and the
// delegated-access marker, is left unspecified; Middleware then rejects such a
// marked token on a bound validator.
func (v *TokenValidator) classifyRoute(identity *Identity, claims jwt.MapClaims, provenance tokenProvenance) AdmissionRoute {
	if provenance != provenanceSignedEmbeddedKey || !v.boundToEmbeddedIssuer() {
		return AdmissionRouteUnspecified
	}
	if strings.TrimSpace(v.audience) == "" {
		return AdmissionRouteUnspecified
	}
	_, markerPresent := claims[claimnames.DelegatedAccessKey]
	hasTSID := hasUsableTSID(claims)

	if isInteractiveToken(identity, claims, hasTSID, markerPresent) {
		return AdmissionRouteInteractive
	}
	if markerPresent && !hasTSID {
		return AdmissionRouteDelegated
	}
	return AdmissionRouteUnspecified
}

// hasUsableTSID reports whether the claims carry a non-empty string tsid, the
// same predicate loadUpstreamTokens uses to decide whether to load credentials.
func hasUsableTSID(claims jwt.MapClaims) bool {
	tsid, ok := claims[claimnames.TokenSessionIDKey].(string)
	return ok && tsid != ""
}

// isInteractiveToken reports whether a token that classifyRoute has already
// gated (bound validator, configured audience, verified claims) came from an
// interactive login: it has a usable tsid, no delegated-access marker, and no
// proof of a session-less mint.
func isInteractiveToken(identity *Identity, claims jwt.MapClaims, hasTSID, markerPresent bool) bool {
	return hasTSID && !markerPresent && !sessionlessProof(identity, claims)
}

// loadsUpstreamTokens reports whether Middleware loads upstream tokens for an
// identity whose token expired at expiredAt (zero for a valid token): only with
// an upstream token reader, and never for an identity admitted after its token
// expired, which may only send messages that belong to a call already running
// and so needs no new upstream credential.
func (v *TokenValidator) loadsUpstreamTokens(expiredAt time.Time) bool {
	return v.upstreamTokenReader != nil && expiredAt.IsZero()
}

// Middleware creates an HTTP middleware that validates JWT tokens and creates Identity.
//
// Every 401 it answers marks the request's mcp.AuthzDenialMarker, when an audit
// middleware wrapping it injected one, with mcp.DenialReasonInvalidToken, so
// the audit records the refusal as made here rather than by a backend.
func (v *TokenValidator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Extract the token from the configured header (Authorization by default)
		tokenString, err := ExtractTokenFromHeader(r, v.tokenHeader)
		if err != nil {
			markInvalidToken(r)
			w.Header().Set("WWW-Authenticate", v.buildWWWAuthenticate(OAuthErrInvalidRequest, err.Error()))
			writeOAuthError(w, OAuthErrInvalidRequest, err.Error())
			return
		}

		// Validate the token. expiredAt is the exp of a token admitted after
		// it expired, and zero otherwise.
		claims, provenance, expiredAt, err := v.validateOrAdmit(r, tokenString)
		if err != nil {
			markInvalidToken(r)
			w.Header().Set("WWW-Authenticate", v.buildWWWAuthenticate(OAuthErrInvalidToken, err.Error()))
			writeOAuthError(w, OAuthErrInvalidToken, fmt.Sprintf("Invalid token: %v", err))
			return
		}

		// Convert claims to Identity
		identity, err := claimsToIdentity(claims, tokenString)
		if err != nil {
			slog.Error("failed to convert claims to identity", "error", err)
			markInvalidToken(r)
			w.Header().Set("WWW-Authenticate", v.buildWWWAuthenticate(OAuthErrInvalidToken, err.Error()))
			writeOAuthError(w, OAuthErrInvalidToken, "Invalid authentication claims")
			return
		}

		identity.AdmissionRoute = v.classifyRoute(identity, claims, provenance)
		identity.AdmittedAfterExpiry = expiredAt

		// A marked token must not fall back to ordinary admission when the
		// validator is bound to the embedded issuer.
		if _, marked := claims[claimnames.DelegatedAccessKey]; marked &&
			v.boundToEmbeddedIssuer() && identity.AdmissionRoute != AdmissionRouteDelegated {
			slog.WarnContext(r.Context(), "delegated-access marker present without delegated admission",
				"reason", undelegatedMarkerReason(provenance, v.audience, claims))
			markInvalidToken(r)
			w.Header().Set("WWW-Authenticate", v.buildWWWAuthenticate(OAuthErrInvalidToken, "Invalid token"))
			writeOAuthError(w, OAuthErrInvalidToken, "Invalid token")
			return
		}

		// Enrich Identity with upstream provider tokens when an embedded auth
		// server is active (reader configured via WithUpstreamTokenReader). The
		// load runs against a temporary load-scoped context carrying the Identity,
		// so storage layers invoked during the load can resolve the canonical user
		// from context. On a validator not bound to the embedded issuer,
		// CanonicalUserFromContext falls back to the Identity's PlatformUserID; a
		// bound validator sets the key explicitly in loadUpstreamTokens (sub for
		// an interactive session, empty otherwise), which wins. The in-place
		// UpstreamTokens mutation completes here, before the publicly-reachable
		// context is built below — so the Identity placed in the served context is
		// never mutated afterwards (see the UpstreamTokens doc comment in identity.go).
		if v.loadsUpstreamTokens(expiredAt) {
			loadCtx := WithIdentity(r.Context(), identity)
			creds, failed, loadErr := v.loadUpstreamTokens(loadCtx, claims, identity.AdmissionRoute)
			if loadErr != nil {
				slog.WarnContext(loadCtx, "upstream token storage unavailable",
					"error", loadErr,
				)
				http.Error(w, "authentication service temporarily unavailable", http.StatusServiceUnavailable)
				return
			}
			// Conservative policy: any provider refresh failure rejects the entire
			// request. In vMCP multi-provider sessions this may block requests that
			// could partially succeed if only some backends need the failing provider.
			// A per-backend provider check would require routing context not available
			// at this layer; this is the correct tradeoff for now.
			if len(failed) > 0 {
				slog.WarnContext(loadCtx, "upstream token refresh failed; returning 401",
					"providers", slices.Sorted(maps.Keys(failed)))
				markInvalidToken(r)
				v.writeUpstreamReauthRequired(w)
				return
			}
			// Project the per-provider credential bundle onto the two
			// consumer-facing Identity fields. creds is nil without a tsid claim,
			// and also when a non-interactive load on a bound validator tolerated
			// ErrNoCanonicalUser; then both fields stay nil.
			if creds != nil {
				accessTokens := make(map[string]string, len(creds))
				idTokens := make(map[string]string, len(creds))
				for provider, cred := range creds {
					// Omit providers with no usable access token (mirrors the ID-token
					// filter below); a provider may carry an ID token but no access token.
					if cred.AccessToken != "" {
						accessTokens[provider] = cred.AccessToken
					}
					// Omit providers whose upstream login did not yield an
					// ID token so consumers see the same map shape as before
					// (keyed only on providers with a usable ID token).
					if cred.IDToken != "" {
						idTokens[provider] = cred.IDToken
					}
				}
				// A token session that holds no usable access token for any
				// provider (every stored row has expired or been deleted, or
				// none carried an access token) is in the same state as one
				// whose refresh was refused: consumers of UpstreamTokens can
				// only deny it, and a denial does not make the client sign in
				// again. Answer the same 401 challenge here, before any
				// consumer runs.
				//
				// Debug, unlike the refresh-failure WARN above: an expired row
				// is ordinary lifecycle rather than an upstream fault, a client
				// retrying on a stale token sets the rate, and the audit
				// middleware records the 401. The line names the session (tsid
				// stays at Debug, as in loadUpstreamTokens) and the providers
				// whose rows were still stored without an access token.
				if len(accessTokens) == 0 {
					tsid, _ := claims[claimnames.TokenSessionIDKey].(string)
					slog.DebugContext(loadCtx, "token session holds no upstream access token; returning 401",
						"tsid", tsid, "stored_providers", slices.Sorted(maps.Keys(creds)))
					markInvalidToken(r)
					v.writeUpstreamReauthRequired(w)
					return
				}
				identity.UpstreamTokens = accessTokens
				identity.UpstreamIDTokens = idTokens
			}
		}

		identity.SessionlessGrant = v.isSessionlessGrant(identity, claims, provenance)

		// Add the fully-populated Identity to the request context and serve.
		ctx := WithIdentity(r.Context(), identity)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// markInvalidToken marks r as refused with mcp.DenialReasonInvalidToken on the
// mcp.AuthzDenialMarker an audit middleware wrapping the validator injected.
func markInvalidToken(r *http.Request) {
	mcp.MarkDenied(r.Context(), mcp.DenialReasonInvalidToken)
}

// RFC9728AuthInfo is oauthproto.RFC9728AuthInfo.
type RFC9728AuthInfo = oauthproto.RFC9728AuthInfo

// NewAuthInfoHandler creates an HTTP handler that returns RFC-9728 compliant OAuth Protected Resource metadata
func NewAuthInfoHandler(issuer, resourceURL string, scopes []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Set CORS headers for all requests
		origin := r.Header.Get("Origin")
		if origin == "" {
			// Allow all origins if none specified. This should be fine because this is a discovery endpoint.
			origin = "*"
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		// At least mcp-inspector requires these headers to be set for CORS. It seems to be a little
		// off since this is a discovery endpoint, but let's make the inspector happy.
		w.Header().Set("Access-Control-Allow-Headers", "mcp-protocol-version, Content-Type, Authorization")
		w.Header().Set("Access-Control-Max-Age", "86400") // 24 hours

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		// if resourceURL is not set, return 404 as we shouldn't presume a resource URL
		if resourceURL == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		// Use provided scopes or fall back to a minimal default.
		// When the embedded auth server is used, the caller provides
		// the AS's ScopesSupported explicitly (see config_builder.go).
		supportedScopes := scopes
		if len(supportedScopes) == 0 {
			supportedScopes = []string{"openid"}
		}

		authInfo := RFC9728AuthInfo{
			Resource:               resourceURL,
			AuthorizationServers:   []string{issuer},
			BearerMethodsSupported: []string{"header"},
			ScopesSupported:        supportedScopes,
		}

		// Set content type
		w.Header().Set("Content-Type", "application/json")

		// Encode and send the response
		if err := json.NewEncoder(w).Encode(authInfo); err != nil {
			slog.Error("failed to encode OAuth discovery response", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
	})
}

// undelegatedMarkerReason names why a marked token on a validator bound to the
// embedded issuer was not admitted as delegated, mirroring the checks in
// classifyRoute. It returns "unclassified" for a cause it does not know, so a
// new classifyRoute condition cannot be misreported as an existing one.
func undelegatedMarkerReason(provenance tokenProvenance, audience string, claims jwt.MapClaims) string {
	switch {
	case provenance != provenanceSignedEmbeddedKey:
		return "not_verified_with_in_process_key"
	case strings.TrimSpace(audience) == "":
		return "no_audience"
	case hasUsableTSID(claims):
		return "token_session_present"
	default:
		return "unclassified"
	}
}
