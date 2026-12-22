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

//go:generate mockgen -destination=mocks/mock_provider.go -package=mocks -source=oauth2.go OAuth2Provider

package upstream

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/stacklok/toolhive/pkg/authserver/oauthparams"
	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/oauthproto"
	"github.com/stacklok/toolhive/pkg/oauthproto/oautherr"
)

const (
	// ProviderTypeOAuth2 is for pure OAuth 2.0 providers with explicit endpoints.
	ProviderTypeOAuth2 ProviderType = "oauth2"

	// maxResponseSize is the maximum allowed UserInfo response size (1MB).
	// This prevents memory exhaustion from malicious or malformed responses.
	maxResponseSize = 1 << 20
)

// AuthorizationOption configures authorization URL generation.
type AuthorizationOption func(*authorizationOptions)

type authorizationOptions struct {
	additionalParams map[string]string
}

// WithAdditionalParams adds custom parameters to the authorization URL.
func WithAdditionalParams(params map[string]string) AuthorizationOption {
	return func(o *authorizationOptions) {
		if o.additionalParams == nil {
			o.additionalParams = make(map[string]string)
		}
		maps.Copy(o.additionalParams, params)
	}
}

// OAuth2Provider handles communication with an upstream Identity Provider.
// This is the base interface for all provider types.
type OAuth2Provider interface {
	// Type returns the provider type.
	Type() ProviderType

	// AuthorizationURL builds the URL to redirect the user to the upstream IDP.
	// state: our internal state to correlate callback
	// codeChallenge: PKCE challenge to send to upstream (if supported)
	// opts: optional configuration such as nonce or additional parameters
	AuthorizationURL(state, codeChallenge string, opts ...AuthorizationOption) (string, error)

	// ExchangeCodeForIdentity exchanges an authorization code for tokens and resolves
	// the user's identity in a single atomic operation. This ensures that OIDC nonce
	// validation (replay protection) cannot be accidentally skipped.
	// For OIDC providers, the nonce is validated against the ID token.
	// For pure OAuth2 providers, identity is resolved via the UserInfo endpoint
	// and the nonce parameter is ignored.
	ExchangeCodeForIdentity(ctx context.Context, code, codeVerifier, nonce string) (*Identity, error)

	// RefreshTokens refreshes the upstream IDP tokens.
	// expectedSubject is the original sub claim; OIDC providers validate it per
	// Section 12.2 when the response includes a new ID token. Pure OAuth2 providers
	// ignore it.
	RefreshTokens(ctx context.Context, refreshToken, expectedSubject string) (*Tokens, error)
}

// CommonOAuthConfig contains fields shared by all OAuth provider types.
// This provides compile-time type safety by separating OIDC and OAuth2 configuration.
type CommonOAuthConfig struct {
	// ClientID is the OAuth client ID registered with the upstream IDP.
	ClientID string `json:"client_id" yaml:"client_id"`

	// ClientSecret is the OAuth client secret registered with the upstream IDP.
	// Optional for public clients (RFC 6749 Section 2.1) which authenticate using
	// PKCE instead of a client secret. Required for confidential clients.
	//nolint:gosec // G117: field legitimately holds sensitive data
	ClientSecret string `json:"client_secret,omitempty" yaml:"client_secret,omitempty"`

	// Scopes are the OAuth scopes to request from the upstream IDP.
	Scopes []string `json:"scopes,omitempty" yaml:"scopes,omitempty"`

	// RedirectURI is the callback URL where the upstream IDP will redirect
	// after authentication.
	RedirectURI string `json:"redirect_uri" yaml:"redirect_uri"`

	// AdditionalAuthorizationParams are extra query parameters to include in the
	// authorization URL. This is useful for providers that require custom parameters
	// such as Google's access_type=offline for obtaining refresh tokens.
	// Framework-managed parameters (response_type, client_id, redirect_uri, scope,
	// state, code_challenge, code_challenge_method, nonce) are not allowed here
	// and will be rejected during validation.
	//nolint:lll // field tags require full JSON+YAML names
	AdditionalAuthorizationParams map[string]string `json:"additional_authorization_params,omitempty" yaml:"additional_authorization_params,omitempty"`

	// AdditionalTokenParams are extra form-body parameters to include in
	// token requests (authorization code exchange and refresh) sent to the
	// upstream IDP's token endpoint. This is useful for providers that
	// enforce RFC 8707 resource indicators on token requests, where the
	// resource parameter must accompany the code exchange and refresh, not
	// only the authorization request.
	// Framework-managed parameters (grant_type, code, redirect_uri, client_id,
	// client_secret, code_verifier, refresh_token, scope) are not allowed here
	// and will be rejected during validation.
	//nolint:lll // field tags require full JSON+YAML names
	AdditionalTokenParams map[string]string `json:"additional_token_params,omitempty" yaml:"additional_token_params,omitempty"`

	// OmitScopeOnRefresh stops RefreshTokens from sending the `scope` parameter
	// on refresh_token grant requests. Scopes are still sent on the
	// authorization request. Defaults to false, which sends Scopes on refresh.
	// Set it for providers that reject `scope` on refresh (e.g. Salesforce
	// returns "invalid_request - scope parameter not supported"); per
	// RFC 6749 §6 the AS then treats the refresh as covering the originally
	// granted scope.
	OmitScopeOnRefresh bool `json:"omit_scope_on_refresh,omitempty" yaml:"omit_scope_on_refresh,omitempty"`
}

// ValidateWithInsecure validates CommonOAuthConfig, allowing http:// redirect URIs for
// non-loopback hosts when insecureAllowHTTP is true.
func (c *CommonOAuthConfig) ValidateWithInsecure(insecureAllowHTTP bool) error {
	if c.ClientID == "" {
		return errors.New("client_id is required")
	}
	if c.RedirectURI == "" {
		return errors.New("redirect_uri is required")
	}
	if err := oauthparams.Validate(c.AdditionalAuthorizationParams); err != nil {
		return err
	}
	if err := oauthparams.ValidateTokenParams(c.AdditionalTokenParams); err != nil {
		return err
	}
	if insecureAllowHTTP {
		return oauthproto.ValidateRedirectURI(c.RedirectURI, oauthproto.RedirectURIPolicyAllowHTTP)
	}
	return validateRedirectURI(c.RedirectURI)
}

// OAuth2Config contains configuration for pure OAuth 2.0 providers without OIDC discovery.
type OAuth2Config struct {
	CommonOAuthConfig `yaml:",inline"`

	// AuthorizationEndpoint is the URL for the OAuth authorization endpoint.
	AuthorizationEndpoint string `json:"authorization_endpoint" yaml:"authorization_endpoint"`

	// TokenEndpoint is the URL for the OAuth token endpoint.
	TokenEndpoint string `json:"token_endpoint" yaml:"token_endpoint"`

	// Issuer is the issuer identifier the upstream puts in the iss parameter
	// of its authorization responses (RFC 9207). Optional. Set it only for an
	// upstream that sends iss in every authorization response: a response
	// without iss is then refused. It must be exactly the value the upstream
	// sends in iss, so no trailing slash unless the upstream sends one, and
	// it must not have a query or fragment. It lets the callback tell this
	// upstream's responses apart from another upstream's; see
	// ResponseIssuerReporter. An upstream that redeems codes at the same token
	// endpoint as an OIDC upstream does not need it to accept responses that
	// carry that upstream's issuer; see TokenEndpointReporter.
	Issuer string `json:"issuer,omitempty" yaml:"issuer,omitempty"`

	// TokenEndpointAuthMethod is the RFC 7591 client authentication method used
	// at the token endpoint; see authStyleFromMethod for the mapping to
	// oauth2.AuthStyle and the rationale.
	//
	// When empty, the caller's provider-specific default applies. Static
	// OAuth2UpstreamRunConfig clients default to the historical POST-body method
	// regardless of whether a secret is configured; DCR clients receive the
	// negotiated method via applyResolutionToOAuth2Config.
	//nolint:lll // field tags require full JSON+YAML names
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty" yaml:"token_endpoint_auth_method,omitempty"`

	// UserInfo contains configuration for fetching user information (optional).
	// When nil, the provider does not support UserInfo fetching.
	UserInfo *UserInfoConfig `json:"userinfo,omitempty" yaml:"userinfo,omitempty"`

	// TokenResponseMapping configures custom field extraction from non-standard token responses.
	// When set, the provider performs the token exchange HTTP call directly (bypassing
	// golang.org/x/oauth2) and extracts fields using gjson dot-notation paths.
	// When nil, standard OAuth 2.0 token response parsing is used.
	// See also: IdentityFromToken for extracting user identity from the same response.
	TokenResponseMapping *TokenResponseMapping `json:"token_response_mapping,omitempty" yaml:"token_response_mapping,omitempty"`

	// IdentityFromToken extracts user identity from the token-endpoint response
	// body when the upstream provider includes identity claims there (e.g.,
	// Snowflake's `username`, Slack's `authed_user.id`). When set, the embedded
	// auth server skips the userinfo HTTP call entirely. See the CRD type
	// (cmd/thv-operator/api/v1beta1.IdentityFromTokenConfig) for the
	// authoritative trust-model and uniqueness documentation.
	IdentityFromToken *IdentityFromTokenConfig `json:"identity_from_token,omitempty" yaml:"identity_from_token,omitempty"`

	// CAFilePath is the path to a PEM CA bundle added to the system roots.
	CAFilePath string `json:"ca_file_path,omitempty" yaml:"ca_file_path,omitempty"`

	// InsecureAllowHTTP permits http:// authorization_endpoint, token_endpoint,
	// userinfo endpoint_url and issuer URLs for non-localhost hosts. Set only
	// for trusted in-cluster deployments.
	InsecureAllowHTTP bool `json:"insecure_allow_http,omitempty" yaml:"insecure_allow_http,omitempty"`

	// AllowPrivateIPs permits the upstream provider's HTTP client to connect to
	// private IP ranges (RFC-1918, link-local). Use only when the upstream is
	// hosted inside the same cluster and has no public endpoint. HTTP-scheme
	// restrictions are unchanged — HTTPS is still required for non-localhost hosts.
	// Defaults to false.
	AllowPrivateIPs bool `json:"allow_private_ips,omitempty" yaml:"allow_private_ips,omitempty"`

	// TokenEndpointServerSupplied reports that TokenEndpoint was read out of
	// the upstream's metadata during Dynamic Client Registration and is on an
	// authority the operator did not configure. The provider then dials it
	// with networking.NewServerSuppliedHostClientBuilder, where a loopback
	// host does not by itself permit loopback or private dialing; only
	// AllowPrivateIPs does. Set at runtime by the embedded auth server, never
	// read from configuration.
	TokenEndpointServerSupplied bool `json:"-" yaml:"-"`
}

// TokenResponseMapping configures extraction of token fields from non-standard
// OAuth token endpoint responses using gjson dot-notation paths.
type TokenResponseMapping struct {
	// AccessTokenPath is the gjson path to the access token (required).
	// The authorization code exchange fails when nothing exists at this path;
	// a refresh response without it is read from its top-level access_token
	// and refresh_token.
	AccessTokenPath string

	// ScopePath is the gjson path to the scope. Defaults to "scope" next to the
	// access token (see mappedFieldPath). Falls back to the top-level scope.
	ScopePath string

	// RefreshTokenPath is the gjson path to the refresh token. Defaults to
	// "refresh_token" next to the access token. When the access token is found
	// at its path, a refresh token missing at this path is left unset rather
	// than taken from the top level of the response.
	RefreshTokenPath string

	// ExpiresInPath is the gjson path to the expires_in value. Defaults to
	// "expires_in" next to the access token. Falls back to the top-level
	// expires_in.
	ExpiresInPath string
}

// Validate checks that OAuth2Config has all required fields, respecting
// c.InsecureAllowHTTP when set.
func (c *OAuth2Config) Validate() error {
	return c.ValidateWithInsecure(c.InsecureAllowHTTP)
}

// ValidateWithInsecure is like Validate but allows http:// endpoints when
// insecureAllowHTTP is true (for trusted in-cluster deployments).
func (c *OAuth2Config) ValidateWithInsecure(insecureAllowHTTP bool) error {
	if c.AuthorizationEndpoint == "" {
		return errors.New("authorization_endpoint is required for OAuth2 providers")
	}
	if err := networking.ValidateEndpointURLWithInsecure(c.AuthorizationEndpoint, insecureAllowHTTP); err != nil {
		return fmt.Errorf("invalid authorization_endpoint: %w", err)
	}
	if c.TokenEndpoint == "" {
		return errors.New("token_endpoint is required for OAuth2 providers")
	}
	if err := networking.ValidateEndpointURLWithInsecure(c.TokenEndpoint, insecureAllowHTTP); err != nil {
		return fmt.Errorf("invalid token_endpoint: %w", err)
	}
	if c.Issuer != "" {
		if err := networking.ValidateEndpointURLWithInsecure(c.Issuer, insecureAllowHTTP); err != nil {
			return fmt.Errorf("invalid issuer: %w", err)
		}
		if strings.ContainsAny(c.Issuer, "?#") {
			return errors.New("invalid issuer: it must not have a query or fragment")
		}
	}
	if c.UserInfo != nil {
		if err := c.UserInfo.ValidateWithInsecure(insecureAllowHTTP); err != nil {
			return fmt.Errorf("invalid userinfo config: %w", err)
		}
	}
	if c.TokenResponseMapping != nil {
		if c.TokenResponseMapping.AccessTokenPath == "" {
			return errors.New("token_response_mapping.access_token_path is required when token_response_mapping is set")
		}
	}
	if c.IdentityFromToken != nil {
		if c.IdentityFromToken.SubjectPath == "" {
			return errors.New("identity_from_token.subject_path is required when identity_from_token is set")
		}
	}
	return c.CommonOAuthConfig.ValidateWithInsecure(insecureAllowHTTP)
}

// validateRedirectURI validates an OAuth redirect URI per RFC 6749 and RFC 8252.
// This is our own callback URL where upstream IDPs redirect back to us. The upstream
// IDP validates this against their registered redirect URIs, so we only do basic checks.
func validateRedirectURI(uri string) error {
	return oauthproto.ValidateRedirectURI(uri, oauthproto.RedirectURIPolicyStrict)
}

// convertOAuth2Token converts an oauth2.Token to our Tokens type.
// It extracts id_token from token extras and validates the response.
func convertOAuth2Token(token *oauth2.Token) (*Tokens, error) {
	if token.AccessToken == "" {
		return nil, errors.New("token response missing access_token")
	}

	// Validate token_type per RFC 6749 Section 5.1
	// The comparison is case-insensitive per the spec
	if !strings.EqualFold(token.TokenType, "bearer") {
		return nil, errors.New(`unexpected token_type: expected "Bearer"`)
	}

	// Extract ID token from extras (OIDC providers include it here)
	var idToken string
	if idTokenVal := token.Extra("id_token"); idTokenVal != nil {
		if s, ok := idTokenVal.(string); ok {
			idToken = s
		}
	}

	return &Tokens{
		AccessToken:  token.AccessToken,
		RefreshToken: token.RefreshToken,
		IDToken:      idToken,
		ExpiresAt:    token.Expiry,
	}, nil
}

// Compile-time interface compliance check.
var _ OAuth2Provider = (*BaseOAuth2Provider)(nil)

// BaseOAuth2Provider implements OAuth 2.0 flows for pure OAuth 2.0 providers.
// This can be used standalone for OAuth 2.0 providers without OIDC support,
// or embedded by OIDCProvider to share common OAuth 2.0 logic.
type BaseOAuth2Provider struct {
	config *OAuth2Config
	// client is what the provider presents to the upstream. It is replaced
	// whole by UpdateClientCredentials, and each request loads it once, so
	// one request never mixes two clients.
	client atomic.Pointer[clientState]
	// credentialsMu serializes UpdateClientCredentials' read-modify-write.
	credentialsMu sync.Mutex
	httpClient    *http.Client
	// ownsHTTPClient is true only when the provider built httpClient itself;
	// see CloseIdleConnections.
	ownsHTTPClient bool
}

// ErrCABundleWithInjectedClient is returned when a provider config sets
// CAFilePath while the caller also injects an HTTP client via
// WithOAuth2HTTPClient / WithHTTPClient. The injected client carries its own TLS
// trust, so the bundle could never take effect; failing loudly keeps a
// trust-anchor misconfiguration a boot-time error rather than a silent no-op.
var ErrCABundleWithInjectedClient = errors.New("caFilePath cannot be combined with an injected HTTP client")

// ErrGrantRejected is wrapped by a token request error when the upstream
// authorization server rejected the grant with the OAuth 2.0 invalid_grant
// error code (RFC 6749 Section 5.2), or with a provider's non-standard code
// for the same verdict (Slack's invalid_refresh_token, GitHub's
// bad_refresh_token). The classification is
// oautherr.IsRejectedRefreshGrant, shared with the client-side token source:
// one of those codes on any response except a 5xx or 429, which are treated as
// transient, and a response with no HTTP status is not counted. It applies to
// both token requests a provider makes: on the authorization code exchange it
// means the code or PKCE verifier was rejected, and on refresh it means the
// presented upstream refresh token is expired, revoked or otherwise no longer
// valid, so retrying it cannot succeed. Network failures, 5xx responses and
// other error codes do not wrap it, so callers can tell a rejection from a
// transient failure with errors.Is. It is distinct from fosite.ErrInvalidGrant,
// which is the error the embedded auth server itself returns to its clients.
//
// A rejected refresh token does not always mean the session's upstream
// credential is dead. With a provider that rotates refresh tokens, the
// replica that loses a cross-process refresh race presents an already-rotated
// token and gets invalid_grant while the winner holds valid tokens. The auth
// server's refresher re-reads storage before surfacing the error, which
// resolves the race once the winner's write has landed, but not before.
var ErrGrantRejected = errors.New("invalid_grant")

// ErrUpstreamUnavailable is returned by a provider that cannot serve requests
// yet: an optional upstream whose OIDC discovery failed at startup and is still
// being retried in the background. Callers can map it to a transient error with
// errors.Is instead of treating it as a configuration or protocol failure.
var ErrUpstreamUnavailable = errors.New("upstream identity provider is unavailable")

// IdleConnectionCloser is an optional capability an OAuth2Provider may implement
// to release the idle keep-alive connections held by its HTTP client. It is the
// provider-level analogue of networking.IdleConnectionCloser, and is optional
// rather than part of OAuth2Provider because doc.go invites external
// implementations of that interface, which widening would break. Consumers
// type-assert against it and treat a provider that does not implement it as
// having nothing to release.
//
// Only idle connections are closed: in-flight requests are unaffected and the
// provider stays usable, dialing again on its next call. An implementation must
// leave a caller-supplied client alone — the caller may be sharing it — which is
// the ownership rule BaseOAuth2Provider.CloseIdleConnections implements.
type IdleConnectionCloser interface {
	CloseIdleConnections()
}

// Compile-time capability check.
var _ IdleConnectionCloser = (*BaseOAuth2Provider)(nil)

// OAuth2ProviderOption configures a BaseOAuth2Provider.
type OAuth2ProviderOption func(*BaseOAuth2Provider)

// WithOAuth2HTTPClient sets a custom HTTP client. See
// BaseOAuth2Provider.CloseIdleConnections for the ownership rule this implies.
//
// The injected client fully supersedes the one the provider would have built, so
// the caller owns its request-time scheme enforcement (the HTTPS check
// networking.ValidatingTransport applies) and its dial-time private-IP blocking.
// Config-level validation is unaffected: InsecureAllowHTTP still governs whether
// a plain-http endpoint is accepted at all, via ValidateWithInsecure. Setting
// CAFilePath alongside an injected client is a contradiction and is rejected —
// see ErrCABundleWithInjectedClient.
func WithOAuth2HTTPClient(client *http.Client) OAuth2ProviderOption {
	return func(p *BaseOAuth2Provider) {
		p.httpClient = client
		p.ownsHTTPClient = false
	}
}

// newBaseOAuth2Provider creates a BaseOAuth2Provider with validated config and HTTP client.
// The hostForClient parameter determines which URL to use for HTTP client configuration
// (e.g., TokenEndpoint for OAuth2, Issuer for OIDC).
//
// Options are applied before the default HTTP client is built, so a caller that
// injects one does not pay for a discarded transport (nor for reading the CA
// bundle) on every construction.
//
// IMPORTANT: Callers must ensure config is non-nil before calling this function.
func newBaseOAuth2Provider(
	config *OAuth2Config,
	hostForClient string,
	opts ...OAuth2ProviderOption,
) (_ *BaseOAuth2Provider, retErr error) {
	if err := config.ValidateWithInsecure(config.InsecureAllowHTTP); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	p := &BaseOAuth2Provider{config: config}
	for _, opt := range opts {
		opt(p)
	}

	if p.httpClient == nil {
		newClient := newHTTPClientForHost
		if config.TokenEndpointServerSupplied {
			newClient = newHTTPClientForServerSuppliedHost
		}
		httpClient, err := newClient(
			hostForClient, config.AllowPrivateIPs, config.InsecureAllowHTTP, config.CAFilePath)
		if err != nil {
			return nil, fmt.Errorf("failed to create HTTP client: %w", err)
		}
		p.httpClient = httpClient
		p.ownsHTTPClient = true
		// Symmetric with NewOIDCProvider's drain. Nothing below issues a request
		// today — the only later failure is authStyleFromMethod — so the pool is
		// empty and this is currently a no-op; it is here so a future step that
		// performs I/O before returning an error cannot strand a connection.
		defer func() {
			if retErr != nil {
				p.CloseIdleConnections()
			}
		}()
	} else if err := checkInjectedClientCABundle(config.CAFilePath); err != nil {
		return nil, err
	}

	// AuthStyle is derived from the negotiated token_endpoint_auth_method
	// rather than hardcoded — see authStyleFromMethod.
	authStyle, err := authStyleFromMethod(config.TokenEndpointAuthMethod)
	if err != nil {
		return nil, err
	}

	// Create the oauth2.Config for use with golang.org/x/oauth2 library.
	p.client.Store(&clientState{oauth2: &oauth2.Config{
		ClientID:     config.ClientID,
		ClientSecret: config.ClientSecret,
		RedirectURL:  config.RedirectURI,
		Scopes:       config.Scopes,
		Endpoint: oauth2.Endpoint{
			AuthURL:   config.AuthorizationEndpoint,
			TokenURL:  config.TokenEndpoint,
			AuthStyle: authStyle,
		},
	}})

	return p, nil
}

// clientState is what one request presents to the upstream and checks the ID
// token against; it is replaced whole.
type clientState struct {
	oauth2   *oauth2.Config
	verifier *oidc.IDTokenVerifier // nil for plain OAuth2
}

// ClientCredentials is the client registration a provider presents to its
// upstream: the client_id, its secret (empty for a public client), the RFC
// 7591 token_endpoint_auth_method that decides how the secret is sent, and
// optionally the endpoints the registration was resolved against.
type ClientCredentials struct {
	ClientID                string
	ClientSecret            string
	TokenEndpointAuthMethod string
	// AuthorizationEndpoint and TokenEndpoint, when set, replace the
	// provider's endpoints; empty keeps them. OIDC providers keep the
	// endpoints from their discovery document and ignore both.
	AuthorizationEndpoint string
	TokenEndpoint         string
}

// ClientCredentialsUpdater is implemented by providers whose client
// registration can be replaced while they serve requests. The embedded
// authserver uses it when a periodically re-checked DCR registration changes
// (see authserver.DCRUpstreamConfig.RegistrationProbeInterval).
type ClientCredentialsUpdater interface {
	UpdateClientCredentials(creds ClientCredentials) error
}

var _ ClientCredentialsUpdater = (*BaseOAuth2Provider)(nil)

// ResponseIssuerReporter is implemented by providers that know the issuer
// identifier the upstream puts in the iss parameter of its authorization
// responses (RFC 9207). issuer is "" when it is not known. required reports
// whether the upstream promises iss in every response (an OIDC upstream that
// advertises authorization_response_iss_parameter_supported, or an OAuth 2.0
// upstream with OAuth2Config.Issuer set), in which case a response without
// iss must be refused. It is optional for
// the same reason as IdleConnectionCloser; the callback treats a provider that
// does not implement it as one whose issuer is not known.
type ResponseIssuerReporter interface {
	AuthorizationResponseIssuer() (issuer string, required bool)
}

var _ ResponseIssuerReporter = (*BaseOAuth2Provider)(nil)

// AuthorizationResponseIssuer returns the configured OAuth2Config.Issuer. A
// configured issuer is required in every response: setting it says the
// upstream sends iss.
func (p *BaseOAuth2Provider) AuthorizationResponseIssuer() (string, bool) {
	return p.config.Issuer, p.config.Issuer != ""
}

// TokenEndpointReporter is implemented by providers that know the token
// endpoint they redeem authorization codes at. The callback uses it to accept
// an iss naming another upstream when both upstreams redeem codes at the same
// token endpoint (an OIDC upstream and an OAuth 2.0 upstream at one
// authorization server): the code then goes back to the server that issued
// it, which binds it to its client. It is optional for the same reason as
// IdleConnectionCloser; the callback treats a provider that does not
// implement it, or reports "", as one whose token endpoint is not known.
type TokenEndpointReporter interface {
	TokenEndpointURL() string
}

var _ TokenEndpointReporter = (*BaseOAuth2Provider)(nil)

// TokenEndpointURL returns the token endpoint the provider currently redeems
// codes at: the configured or discovered one, or the one a later
// UpdateClientCredentials installed. It returns "" before the client is set.
func (p *BaseOAuth2Provider) TokenEndpointURL() string {
	client := p.client.Load()
	if client == nil {
		return ""
	}
	return client.oauth2.Endpoint.TokenURL
}

// UpdateClientCredentials replaces the client the provider presents to the
// upstream. A request that already loaded the previous client finishes with
// it; an authorization started under the previous client_id and completed
// after the swap redeems its code with the new one, which an upstream that
// binds codes to the client rejects once. Upstream refresh tokens bound to
// the previous client stop refreshing the same way.
func (p *BaseOAuth2Provider) UpdateClientCredentials(creds ClientCredentials) error {
	authStyle, err := authStyleFromMethod(creds.TokenEndpointAuthMethod)
	if err != nil {
		return err
	}
	return p.swapClient(creds, authStyle, true, nil)
}

// swapClient installs creds with the given auth style on a copy of the
// current client and stores it whole. withEndpoints applies creds'
// non-empty endpoints; newVerifier, when set, builds the ID token verifier
// for the new client_id.
func (p *BaseOAuth2Provider) swapClient(
	creds ClientCredentials,
	authStyle oauth2.AuthStyle,
	withEndpoints bool,
	newVerifier func(clientID string) *oidc.IDTokenVerifier,
) error {
	if creds.ClientID == "" {
		return errors.New("client_id is required")
	}
	p.credentialsMu.Lock()
	defer p.credentialsMu.Unlock()
	current := p.client.Load()
	next := *current.oauth2
	next.ClientID = creds.ClientID
	next.ClientSecret = creds.ClientSecret
	next.Endpoint.AuthStyle = authStyle
	if withEndpoints && creds.AuthorizationEndpoint != "" {
		next.Endpoint.AuthURL = creds.AuthorizationEndpoint
	}
	if withEndpoints && creds.TokenEndpoint != "" {
		next.Endpoint.TokenURL = creds.TokenEndpoint
	}
	state := &clientState{oauth2: &next, verifier: current.verifier}
	if newVerifier != nil {
		state.verifier = newVerifier(creds.ClientID)
	}
	p.client.Store(state)
	return nil
}

// CloseIdleConnections releases the idle keep-alive connections pooled by the
// provider's HTTP client. Call it when retiring a provider: otherwise the pool's
// sockets and their servicing goroutines are held until the idle timeout
// elapses, and a process that constructs providers repeatedly accumulates them.
//
// This is the ownership rule the package enforces: a client supplied by the
// caller (WithOAuth2HTTPClient / WithHTTPClient) is left alone, because the
// caller may be sharing it and draining it here would cold-start connections
// another live provider is using. Only a client the provider built itself is
// drained.
func (p *BaseOAuth2Provider) CloseIdleConnections() {
	if p.httpClient == nil || !p.ownsHTTPClient {
		return
	}
	p.httpClient.CloseIdleConnections()
}

// checkInjectedClientCABundle rejects a CA bundle configured alongside a
// caller-injected HTTP client: the injected client carries its own TLS trust, so
// the bundle can never take effect, and a trust-anchor decision must fail at
// boot rather than be dropped. AllowPrivateIPs and InsecureAllowHTTP need no
// equivalent check — the former was already inert with an injected client, the
// latter still gates config-level scheme validation.
func checkInjectedClientCABundle(caFilePath string) error {
	if caFilePath == "" {
		return nil
	}
	return fmt.Errorf("%w: caFilePath %q cannot take effect because the injected client carries "+
		"its own TLS trust; configure the CA bundle on that client and clear caFilePath",
		ErrCABundleWithInjectedClient, caFilePath)
}

// authStyleFromMethod maps an RFC 7591 token_endpoint_auth_method to the
// oauth2.AuthStyle the golang.org/x/oauth2 library uses when presenting client
// credentials at the token endpoint:
//
//   - client_secret_basic → AuthStyleInHeader (HTTP Basic Authorization header)
//   - client_secret_post  → AuthStyleInParams (credentials in the POST body)
//   - none / "" (unset)   → AuthStyleInParams (historical default, no secret)
//
// This is the single home for the auth-method rationale. For DCR-registered
// clients the method is copied from the negotiated
// dcr.Resolution.TokenEndpointAuthMethod so the exchange respects whatever the
// upstream advertised — some authorization servers (e.g. Ory Hydra) default
// confidential clients to client_secret_basic and reject client_secret_post
// outright (issue #5865). The same AuthStyle governs the refresh path, which
// shares this oauth2.Config.
//
// AuthStyleAutoDetect is deliberately not used for the default: its Basic-auth
// probe can consume a single-use authorization code against strict servers that
// reject Basic auth, the same failure pkg/auth/oauth/flow.go sidesteps by
// pinning AuthStyleInParams for public clients.
//
// An unrecognised, non-empty method (e.g. private_key_jwt or tls_client_auth,
// which the DCR resolver can negotiate but this client cannot fulfil) returns
// an error rather than silently degrading to POST-body credentials, per the
// "fail loudly on unrecognised enum values" convention in
// .claude/rules/go-style.md. Silently falling back would send an unusable
// credential and reproduce the opaque invalid_client symptom class issue #5865
// was written to eliminate.
func authStyleFromMethod(method string) (oauth2.AuthStyle, error) {
	switch method {
	case oauthproto.TokenEndpointAuthMethodClientSecretBasic:
		return oauth2.AuthStyleInHeader, nil
	case oauthproto.TokenEndpointAuthMethodClientSecretPost,
		oauthproto.TokenEndpointAuthMethodNone,
		"":
		return oauth2.AuthStyleInParams, nil
	default:
		return oauth2.AuthStyleAutoDetect, fmt.Errorf("unsupported token_endpoint_auth_method %q", method)
	}
}

// NewOAuth2Provider creates a new pure OAuth 2.0 provider.
// Use this for providers that don't support OIDC discovery.
// The config must include AuthorizationEndpoint and TokenEndpoint.
// Identity-extraction modifiers are registered automatically, including for standalone use.
func NewOAuth2Provider(config *OAuth2Config, opts ...OAuth2ProviderOption) (*BaseOAuth2Provider, error) {
	RegisterModifiers()
	if config == nil {
		return nil, errors.New("config is required")
	}

	slog.Debug("creating OAuth2 provider",
		"authorization_endpoint", config.AuthorizationEndpoint,
		"token_endpoint", config.TokenEndpoint,
	)

	tokenURL, err := url.Parse(config.TokenEndpoint)
	if err != nil {
		return nil, fmt.Errorf("invalid token endpoint URL: %w", err)
	}
	p, err := newBaseOAuth2Provider(config, tokenURL.Host, opts...)
	if err != nil {
		return nil, err
	}

	slog.Debug("oauth2 provider created successfully",
		"authorization_endpoint", config.AuthorizationEndpoint,
		"token_endpoint", config.TokenEndpoint,
	)

	if config.UserInfo == nil && config.IdentityFromToken == nil {
		// Surface synthesis mode at construction so operators see it once
		// per provider rather than only inferring from missing claims later.
		slog.Warn("oauth2 upstream has no userinfo configured; using synthesis mode "+
			"(non-PII subject from access token, no Name/Email). Configure "+
			"userInfo if a real identity endpoint exists.",
			"authorization_endpoint", config.AuthorizationEndpoint,
		)
	}

	return p, nil
}

// Type returns the provider type.
func (*BaseOAuth2Provider) Type() ProviderType {
	return ProviderTypeOAuth2
}

// authorizationEndpoint returns the authorization endpoint URL.
func (p *BaseOAuth2Provider) authorizationEndpoint() string {
	return p.client.Load().oauth2.Endpoint.AuthURL
}

// AuthorizationURL builds the URL to redirect the user to the upstream IDP.
func (p *BaseOAuth2Provider) AuthorizationURL(state, codeChallenge string, opts ...AuthorizationOption) (string, error) {
	slog.Debug("building authorization URL",
		"authorization_endpoint", p.authorizationEndpoint(),
		"has_pkce", codeChallenge != "",
	)
	return p.buildAuthorizationURL(
		state,
		codeChallenge,
		opts...,
	)
}

// buildAuthorizationURL builds an authorization URL with the given parameters.
// This is the core implementation used by AuthorizationURL and can be extended by embedding types.
func (p *BaseOAuth2Provider) buildAuthorizationURL(
	state string,
	codeChallenge string,
	opts ...AuthorizationOption,
) (string, error) {
	client := p.client.Load().oauth2
	if client.Endpoint.AuthURL == "" {
		return "", errors.New("authorization endpoint is required")
	}
	if state == "" {
		return "", errors.New("state parameter is required")
	}

	authOpts := &authorizationOptions{}
	if len(p.config.AdditionalAuthorizationParams) > 0 {
		WithAdditionalParams(p.config.AdditionalAuthorizationParams)(authOpts)
	}
	for _, opt := range opts {
		opt(authOpts)
	}

	// Build oauth2 AuthCodeURL options
	var oauth2Opts []oauth2.AuthCodeOption

	// Add PKCE challenge if provided
	if codeChallenge != "" {
		oauth2Opts = append(oauth2Opts,
			oauth2.SetAuthURLParam("code_challenge", codeChallenge),
			oauth2.SetAuthURLParam("code_challenge_method", oauthproto.PKCEMethodS256),
		)
	}

	// Add any additional parameters
	for k, v := range authOpts.additionalParams {
		oauth2Opts = append(oauth2Opts, oauth2.SetAuthURLParam(k, v))
	}

	return client.AuthCodeURL(state, oauth2Opts...), nil
}

// ExchangeCodeForIdentity exchanges an authorization code for tokens and resolves
// the user's identity in a single atomic operation. For pure OAuth2 providers
// (no ID token) the priority chain is:
//
//  1. IdentityFromToken (operator opt-in): extract identity claims from the
//     token-endpoint response body using gjson paths. The userinfo HTTP call
//     is skipped entirely.
//  2. UserInfo endpoint: fetch identity from the configured userinfo URL.
//  3. Synthesis: when neither is configured, synthesizeIdentity derives a
//     non-PII Subject from the access token (rejects empty tokens to prevent
//     the well-known sha256("") collision). Name and Email are empty;
//     Synthetic=true tells the callback handler to bypass UserResolver
//     because the subject rotates per access token.
//
// The nonce parameter is ignored (no ID token to validate).
func (p *BaseOAuth2Provider) ExchangeCodeForIdentity(ctx context.Context, code, codeVerifier, _ string) (*Identity, error) {
	exchanged, err := p.exchangeCodeForTokens(ctx, code, codeVerifier)
	if err != nil {
		return nil, err
	}

	// Priority 1: identityFromToken (configured by operator).
	if p.config.IdentityFromToken != nil {
		if exchanged.identity == nil {
			// The rewriter logged the extraction failure at WARN with the
			// operator-supplied path. Surface the same error here so callers
			// can report it without requiring WARN-level log access.
			if exchanged.extractionErr != nil {
				return nil, exchanged.extractionErr
			}
			// Defense-in-depth: the rewriter guarantees one of extractedIdentity or
			// extractionErr is set when the token endpoint returns 200. This branch
			// fires only if that invariant is ever relaxed (e.g., a non-200-success
			// status the oauth2 library accepts, or a future rewriter change).
			return nil, fmt.Errorf(
				"%w: identityFromToken configured but extraction failed",
				ErrIdentityResolutionFailed,
			)
		}
		return &Identity{
			Tokens:  exchanged.tokens,
			Subject: exchanged.identity.Subject,
			Name:    exchanged.identity.Name,
			Email:   exchanged.identity.Email,
		}, nil
	}

	// Priority 2: userInfo (existing behavior).
	if p.config.UserInfo != nil {
		userInfo, err := p.fetchUserInfo(ctx, exchanged.tokens.AccessToken)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrIdentityResolutionFailed, err)
		}
		if userInfo == nil || userInfo.Subject == "" {
			return nil, ErrIdentityResolutionFailed
		}
		return &Identity{
			Tokens:  exchanged.tokens,
			Subject: userInfo.Subject,
			Name:    userInfo.Name,
			Email:   userInfo.Email,
			Claims:  userInfo.Claims,
		}, nil
	}

	// Priority 3: synthesis (PR 5094). Subject derived from access token; rotates
	// per token. The callback handler treats Synthetic=true as opt-out from the
	// user-resolver to avoid creating a fresh users row on every re-auth.
	return synthesizeIdentity(exchanged.tokens)
}

// synthesizedSubjectPrefix tags subjects produced by
// synthesizeSubjectFromAccessToken. The prefix is part of the package's
// externally observable contract; downstream code should recognize
// synthesized subjects via the exported IsSynthesizedSubject predicate
// rather than this constant.
const synthesizedSubjectPrefix = "tk-"

// IsSynthesizedSubject reports whether subject was produced by the
// synthesis-mode fallback (vs. resolved from a userinfo endpoint or ID
// token). Use this for code paths that only see the bare subject string —
// e.g., JWT claim consumers, audit pipelines, status conditions. Callers
// holding an *Identity should prefer Identity.Synthetic, which is set at
// the same source of truth.
//
// Purely structural — checks the prefix only, does not validate the digest.
func IsSynthesizedSubject(subject string) bool {
	return strings.HasPrefix(subject, synthesizedSubjectPrefix)
}

// synthesizeSubjectFromAccessToken returns a stable, opaque identifier
// derived from an access token, for OAuth2 upstreams with no userinfo
// endpoint. Output: synthesizedSubjectPrefix + lowercase hex of the first
// 16 bytes of SHA-256(accessToken) — 35 chars total, e.g.
// "tk-89abcdef0123456789abcdef01234567".
//
// The output is non-PII assuming the upstream issues opaque (non-JWT)
// bearer tokens; the digest reveals nothing about the input beyond what an
// attacker holding a candidate token could confirm by re-hashing. 16 bytes
// is sufficient collision resistance for a session-key role.
//
// Only reached when OAuth2Config.UserInfo is nil. OIDC providers always
// have an ID-token-derived subject. Callers must reject empty access
// tokens — sha256("") is a well-known constant, and synthesizing a
// subject from it would collapse distinct sessions onto a single
// storage bucket. synthesizeIdentity enforces this invariant.
func synthesizeSubjectFromAccessToken(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return synthesizedSubjectPrefix + hex.EncodeToString(sum[:16])
}

// synthesizeIdentity builds a synthesized Identity for an OAuth2 upstream
// with no userinfo endpoint. Returns ErrIdentityResolutionFailed when the
// access token is empty: sha256("") is the well-known constant
// e3b0c44298fc1c14…, so synthesizing a subject from an empty token would
// collapse every affected session onto a single (UserID, ProviderID)
// storage bucket — a cross-tenant state-mixing hazard. Defense-in-depth:
// convertOAuth2Token already rejects empty AccessToken at exchange time,
// so this guard is unreachable today through ExchangeCodeForIdentity. It
// exists so a future code path (e.g., a custom token-response mapping
// that drops the field) cannot bypass the invariant.
func synthesizeIdentity(tokens *Tokens) (*Identity, error) {
	if tokens.AccessToken == "" {
		return nil, fmt.Errorf("%w: empty access token, cannot synthesize subject", ErrIdentityResolutionFailed)
	}
	return &Identity{
		Tokens:    tokens,
		Subject:   synthesizeSubjectFromAccessToken(tokens.AccessToken),
		Synthetic: true,
	}, nil
}

// tokenExchangeResult bundles the outputs of a successful token exchange:
// the obtained tokens, any identity extracted from the token response body,
// and any error from the identity extraction step. The exchange-level error
// is returned as the function's own error return value.
//
// extractionErr is populated when IdentityFromToken is configured but the
// extractor could not resolve the subject path. It carries operator-actionable
// diagnostics (path name, type description) and already wraps
// ErrIdentityResolutionFailed. The caller must check extractionErr when
// identity is nil and IdentityFromToken is set.
type tokenExchangeResult struct {
	tokens        *Tokens
	identity      *partialIdentity
	extractionErr error
}

// exchangeCodeForTokens exchanges an authorization code for tokens with the upstream IDP.
// It returns a tokenExchangeResult containing the tokens, any identity extracted from
// the token response body, and any extraction error. The function error is the
// exchange-level error (network, HTTP, token parsing).
func (p *BaseOAuth2Provider) exchangeCodeForTokens(
	ctx context.Context, code, codeVerifier string,
) (*tokenExchangeResult, error) {
	return p.exchangeCodeForTokensWith(ctx, p.client.Load(), code, codeVerifier)
}

// exchangeCodeForTokensWith is exchangeCodeForTokens with the client the
// caller loaded, so a caller that also checks the ID token uses one client
// for both.
func (p *BaseOAuth2Provider) exchangeCodeForTokensWith(
	ctx context.Context, client *clientState, code, codeVerifier string,
) (*tokenExchangeResult, error) {
	if code == "" {
		return nil, errors.New("authorization code is required")
	}
	tokenURL := client.oauth2.Endpoint.TokenURL

	slog.Debug("exchanging authorization code for tokens",
		"token_endpoint", tokenURL,
		"has_pkce_verifier", codeVerifier != "",
	)

	// Wrap HTTP client with token response rewriter if mapping or identity extraction
	// is configured. At auth-code time, both mapping (field normalization) and
	// identityCfg (identity extraction) may be active together. Keep a reference to
	// the rewriter so we can read extractedIdentity and extractionErr after Exchange returns.
	httpClient, rewriter := wrapHTTPClientForTokenExchange(
		p.httpClient, p.config.TokenResponseMapping, p.config.IdentityFromToken, tokenURL,
	)
	if p.config.TokenResponseMapping != nil {
		// The authorization request passes through the user's browser, so the
		// user can change what the provider issues. The tokens come only from
		// their mapped paths here: an access token path that does not resolve
		// fails the exchange instead of using a top-level token.
		rewriter.strictMapping = true
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, httpClient)

	// Build exchange options
	var opts []oauth2.AuthCodeOption
	if codeVerifier != "" {
		opts = append(opts, oauth2.VerifierOption(codeVerifier))
	}
	// AuthCodeOptions passed to Exchange land in the POST form body, so
	// configured additional token params (e.g. an RFC 8707 resource
	// indicator) reach the token endpoint the way such ASes require.
	for k, v := range p.config.AdditionalTokenParams {
		opts = append(opts, oauth2.SetAuthURLParam(k, v))
	}

	token, err := client.oauth2.Exchange(ctx, code, opts...)
	if err != nil {
		return nil, formatOAuth2Error(err)
	}

	tokens, err := convertOAuth2Token(token)
	if err != nil {
		return nil, err
	}

	slog.Debug("authorization code exchange successful",
		"has_refresh_token", tokens.RefreshToken != "",
		"expires_at", expiresAtLogValue(tokens.ExpiresAt),
	)

	// Read any identity and extraction error captured by the rewriter during the
	// token round-trip. rewriter is nil when neither mapping nor identityCfg is
	// configured; nil-safe.
	result := &tokenExchangeResult{tokens: tokens}
	if rewriter != nil {
		result.identity = rewriter.extractedIdentity
		result.extractionErr = rewriter.extractionErr
	}

	return result, nil
}

// RefreshTokens refreshes the upstream IDP tokens.
//
// Sends `scope` explicitly by default. RFC 6749 §6 makes the param optional
// and says the AS SHOULD preserve original scopes on omission, but some ASes
// (notably Entra ID v1) silently narrow refreshed tokens to the user's default
// consent set when `scope` is omitted, dropping custom resource scopes. Other
// ASes (e.g. Salesforce) reject `scope` on refresh outright; for those,
// CommonOAuthConfig.OmitScopeOnRefresh leaves it out.
//
// Uses oauth2.Config.Exchange with SetAuthURLParam overrides (mirroring the
// pattern in pkg/auth/oauth/non_caching_refresher.go) because the standard
// library's TokenSource refresh path doesn't expose a way to inject scope.
// The empty code= side-effect is tolerated — ASes dispatch on grant_type first.
func (p *BaseOAuth2Provider) RefreshTokens(ctx context.Context, refreshToken, _ string) (*Tokens, error) {
	return p.refreshTokensWith(ctx, p.client.Load(), refreshToken)
}

// refreshTokensWith is RefreshTokens with the client the caller loaded; see
// exchangeCodeForTokensWith.
func (p *BaseOAuth2Provider) refreshTokensWith(ctx context.Context, state *clientState, refreshToken string) (*Tokens, error) {
	if refreshToken == "" {
		return nil, errors.New("refresh token is required")
	}

	client := state.oauth2
	slog.Debug("refreshing tokens",
		"token_endpoint", client.Endpoint.TokenURL,
		"scope_count", len(client.Scopes),
	)

	// Wrap HTTP client with token response rewriter if mapping is configured.
	// Identity extraction (identityCfg) is intentionally nil here: per Snowflake's
	// contract and the general design, the username/identity field is only present
	// in the initial auth-code response and is omitted on refresh. Identity is
	// cached at auth-code time and read from session storage on subsequent requests.
	// The rewriter is discarded because refresh does not produce identity.
	// A missing access token path is tolerated here: the refresh token already
	// fixes whose token comes back, and providers may answer a refresh with the
	// standard top-level shape. When the access token path does resolve, the
	// refresh token comes only from its mapped path, and the presented one is
	// kept below when none comes back.
	httpClient, _ := wrapHTTPClientForTokenExchange(p.httpClient, p.config.TokenResponseMapping, nil, client.Endpoint.TokenURL)
	ctx = context.WithValue(ctx, oauth2.HTTPClient, httpClient)

	opts := []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("grant_type", "refresh_token"),
		oauth2.SetAuthURLParam("refresh_token", refreshToken),
	}
	if len(client.Scopes) > 0 && !p.config.OmitScopeOnRefresh {
		opts = append(opts, oauth2.SetAuthURLParam("scope", strings.Join(client.Scopes, " ")))
	}
	// Same rationale as in exchangeCodeForTokens: ASes that enforce
	// RFC 8707 on token requests require these on refresh as well.
	for k, v := range p.config.AdditionalTokenParams {
		opts = append(opts, oauth2.SetAuthURLParam(k, v))
	}

	token, err := client.Exchange(ctx, "", opts...)
	if err != nil {
		return nil, formatOAuth2Error(err)
	}

	tokens, err := convertOAuth2Token(token)
	if err != nil {
		return nil, err
	}
	// AS may not issue a new refresh token (RFC 6749 §6); preserve the old one.
	if tokens.RefreshToken == "" {
		tokens.RefreshToken = refreshToken
	}

	slog.Debug("token refresh successful",
		// Read from token (pre-§6-fallback) so the log accurately reflects
		// whether the AS rotated the refresh token vs the fallback kicking in.
		"has_new_refresh_token", token.RefreshToken != "",
		"expires_at", expiresAtLogValue(tokens.ExpiresAt),
	)

	return tokens, nil
}

// userInfo contains user information retrieved from the upstream IDP.
type userInfo struct {
	// Subject is the unique identifier for the user (sub claim).
	Subject string `json:"sub"`

	// Email is the user's email address.
	Email string `json:"email,omitempty"`

	// Name is the user's full name.
	Name string `json:"name,omitempty"`

	// Claims contains all claims returned by the userinfo endpoint.
	Claims map[string]any `json:"-"`
}

// fetchUserInfo fetches user information from the configured UserInfo endpoint.
// Returns an error if no UserInfo endpoint is configured.
// The field mapping from UserInfoConfig.FieldMapping is used to extract claims
// from non-standard provider responses.
func (p *BaseOAuth2Provider) fetchUserInfo(ctx context.Context, accessToken string) (*userInfo, error) {
	if p.config.UserInfo == nil {
		return nil, errors.New("userinfo endpoint not configured")
	}

	cfg := p.config.UserInfo

	if accessToken == "" {
		return nil, errors.New("access token is required")
	}

	slog.Debug("fetching user info",
		"userinfo_endpoint", cfg.EndpointURL,
	)

	// Determine HTTP method (default GET per OIDC Core Section 5.3.1)
	method := cfg.HTTPMethod
	if method == "" {
		method = http.MethodGet
	}

	req, err := http.NewRequestWithContext(ctx, method, cfg.EndpointURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	// Set authorization header per RFC 6750 (Bearer Token Usage)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	// Add any additional headers (useful for non-standard providers like GitHub)
	for k, v := range cfg.AdditionalHeaders {
		req.Header.Set(k, v)
	}

	resp, err := p.httpClient.Do(req) //nolint:gosec // G704: URL is from OIDC discovery, not user input
	if err != nil {
		return nil, fmt.Errorf("userinfo request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		// Drain response body for connection reuse, but don't log it to avoid
		// potentially exposing sensitive information from the upstream provider.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		slog.Debug("userinfo request failed", //nolint:gosec // G706: status code is an integer
			"status", resp.StatusCode)
		return nil, fmt.Errorf("userinfo request failed with status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return nil, fmt.Errorf("failed to read userinfo response: %w", err)
	}

	var claims map[string]any
	if err := json.Unmarshal(body, &claims); err != nil {
		return nil, fmt.Errorf("failed to parse userinfo response: %w", err)
	}

	// Use configured field mapping for claim extraction
	mapping := cfg.FieldMapping

	// Extract and validate required subject claim
	sub, err := mapping.ResolveSubject(claims)
	if err != nil {
		return nil, fmt.Errorf("userinfo response missing required subject claim: %w", err)
	}

	userInfo := &userInfo{
		Subject: sub,
		Name:    mapping.ResolveName(claims),
		Email:   mapping.ResolveEmail(claims),
		Claims:  claims,
	}

	slog.Debug("user info retrieved",
		"subject", userInfo.Subject,
		"has_email", userInfo.Email != "",
	)

	return userInfo, nil
}

// formatOAuth2Error extracts error details from oauth2.RetrieveError for better error messages.
// A token endpoint answer comes back as a *tokenRequestError, so the
// RetrieveError stays reachable through errors.As for the oautherr predicates.
func formatOAuth2Error(err error) error {
	const prefix = "token request failed"
	var retrieveErr *oauth2.RetrieveError
	if errors.As(err, &retrieveErr) {
		// RetrieveError contains the OAuth error response
		if oautherr.IsRejectedRefreshGrant(retrieveErr) {
			// A provider's own code for the same verdict (Slack's
			// invalid_refresh_token, GitHub's bad_refresh_token) stays in the
			// message so logs tell it from an RFC 6749 invalid_grant. The
			// predicate matched it exactly, so it is one of a few fixed values.
			providerCode := func() string {
				if retrieveErr.ErrorCode == "invalid_grant" {
					return ""
				}
				return " (" + retrieveErr.ErrorCode + ")"
			}()
			return newTokenRequestError(
				fmt.Errorf("%s: %w%s - %s", prefix, ErrGrantRejected, providerCode, retrieveErr.ErrorDescription),
				retrieveErr)
		}
		if retrieveErr.ErrorCode != "" {
			return newTokenRequestError(
				fmt.Errorf("%s: %s - %s", prefix, retrieveErr.ErrorCode, retrieveErr.ErrorDescription), retrieveErr)
		}
		// Log full response for debugging, but return sanitized error to prevent information disclosure
		slog.Debug("token request failed",
			"status", retrieveErr.Response.StatusCode,
			"body", string(retrieveErr.Body))
		return newTokenRequestError(
			fmt.Errorf("%s with status %d", prefix, retrieveErr.Response.StatusCode), retrieveErr)
	}
	// For other errors (network errors, etc.), wrap with context
	return fmt.Errorf("request failed: %w", err)
}

// tokenRequestError is a token endpoint failure whose message is the sanitized
// text built by formatOAuth2Error, while errors.As can still reach the
// *oauth2.RetrieveError so callers can classify the failure with the
// pkg/oauthproto/oautherr predicates.
//
// The RetrieveError in the chain is a scrubbed copy, unlike tokenexchange and
// jwtbearer, which clear Body on the caller's error in place. Body is cleared
// because RetrieveError.Error() embeds it when ErrorCode is empty, and the raw
// response is untrusted and can echo back bearer material. Response is reduced
// to its status code and status, the only fields the oautherr predicates read:
// the original also links the outgoing request, whose Authorization header and
// form body carry the client secret, refresh token, code and PKCE verifier, so
// a caller that dumps the unwrapped cause cannot leak them.
//
// Unwrap returns two errors because neither error can wrap the other: msg may
// wrap ErrGrantRejected, and adding the RetrieveError to it as a second %w
// would change Error().
type tokenRequestError struct {
	// msg is the sanitized error; it may itself wrap ErrGrantRejected.
	msg   error
	cause *oauth2.RetrieveError
}

func newTokenRequestError(msg error, retrieveErr *oauth2.RetrieveError) *tokenRequestError {
	scrubbed := *retrieveErr
	scrubbed.Body = nil
	if r := retrieveErr.Response; r != nil {
		scrubbed.Response = &http.Response{StatusCode: r.StatusCode, Status: r.Status}
	}
	return &tokenRequestError{msg: msg, cause: &scrubbed}
}

func (e *tokenRequestError) Error() string { return e.msg.Error() }

// Unwrap exposes both the sanitized error (and any sentinel it wraps) and the
// *oauth2.RetrieveError to errors.Is / errors.As.
func (e *tokenRequestError) Unwrap() []error { return []error{e.msg, e.cause} }

// newHTTPClientForHost creates an HTTP client configured for the given host.
// It enables HTTP and private IPs only for localhost (development/testing),
// or when INSECURE_DISABLE_URL_VALIDATION is set (e.g. Kubernetes dev environments).
// allowPrivateIPs widens only the private-IP gate: it permits connections to
// RFC-1918/link-local addresses (e.g. in-cluster providers) without enabling
// the HTTP scheme for non-localhost hosts.
//
// The host-scoped guard policy lives in networking.NewHostScopedClientBuilder
// so this provider path and the DCR resolver share one implementation.
//
// Unlike the DCR resolver's guarded client, this one deliberately leaves
// keep-alive enabled: the returned client is stored on BaseOAuth2Provider and
// reused for many token-refresh/userinfo calls over the provider's lifetime
// against a single operator-configured host, so disabling keep-alive here
// would pay a fresh TCP+TLS handshake on every call. This trades a narrower
// window — a DNS change for that fixed host between connection reuses is not
// re-checked mid-lifetime — for avoiding that cost on a hot path; the DCR
// resolver's per-request-host, low-frequency calls don't have the same
// trade-off, hence the difference. If this provider's threat model changes
// (e.g. it starts dialing caller-varying hosts), revisit this decision.
//
// The client also sets no response-header timeout, so the client timeout is the
// budget for each call, as for the shared grant client in pkg/oauthproto (see
// grants.go): corporate IdP chains can take more than 10s to send the first
// byte. That holds for every call made with this client, because discovery,
// JWKS, userinfo and the token endpoint are all served by the same IdP.
//
// The host is operator-configured, so the client honors HTTP(S)_PROXY and
// NO_PROXY (see networking.HttpClientBuilder.WithProxyFromEnvironment).
// newHTTPClientForServerSuppliedHost does not. The OIDC provider also uses this
// one client for the token, userinfo and JWKS endpoints its discovery document
// names, so on another host they reach the proxy too, and the proxy's egress
// policy decides whether they may go.
func newHTTPClientForHost(host string, allowPrivateIPs, insecureAllowHTTP bool, caFilePath string) (*http.Client, error) {
	builder := networking.NewHostScopedClientBuilder(host, allowPrivateIPs, insecureAllowHTTP).
		WithResponseHeaderTimeout(0).
		WithProxyFromEnvironment(true)
	if caFilePath != "" {
		builder.WithSystemRootsPlusCABundle(caFilePath)
	}
	return builder.Build()
}

// newHTTPClientForServerSuppliedHost is newHTTPClientForHost for a token
// endpoint the upstream's metadata named on an authority the operator did not
// configure (see OAuth2Config.TokenEndpointServerSupplied). Only
// allowPrivateIPs permits private, loopback or link-local dialing, and the
// check runs on every dial, so a redirect cannot carry the request to such an
// address either.
func newHTTPClientForServerSuppliedHost(
	host string, allowPrivateIPs, insecureAllowHTTP bool, caFilePath string,
) (*http.Client, error) {
	builder := networking.NewServerSuppliedHostClientBuilder(host, allowPrivateIPs, insecureAllowHTTP).
		WithResponseHeaderTimeout(0)
	if caFilePath != "" {
		builder.WithSystemRootsPlusCABundle(caFilePath)
	}
	return builder.Build()
}
