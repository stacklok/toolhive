// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package upstream

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

const (
	// ProviderTypeOIDC is for OIDC providers that support discovery.
	ProviderTypeOIDC ProviderType = "oidc"

	// idTokenValidationAttempts is how many times RefreshTokens will try to
	// verify a newly issued ID token after a successful token-endpoint
	// exchange. The exchange itself is not retried: rotating refresh tokens
	// are single-use, so a second token request would send a consumed grant.
	idTokenValidationAttempts = 3
)

// OIDCConfig contains configuration for OIDC providers that support discovery.
type OIDCConfig struct {
	CommonOAuthConfig

	// DiscoveryMetadata supplies already validated upstream metadata without another discovery request.
	// Its issuer and endpoints are checked again; callers own network trust policy for its fetch.
	DiscoveryMetadata *oauthproto.AuthorizationServerMetadata `json:"-" yaml:"-"`

	// Issuer is the URL of the upstream OIDC provider (e.g., https://accounts.google.com).
	// The provider will fetch endpoints from {Issuer}/.well-known/openid-configuration.
	Issuer string

	// SubjectClaim names the validated ID-token claim to use as the upstream
	// subject. Defaults to "sub" when empty (preserves current behavior). Set for
	// IdPs where "sub" isn't stable per user (e.g. Entra/Azure AD's "oid"). This
	// is the OIDC counterpart to OAuth2's IdentityFromTokenConfig.SubjectPath,
	// but narrower: a verbatim top-level claim name (no nested paths) resolving
	// to a non-empty string (no numeric claims).
	//
	// Effectively immutable once users exist: the claim value becomes the
	// upstream subject that resolves to User.ID, so changing it (or fixing a
	// typo) re-keys every existing user and orphans their stored upstream tokens.
	//
	// The claim must also be present on refreshed ID tokens — RefreshTokens
	// resolves through the same path and fails closed if the IdP drops it.
	SubjectClaim string `json:"subject_claim,omitempty" yaml:"subject_claim,omitempty"`

	// TokenEndpointAuthMethod is the RFC 7591 client authentication method used
	// at the token endpoint; see authStyleFromMethod for the mapping to
	// oauth2.AuthStyle. When empty, credentials are sent in the POST body, as
	// for a pre-provisioned client. DCR clients receive the negotiated method
	// via applyResolutionToOIDCConfig.
	//nolint:lll // field tags require full JSON+YAML names
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty" yaml:"token_endpoint_auth_method,omitempty"`

	// CAFilePath is the path to a PEM CA bundle added to the system roots.
	CAFilePath string `json:"ca_file_path,omitempty" yaml:"ca_file_path,omitempty"`

	// AllowPrivateIPs permits the OIDC discovery and token HTTP clients to
	// connect to private IP ranges (RFC-1918, link-local). Use only when the
	// upstream is hosted inside the same cluster and has no public endpoint.
	// Defaults to false.
	AllowPrivateIPs bool `json:"allow_private_ips,omitempty" yaml:"allow_private_ips,omitempty"`

	// InsecureAllowHTTP permits an http:// issuer URL for non-localhost hosts.
	// Only set this for trusted in-cluster Kubernetes deployments.
	// Production deployments reachable outside the cluster MUST use https://.
	InsecureAllowHTTP bool `json:"insecure_allow_http,omitempty" yaml:"insecure_allow_http,omitempty"`
}

// subjectClaimPattern is the allowed shape for SubjectClaim: a claim-name token
// (letter/underscore start, then letters/digits/underscores). It must stay in
// sync with the CEL rule on the operator CRD field
// (cmd/thv-operator/api/v1beta1 OIDCUpstreamConfig.SubjectClaim) so the Go and
// CRD layers reject the same values.
var subjectClaimPattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// Validate checks that OIDCConfig has all required fields and valid values,
// respecting c.InsecureAllowHTTP when set.
func (c *OIDCConfig) Validate() error {
	return c.ValidateWithInsecure(c.InsecureAllowHTTP)
}

// ValidateWithInsecure is like Validate but allows http:// issuer URLs for
// non-localhost hosts when insecureAllowHTTP is true (trusted in-cluster deployments).
func (c *OIDCConfig) ValidateWithInsecure(insecureAllowHTTP bool) error {
	if c.Issuer == "" {
		return errors.New("issuer is required for OIDC providers")
	}
	if err := networking.ValidateEndpointURLWithInsecure(c.Issuer, insecureAllowHTTP); err != nil {
		return fmt.Errorf("invalid issuer URL: %w", err)
	}
	// SubjectClaim is optional (empty defaults to "sub"). When set, require a
	// claim-name shape: the claim is looked up verbatim, so values like "oid.sub"
	// or "oid " can never match a real top-level claim. Rejecting at startup here
	// (mirroring the CRD's CEL rule) avoids a silent miss at first login.
	if c.SubjectClaim != "" && !subjectClaimPattern.MatchString(c.SubjectClaim) {
		return fmt.Errorf(
			"subject_claim %q must be a claim name: start with a letter or "+
				"underscore and use only letters, digits, and underscores",
			c.SubjectClaim)
	}
	return c.CommonOAuthConfig.ValidateWithInsecure(insecureAllowHTTP)
}

// ErrNonceMismatch is returned when the nonce claim in the ID token does not match
// the expected nonce from the authorization request.
var ErrNonceMismatch = errors.New("ID token nonce does not match expected value")

// ErrSubjectMismatch is returned when the resolved subject of a refreshed ID
// token (the configured SubjectClaim, or "sub" by default) does not match the
// expected subject from the original token response.
// Per OIDC Core Section 12.2, the sub claim MUST be identical across refreshes.
var ErrSubjectMismatch = errors.New("ID token subject does not match expected value")

// ErrIDTokenInvalid is wrapped by the error a refresh returns when the
// refreshed ID token fails validation (signature, issuer, audience or expiry),
// so callers can tell it from a transport or token endpoint failure with
// errors.Is.
var ErrIDTokenInvalid = errors.New("ID token validation failed")

// ErrNonceMissing is returned when the ID token does not contain a nonce claim
// but one was expected (because a nonce was sent in the authorization request).
var ErrNonceMissing = errors.New("ID token missing nonce claim when nonce was expected")

// OIDCProviderImpl implements OAuth2Provider for OIDC-compliant identity providers.
// It embeds BaseOAuth2Provider to share common OAuth 2.0 logic while adding
// OIDC-specific functionality like discovery and ID token validation.
// The ResolveIdentity method is overridden to validate ID tokens per OIDC spec.
type OIDCProviderImpl struct {
	*BaseOAuth2Provider                                   // Embed for shared OAuth 2.0 logic
	oidcConfig          *OIDCConfig                       // Store original OIDC config (Issuer + common OAuth fields)
	endpoints           *oauthproto.OIDCDiscoveryDocument // Discovered endpoints for security validation
	// idp builds the ID token verifier for a replacement client_id; the
	// verifier itself lives in the embedded client state, paired with the
	// client whose aud it checks.
	idp *oidc.Provider
}

// Compile-time check that the embedded *BaseOAuth2Provider keeps promoting
// CloseIdleConnections, which (*server).CloseIdleConnections reaches by type
// assertion. It does not pin the behavior — a method declared here would shadow
// the promoted one and still satisfy this — so
// TestServer_Close_DrainsRealOIDCUpstream is the actual guard.
var _ IdleConnectionCloser = (*OIDCProviderImpl)(nil)

// OIDCProviderOption configures an OIDCProvider.
type OIDCProviderOption func(*OIDCProviderImpl)

// WithHTTPClient sets a custom HTTP client for the provider. See
// WithOAuth2HTTPClient, which carries the same ownership and config-supersession
// rules.
func WithHTTPClient(client *http.Client) OIDCProviderOption {
	return func(p *OIDCProviderImpl) {
		p.httpClient = client
		p.ownsHTTPClient = false
	}
}

// WithNonce adds an OIDC nonce parameter to the authorization request.
// The nonce is used to associate a client session with an ID Token and to
// prevent replay attacks. See OIDC Core Section 3.1.2.1.
func WithNonce(nonce string) AuthorizationOption {
	return WithAdditionalParams(map[string]string{"nonce": nonce})
}

// NewOIDCProvider creates a new OIDC provider.
// It performs OIDC discovery to fetch endpoints and then constructs the
// underlying OAuth2 configuration from the discovered endpoints.
func NewOIDCProvider(
	ctx context.Context,
	config *OIDCConfig,
	opts ...OIDCProviderOption,
) (_ *OIDCProviderImpl, retErr error) {
	if config == nil {
		return nil, errors.New("config is required")
	}

	// Validate OIDC config
	if err := config.ValidateWithInsecure(config.InsecureAllowHTTP); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	slog.Debug("creating OIDC provider",
		"issuer", config.Issuer,
		"client_id", config.ClientID,
	)

	p := &OIDCProviderImpl{
		oidcConfig: config,
		// config will be set after discovery
		BaseOAuth2Provider: &BaseOAuth2Provider{},
	}

	// Apply OIDC-specific options before building the default HTTP client, so a
	// caller that injects one does not pay for a discarded transport (nor for
	// reading the CA bundle) on every construction.
	for _, opt := range opts {
		opt(p)
	}

	if p.httpClient == nil {
		// Create HTTP client for the issuer host
		issuerURL, _ := url.Parse(config.Issuer) // Error already checked in ValidateWithInsecure()
		httpClient, err := newHTTPClientForHost(
			issuerURL.Host, config.AllowPrivateIPs, config.InsecureAllowHTTP, config.CAFilePath)
		if err != nil {
			return nil, fmt.Errorf("failed to create HTTP client: %w", err)
		}
		p.httpClient = httpClient
		p.ownsHTTPClient = true
		// Discovery below runs before any later failure (bad claims, an invalid
		// discovery document, a missing openid scope), so a failed construction
		// otherwise abandons a client with a pooled connection that no caller
		// can reach — nothing is returned to call CloseIdleConnections on.
		defer func() {
			if retErr != nil {
				p.CloseIdleConnections()
			}
		}()
	} else if err := checkInjectedClientCABundle(config.CAFilePath); err != nil {
		return nil, err
	}

	// Use go-oidc for discovery - inject custom HTTP client via context
	ctx = oidc.ClientContext(ctx, p.httpClient)
	oidcProvider, endpoints, err := discoverProvider(ctx, config)
	if err != nil {
		return nil, err
	}

	// Security validation - go-oidc doesn't check endpoint origins
	if err := validateDiscoveryDocument(endpoints, config.Issuer, config.InsecureAllowHTTP); err != nil {
		return nil, fmt.Errorf("invalid discovery document: %w", err)
	}

	p.endpoints = endpoints

	// Determine scopes: use configured or OIDC defaults
	scopes := config.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}

	// Validate that openid scope is present for OIDC provider.
	// Per OIDC Core, openid scope is mandatory for ID tokens. Without it, the IDP
	// won't return an ID token, but OIDCProviderImpl requires one for identity resolution.
	if !slices.Contains(scopes, "openid") {
		return nil, errors.New("openid scope is required for OIDC provider; use BaseOAuth2Provider for pure OAuth 2.0 flows")
	}

	// Now create OAuth2Config from discovered endpoints + OIDC config.
	// This allows the embedded BaseOAuth2Provider to use the discovered endpoints
	// for token requests while preserving the original OIDC config.
	// Note: UserInfoEndpoint is stored in p.endpoints, not in OAuth2Config.
	// Copy the full CommonOAuthConfig so that all fields (including
	// AdditionalAuthorizationParams and any future additions) propagate
	// to the embedded BaseOAuth2Provider. Override Scopes since OIDC
	// applies default scope logic above.
	commonCfg := config.CommonOAuthConfig
	commonCfg.Scopes = scopes
	oauth2Config := &OAuth2Config{
		CommonOAuthConfig:     commonCfg,
		AuthorizationEndpoint: p.endpoints.AuthorizationEndpoint,
		TokenEndpoint:         p.endpoints.TokenEndpoint,
		AllowPrivateIPs:       config.AllowPrivateIPs,
	}
	p.config = oauth2Config

	// AuthStyle is derived from the negotiated token_endpoint_auth_method rather
	// than auto-detected; an empty method keeps credentials in the request body.
	// See authStyleFromMethod.
	authStyle, err := authStyleFromMethod(config.TokenEndpointAuthMethod)
	if err != nil {
		return nil, err
	}

	// Create the oauth2.Config for use with golang.org/x/oauth2 library, using
	// go-oidc's discovered endpoints.
	providerEndpoint := oidcProvider.Endpoint()
	clientCfg := &oauth2.Config{
		ClientID:     config.ClientID,
		ClientSecret: config.ClientSecret,
		RedirectURL:  config.RedirectURI,
		Scopes:       scopes,
		Endpoint: oauth2.Endpoint{
			AuthURL:   providerEndpoint.AuthURL,
			TokenURL:  providerEndpoint.TokenURL,
			AuthStyle: authStyle,
		},
	}

	// Use go-oidc's built-in verifier for ID token validation
	p.idp = oidcProvider
	p.client.Store(&clientState{
		oauth2:   clientCfg,
		verifier: oidcProvider.Verifier(&oidc.Config{ClientID: config.ClientID}),
	})

	slog.Debug("oidc provider created successfully",
		"issuer", p.endpoints.Issuer,
		"pkce_supported", p.supportsPKCE(),
		"id_token_validation_enabled", p.client.Load().verifier != nil,
	)

	return p, nil
}

// UpdateClientCredentials replaces the client and the ID token verifier,
// whose audience check is bound to the client_id, as one state, so a request
// that loaded the previous client checks its ID token with the previous
// verifier. Credentials are presented according to
// creds.TokenEndpointAuthMethod, using the same mapping as NewOIDCProvider;
// an unsupported method returns an error and leaves the current client in
// place. The endpoints stay the discovered ones.
func (p *OIDCProviderImpl) UpdateClientCredentials(creds ClientCredentials) error {
	authStyle, err := authStyleFromMethod(creds.TokenEndpointAuthMethod)
	if err != nil {
		return err
	}
	var newVerifier func(string) *oidc.IDTokenVerifier
	if p.idp != nil {
		newVerifier = func(clientID string) *oidc.IDTokenVerifier {
			return p.idp.Verifier(&oidc.Config{ClientID: clientID})
		}
	}
	return p.swapClient(creds, authStyle, false, newVerifier)
}

// Type returns the provider type.
func (*OIDCProviderImpl) Type() ProviderType {
	return ProviderTypeOIDC
}

// ExchangeCodeForIdentity exchanges an authorization code for tokens and validates
// the ID token (including nonce) in a single atomic operation.
// Per OIDC Core Section 3.1.3.3, the ID token MUST be present. The nonce is validated
// against the ID token to prevent replay attacks (Section 3.1.3.7).
func (p *OIDCProviderImpl) ExchangeCodeForIdentity(
	ctx context.Context, code, codeVerifier, nonce string,
) (*Identity, error) {
	if p.endpoints == nil {
		return nil, errors.New("OIDC endpoints not discovered")
	}

	// OIDC resolves identity from the validated ID token, not the token response
	// body, so the extracted identity return value is intentionally discarded.
	// Defense-in-depth: warn if the OAuth2 base config carries a non-nil
	// IdentityFromToken — the field is structurally absent on the OIDC CRD type
	// today, but a future config-loader bug or hand-built runtime config could
	// silently drop the operator's intent without this signal.
	if p.config.IdentityFromToken != nil {
		slog.Debug("OIDC provider ignoring IdentityFromToken; identity is resolved from the validated ID token")
	}
	client := p.client.Load()
	exchanged, err := p.exchangeCodeForTokensWith(ctx, client, code, codeVerifier)
	if err != nil {
		return nil, err
	}

	// OIDC-specific: ID token MUST be present per Section 3.1.3.3.
	if exchanged.tokens.IDToken == "" {
		return nil, fmt.Errorf("%w: ID token required for OIDC provider", ErrIdentityResolutionFailed)
	}

	// Validate ID token with nonce in a single pass — no double-validation.
	validatedToken, err := p.validateIDToken(ctx, client, exchanged.tokens.IDToken, nonce)
	if err != nil {
		slog.Debug("id token validation failed", "error", err)
		return nil, fmt.Errorf("%w: %w", ErrIdentityResolutionFailed, err)
	}

	slog.Debug("authorization code exchange successful",
		"has_refresh_token", exchanged.tokens.RefreshToken != "",
		"has_id_token", exchanged.tokens.IDToken != "",
		"expires_at", expiresAtLogValue(exchanged.tokens.ExpiresAt),
	)

	// Extract optional standard claims (name, email) from ID token
	var idClaims struct {
		Name  string `json:"name"`
		Email string `json:"email"`
	}
	// Best-effort: if claims extraction fails, we still have the subject
	if err := validatedToken.Claims(&idClaims); err != nil {
		slog.Warn("failed to extract optional claims from ID token",
			"error", err,
		)
	}

	subject, err := p.resolveSubject(validatedToken)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIdentityResolutionFailed, err)
	}

	// Capture all ID-token claims for downstream authorization inputs. Best-effort:
	// the subject/name/email above are already resolved, so a claims-extraction
	// failure only loses the enrichment, it does not fail the login.
	var allClaims map[string]any
	if err := validatedToken.Claims(&allClaims); err != nil {
		slog.Warn("failed to extract full claims from ID token for authorization inputs",
			"error", err,
		)
	}

	return &Identity{
		Tokens:              exchanged.tokens,
		Subject:             subject,
		Name:                idClaims.Name,
		Email:               idClaims.Email,
		Claims:              allClaims,
		VerifiedIssuer:      validatedToken.Issuer,
		VerifiedSubject:     validatedToken.Subject,
		VerifiedStableClaim: p.subjectClaimName(),
		VerifiedStableValue: subject,
	}, nil
}

// DefaultSubjectClaim is the ID-token claim an OIDC upstream keys users on when
// no subject claim is configured.
const DefaultSubjectClaim = "sub"

// subjectClaimName returns the ID-token claim this upstream keys users on.
func (p *OIDCProviderImpl) subjectClaimName() string {
	return cmp.Or(p.oidcConfig.SubjectClaim, DefaultSubjectClaim)
}

// resolveSubject returns the upstream subject for the validated ID token.
// When SubjectClaim is unset or "sub", it uses the standard OIDC subject.
// Otherwise it extracts the named claim as a non-empty string. It fails loud
// if the claim is missing, empty, or not a string rather than falling back to
// "sub" — a silent fallback would key the user under the wrong identifier.
func (p *OIDCProviderImpl) resolveSubject(token *oidc.IDToken) (string, error) {
	claim := p.subjectClaimName()
	if claim == DefaultSubjectClaim {
		return token.Subject, nil
	}

	var allClaims map[string]any
	if err := token.Claims(&allClaims); err != nil {
		return "", fmt.Errorf("extracting claims for subject claim %q: %w", claim, err)
	}

	raw, ok := allClaims[claim]
	if !ok {
		return "", fmt.Errorf("configured subject claim %q not present in ID token", claim)
	}
	value, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("configured subject claim %q is not a string", claim)
	}
	if value == "" {
		return "", fmt.Errorf("configured subject claim %q is empty", claim)
	}
	return value, nil
}

// validateRefreshedIDToken verifies the ID token returned by a successful
// refresh exchange. Transient JWKS/network failures are retried in place so
// the already-consumed refresh token is not replayed. If every attempt is
// still a transient fetch failure, the unvalidated ID token is dropped and
// (nil, nil) is returned so the caller can keep the new access/refresh tokens
// (the storage layer already carries forward the previous ID token when the
// new one is empty). Permanent verification failures still fail closed.
func (p *OIDCProviderImpl) validateRefreshedIDToken(
	ctx context.Context, client *clientState, tokens *Tokens,
) (*oidc.IDToken, error) {
	var lastErr error
	for attempt := 1; attempt <= idTokenValidationAttempts; attempt++ {
		token, err := p.validateIDToken(ctx, client, tokens.IDToken, "")
		if err == nil {
			return token, nil
		}
		lastErr = err
		if !isTransientIDTokenValidationError(err) {
			return nil, fmt.Errorf("%w: %w", ErrIDTokenInvalid, err)
		}
		slog.Warn("transient ID token validation failure after token refresh; retrying without re-exchanging",
			"attempt", attempt,
			"error", err,
		)
	}

	// The token endpoint already succeeded and, for rotating refresh tokens,
	// consumed the grant. Returning an error here would make the caller retry
	// the exchange with the old token and get invalid_grant (#6194). Drop the
	// unvalidated ID token rather than using it; access and refresh tokens
	// still came from the trusted token endpoint.
	slog.Warn("ID token validation failed after token refresh; dropping unvalidated ID token to preserve rotated refresh token",
		"error", lastErr,
	)
	tokens.IDToken = ""
	return nil, nil
}

// isTransientIDTokenValidationError reports whether ID-token verification
// failed because keys could not be fetched, not because the token itself was
// rejected. Permanent failures (bad signature, missing/mismatched nonce) must
// not be retried or bypassed.
func isTransientIDTokenValidationError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrNonceMismatch) || errors.Is(err, ErrNonceMissing) || errors.Is(err, ErrSubjectMismatch) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	// go-oidc wraps a JWKS HTTP failure as "fetching keys oidc: get keys failed".
	msg := err.Error()
	return strings.Contains(msg, "fetching keys") || strings.Contains(msg, "get keys failed")
}

// validateIDToken validates an ID token with the verifier of the client that
// obtained it and returns the parsed token.
func (*OIDCProviderImpl) validateIDToken(
	ctx context.Context, client *clientState, idToken, nonce string,
) (*oidc.IDToken, error) {
	verifier := client.verifier
	if verifier == nil {
		return nil, errors.New("ID token verifier not initialized")
	}

	token, err := verifier.Verify(ctx, idToken)
	if err != nil {
		return nil, fmt.Errorf("failed to verify ID token: %w", err)
	}

	// Validate nonce if expected (was sent in authorization request).
	// This ensures that when a nonce is provided, the token MUST contain it
	// and it MUST match, preventing replay attacks.
	if nonce != "" {
		if token.Nonce == "" {
			return nil, ErrNonceMissing
		}
		if token.Nonce != nonce {
			return nil, ErrNonceMismatch
		}
	}

	return token, nil
}

var _ ResponseIssuerReporter = (*OIDCProviderImpl)(nil)

// AuthorizationResponseIssuer returns the issuer of the discovery document,
// which validateDiscoveryDocument has checked against the configured issuer,
// and whether the document advertises authorization_response_iss_parameter_supported.
func (p *OIDCProviderImpl) AuthorizationResponseIssuer() (string, bool) {
	if p.endpoints == nil {
		return "", false
	}
	return p.endpoints.Issuer, p.endpoints.AuthorizationResponseIssParameterSupported
}

// supportsPKCE checks if the provider advertises S256 PKCE support.
func (p *OIDCProviderImpl) supportsPKCE() bool {
	if p.endpoints == nil {
		return false
	}
	return p.endpoints.SupportsPKCE()
}

// AuthorizationURL builds the URL to redirect the user to the upstream IDP.
// This overrides the base implementation to require discovered endpoints and
// log OIDC-specific parameters (nonce).
func (p *OIDCProviderImpl) AuthorizationURL(state, codeChallenge string, opts ...AuthorizationOption) (string, error) {
	if p.endpoints == nil {
		return "", errors.New("OIDC endpoints not discovered")
	}

	// Apply authorization options to extract nonce for logging
	authOpts := &authorizationOptions{}
	for _, opt := range opts {
		opt(authOpts)
	}

	// Extract nonce from additionalParams if present
	nonce := ""
	if authOpts.additionalParams != nil {
		nonce = authOpts.additionalParams["nonce"]
	}

	slog.Debug("building authorization URL",
		"authorization_endpoint", p.endpoints.AuthorizationEndpoint,
		"has_pkce", codeChallenge != "",
		"has_nonce", nonce != "",
	)

	// PKCE: Per RFC 7636 Section 5, clients SHOULD send PKCE parameters to all
	// servers regardless of whether they advertise support. Servers that don't
	// support PKCE will simply ignore the parameters.
	if codeChallenge != "" && !p.supportsPKCE() {
		slog.Debug("sending PKCE to provider that does not advertise S256 support (per RFC 7636 Section 5)")
	}

	// Use the base implementation which uses oauth2Config (scopes already configured)
	return p.buildAuthorizationURL(state, codeChallenge, opts...)
}

// RefreshTokens refreshes the upstream IDP tokens.
// This overrides the base implementation to add OIDC-specific ID token validation.
// After a successful token-endpoint exchange, ID-token verification is retried
// on transient JWKS/network failures so a rotating refresh token is not
// replayed. If verification still cannot fetch keys, the unvalidated ID token
// is dropped and the new access/refresh tokens are returned; the storage layer
// carries forward the previous ID token when the new one is empty.
func (p *OIDCProviderImpl) RefreshTokens(ctx context.Context, refreshToken, expectedSubject string) (*Tokens, error) {
	if p.endpoints == nil {
		return nil, errors.New("OIDC endpoints not discovered")
	}

	slog.Debug("refreshing tokens",
		"token_endpoint", p.endpoints.TokenEndpoint,
	)

	// Use base provider's implementation for token refresh, with the client
	// whose verifier checks the refreshed ID token.
	client := p.client.Load()
	tokens, err := p.refreshTokensWith(ctx, client, refreshToken)
	if err != nil {
		return nil, err
	}

	// OIDC-specific: Validate ID token if present.
	// Per OIDC Core Section 12.2, refresh responses MAY include a new ID token
	// (unlike ExchangeCodeForIdentity where it's required per Section 3.1.3.3).
	// Nonce validation is intentionally omitted: Section 12.2 states that
	// refreshed ID tokens SHOULD NOT contain a nonce claim, and no new
	// authorization request exists to provide an expected nonce value.
	// Full nonce validation occurs in ExchangeCodeForIdentity during the initial auth flow.
	if tokens.IDToken != "" && client.verifier != nil {
		token, err := p.validateRefreshedIDToken(ctx, client, tokens)
		if err != nil {
			return nil, err
		}
		if token != nil {
			// The stored expectedSubject is the resolved subject (SubjectClaim, or
			// "sub" by default). Resolve the refreshed token through the same path
			// before comparing — comparing the raw "sub" would wrongly reject a
			// refresh whenever a non-"sub" SubjectClaim is configured. OIDC Core
			// Section 12.2 still holds: for the default "sub" this is identical to
			// the original, and a custom claim must likewise be identical.
			refreshedSubject, err := p.resolveSubject(token)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrIdentityResolutionFailed, err)
			}
			if expectedSubject != "" && refreshedSubject != expectedSubject {
				return nil, ErrSubjectMismatch
			}
		}
	}

	slog.Debug("token refresh successful",
		"has_new_refresh_token", tokens.RefreshToken != "",
		"expires_at", expiresAtLogValue(tokens.ExpiresAt),
	)

	return tokens, nil
}

// discoverProvider retains the legacy discovery path unless metadata was resolved
// at startup. ProviderConfig does not filter algorithms like NewProvider does,
// so apply the same asymmetric allowlist before constructing its verifier.
func discoverProvider(ctx context.Context, config *OIDCConfig) (*oidc.Provider, *oauthproto.OIDCDiscoveryDocument, error) {
	endpoints := &oauthproto.OIDCDiscoveryDocument{}
	if config.DiscoveryMetadata == nil {
		provider, err := oidc.NewProvider(ctx, config.Issuer)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to discover OIDC endpoints: %w", err)
		}
		if err := provider.Claims(endpoints); err != nil {
			return nil, nil, fmt.Errorf("failed to extract provider claims: %w", err)
		}
		return provider, endpoints, nil
	}
	md := config.DiscoveryMetadata
	if !oauthproto.IssuersEqual(config.Issuer, md.Issuer) {
		return nil, nil, fmt.Errorf("discovery metadata issuer mismatch")
	}
	endpoints.AuthorizationServerMetadata = *md
	endpoints.IDTokenSigningAlgValuesSupported = slices.Clone(md.IDTokenSigningAlgsSupported)
	var algorithms []string
	for _, alg := range md.IDTokenSigningAlgsSupported {
		switch alg {
		case oidc.RS256, oidc.RS384, oidc.RS512, oidc.ES256, oidc.ES384, oidc.ES512,
			oidc.PS256, oidc.PS384, oidc.PS512, oidc.EdDSA:
			algorithms = append(algorithms, alg)
		}
	}
	provider := (&oidc.ProviderConfig{
		IssuerURL: md.Issuer, AuthURL: md.AuthorizationEndpoint, TokenURL: md.TokenEndpoint,
		JWKSURL: md.JWKSURI, UserInfoURL: md.UserinfoEndpoint, Algorithms: algorithms,
	}).NewProvider(ctx)
	return provider, endpoints, nil
}

// validateDiscoveryDocument checks required OIDC fields and endpoint origins.
// The discovery or supplied-metadata path checks issuer identity beforehand.
func validateDiscoveryDocument(doc *oauthproto.OIDCDiscoveryDocument, expectedIssuer string, insecureAllowHTTP bool) error {
	// Validate required OIDC fields per spec
	if err := doc.Validate(true); err != nil {
		return err
	}

	// Security: validate that discovered endpoints use secure schemes.
	// This prevents a malicious discovery document from redirecting requests to attacker-controlled servers.
	if err := validateEndpointOrigin(doc.AuthorizationEndpoint, expectedIssuer, insecureAllowHTTP); err != nil {
		return fmt.Errorf("authorization_endpoint origin mismatch: %w", err)
	}

	if err := validateEndpointOrigin(doc.TokenEndpoint, expectedIssuer, insecureAllowHTTP); err != nil {
		return fmt.Errorf("token_endpoint origin mismatch: %w", err)
	}

	// Optional endpoints - only validate if present
	if doc.UserinfoEndpoint != "" {
		if err := validateEndpointOrigin(doc.UserinfoEndpoint, expectedIssuer, insecureAllowHTTP); err != nil {
			return fmt.Errorf("userinfo_endpoint origin mismatch: %w", err)
		}
	}

	if doc.JWKSURI != "" {
		if err := validateEndpointOrigin(doc.JWKSURI, expectedIssuer, insecureAllowHTTP); err != nil {
			return fmt.Errorf("jwks_uri origin mismatch: %w", err)
		}
	}

	return nil
}

// validateEndpointOrigin validates that an endpoint URL uses a secure scheme relative to the issuer.
//
// This function enforces scheme consistency (HTTPS for production, HTTP allowed for localhost testing)
// but does NOT enforce host matching. Major identity providers like Google, Microsoft, and others
// commonly use different hosts/domains for their OAuth endpoints:
//   - Google: issuer=accounts.google.com, token_endpoint=oauth2.googleapis.com
//   - Microsoft: issuer=login.microsoftonline.com, various endpoint hosts
//
// The OIDC Discovery spec (https://openid.net/specs/openid-connect-discovery-1_0.html) and
// RFC 8414 (OAuth Authorization Server Metadata) do not require endpoints to be on the same
// host as the issuer. The security model relies on:
//  1. The discovery document being fetched over HTTPS from the configured issuer
//  2. TLS certificate validation ensuring we're talking to the real issuer
//  3. The issuer being a trusted party that controls its own discovery document
//
// If an attacker could compromise the HTTPS connection to the issuer or the issuer itself,
// host validation would provide no additional protection since the attacker controls the
// discovery document contents.
//
// When insecureAllowHTTP is true, HTTP endpoints are permitted for non-localhost issuers.
// This is intended for in-cluster development environments (e.g. a Dex instance in a
// kind cluster) where both issuer and endpoints are served over plain HTTP. Never set
// this in production.
func validateEndpointOrigin(endpoint, issuer string, insecureAllowHTTP bool) error {
	endpointURL, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("invalid endpoint URL: %w", err)
	}

	issuerURL, err := url.Parse(issuer)
	if err != nil {
		return fmt.Errorf("invalid issuer URL: %w", err)
	}

	// For localhost issuers (development/testing), allow HTTP schemes and any localhost endpoint
	if networking.IsLocalhost(issuerURL.Host) {
		// Endpoint must also be localhost when issuer is localhost
		if !networking.IsLocalhost(endpointURL.Host) {
			return fmt.Errorf("host mismatch: issuer is localhost but endpoint host is %q", endpointURL.Host)
		}
		// For localhost, we allow both HTTP and HTTPS, no further validation needed
		return nil
	}

	// insecureAllowHTTP permits HTTP for trusted in-cluster deployments (e.g. Dex in kind).
	if insecureAllowHTTP {
		return nil
	}

	// For production issuers, enforce HTTPS on endpoints
	// This prevents protocol downgrade attacks where a malicious discovery document
	// could redirect token requests to an HTTP endpoint, exposing credentials
	if endpointURL.Scheme != networking.HttpsScheme {
		return fmt.Errorf(
			"scheme mismatch: issuer uses HTTPS but endpoint uses %q "+
				"(all endpoints must use HTTPS for non-localhost issuers)",
			endpointURL.Scheme)
	}

	// No host validation - the discovery document comes from a trusted HTTPS source
	// and major providers legitimately use different hosts for different endpoints
	return nil
}
