// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oauthproto

import "time"

// Idle-connection-pool bounds for the hand-built HTTP transports in this
// package (NewDefaultDCRClient, buildDiscoveryHTTPClient). They mirror the
// bounds pkg/networking.Build applies via networking.SetIdleConnBounds; a zero
// IdleConnTimeout never expires a pooled connection, pinning a socket and its
// goroutine pair for the process lifetime. Keep these values in sync with
// networking's Build bounds by hand.
const (
	idleConnTimeout     = 90 * time.Second
	maxIdleConns        = 100
	maxIdleConnsPerHost = 4
)

// Well-known endpoint paths as defined by RFC 8414, OpenID Connect Discovery 1.0, and RFC 9728.
const (
	// WellKnownOIDCPath is the standard OIDC discovery endpoint path
	// per OpenID Connect Discovery 1.0 specification.
	WellKnownOIDCPath = "/.well-known/openid-configuration"

	// WellKnownOAuthServerPath is the standard OAuth authorization server metadata endpoint path
	// per RFC 8414 (OAuth 2.0 Authorization Server Metadata).
	WellKnownOAuthServerPath = "/.well-known/oauth-authorization-server"

	// WellKnownOAuthResourcePath is the RFC 9728 standard path for OAuth Protected Resource metadata.
	// Per RFC 9728 Section 3, this endpoint and any subpaths under it should be accessible
	// without authentication to enable OIDC/OAuth discovery.
	WellKnownOAuthResourcePath = "/.well-known/oauth-protected-resource"
)

// Grant types as defined by RFC 6749.
const (
	// GrantTypeClientCredentials is the client credentials grant (RFC 6749 Section 4.4).
	GrantTypeClientCredentials = "client_credentials"

	// GrantTypeAuthorizationCode is the authorization code grant type (RFC 6749 Section 4.1).
	GrantTypeAuthorizationCode = "authorization_code"

	// GrantTypeRefreshToken is the refresh token grant type (RFC 6749 Section 6).
	GrantTypeRefreshToken = "refresh_token"
)

// Response types as defined by RFC 6749.
const (
	// ResponseTypeCode is the authorization code response type (RFC 6749 Section 4.1.1).
	ResponseTypeCode = "code"
)

// Token endpoint authentication methods as defined by RFC 7591 and
// draft-ietf-oauth-spiffe-client-auth.
//
//nolint:gosec // G101: SPIFFE authentication-method identifiers are protocol constants, not credentials.
const (
	// TokenEndpointAuthMethodNone indicates no client authentication (public clients).
	// Typically used with PKCE for native/mobile applications.
	TokenEndpointAuthMethodNone = "none"

	// TokenEndpointAuthMethodClientSecretBasic sends the client credentials in the
	// HTTP Basic Authorization header at the token endpoint (RFC 6749 Section 2.3.1).
	TokenEndpointAuthMethodClientSecretBasic = "client_secret_basic"

	// TokenEndpointAuthMethodClientSecretPost sends the client credentials in the
	// request body at the token endpoint (RFC 6749 Section 2.3.1).
	TokenEndpointAuthMethodClientSecretPost = "client_secret_post"

	// TokenEndpointAuthMethodPrivateKeyJWT authenticates with a signed client
	// assertion at the token endpoint (RFC 7523).
	TokenEndpointAuthMethodPrivateKeyJWT = "private_key_jwt" //nolint:gosec // G101: RFC 7591 auth-method identifier

	// TokenEndpointAuthMethodSPIFFEX509 authenticates with an X.509-SVID presented
	// in the TLS handshake (draft-ietf-oauth-spiffe-client-auth Section 4).
	TokenEndpointAuthMethodSPIFFEX509 = "spiffe_x509"

	// TokenEndpointAuthMethodSPIFFEJWT authenticates with a JWT-SVID sent as a
	// client assertion (draft-ietf-oauth-spiffe-client-auth Section 4).
	TokenEndpointAuthMethodSPIFFEJWT = "spiffe_jwt"
)

// PKCE (Proof Key for Code Exchange) methods as defined by RFC 7636.
const (
	// PKCEMethodS256 uses SHA-256 hash of the code verifier (recommended).
	PKCEMethodS256 = "S256"
)

// Token type URNs as defined by RFC 8693.
//
//nolint:gosec // G101: these are RFC 8693 token-type URN identifiers, not credentials
const (
	// TokenTypeAccessToken indicates an OAuth 2.0 access token (RFC 8693 Section 3).
	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"

	// TokenTypeIDToken indicates an OpenID Connect ID Token (RFC 8693 Section 3).
	TokenTypeIDToken = "urn:ietf:params:oauth:token-type:id_token"

	// TokenTypeJWT indicates a JSON Web Token (RFC 8693 Section 3).
	TokenTypeJWT = "urn:ietf:params:oauth:token-type:jwt"

	// TokenTypeIDJAG indicates an Identity Assertion JWT Authorization Grant (ID-JAG)
	// as defined by draft-ietf-oauth-identity-assertion-authz-grant. This URN is used
	// as the `requested_token_type` in an RFC 8693 token exchange when the IdP is
	// asked to mint an ID-JAG for a target application.
	TokenTypeIDJAG = "urn:ietf:params:oauth:token-type:id-jag"

	// JWTTypeIDJAG is the JOSE `typ` header value of an ID-JAG, as defined by
	// draft-ietf-oauth-identity-assertion-authz-grant.
	JWTTypeIDJAG = "oauth-id-jag+jwt"

	// JWTTypeWAG is the JOSE typ header value of a Workload Authorization Grant,
	// as defined by draft-carleton-workload-authz-grant-02, Section 5.1.
	JWTTypeWAG = "oauth-wag+jwt"

	// JWTTypeAccessToken is the JOSE typ header value of a JWT access token, as
	// defined by RFC 9068 Section 2.1.
	JWTTypeAccessToken = "at+jwt"

	// TokenTypeRefreshToken indicates an OAuth 2.0 refresh token (RFC 8693 Section 3).
	TokenTypeRefreshToken = "urn:ietf:params:oauth:token-type:refresh_token"
)

// TokenTypeNotApplicable is the RFC 6749 token_type for a response whose
// access_token member is not an access token (RFC 8693 Section 2.2.1), that is,
// a token that cannot be used as a bearer access token. The ID-JAG draft
// requires it on the response that carries an ID-JAG (Section 4.3.4).
const TokenTypeNotApplicable = "N_A"

// ParamIssuedTokenType is the name of the token exchange response parameter that
// carries the type of the issued token (RFC 8693 Section 2.2.1).
const ParamIssuedTokenType = "issued_token_type" //nolint:gosec // G101: RFC 8693 response parameter name, not a credential

// Grant type URNs for token exchange protocols.
//
//nolint:gosec // G101: this is an RFC 8693 grant-type URN identifier, not a credential
const (
	// GrantTypeTokenExchange is the OAuth 2.0 Token Exchange grant type (RFC 8693).
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"

	// GrantTypeJWTBearer is the JWT Bearer grant type (RFC 7523).
	GrantTypeJWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"

	// GrantTypeDeviceCode is the OAuth 2.0 Device Authorization Grant's token
	// grant type (RFC 8628 Section 3.4).
	GrantTypeDeviceCode = "urn:ietf:params:oauth:grant-type:device_code"
)

// JWT authorization grant profile URNs advertised in authorization_grant_profiles_supported
// (draft-ietf-oauth-identity-assertion-authz-grant-06, Section 7.2).
const (
	// GrantProfileIDJAG is the Identity Assertion JWT Authorization Grant profile URN
	// (draft-ietf-oauth-identity-assertion-authz-grant-06, Sections 7.2 and 11.2).
	GrantProfileIDJAG = "urn:ietf:params:oauth:grant-profile:id-jag"

	// GrantProfileWAG is the Workload Authorization Grant profile URN
	// (draft-carleton-workload-authz-grant-02, Sections 8 and 11.2).
	GrantProfileWAG = "urn:ietf:params:oauth:grant-profile:wag"
)

// HTTP client constants.
const (
	// UserAgent is the User-Agent header value sent on all HTTP requests
	// originating from this package and its callers.
	UserAgent = "ToolHive/1.0"
)

// HTTP client and response-handling defaults used by the OAuth grant helpers
// in this package (DoTokenRequest, ParseTokenResponse). Unexported: they are
// implementation defaults shared between grants, not part of the public API.
const (
	defaultHTTPTimeout  = 30 * time.Second
	maxResponseBodySize = 1 << 20 // 1 MiB — matches x/oauth2/internal/token.go.
)

// URL scheme constants.
const (
	// schemeHTTPS is the URL scheme required for all OAuth / OIDC endpoints,
	// except when the host is a loopback address (development). Unexported
	// so the check stays internally consistent within this package.
	schemeHTTPS = "https"
)
