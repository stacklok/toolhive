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

package server

import (
	"context"
	"crypto"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"time"

	josev3 "github.com/go-jose/go-jose/v3"
	"github.com/go-jose/go-jose/v4"
	"github.com/ory/fosite"
	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"

	servercrypto "github.com/stacklok/toolhive/pkg/authserver/server/crypto"
	"github.com/stacklok/toolhive/pkg/authserver/server/keys"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/networking"
)

// Token lifespan bounds for validation.
const (
	// MinAccessTokenLifespan is the minimum allowed access token lifetime.
	MinAccessTokenLifespan = 1 * time.Minute
	// MaxAccessTokenLifespan is the maximum allowed access token lifetime.
	MaxAccessTokenLifespan = 24 * time.Hour
	// MinClientAccessTokenLifespan is the minimum per-client access token
	// lifetime for ID-JAG redemption. exp is signed in whole seconds, rounded
	// down, and expires_in is truncated when the response is written, so a
	// lifetime under about two seconds can produce a token that is already
	// expired, or reports expires_in 0, after its single-use ID-JAG has been
	// consumed.
	MinClientAccessTokenLifespan = 2 * time.Second
	// MinRefreshTokenLifespan is the minimum allowed refresh token lifetime.
	MinRefreshTokenLifespan = 1 * time.Hour
	// MaxRefreshTokenLifespan is the maximum allowed refresh token lifetime (30 days).
	MaxRefreshTokenLifespan = 30 * 24 * time.Hour
	// MinAuthCodeLifespan is the minimum allowed authorization code lifetime.
	MinAuthCodeLifespan = 30 * time.Second
	// MaxAuthCodeLifespan is the maximum allowed authorization code lifetime (RFC 6749 recommends 10 min max).
	MaxAuthCodeLifespan = 10 * time.Minute
	// MaxAssertionLifespan is how far ahead of now a private_key_jwt
	// client_assertion's exp may be. fosite persists the replay marker
	// (Storage.SetClientAssertionJWT) until a deadline derived from the
	// assertion's own exp claim, and neither fosite nor RFC 7523 bounds that
	// value — a client could otherwise set exp decades out and grow
	// replay-tracking storage indefinitely. A client assertion authenticates a
	// single token request, so it has no legitimate reason to expire later. The
	// bound is applied to exp - now, with clientAssertionClockSkew added for a
	// client whose clock runs fast (see ClientAssertionMaxExpiryAhead and
	// ValidateClientAssertionExp). Nothing caps exp - iat.
	MaxAssertionLifespan = 5 * time.Minute
	// clientAssertionClockSkew is how far a private_key_jwt client assertion's
	// exp, iat and nbf may be off from this server's clock.
	clientAssertionClockSkew = 60 * time.Second
	// clientAssertionReplayGrace is extra retention for a client assertion's
	// replay marker past exp + clientAssertionClockSkew. The fallback judges the
	// time claims one last time right after it reserves the jti, so the grace
	// only has to cover the time from that read to the write of the marker. It
	// does not bound the latency of the client lookup or of the jti check, and
	// it does not cover clock differences of more than the grace between
	// replicas sharing Redis, because Redis counts the lifetime from the writing
	// replica's clock.
	clientAssertionReplayGrace = 5 * time.Second
	// ClientAssertionMaxExpiryAhead is how far ahead of now a storage backend
	// accepts a client assertion's exp: MaxAssertionLifespan plus the skew for a
	// client whose clock runs fast.
	ClientAssertionMaxExpiryAhead = MaxAssertionLifespan + clientAssertionClockSkew
	// ClientAssertionMaxMarkerAhead is how far ahead of now a storage backend
	// accepts the replay marker deadline of a client assertion: the deadline of
	// an exp that is ClientAssertionMaxExpiryAhead ahead.
	ClientAssertionMaxMarkerAhead = ClientAssertionMaxExpiryAhead + clientAssertionClockSkew + clientAssertionReplayGrace
	// MaxAssertionJTILength bounds the byte length of a private_key_jwt
	// client_assertion's jti before it's persisted as a replay marker.
	// Comfortably fits UUIDs/ULIDs and typical nonce formats with headroom
	// while capping per-entry storage cost.
	MaxAssertionJTILength = 256
)

// ClientAssertionRetainUntil returns the replay marker deadline of a client
// assertion with the given exp: the time until which a storage backend must
// keep the marker. The server hands this deadline to the backend, which stores
// it as given. An assertion is still accepted for clientAssertionClockSkew after
// its exp, and the grace covers the gap between the last time check and the
// write of the marker.
func ClientAssertionRetainUntil(exp time.Time) time.Time {
	return exp.Add(clientAssertionClockSkew + clientAssertionReplayGrace)
}

// AudienceMatchingStrategy is the single audience-matching rule shared by the
// token endpoint and startup validation: every needle must be covered by a
// haystack entry, by path-prefix matching on parsed URLs. Both use this
// function, so the startup checks and the token endpoint cannot disagree about
// what one audience covers.
func AudienceMatchingStrategy(haystack, needle []string) error {
	return fosite.DefaultAudienceMatchingStrategy(haystack, needle)
}

// RefreshTokenScopes returns the scopes that grant offline access. It is the
// one definition shared by fosite's gating of refresh tokens (the
// authorization_code and resource-owner flows, and the refresh_token grant),
// the exchange-grant rule and startup validation. It equals fosite's default,
// so fosite's behavior does not change. It returns a new slice on every call,
// so a caller cannot change what the next caller sees.
//
// The basis is OIDC Core section 11: offline_access asks for a refresh token
// that stays usable while the user is absent. An exchange grant outlives the
// sign-in session, so opening one needs offline_access granted at sign-in. The
// scope set and the empty-list semantics (an empty list means no gate) are
// those of fosite's canIssueRefreshToken. Where fosite silently omits the
// refresh token from the authorization_code response, the exchange-grant path
// refuses the request, because the refresh token is its only output.
func RefreshTokenScopes() []string {
	return []string{"offline", "offline_access"}
}

// DefaultDeviceCodeInterval is RFC 8628's suggested default minimum interval
// between device-flow polls of the token endpoint, applied whenever
// AuthorizationServerConfig.DeviceCodeInterval / AuthorizationServerParams.DeviceCodeInterval
// is left at its zero value. A zero interval would defeat the interval's
// purpose entirely, so it is never used as the enforced minimum.
const DefaultDeviceCodeInterval = 5 * time.Second

// Values for AuthorizationServerConfig.AccessTokenType and AuthorizationServerParams.AccessTokenType.
const (
	// AccessTokenTypeJWT is the default JOSE "typ" header for JWT access tokens, the value fosite writes.
	AccessTokenTypeJWT = "JWT"
	// AccessTokenTypeATJWT is the RFC 9068 §2.1 media type for JWT access tokens.
	AccessTokenTypeATJWT = "at+jwt"
)

// ValidateAccessTokenType accepts the empty string (meaning AccessTokenTypeJWT),
// AccessTokenTypeJWT and AccessTokenTypeATJWT. Matching is exact and case-sensitive.
func ValidateAccessTokenType(typ string) error {
	switch typ {
	case "", AccessTokenTypeJWT, AccessTokenTypeATJWT:
		return nil
	default:
		return fmt.Errorf("unsupported access token type %q: must be %q or %q", typ, AccessTokenTypeJWT, AccessTokenTypeATJWT)
	}
}

// AuthorizationServerConfig wraps fosite.Config with additional configuration
// for JWT signing and other extensions.
type AuthorizationServerConfig struct {
	*fosite.Config
	SigningKey  *jose.JSONWebKey
	SigningJWKS *jose.JSONWebKeySet
	// AllowedAudiences is the list of valid resource URIs that tokens can be issued for.
	// Per RFC 8707, the "resource" parameter in token requests is validated against this list.
	// Security: An empty list means NO audiences are permitted (secure default).
	AllowedAudiences []string
	// SubjectIdentifierAudiences controls disclosure of the RFC 9493 sub_id claim and the
	// https://toolhive.dev/upstream_subject claim on login-derived access tokens.
	// It is not an access-control or audience-grant setting.
	SubjectIdentifierAudiences []string
	// AccessTokenType is the JOSE "typ" header set on JWT access tokens. It is always
	// AccessTokenTypeJWT or AccessTokenTypeATJWT, never empty: NewAuthorizationServerConfig
	// sets an empty value to AccessTokenTypeJWT. It applies to access tokens only.
	AccessTokenType string
	// ScopesSupported lists the OAuth 2.0 scope values advertised in discovery documents.
	// This is advertised in /.well-known/openid-configuration and
	// /.well-known/oauth-authorization-server discovery endpoints.
	ScopesSupported []string
	// BaselineClientScopes is a baseline set of OAuth 2.0 scopes the DCR handler
	// unions into every newly registered client's scope set. All entries are
	// guaranteed to be a subset of ScopesSupported.
	BaselineClientScopes []string
	// AuthorizationEndpointBaseURL overrides the base URL for the authorization_endpoint
	// in the discovery document. When empty, defaults to the issuer (AccessTokenIssuer).
	AuthorizationEndpointBaseURL string
	// CIMDEnabled indicates that the CIMD storage decorator is active. When true,
	// the discovery document advertises client_id_metadata_document_supported.
	CIMDEnabled bool
	// AllowConfidentialClientRegistration permits DCR of confidential clients. When true,
	// the DCR handler accepts client_secret_basic / client_secret_post and the
	// discovery document advertises them in token_endpoint_auth_methods_supported.
	AllowConfidentialClientRegistration bool
	// AllowPrivateKeyJWTRegistration permits DCR of clients using
	// private_key_jwt authentication. This is independent of confidential-client
	// registration and is used by DCR validation and discovery advertisement.
	AllowPrivateKeyJWTRegistration bool
	// HasStaticConfidentialClients indicates whether any pre-provisioned
	// confidential client exists at startup: a delegate client of any auth
	// method, or a SPIFFE association that allows the JWT-SVID method (a bearer
	// credential) and grants client_credentials. It counts for the
	// cleartext-transport check. It does not drive discovery; see
	// HasStaticSecretClients and HasStaticPrivateKeyJWTClients.
	HasStaticConfidentialClients bool
	// HasStaticSecretClients indicates whether any pre-provisioned delegate
	// client authenticates with a client secret (an empty, client_secret_basic
	// or client_secret_post token endpoint auth method). Discovery advertises
	// the client_secret_* methods when this is true. It is deliberately separate
	// from HasStaticConfidentialClients, which counts private_key_jwt delegates too
	// because the cleartext-transport check does.
	HasStaticSecretClients bool
	// HasStaticPrivateKeyJWTClients indicates whether any pre-provisioned
	// delegate client authenticates with private_key_jwt. Discovery advertises
	// that method and its signing algorithms when this is true.
	HasStaticPrivateKeyJWTClients bool
	// SupportsSPIFFEX509ClientAuthentication reports whether some SPIFFE
	// association enables the spiffe_x509 client authentication method.
	SupportsSPIFFEX509ClientAuthentication bool
	// SupportsSPIFFEJWTClientAuthentication reports whether some SPIFFE
	// association enables the spiffe_jwt client authentication method.
	SupportsSPIFFEJWTClientAuthentication bool
	// SupportsSPIFFEClientCredentialsGrant reports whether some SPIFFE
	// association grants client_credentials. It decides both whether the grant
	// handler is registered and whether discovery advertises the grant.
	SupportsSPIFFEClientCredentialsGrant bool
	// InsecureAllowHTTP permits a non-loopback HTTP issuer. It is incompatible
	// with confidential clients.
	InsecureAllowHTTP bool
	// InsecureAllowConfidentialOverLoopbackHTTP explicitly permits confidential
	// clients with a loopback HTTP issuer.
	InsecureAllowConfidentialOverLoopbackHTTP bool
	// ForceConfidentialRedirectURIs lists redirect URIs that the DCR handler
	// always registers as confidential clients, overriding a requested "none"
	// auth method. See authserver.Config.ForceConfidentialRedirectURIs for the
	// full semantics.
	ForceConfidentialRedirectURIs []string
	// TokenExchangeEnabled indicates whether RFC 8693 is registered and advertised.
	TokenExchangeEnabled bool
	// JWTBearerGrantEnabled indicates that at least one trusted issuer has the
	// RFC 7523 JWT-bearer grant configured. Discovery advertises
	// urn:ietf:params:oauth:grant-type:jwt-bearer in grant_types_supported
	// only when this is true, mirroring how the grant itself is only
	// registered with fosite when true (see buildProvider).
	JWTBearerGrantEnabled bool
	// AuthorizationGrantProfiles lists the JWT authorization grant profile URNs
	// computed from the trusted issuers' accepted assertion types. Discovery
	// copies it into authorization_grant_profiles_supported. Every profile is
	// redeemed through the JWT-bearer grant, so NewAuthorizationServerConfig
	// rejects a non-empty list unless JWTBearerGrantEnabled is true.
	AuthorizationGrantProfiles []string
	// DeviceFlowEnabled indicates that the RFC 8628 device authorization
	// grant is registered and advertised. Discovery advertises
	// urn:ietf:params:oauth:grant-type:device_code in grant_types_supported,
	// and POST /oauth/device_authorization is mounted, only when this is true.
	DeviceFlowEnabled bool
	// NonFatalSecondaryLegs makes a failed non-first leg of a multi-upstream
	// authorization chain non-fatal: the callback records the leg as skipped,
	// continues the walk, and issues the authorization code without it. The first
	// leg, and every check that ties a callback to its browser, stay fatal.
	NonFatalSecondaryLegs bool
	// DeviceCodeInterval is the minimum time a device-flow client must wait
	// between polls of the token endpoint (RFC 8628 Section 3.5), and the
	// value advertised in the device authorization response's "interval"
	// field. Zero is replaced by DefaultDeviceCodeInterval wherever it would
	// otherwise be used as the enforced minimum.
	DeviceCodeInterval time.Duration
	// SPIFFEClientResolver resolves a verified SPIFFE identity to its
	// configured OAuth client for the SPIFFE client-authentication strategy.
	// Nil when no SPIFFE trust is configured; package server cannot import
	// the concrete association registry that backs this resolver
	// (authserver imports server), so the caller supplies it as a closure.
	SPIFFEClientResolver SPIFFEClientResolver
	// SPIFFEX509BundleSource provides X.509 bundles for verifying SPIFFE
	// X.509-SVID client certificates, read by
	// newSPIFFEClientAuthenticationStrategy.
	SPIFFEX509BundleSource x509bundle.Source
	// SPIFFEX509ClientMatcher reports whether a client_id names an association
	// enabled for spiffe_x509. Nil when no SPIFFE trust is configured;
	// required alongside SPIFFEClientResolver and SPIFFEX509BundleSource.
	SPIFFEX509ClientMatcher SPIFFEX509ClientMatcher
	// SPIFFEJWTBundleSource provides JWT bundles for verifying SPIFFE
	// JWT-SVID client assertions, read by newSPIFFEClientAuthenticationStrategy.
	SPIFFEJWTBundleSource jwtbundle.Source
}

// Factory is a constructor which is used to create an OAuth2 endpoint handler.
// NewAuthorizationServer handles consuming the new struct and attaching it
// to the parts of the config that it implements.
//
// The strategy parameter is typed as any because fosite uses different strategy
// interfaces for different flows (e.g., oauth2.CoreStrategy, openid.OpenIDConnectTokenStrategy)
// that do not share a common base interface.
type Factory func(config *AuthorizationServerConfig, storage fosite.Storage, strategy any) (any, error)

// AuthorizationServerParams contains the configuration needed to create an AuthorizationServerConfig.
// This is a minimal subset of the authserver.Config fields needed for OAuth2.
type AuthorizationServerParams struct {
	Issuer               string
	AccessTokenLifespan  time.Duration
	RefreshTokenLifespan time.Duration
	AuthCodeLifespan     time.Duration
	HMACSecrets          *servercrypto.HMACSecrets
	SigningKeyID         string
	SigningKeyAlgorithm  string
	SigningKey           crypto.Signer
	// AdditionalPublicKeys are published in the JWKS alongside the primary
	// signing key, in public form only, so that tokens signed with a
	// previous key remain verifiable during rotation. Typically sourced from
	// keys.KeyProvider.PublicKeys(ctx), which includes the primary signing
	// key itself; the entry matching SigningKeyID is skipped to avoid
	// publishing it twice.
	AdditionalPublicKeys []*keys.PublicKeyData
	// AllowedAudiences is the list of valid resource URIs that tokens can be issued for.
	// Per RFC 8707, the "resource" parameter in token requests is validated against this list.
	// Security: An empty list means NO audiences are permitted (secure default).
	AllowedAudiences []string
	// SubjectIdentifierAudiences controls disclosure of the RFC 9493 sub_id claim and the
	// https://toolhive.dev/upstream_subject claim on login-derived access tokens.
	// It is not an access-control or audience-grant setting.
	SubjectIdentifierAudiences []string
	// AccessTokenType sets the JOSE "typ" header on every JWT access token this server issues;
	// one of AccessTokenTypeJWT (default) or AccessTokenTypeATJWT. An empty value means
	// AccessTokenTypeJWT. It affects access tokens only, never other JWTs the server signs.
	AccessTokenType string
	// ScopesSupported lists the OAuth 2.0 scope values advertised in discovery documents.
	ScopesSupported []string
	// BaselineClientScopes is a baseline set of OAuth 2.0 scopes the DCR handler
	// unions into every newly registered client's scope set. All entries are
	// guaranteed to be a subset of ScopesSupported.
	BaselineClientScopes []string
	// AuthorizationEndpointBaseURL overrides the base URL for the authorization_endpoint
	// in the discovery document. When empty, defaults to Issuer.
	AuthorizationEndpointBaseURL string
	// CIMDEnabled indicates that the CIMD storage decorator is active. When true,
	// the discovery document advertises client_id_metadata_document_supported.
	CIMDEnabled bool
	// AllowConfidentialClientRegistration permits DCR of confidential clients. When true,
	// the DCR handler accepts client_secret_basic / client_secret_post and the
	// discovery document advertises them in token_endpoint_auth_methods_supported.
	AllowConfidentialClientRegistration bool
	// AllowPrivateKeyJWTRegistration permits DCR of clients using
	// private_key_jwt authentication. This is independent of confidential-client
	// registration and is used by DCR validation and discovery advertisement.
	AllowPrivateKeyJWTRegistration bool
	// HasStaticConfidentialClients indicates whether any pre-provisioned
	// confidential client exists at startup: a delegate client of any auth
	// method, or a SPIFFE association that allows the JWT-SVID method (a bearer
	// credential) and grants client_credentials. It counts for the
	// cleartext-transport check. It does not drive discovery; see
	// HasStaticSecretClients and HasStaticPrivateKeyJWTClients.
	HasStaticConfidentialClients bool
	// HasStaticSecretClients indicates whether any pre-provisioned delegate
	// client authenticates with a client secret (an empty, client_secret_basic
	// or client_secret_post token endpoint auth method). Discovery advertises
	// the client_secret_* methods when this is true. It is deliberately separate
	// from HasStaticConfidentialClients, which counts private_key_jwt delegates too
	// because the cleartext-transport check does.
	HasStaticSecretClients bool
	// HasStaticPrivateKeyJWTClients indicates whether any pre-provisioned
	// delegate client authenticates with private_key_jwt. Discovery advertises
	// that method and its signing algorithms when this is true.
	HasStaticPrivateKeyJWTClients bool
	// SupportsSPIFFEX509ClientAuthentication reports whether some SPIFFE
	// association enables the spiffe_x509 client authentication method.
	SupportsSPIFFEX509ClientAuthentication bool
	// SupportsSPIFFEJWTClientAuthentication reports whether some SPIFFE
	// association enables the spiffe_jwt client authentication method.
	SupportsSPIFFEJWTClientAuthentication bool
	// SupportsSPIFFEClientCredentialsGrant reports whether some SPIFFE
	// association grants client_credentials. It decides both whether the grant
	// handler is registered and whether discovery advertises the grant.
	SupportsSPIFFEClientCredentialsGrant bool
	// InsecureAllowHTTP permits a non-loopback HTTP issuer. It is incompatible
	// with confidential clients.
	InsecureAllowHTTP bool
	// InsecureAllowConfidentialOverLoopbackHTTP explicitly permits confidential
	// clients with a loopback HTTP issuer.
	InsecureAllowConfidentialOverLoopbackHTTP bool
	// ForceConfidentialRedirectURIs lists redirect URIs that the DCR handler
	// always registers as confidential clients, overriding a requested "none"
	// auth method. See authserver.Config.ForceConfidentialRedirectURIs for the
	// full semantics.
	ForceConfidentialRedirectURIs []string
	// DisableTokenExchange prevents RFC 8693 registration and advertisement.
	// The zero value preserves the historical enabled behavior.
	DisableTokenExchange bool
	// JWTBearerGrantEnabled indicates that at least one trusted issuer has the
	// RFC 7523 JWT-bearer grant configured. See AuthorizationServerConfig's
	// field of the same name.
	JWTBearerGrantEnabled bool
	// AuthorizationGrantProfiles is the metadata list described on
	// AuthorizationServerConfig's field of the same name.
	AuthorizationGrantProfiles []string
	// DeviceFlowEnabled indicates that the RFC 8628 device authorization
	// grant should be registered and advertised. See AuthorizationServerConfig's
	// field of the same name.
	DeviceFlowEnabled bool
	// NonFatalSecondaryLegs makes a failed non-first chain leg non-fatal. See
	// AuthorizationServerConfig's field of the same name.
	NonFatalSecondaryLegs bool
	// DeviceCodeInterval is the minimum time a device-flow client must wait
	// between polls of the token endpoint. See AuthorizationServerConfig's
	// field of the same name.
	DeviceCodeInterval time.Duration
	// SPIFFEClientResolver resolves a verified SPIFFE identity to its
	// configured OAuth client. Nil when no SPIFFE trust is configured.
	// See the identically named field on AuthorizationServerConfig.
	SPIFFEClientResolver SPIFFEClientResolver
	// SPIFFEX509BundleSource provides X.509 bundles for verifying SPIFFE
	// X.509-SVID client certificates, copied through to
	// AuthorizationServerConfig.
	SPIFFEX509BundleSource x509bundle.Source
	// SPIFFEX509ClientMatcher: see AuthorizationServerConfig.
	SPIFFEX509ClientMatcher SPIFFEX509ClientMatcher
	// SPIFFEJWTBundleSource provides JWT bundles for verifying SPIFFE
	// JWT-SVID client assertions, copied through to AuthorizationServerConfig.
	SPIFFEJWTBundleSource jwtbundle.Source
}

// validateIssuerURL validates that the issuer is a valid URL with http or https scheme
// and no trailing slash. Following the pattern from pkg/config/validation.go.
func validateIssuerURL(issuer string) error {
	if issuer == "" {
		return fmt.Errorf("issuer is required")
	}

	parsedURL, err := url.Parse(issuer)
	if err != nil {
		return fmt.Errorf("issuer is not a valid URL: %w", err)
	}

	if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		return fmt.Errorf("issuer must use http or https scheme")
	}

	if parsedURL.Hostname() == "" {
		return fmt.Errorf("issuer must have a host")
	}

	if strings.HasSuffix(issuer, "/") {
		return fmt.Errorf("issuer must not have a trailing slash")
	}

	return nil
}

// validateAllowedAudiences validates that all allowed audiences are valid RFC 8707 URIs.
func validateAllowedAudiences(audiences []string) error {
	for i, aud := range audiences {
		if err := ValidateAudienceURI(aud); err != nil {
			return fmt.Errorf("allowed audience [%d] %q is invalid: %w", i, aud, err)
		}
	}
	return nil
}

// validateHMACSecrets validates that all HMAC secrets meet the minimum length requirement.
func validateHMACSecrets(secrets *servercrypto.HMACSecrets) error {
	if secrets == nil {
		return fmt.Errorf("HMAC secrets are required")
	}
	if len(secrets.Current) < servercrypto.MinSecretLength {
		return fmt.Errorf("current HMAC secret must be at least %d bytes", servercrypto.MinSecretLength)
	}
	for i, rotated := range secrets.Rotated {
		if len(rotated) < servercrypto.MinSecretLength {
			return fmt.Errorf("rotated HMAC secret [%d] must be at least %d bytes", i, servercrypto.MinSecretLength)
		}
	}
	return nil
}

// validateTokenLifespans validates that token lifespans are within allowed bounds.
func validateTokenLifespans(cfg *AuthorizationServerParams) error {
	if cfg.AccessTokenLifespan < MinAccessTokenLifespan || cfg.AccessTokenLifespan > MaxAccessTokenLifespan {
		return fmt.Errorf("access token lifespan must be between %v and %v", MinAccessTokenLifespan, MaxAccessTokenLifespan)
	}
	if cfg.RefreshTokenLifespan < MinRefreshTokenLifespan || cfg.RefreshTokenLifespan > MaxRefreshTokenLifespan {
		return fmt.Errorf("refresh token lifespan must be between %v and %v", MinRefreshTokenLifespan, MaxRefreshTokenLifespan)
	}
	if cfg.AuthCodeLifespan < MinAuthCodeLifespan || cfg.AuthCodeLifespan > MaxAuthCodeLifespan {
		return fmt.Errorf("authorization code lifespan must be between %v and %v", MinAuthCodeLifespan, MaxAuthCodeLifespan)
	}
	return nil
}

// ValidateConfidentialClientTransport rejects cleartext HTTP configurations
// when any confidential client is enabled, whether it is admitted through DCR
// or statically declared. Statically declared delegate clients always count,
// regardless of their authentication method, as do SPIFFE associations that
// allow the JWT-SVID method and grant client_credentials.
func ValidateConfidentialClientTransport(
	allowConfidential, insecureAllowHTTP bool,
	issuer string, insecureAllowConfidentialOverLoopbackHTTP bool,
) error {
	if !allowConfidential {
		return nil
	}
	if insecureAllowHTTP {
		return fmt.Errorf("confidential clients (allow_confidential_client_registration, " +
			"delegate clients or JWT-SVID SPIFFE associations " +
			"that grant client_credentials) " +
			"cannot be combined with insecure_allow_http: " +
			"client credentials, authorization codes and tokens would cross cleartext HTTP")
	}
	parsed, err := url.Parse(issuer)
	if err != nil {
		return fmt.Errorf("confidential clients require a valid issuer URL")
	}
	if parsed.Scheme != "http" {
		return nil
	}
	// Mirrors the query/fragment/userinfo shape validateIssuerURLCore enforces
	// (pkg/authserver/config.go) for the same reasons: an issuer identifier
	// with any of these is malformed under RFC 8414 §2 regardless of scheme,
	// and this function is the sole transport authority for the loopback
	// opt-in path once a caller reaches it directly.
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("confidential clients require a valid issuer URL")
	}
	if insecureAllowConfidentialOverLoopbackHTTP && !networking.IsLocalhost(parsed.Host) {
		return fmt.Errorf("confidential clients (allow_confidential_client_registration, " +
			"delegate clients or JWT-SVID SPIFFE associations " +
			"that grant client_credentials) " +
			"cannot use the loopback HTTP opt-in with a non-loopback issuer: " +
			"client credentials, authorization codes and tokens would cross cleartext HTTP")
	}
	if !insecureAllowConfidentialOverLoopbackHTTP && networking.IsLocalhost(parsed.Host) {
		return fmt.Errorf("confidential clients (allow_confidential_client_registration, " +
			"delegate clients or JWT-SVID SPIFFE associations " +
			"that grant client_credentials) " +
			"cannot be combined with a plain-HTTP loopback issuer unless " +
			"insecure_allow_confidential_over_loopback_http is set: " +
			"client credentials, authorization codes and tokens would cross cleartext HTTP")
	}
	if !networking.IsLocalhost(parsed.Host) {
		return fmt.Errorf("confidential clients (allow_confidential_client_registration, " +
			"delegate clients or JWT-SVID SPIFFE associations " +
			"that grant client_credentials) " +
			"cannot use a plain-HTTP non-loopback issuer: " +
			"client credentials, authorization codes and tokens would cross cleartext HTTP")
	}
	return nil
}

// validateParams validates all fields on AuthorizationServerParams.
func validateParams(cfg *AuthorizationServerParams) error {
	if err := validateIssuerURL(cfg.Issuer); err != nil {
		return err
	}
	if cfg.SigningKeyID == "" {
		return fmt.Errorf("signing key ID is required")
	}
	if cfg.SigningKeyAlgorithm == "" {
		return fmt.Errorf("signing key algorithm is required")
	}
	if cfg.SigningKey == nil {
		return fmt.Errorf("signing key is required")
	}
	if err := validateHMACSecrets(cfg.HMACSecrets); err != nil {
		return err
	}
	if err := servercrypto.ValidateAlgorithmForKey(cfg.SigningKeyAlgorithm, cfg.SigningKey); err != nil {
		return fmt.Errorf("invalid signing configuration: %w", err)
	}
	if err := validateTokenLifespans(cfg); err != nil {
		return err
	}
	if cfg.AuthorizationEndpointBaseURL != "" {
		if err := validateIssuerURL(cfg.AuthorizationEndpointBaseURL); err != nil {
			return fmt.Errorf("authorization endpoint base URL: %w", err)
		}
	}
	if err := validateAllowedAudiences(cfg.AllowedAudiences); err != nil {
		return err
	}
	if err := ValidateSubjectIdentifierAudiences(cfg.SubjectIdentifierAudiences, cfg.AllowedAudiences); err != nil {
		return err
	}
	if err := ValidateAccessTokenType(cfg.AccessTokenType); err != nil {
		return err
	}
	if err := ValidateConfidentialClientTransport(
		cfg.AllowConfidentialClientRegistration || cfg.HasStaticConfidentialClients,
		cfg.InsecureAllowHTTP, cfg.Issuer, cfg.InsecureAllowConfidentialOverLoopbackHTTP,
	); err != nil {
		return err
	}
	return validateAdvertisedMetadata(cfg)
}

// validateAdvertisedMetadata checks that what discovery advertises agrees with
// what the server grants.
func validateAdvertisedMetadata(cfg *AuthorizationServerParams) error {
	// Every grant profile is redeemed through the JWT-bearer grant, so
	// advertising one without that grant would send clients to a grant the
	// token endpoint refuses with unsupported_grant_type.
	if len(cfg.AuthorizationGrantProfiles) > 0 && !cfg.JWTBearerGrantEnabled {
		return fmt.Errorf("authorization grant profiles %v require JWTBearerGrantEnabled", cfg.AuthorizationGrantProfiles)
	}
	// Defense-in-depth: re-check the baseline-⊆-scopes_supported invariant.
	// RunConfig.Validate performs the same check at the operator-supplied
	// wire-format boundary; this gate covers callers that construct
	// AuthorizationServerParams programmatically and bypass that path.
	return registration.ValidateScopeSubset(cfg.BaselineClientScopes, cfg.ScopesSupported, "baseline_client_scopes")
}

// NewAuthorizationServerConfig creates an AuthorizationServerConfig from the provided configuration.
func NewAuthorizationServerConfig(cfg *AuthorizationServerParams) (*AuthorizationServerConfig, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config is required")
	}
	if err := validateParams(cfg); err != nil {
		return nil, err
	}

	if len(cfg.BaselineClientScopes) > 0 {
		slog.Info("DCR registrations will be auto-granted baseline scopes",
			"scopes", cfg.BaselineClientScopes,
		)
	}

	// Build JWK from signing key
	jwk := jose.JSONWebKey{
		Key:       cfg.SigningKey,
		KeyID:     cfg.SigningKeyID,
		Algorithm: cfg.SigningKeyAlgorithm,
		Use:       "sig",
	}

	// The JWKS published at /.well-known/jwks.json must include every
	// fallback key still in rotation, not just the primary signing key,
	// or the documented key-rotation procedure never opens its overlap
	// window (#6451). The primary key is listed first; any additional
	// key matching its KeyID is skipped to avoid publishing it twice.
	signingJWKS := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}}
	for _, pubKey := range cfg.AdditionalPublicKeys {
		if pubKey.KeyID == cfg.SigningKeyID {
			continue
		}
		signingJWKS.Keys = append(signingJWKS.Keys, jose.JSONWebKey{
			Key:       pubKey.PublicKey,
			KeyID:     pubKey.KeyID,
			Algorithm: pubKey.Algorithm,
			Use:       "sig",
		})
	}

	fositeConfig := &fosite.Config{
		AccessTokenIssuer:              cfg.Issuer,
		AccessTokenLifespan:            cfg.AccessTokenLifespan,
		RefreshTokenLifespan:           cfg.RefreshTokenLifespan,
		AuthorizeCodeLifespan:          cfg.AuthCodeLifespan,
		GlobalSecret:                   cfg.HMACSecrets.Current,
		RotatedGlobalSecrets:           cfg.HMACSecrets.Rotated,
		TokenURL:                       cfg.Issuer + TokenEndpointPath,
		EnforcePKCE:                    true,
		EnablePKCEPlainChallengeMethod: false, // Only allow S256 per MCP specification
		// ScopeStrategy validates requested scopes against client's registered scopes.
		// ExactScopeStrategy requires exact matches (no wildcards) for security.
		// This prevents clients from requesting scopes beyond what they registered with.
		ScopeStrategy: fosite.ExactScopeStrategy,
		// AudienceMatchingStrategy and JWKSFetcherStrategy are set explicitly
		// because fosite's getters lazily assign their defaults on first use,
		// an unsynchronized write that races between concurrent requests.
		AudienceMatchingStrategy: AudienceMatchingStrategy,
		JWKSFetcherStrategy:      unsupportedJWKSFetcher{},
		// RefreshTokenScopes is set explicitly so fosite's refresh-token gating
		// (authorization_code, resource-owner and refresh_token grants), the
		// exchange-grant rule and startup validation share one definition.
		RefreshTokenScopes: RefreshTokenScopes(),
		// ClientSecretsHasher compares client secrets at the token endpoint.
		// Plain SHA-256 is correct here: the secrets are 256 bits of CSPRNG
		// output, never client-chosen, so a password-stretching KDF protects
		// nothing and would hand unauthenticated callers a CPU-amplification
		// lever (one bcrypt verify per wrong-secret attempt). Must match the
		// hasher registration.New applies at client construction.
		ClientSecretsHasher: registration.SHA256Hasher,
	}

	accessTokenType := func() string {
		if cfg.AccessTokenType == "" {
			return AccessTokenTypeJWT
		}
		return cfg.AccessTokenType
	}()

	return &AuthorizationServerConfig{
		Config:                                    fositeConfig,
		SigningKey:                                &jwk,
		SigningJWKS:                               signingJWKS,
		AllowedAudiences:                          cfg.AllowedAudiences,
		SubjectIdentifierAudiences:                cfg.SubjectIdentifierAudiences,
		AccessTokenType:                           accessTokenType,
		ScopesSupported:                           cfg.ScopesSupported,
		BaselineClientScopes:                      cfg.BaselineClientScopes,
		AuthorizationEndpointBaseURL:              cfg.AuthorizationEndpointBaseURL,
		CIMDEnabled:                               cfg.CIMDEnabled,
		AllowConfidentialClientRegistration:       cfg.AllowConfidentialClientRegistration,
		AllowPrivateKeyJWTRegistration:            cfg.AllowPrivateKeyJWTRegistration,
		HasStaticConfidentialClients:              cfg.HasStaticConfidentialClients,
		HasStaticSecretClients:                    cfg.HasStaticSecretClients,
		HasStaticPrivateKeyJWTClients:             cfg.HasStaticPrivateKeyJWTClients,
		SupportsSPIFFEX509ClientAuthentication:    cfg.SupportsSPIFFEX509ClientAuthentication,
		SupportsSPIFFEJWTClientAuthentication:     cfg.SupportsSPIFFEJWTClientAuthentication,
		SupportsSPIFFEClientCredentialsGrant:      cfg.SupportsSPIFFEClientCredentialsGrant,
		InsecureAllowHTTP:                         cfg.InsecureAllowHTTP,
		InsecureAllowConfidentialOverLoopbackHTTP: cfg.InsecureAllowConfidentialOverLoopbackHTTP,
		ForceConfidentialRedirectURIs:             cfg.ForceConfidentialRedirectURIs,
		TokenExchangeEnabled:                      !cfg.DisableTokenExchange,
		JWTBearerGrantEnabled:                     cfg.JWTBearerGrantEnabled,
		AuthorizationGrantProfiles:                slices.Clone(cfg.AuthorizationGrantProfiles),
		DeviceFlowEnabled:                         cfg.DeviceFlowEnabled,
		NonFatalSecondaryLegs:                     cfg.NonFatalSecondaryLegs,
		DeviceCodeInterval:                        cfg.DeviceCodeInterval,
		SPIFFEClientResolver:                      cfg.SPIFFEClientResolver,
		SPIFFEX509BundleSource:                    cfg.SPIFFEX509BundleSource,
		SPIFFEX509ClientMatcher:                   cfg.SPIFFEX509ClientMatcher,
		SPIFFEJWTBundleSource:                     cfg.SPIFFEJWTBundleSource,
	}, nil
}

// validateSPIFFEX509Wiring rejects a resolver and X.509 bundle source without a
// matcher. The strategy routes to the X.509 arm only through the matcher, so
// that combination would leave X.509-SVID authentication silently unreachable.
func validateSPIFFEX509Wiring(config *AuthorizationServerConfig) error {
	if config.SPIFFEClientResolver != nil && config.SPIFFEX509BundleSource != nil &&
		config.SPIFFEX509ClientMatcher == nil {
		return fmt.Errorf("SPIFFE X.509 bundle source requires an X.509 client matcher")
	}
	return nil
}

// unsupportedJWKSFetcher is the fosite JWKS fetcher for this server. Client
// keys are only accepted inline: DCR rejects jwks_uri and storage drops it, so
// fosite has nothing to fetch. Unlike fosite's default fetcher, it starts no
// cache goroutines, and if a client with a jwks_uri ever reached client
// authentication it fails closed instead of fetching an arbitrary URL.
type unsupportedJWKSFetcher struct{}

// Resolve always rejects the client, because remote client key sets are not
// supported. fosite's interface uses go-jose v3.
func (unsupportedJWKSFetcher) Resolve(context.Context, string, bool) (*josev3.JSONWebKeySet, error) {
	return nil, fosite.ErrInvalidClient.WithHint("Client JSON Web Key Sets must be registered inline; jwks_uri is not supported.")
}

// NewAuthorizationServer creates a new fosite OAuth2Provider with the given configuration,
// storage, strategy, and endpoint handler factories.
func NewAuthorizationServer(
	config *AuthorizationServerConfig,
	storage fosite.Storage,
	strategy any,
	factories ...Factory,
) (fosite.OAuth2Provider, error) {
	if err := ValidateConfidentialClientTransport(
		config.AllowConfidentialClientRegistration || config.HasStaticConfidentialClients,
		config.InsecureAllowHTTP,
		config.AccessTokenIssuer,
		config.InsecureAllowConfidentialOverLoopbackHTTP,
	); err != nil {
		return nil, err
	}
	if err := validateSPIFFEX509Wiring(config); err != nil {
		return nil, err
	}
	providerConfig := *config
	fositeConfig := *config.Config
	fositeConfig.AuthorizeEndpointHandlers = slices.Clone(fositeConfig.AuthorizeEndpointHandlers)
	fositeConfig.TokenEndpointHandlers = slices.Clone(fositeConfig.TokenEndpointHandlers)
	fositeConfig.TokenIntrospectionHandlers = slices.Clone(fositeConfig.TokenIntrospectionHandlers)
	fositeConfig.RevocationHandlers = slices.Clone(fositeConfig.RevocationHandlers)
	fositeConfig.PushedAuthorizeEndpointHandlers = slices.Clone(fositeConfig.PushedAuthorizeEndpointHandlers)
	providerConfig.Config = &fositeConfig
	assertionStore := newClientAssertionExpiryStore(storage, time.Now)
	provider := fosite.NewOAuth2Provider(assertionStore, newClientAssertionAudienceConfig(&fositeConfig))
	// Select the fallback after constructing the provider because fosite's
	// built-in strategy is a provider method. Preserve a caller-supplied strategy
	// when present, then install the SPIFFE dispatcher on the provider-local copy.
	// The clock skew recovery relies on fosite verifying the signature before it
	// validates the claims, so it is enabled for fosite's own strategy only.
	defaultStrategy := fositeConfig.ClientAuthenticationStrategy
	recoverTimeErrors := false
	if defaultStrategy == nil {
		defaultStrategy = provider.DefaultClientAuthenticationStrategy
		recoverTimeErrors = true
	}
	// The JWS guard is outermost so it runs before any strategy parses
	// a client assertion (see fositejose.IsUnsafeJWS). The audience strategy
	// applies to the caller-supplied strategy too, like the JWS guard, and must
	// stay above the clock skew strategy, whose recovery does not check aud.
	fositeConfig.ClientAuthenticationStrategy = newUnsafeJWSGuardClientAuthenticationStrategy(
		newSPIFFEClientAuthenticationStrategy(
			newClientAssertionErrorStrategy(newClientAssertionAudienceStrategy(
				newClientAssertionClockSkewStrategy(defaultStrategy, assertionStore, time.Now, recoverTimeErrors),
				fositeConfig.AccessTokenIssuer,
			)), config.GetAccessTokenIssuer(),
			config.SPIFFEJWTBundleSource, config.SPIFFEX509BundleSource, providerConfig.SPIFFEClientResolver,
			providerConfig.SPIFFEX509ClientMatcher,
		),
	)

	for _, factory := range factories {
		result, err := factory(&providerConfig, storage, strategy)
		if err != nil {
			return nil, fmt.Errorf("authorization server factory failed: %w", err)
		}

		var matched bool

		if ah, ok := result.(fosite.AuthorizeEndpointHandler); ok {
			fositeConfig.AuthorizeEndpointHandlers.Append(ah)
			matched = true
		}

		if th, ok := result.(fosite.TokenEndpointHandler); ok {
			fositeConfig.TokenEndpointHandlers.Append(th)
			matched = true
		}

		if ti, ok := result.(fosite.TokenIntrospector); ok {
			fositeConfig.TokenIntrospectionHandlers.Append(ti)
			matched = true
		}

		if rh, ok := result.(fosite.RevocationHandler); ok {
			fositeConfig.RevocationHandlers.Append(rh)
			matched = true
		}

		if ph, ok := result.(fosite.PushedAuthorizeEndpointHandler); ok {
			fositeConfig.PushedAuthorizeEndpointHandlers.Append(ph)
			matched = true
		}

		if result != nil && !matched {
			return nil, fmt.Errorf("authorization server factory returned unrecognized handler type %T", result)
		}
	}

	return provider, nil
}

// GetSigningKey returns the config's signing key.
func (c *AuthorizationServerConfig) GetSigningKey(_ context.Context) *jose.JSONWebKey {
	return c.SigningKey
}

// GetPrivateSigningJWKS returns the config's signing JWKS containing private keys.
//
// WARNING: This JWKS contains PRIVATE key material and MUST NOT be exposed publicly.
// Use PublicJWKS() for the /.well-known/jwks.json endpoint.
func (c *AuthorizationServerConfig) GetPrivateSigningJWKS(_ context.Context) *jose.JSONWebKeySet {
	return c.SigningJWKS
}

// PublicJWKS returns a copy of the JWKS containing only public keys.
func (c *AuthorizationServerConfig) PublicJWKS() *jose.JSONWebKeySet {
	if c.SigningJWKS == nil {
		return nil
	}

	publicJWKS := &jose.JSONWebKeySet{
		Keys: make([]jose.JSONWebKey, 0, len(c.SigningJWKS.Keys)),
	}

	for _, key := range c.SigningJWKS.Keys {
		publicKey := key.Public()
		publicJWKS.Keys = append(publicJWKS.Keys, publicKey)
	}

	return publicJWKS
}

// GetAccessTokenIssuer returns the issuer URL for access tokens.
// This is an adapter method that wraps the embedded fosite.Config method.
func (c *AuthorizationServerConfig) GetAccessTokenIssuer() string {
	return c.AccessTokenIssuer
}

// GetAuthorizationEndpointBaseURL returns the base URL for the authorization endpoint.
// If AuthorizationEndpointBaseURL is set, it is returned; otherwise falls back to the issuer.
func (c *AuthorizationServerConfig) GetAuthorizationEndpointBaseURL() string {
	if c.AuthorizationEndpointBaseURL != "" {
		return c.AuthorizationEndpointBaseURL
	}
	return c.GetAccessTokenIssuer()
}

// GetAuthorizeCodeLifespan returns the lifetime for authorization codes.
// This is an adapter method that wraps the embedded fosite.Config method.
func (c *AuthorizationServerConfig) GetAuthorizeCodeLifespan() time.Duration {
	return c.AuthorizeCodeLifespan
}

// GetAccessTokenLifespan returns the lifetime for access tokens.
// This is an adapter method that wraps the embedded fosite.Config method.
func (c *AuthorizationServerConfig) GetAccessTokenLifespan() time.Duration {
	return c.AccessTokenLifespan
}

// GetRefreshTokenLifespan returns the lifetime for refresh tokens.
// This is an adapter method that wraps the embedded fosite.Config method.
func (c *AuthorizationServerConfig) GetRefreshTokenLifespan() time.Duration {
	return c.RefreshTokenLifespan
}
