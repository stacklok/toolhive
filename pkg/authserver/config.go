// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package authserver provides configuration and validation for the OAuth authorization server.
package authserver

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/go-jose/go-jose/v4"

	"github.com/stacklok/toolhive/pkg/auth/dcr"
	"github.com/stacklok/toolhive/pkg/authserver/authaudit"
	"github.com/stacklok/toolhive/pkg/authserver/authorizationdetails"
	"github.com/stacklok/toolhive/pkg/authserver/internal/consentpolicy"
	oauthserver "github.com/stacklok/toolhive/pkg/authserver/server"
	servercrypto "github.com/stacklok/toolhive/pkg/authserver/server/crypto"
	"github.com/stacklok/toolhive/pkg/authserver/server/handlers"
	"github.com/stacklok/toolhive/pkg/authserver/server/keys"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authserver/server/tokenexchange"
	spiffeauth "github.com/stacklok/toolhive/pkg/authserver/spiffe"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/subject"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
	"github.com/stacklok/toolhive/pkg/authserver/upstreamfilter"
	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// CurrentSchemaVersion is the current version of the authserver RunConfig schema.
const CurrentSchemaVersion = "v0.1.0"

// TLSListenerRunConfig configures the auth server TLS listener on port 8443.
type TLSListenerRunConfig struct {
	CertFile string `json:"cert_file" yaml:"cert_file"`
	KeyFile  string `json:"key_file" yaml:"key_file"`
}

// RunConfig is the serializable configuration for the embedded auth server.
// It contains no secrets - only file paths and environment variable names
// that will be resolved at runtime.
//
// This follows the same pattern as pkg/runner.RunConfig - it's serializable,
// versioned, and portable. Secrets are referenced by file path or environment
// variable name, never embedded directly.
type RunConfig struct {
	// SchemaVersion is the version of the RunConfig schema.
	SchemaVersion string `json:"schema_version" yaml:"schema_version"`

	// Issuer is the issuer identifier for this authorization server.
	// This will be included in the "iss" claim of issued tokens.
	// Must be a valid HTTPS URL (or HTTP for localhost) without query, fragment, or trailing slash.
	Issuer string `json:"issuer" yaml:"issuer"`

	// AuthorizationEndpointBaseURL overrides the base URL used for the authorization_endpoint
	// in the OAuth discovery document. When set, the discovery document will advertise
	// `{authorization_endpoint_base_url}/oauth/authorize` instead of `{issuer}/oauth/authorize`.
	// All other endpoints remain derived from the issuer.
	//nolint:lll // field tags require full JSON+YAML names
	AuthorizationEndpointBaseURL string `json:"authorization_endpoint_base_url,omitempty" yaml:"authorization_endpoint_base_url,omitempty"`

	// SigningKeyConfig configures the signing key provider for JWT operations.
	// If nil or empty, an ephemeral signing key will be auto-generated (development only).
	SigningKeyConfig *SigningKeyRunConfig `json:"signing_key_config,omitempty" yaml:"signing_key_config,omitempty"`

	// HMACSecretFiles contains file paths to HMAC secrets for signing authorization codes
	// and refresh tokens (opaque tokens).
	// First file is the current secret (must be at least 32 bytes), subsequent files
	// are for rotation/verification of existing tokens.
	// If empty, an ephemeral secret will be auto-generated (development only).
	HMACSecretFiles []string `json:"hmac_secret_files,omitempty" yaml:"hmac_secret_files,omitempty"`

	// TokenLifespans configures the duration that various tokens are valid.
	// If nil, defaults are applied (access: 1h, refresh: 7d, authCode: 10m).
	TokenLifespans *TokenLifespanRunConfig `json:"token_lifespans,omitempty" yaml:"token_lifespans,omitempty"`

	// DelegationTokenLifespan is the maximum lifetime for delegated tokens issued
	// via RFC 8693 token exchange. Specified as a Go duration string (e.g., "15m").
	// If empty, defaults to 15 minutes.
	DelegationTokenLifespan string `json:"delegation_token_lifespan,omitempty" yaml:"delegation_token_lifespan,omitempty"`

	// Upstreams configures connections to upstream Identity Providers for
	// interactive authorization. It may be empty only when token-only operation
	// is enabled by DelegateClients (also under InboundGrants.TokenExchange),
	// InboundGrants.SPIFFEClientAuth, or a TrustedIssuer with JWTBearerGrant
	// (also under InboundGrants.JWTBearer).
	// Multiple upstreams are supported for sequential authorization chains.
	Upstreams []UpstreamRunConfig `json:"upstreams" yaml:"upstreams"`

	// UpstreamFilter configures an optional group-based filter that narrows the
	// multi-upstream authorization chain per-request based on the first
	// upstream's resolved identity. When nil, every request walks the full
	// upstream chain in configured order (preserving behavior from before the
	// filter hook existed).
	//
	// The filter is applied exactly once per authorization, on the first leg's
	// callback. The mandatory first upstream (Upstreams[0]) is never filtered
	// out. See pkg/authserver/upstreamfilter for the configuration schema and
	// pkg/authserver/server/handlers for the runtime contract.
	UpstreamFilter *upstreamfilter.GroupBasedFilterConfig `json:"upstream_filter,omitempty" yaml:"upstream_filter,omitempty"`

	// ScopesSupported lists the OAuth 2.0 scope values advertised in discovery documents.
	// If empty, defaults to registration.DefaultScopes (["openid", "profile", "email", "offline_access"]).
	ScopesSupported []string `json:"scopes_supported,omitempty" yaml:"scopes_supported,omitempty"`

	// BaselineClientScopes is a baseline set of OAuth 2.0 scopes unioned into every
	// DCR registration. All values must appear in ScopesSupported; the auth server
	// rejects this RunConfig at startup otherwise. Empty means current behavior is
	// preserved (registered scope = client-requested, or the intersection of
	// DefaultScopes with ScopesSupported if the client requested none).
	// When ScopesSupported is empty, the subset check uses registration.DefaultScopes
	// (the same set applyDefaults would substitute at startup) — so
	// BaselineClientScopes containing standard OIDC scopes works without enumerating
	// ScopesSupported explicitly.
	//nolint:lll // field tags require full JSON+YAML names
	BaselineClientScopes []string `json:"baseline_client_scopes,omitempty" yaml:"baseline_client_scopes,omitempty"`

	// AllowedAudiences is the list of valid resource URIs that tokens can be issued for.
	// Per RFC 8707, the "resource" parameter in authorization and token requests is
	// validated against this list. Required for MCP compliance.
	AllowedAudiences []string `json:"allowed_audiences" yaml:"allowed_audiences"`

	// Storage configures the storage backend for the auth server.
	// If nil, defaults to in-memory storage.
	Storage *storage.RunConfig `json:"storage,omitempty" yaml:"storage,omitempty"`

	// DisableUpstreamTokenInjection prevents the upstream swap middleware from being added.
	// When true, the embedded auth server handles OAuth flows for clients, but instead of
	// injecting upstream IdP tokens the proxy strips the client's credential headers
	// (Authorization, Cookie, Proxy-Authorization) after the JWT is validated — the
	// backend receives an unauthenticated request. Incompatible with token exchange,
	// AWS STS and OBO, which would re-add credentials after the strip.
	//nolint:lll // field tags require full JSON+YAML names
	DisableUpstreamTokenInjection bool `json:"disable_upstream_token_injection,omitempty" yaml:"disable_upstream_token_injection,omitempty"`

	// CIMD controls client_id metadata document support. When enabled, the
	// embedded authorization server accepts HTTPS URLs as client_id values
	// and resolves them via the CIMD protocol instead of requiring DCR.
	CIMD *CIMDRunConfig `json:"cimd,omitempty" yaml:"cimd,omitempty"`

	// InsecureAllowHTTP permits an http:// issuer URL for non-localhost hosts.
	// Only set this for in-cluster Kubernetes deployments on a trusted network.
	// Production deployments reachable outside the cluster MUST use https://.
	//nolint:lll // field tags require full JSON+YAML names
	InsecureAllowHTTP bool `json:"insecure_allow_http,omitempty" yaml:"insecure_allow_http,omitempty"`

	// TrustedIssuers lists external OIDC trust declarations.
	//
	// This legacy field is deprecated; RFC 8693 and JWT-bearer policies embedded in these entries
	// remain supported for compatibility. New configurations should put policy
	// under InboundGrants and reference a named trusted issuer.
	//
	// See tokenexchange.TrustedIssuer for the per-issuer field reference, and
	// docs/arch/17-token-exchange-delegation.md for the trust model, consent
	// signals, and operator-facing constraints (audience/scope bounding,
	// subject namespace qualification, required client binding) that aren't
	// visible from the config shape alone.
	//nolint:lll // field tags require full JSON+YAML names
	TrustedIssuers []tokenexchange.TrustedIssuer `json:"trusted_issuers,omitempty" yaml:"trusted_issuers,omitempty"`

	// AllowConfidentialClientRegistration permits Dynamic Client Registration
	// of confidential clients: when true, /oauth/register accepts
	// token_endpoint_auth_method values client_secret_basic and
	// client_secret_post in addition to "none" (still the default on
	// omission) and mints a client_secret returned exactly once. Confidential
	// clients are restricted to https non-loopback redirect URIs, and
	// registrations expire and must re-register when never used within
	// DefaultUnusedDCRClientTTL (24 hours) or idle for more than
	// DefaultDCRClientTTL (30 days). This gates registration only: disabling
	// it does not revoke or reject already-minted secrets at the token
	// endpoint.
	//
	// Security: /oauth/register is unauthenticated, so this issues client
	// secrets to any caller. Combining it with InsecureAllowHTTP is rejected
	// by Validate.
	//nolint:lll // field tags require full JSON+YAML names
	AllowConfidentialClientRegistration bool `json:"allow_confidential_client_registration,omitempty" yaml:"allow_confidential_client_registration,omitempty"`

	// AllowPrivateKeyJWTRegistration permits Dynamic Client Registration of
	// clients using private_key_jwt authentication. This is independent of
	// AllowConfidentialClientRegistration and defaults to false. Registration
	// behavior is controlled independently by the DCR handler and discovery
	// metadata.
	//
	// Security: /oauth/register is unauthenticated. Unlike
	// AllowConfidentialClientRegistration, this is NOT rejected when combined
	// with InsecureAllowHTTP: registration never returns a secret for a
	// private_key_jwt client, so there is nothing for cleartext HTTP to
	// expose.
	//nolint:lll // field tags require full JSON+YAML names
	AllowPrivateKeyJWTRegistration bool `json:"allow_private_key_jwt_registration,omitempty" yaml:"allow_private_key_jwt_registration,omitempty"`

	// DeviceFlowEnabled enables the RFC 8628 OAuth 2.0 Device Authorization
	// Grant: POST /oauth/device_authorization is mounted and
	// urn:ietf:params:oauth:grant-type:device_code is registered at the
	// token endpoint and advertised in discovery. The minimum polling
	// interval (RFC 8628 Section 3.5) is fixed at
	// oauthserver.DefaultDeviceCodeInterval; this is a deliberate
	// simplification to keep this config surface minimal — a future
	// increment may add an override.
	DeviceFlowEnabled bool `json:"device_flow_enabled,omitempty" yaml:"device_flow_enabled,omitempty"`

	// ForceConfidentialRedirectURIs lists redirect URIs that must be registered
	// as confidential clients regardless of the token_endpoint_auth_method the
	// DCR request declares. A registration whose redirect_uris contains an
	// EXACT match for one of these entries is issued a real client_secret and
	// reported back as token_endpoint_auth_method "client_secret_post", even
	// if the request said "none" or omitted the field.
	//
	// This exists for MCP clients (Perplexity is the known case) that declare
	// themselves public (token_endpoint_auth_method: "none") per RFC 7591 but
	// then refuse to proceed because the response carries no client_secret —
	// a self-contradictory request no conformant server can satisfy as
	// written. RFC 7591 §3.2.1 permits the server to substitute metadata, so
	// this takes such a client at its word that it wants a secret.
	//
	// Exact matching is deliberate: it is not a way to obtain a usable
	// credential for another client. An attacker who registers with someone
	// else's callback URI is issued a secret for a client whose authorization
	// codes are delivered to that someone else's redirect endpoint, not to
	// the attacker — the secret is useless without also controlling the
	// callback.
	//
	// Requires AllowConfidentialClientRegistration; every entry must be a
	// valid https non-loopback URI (Validate rejects loopback entries — the
	// same restriction AllowConfidentialClientRegistration itself enforces
	// exists so secrets do not land in distributed native apps, and this
	// override must not bypass it). Remove an entry once the client is fixed
	// to handle "none" registrations correctly.
	//nolint:lll // field tags require full JSON+YAML names
	ForceConfidentialRedirectURIs []string `json:"force_confidential_redirect_uris,omitempty" yaml:"force_confidential_redirect_uris,omitempty"`

	// InsecureAllowConfidentialOverLoopbackHTTP opts in to confidential clients
	// when Issuer is a plain-HTTP loopback URL. Without this flag, that
	// combination is rejected: a loopback http:// issuer is normally fine for
	// local development (the traffic never leaves the machine), but client
	// secrets would otherwise travel over cleartext. Defaults to false. Has no
	// effect when there are no confidential clients or Issuer is https.
	//
	// Applies identically to every delegate client (including private_key_jwt
	// delegates) and DCR-registered confidential clients. The Kubernetes CRD
	// requires the explicit opt-in for a delegate client with an HTTP issuer;
	// the shared transport validator enforces that its host is loopback — see
	// EmbeddedAuthServerConfig's doc comment.
	//
	// DCR private_key_jwt registration has no equivalent flag or transport
	// restriction: unlike confidential registration, it never returns a
	// client_secret (or any other secret) in the DCR response, so there is
	// nothing here for cleartext HTTP to expose.
	//nolint:lll // field tags require full JSON+YAML names
	InsecureAllowConfidentialOverLoopbackHTTP bool `json:"insecure_allow_confidential_over_loopback_http,omitempty" yaml:"insecure_allow_confidential_over_loopback_http,omitempty"`

	// DelegateClients declares confidential OAuth clients to register at
	// authorization-server startup, including clients intended for RFC 8693
	// token exchange.
	//
	// This legacy field is deprecated; use InboundGrants.TokenExchange.DelegateClients.
	//
	// Independent of AllowConfidentialClientRegistration: declaring a client
	// here does not require or enable self-service confidential DCR, and
	// setting that flag does not declare or enable any client here. They
	// govern different endpoints — this field is static configuration the
	// operator controls directly, while the flag is admission policy for the
	// unauthenticated /oauth/register endpoint.
	//
	// See DelegateClientRunConfig for the per-client field reference.
	DelegateClients []DelegateClientRunConfig `json:"delegate_clients,omitempty" yaml:"delegate_clients,omitempty"`

	// SPIFFETrustDomains declares SPIFFE trust roots. Each declaration must be
	// referenced by an InboundGrants.SPIFFEClientAuth entry.
	SPIFFETrustDomains []SPIFFETrustDomainRunConfig `json:"spiffe_trust_domains,omitempty" yaml:"spiffe_trust_domains,omitempty"`

	// InboundGrants declares canonical inbound grant configuration, including
	// SPIFFE client authentication, delegate clients, and issuer policy. A
	// non-nil value explicitly controls grant-family enablement.
	InboundGrants *InboundGrantsRunConfig `json:"inbound_grants,omitempty" yaml:"inbound_grants,omitempty"`

	// TLSListener serves the auth server routes over TLS on port 8443, in
	// addition to the MCP port. Required for spiffe_x509 client authentication.
	TLSListener *TLSListenerRunConfig `json:"tls_listener,omitempty" yaml:"tls_listener,omitempty"`

	// RegistrationRateLimit bounds the unauthenticated /oauth/register
	// endpoint. If omitted, defaults to 1 registration per second with a
	// burst of 5. The limiter is per process, so the effective rate is the
	// configured rate multiplied by the replica count. The cap on how many
	// registered clients may exist at once is Storage.MaxDCRClients; unused
	// clients live 24 hours, so a caller at the full rate keeps up to
	// rate x replicas x 86400 of them alive, which at the defaults exceeds the
	// default cap within about 2.8 hours. The operator sets it from the
	// embedded auth server's registrationRateLimit.
	//nolint:lll // field tags require full JSON+YAML names
	RegistrationRateLimit *RegistrationRateLimitRunConfig `json:"registration_rate_limit,omitempty" yaml:"registration_rate_limit,omitempty"`
}

// RegistrationRateLimitRunConfig is the token-bucket limit on /oauth/register.
type RegistrationRateLimitRunConfig struct {
	// RequestsPerSecond is the sustained registration rate. Must be positive.
	RequestsPerSecond float64 `json:"requests_per_second" yaml:"requests_per_second"`

	// Burst is the number of registrations admitted at once before the rate
	// applies. Must be positive.
	Burst int `json:"burst" yaml:"burst"`
}

// Validate rejects a non-positive rate or burst. A nil receiver is valid and
// means the default limit.
func (c *RegistrationRateLimitRunConfig) Validate() error {
	if c == nil {
		return nil
	}
	if c.RequestsPerSecond <= 0 || math.IsInf(c.RequestsPerSecond, 0) || math.IsNaN(c.RequestsPerSecond) {
		return fmt.Errorf("registration_rate_limit: requests_per_second must be a positive number, got %v",
			c.RequestsPerSecond)
	}
	if c.Burst <= 0 {
		return fmt.Errorf("registration_rate_limit: burst must be positive, got %d", c.Burst)
	}
	return nil
}

// DelegateClientRunConfig declares a pre-provisioned confidential OAuth
// client for authorization-server startup, so it can act as the client in an
// RFC 8693 token-exchange request. The secret is always a reference (file or
// environment variable), never an inline literal, and public keys come from a
// JWKS file. Only the grant types named in GrantTypes are enabled. A client
// that omits GrantTypes is stored with RFC 8693 token exchange alone, and its
// ID-JAG redemption is not gated, for backward compatibility; see GrantTypes.
type DelegateClientRunConfig struct {
	// ClientID is the OAuth client_id this client presents at the token endpoint.
	ClientID string `json:"client_id" yaml:"client_id"`

	// TokenEndpointAuthMethod pins how the client authenticates at the token
	// endpoint: client_secret_basic, client_secret_post or private_key_jwt.
	// If omitted, the client authenticates with its secret by either HTTP
	// Basic or form body.
	//nolint:lll // field tags require full JSON+YAML names
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty" yaml:"token_endpoint_auth_method,omitempty"`

	// JWKSFile is the path to a file containing the client's public JWKS.
	// Required for private_key_jwt and forbidden otherwise. The keys must be
	// public signing keys.
	JWKSFile string `json:"jwks_file,omitempty" yaml:"jwks_file,omitempty"`

	// TokenEndpointAuthSigningAlg is the private_key_jwt signing algorithm.
	// If omitted, it is derived from the keys: each key's alg, or ES256, ES384
	// or ES512 from an EC key's curve. RSA keys without alg use RS256. Keys
	// that disagree must set it.
	//nolint:lll // field tags require full JSON+YAML names
	TokenEndpointAuthSigningAlg string `json:"token_endpoint_auth_signing_alg,omitempty" yaml:"token_endpoint_auth_signing_alg,omitempty"`

	// GrantTypes are the grants this client may use. If omitted or empty, the
	// client is stored with [urn:ietf:params:oauth:grant-type:token-exchange]
	// and its ID-JAG redemption (a JWT-bearer assertion of typ
	// oauth-id-jag+jwt) is not gated, for backward compatibility. When set, the
	// list is complete: it must include token exchange, and it must include the
	// jwt-bearer grant to keep ID-JAG redemption. Allowed values are
	// authorization_code, refresh_token, the token-exchange grant and the
	// jwt-bearer grant.
	GrantTypes []string `json:"grant_types,omitempty" yaml:"grant_types,omitempty"`

	// RedirectURIs are the registered redirect URIs. Required with the
	// authorization_code grant and forbidden without it.
	RedirectURIs []string `json:"redirect_uris,omitempty" yaml:"redirect_uris,omitempty"`

	// ClientSecretFile is the path to a file containing the client secret.
	// If both this and ClientSecretEnvVar are set, the file takes precedence.
	// Forbidden with private_key_jwt.
	ClientSecretFile string `json:"client_secret_file,omitempty" yaml:"client_secret_file,omitempty"`

	// ClientSecretEnvVar is the name of an environment variable containing
	// the client secret. Unless the client uses private_key_jwt, one of
	// ClientSecretFile or ClientSecretEnvVar is required.
	//nolint:lll // field tags require full JSON+YAML names
	ClientSecretEnvVar string `json:"client_secret_env_var,omitempty" yaml:"client_secret_env_var,omitempty"`

	// Scopes are the OAuth scopes this client may request. Required, and
	// must be a subset of RunConfig.ScopesSupported: a declared client must
	// not receive every supported scope just because this was left empty.
	Scopes []string `json:"scopes" yaml:"scopes"`

	// Audiences are output only: the upper bound on the audiences of the
	// access tokens this client can obtain through any grant. They must be a
	// subset of RunConfig.AllowedAudiences: a declared client must not receive
	// every allowed audience just because this was left empty. Required, unless
	// token_exchange.exchange_refresh_tokens is set and token exchange is the
	// client's only grant (grant_types omitted, or just the token-exchange
	// grant), in which case it may be empty.
	Audiences []string `json:"audiences" yaml:"audiences"`

	// TokenExchange is the client's token-exchange policy. Its
	// SelfIssuedSubjectTokens field selects which self-issued subject tokens
	// the client may exchange and is required whenever the block is present.
	// The block may be omitted only by a secret-authenticated client whose
	// GrantTypes is omitted or empty; such a client keeps the legacy rule (any)
	// and may exchange any self-issued token. A client that sets GrantTypes or
	// uses private_key_jwt must declare the block.
	TokenExchange *DelegateClientTokenExchange `json:"token_exchange,omitempty" yaml:"token_exchange,omitempty"`

	// AccessTokenLifespan is the lifetime of the access tokens this client
	// obtains by redeeming an ID-JAG, as a Go duration string. If omitted, the
	// server's access_token_lifespan applies. When set it must be at least 2s
	// and at most 24h. It is an upper bound: a token never outlives the
	// assertion it was redeemed from, and a token that carries the
	// delegated-access marker is capped further. Other grants ignore it.
	AccessTokenLifespan string `json:"access_token_lifespan,omitempty" yaml:"access_token_lifespan,omitempty"`
}

// AccessTokenLifespanDuration parses AccessTokenLifespan. An omitted value
// gives zero, which means the server lifespan applies; any set value must be in
// [oauthserver.MinClientAccessTokenLifespan, oauthserver.MaxAccessTokenLifespan].
func (c DelegateClientRunConfig) AccessTokenLifespanDuration() (time.Duration, error) {
	if c.AccessTokenLifespan == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(c.AccessTokenLifespan)
	if err != nil {
		return 0, fmt.Errorf("delegate_clients: client_id %q: access_token_lifespan %q: %w",
			c.ClientID, c.AccessTokenLifespan, err)
	}
	if err := checkDelegateAccessTokenLifespan(c.ClientID, d); err != nil {
		return 0, err
	}
	return d, nil
}

// validateDelegateAccessTokenLifespanGrant refuses an access_token_lifespan
// that could never apply: the lifespan is used only by ID-JAG redemption, so
// a trusted issuer must accept ID-JAG assertions (an enabled JWT-bearer grant
// whose issuers all accept plain assertions only is not enough), and a client
// that sets grant_types must list the JWT-bearer grant. It runs on the
// resolved Config because both are decided from the resolved trusted issuers.
func validateDelegateAccessTokenLifespanGrant(clients []DelegateClient, idJAGRedeemable bool) error {
	for _, client := range clients {
		if client.AccessTokenLifespan == 0 {
			continue
		}
		if !idJAGRedeemable {
			return fmt.Errorf("delegate_clients: client_id %q: %w", client.ClientID, errAccessTokenLifespanNeedsIDJAGIssuer)
		}
		if len(client.GrantTypes) > 0 && !slices.Contains(client.GrantTypes, oauthproto.GrantTypeJWTBearer) {
			return fmt.Errorf("delegate_clients: client_id %q: %w", client.ClientID, errAccessTokenLifespanNeedsClientGrant)
		}
	}
	return nil
}

// checkDelegateAccessTokenLifespan enforces
// [MinClientAccessTokenLifespan, MaxAccessTokenLifespan] on a
// set lifespan.
func checkDelegateAccessTokenLifespan(clientID string, d time.Duration) error {
	if d < oauthserver.MinClientAccessTokenLifespan || d > oauthserver.MaxAccessTokenLifespan {
		return fmt.Errorf("delegate_clients: client_id %q: access_token_lifespan must be at least %v and at most %v, got %v",
			clientID, oauthserver.MinClientAccessTokenLifespan, oauthserver.MaxAccessTokenLifespan, d)
	}
	return nil
}

// SelfIssuedSubjectTokens selects which self-issued subject tokens a delegate
// client may exchange. It never applies to external-issuer subject tokens,
// which follow the trusted issuer policy.
type SelfIssuedSubjectTokens string

const (
	// SelfIssuedSubjectTokensAny lets the client exchange any self-issued
	// subject token, whichever client it was issued to.
	SelfIssuedSubjectTokensAny SelfIssuedSubjectTokens = "any"
	// SelfIssuedSubjectTokensRestricted limits the client to self-issued
	// subject tokens issued to itself or to one of AllowedSourceClients.
	SelfIssuedSubjectTokensRestricted SelfIssuedSubjectTokens = "restricted"
)

// DelegateClientTokenExchange is the token-exchange policy of one delegate
// client. External-issuer subject tokens are not affected by it: the trusted
// issuer's own policy decides those.
type DelegateClientTokenExchange struct {
	// SelfIssuedSubjectTokens is any or restricted, and is required. With
	// restricted, a self-issued subject token must carry the client's own
	// client_id or one of AllowedSourceClients, and a may_act claim naming
	// this client does not lift that restriction. With any, the client may
	// exchange any self-issued token.
	//nolint:lll // field tags require full JSON+YAML names
	SelfIssuedSubjectTokens SelfIssuedSubjectTokens `json:"self_issued_subject_tokens" yaml:"self_issued_subject_tokens" binding:"required"`

	// AllowedSourceClients are client_id values, as they appear in the subject
	// token's client_id claim, whose self-issued tokens this client may
	// exchange in addition to its own. They must be user-facing clients that
	// register at runtime (DCR or CIMD), so startup cannot check that they
	// exist. A configured delegate client cannot be listed: its tokens carry
	// its own client_id, so listing it would trust everything it accepts.
	// Valid only with restricted. On plain token exchange, empty means the
	// client's own tokens only. The exchange-grant path (exchange_refresh_tokens)
	// accepts only the listed source clients, never the client's own tokens, so
	// the list must be non-empty there.
	AllowedSourceClients []string `json:"allowed_source_clients,omitempty" yaml:"allowed_source_clients,omitempty"`

	// SubjectTokenAudiences are the audiences a self-issued subject token must
	// carry, matched exactly: the token must contain at least one of them. The
	// check applies on every exchange path, including the client's own tokens.
	// Listing a value grants nothing: the client can receive that audience only
	// if its audiences also cover it, and startup refuses that while
	// exchange_refresh_tokens is set. Each entry must be one of the server's
	// allowed_audiences. Valid only with restricted, and required with
	// exchange_refresh_tokens. An empty list is the same as an omitted one:
	// no requirement.
	SubjectTokenAudiences []string `json:"subject_token_audiences,omitempty" yaml:"subject_token_audiences,omitempty"`

	// ExchangeRefreshTokens enables refresh-token issuance through token
	// exchange for this client. Presence of the block enables it; a nil block
	// refuses both grant kinds. Valid only with restricted, and requires
	// SubjectTokenAudiences and offline_access or offline in scopes_supported.
	//nolint:lll // field tags require full JSON+YAML names
	ExchangeRefreshTokens *DelegateClientExchangeRefreshTokens `json:"exchange_refresh_tokens,omitempty" yaml:"exchange_refresh_tokens,omitempty"`

	// IDJAG lists the authorization servers this client may ask for an
	// Identity Assertion JWT Authorization Grant (ID-JAG) for. Valid only with
	// restricted, with exchange_refresh_tokens.id_jag_max_lifetime set, and with
	// token exchange enabled.
	IDJAG *DelegateClientIDJAG `json:"id_jag,omitempty" yaml:"id_jag,omitempty"`

	// ActorProfile makes this client's ID-JAG issuance from an exchange grant
	// require an actor token, which the named in-process validator checks. The
	// embedder registers the validator in Config.ActorTokenValidators. Valid
	// only with id_jag. It does not change plain token exchange. It is set only
	// from Go (embedders), like RequiredSubjectClaims, so config files cannot
	// set it.
	ActorProfile *DelegateClientActorProfile `json:"-" yaml:"-"`
}

// DelegateClientIDJAG configures the ID-JAGs a delegate client may ask for.
type DelegateClientIDJAG struct {
	// Targets are the authorization servers the client may ask for an ID-JAG
	// for. At least one is required.
	Targets []DelegateClientIDJAGTarget `json:"targets" yaml:"targets"`
}

// DelegateClientIDJAGTarget is one authorization server a delegate client may
// ask for an ID-JAG for.
type DelegateClientIDJAGTarget struct {
	// Issuer is the issuer of the other authorization server. The client sends
	// it as the request's audience, and it becomes the ID-JAG's aud exactly as
	// written here. It must be an absolute https URL, or http on a loopback
	// host, with no query, fragment or userinfo. It must be well-formed: lower-case
	// scheme and host, no default port (":443" for https, ":80" for http), no dot
	// segments, empty path segments, unneeded percent-encoding or leading zeros
	// in the port. One trailing slash is allowed and is kept as written. It must
	// be unique within the client, and the (issuer, client_id) pair must be
	// unique across delegate clients; both comparisons ignore one trailing
	// slash. It must not be this server's issuer, token endpoint or one of its
	// allowed_audiences; that comparison ignores case in the scheme and host, a
	// default port and one trailing slash.
	Issuer string `json:"issuer" yaml:"issuer"`

	// ClientID is this client's client_id at the other authorization server.
	ClientID string `json:"client_id" yaml:"client_id"`

	// Resources are the resources behind the other authorization server, such
	// as an MCP endpoint, that the client may name as the request's resource.
	// At least one is required. Each must be a valid RFC 8707 resource URI,
	// listed once.
	Resources []string `json:"resources" yaml:"resources"`

	// Lifetime is how long each ID-JAG lives, as a Go duration string in whole
	// seconds (e.g. "60s"). Defaults to 60s; at most 300s.
	Lifetime string `json:"lifetime,omitempty" yaml:"lifetime,omitempty"`

	// RequiredSubjectClaims are subject claims every ID-JAG for this target
	// must carry. It is set only from Go, like SubjectIdentifierAudiences,
	// which only the runner's WithSubjectIdentifierAudiences option sets, so
	// config files cannot set it. Allowed values are upstream_subject (the
	// user's identity at the upstream identity provider) and sub_id (the
	// RFC 9493 subject identifier). ID-JAGs for this target will carry only the
	// listed subject claims. Each entry needs every subject_token_audiences
	// entry in SubjectIdentifierAudiences.
	RequiredSubjectClaims []string `json:"-" yaml:"-"`
}

// DelegateClientActorProfile names the actor-token check that ID-JAG issuance
// from an exchange grant requires for a delegate client.
type DelegateClientActorProfile struct {
	// Validator is the name of a validator in Config.ActorTokenValidators.
	Validator string `json:"validator" yaml:"validator" binding:"required"`

	// ActorTokenType is the actor_token_type the client must send, an absolute
	// URI such as urn:ietf:params:oauth:token-type:jwt.
	ActorTokenType string `json:"actor_token_type" yaml:"actor_token_type" binding:"required"`
}

// DelegateClientExchangeRefreshTokens holds the lifetime caps for refresh
// tokens that a delegate client obtains through token exchange. Durations are
// Go duration strings (e.g. "12h"), as in TokenLifespanRunConfig. Each cap must
// be positive and at most 720h. An empty cap refuses the matching grant kind
// for this client, and at least one cap must be set. refresh_token_max_lifetime
// is only valid together with id_jag_max_lifetime.
type DelegateClientExchangeRefreshTokens struct {
	// IDJAGMaxLifetime caps the lifetime of grants that can be exchanged for
	// ID-JAGs. Empty refuses those grants.
	IDJAGMaxLifetime string `json:"id_jag_max_lifetime,omitempty" yaml:"id_jag_max_lifetime,omitempty"`

	// RefreshTokenMaxLifetime caps the lifetime of grants that can be exchanged
	// for child refresh tokens. Empty refuses those grants. Setting it also needs
	// id_jag_max_lifetime, because a child allows ID-JAGs and is capped by that
	// value; validation rejects refresh_token_max_lifetime without it.
	RefreshTokenMaxLifetime string `json:"refresh_token_max_lifetime,omitempty" yaml:"refresh_token_max_lifetime,omitempty"`
}

// Clone returns a copy that shares no slices or pointers with t. A nil policy
// clones to nil.
func (t *DelegateClientTokenExchange) Clone() *DelegateClientTokenExchange {
	if t == nil {
		return nil
	}
	cloned := *t
	cloned.AllowedSourceClients = slices.Clone(t.AllowedSourceClients)
	cloned.SubjectTokenAudiences = slices.Clone(t.SubjectTokenAudiences)
	if t.ExchangeRefreshTokens != nil {
		refreshTokens := *t.ExchangeRefreshTokens
		cloned.ExchangeRefreshTokens = &refreshTokens
	}
	if t.IDJAG != nil {
		targets := make([]DelegateClientIDJAGTarget, len(t.IDJAG.Targets))
		for i, target := range t.IDJAG.Targets {
			target.Resources = slices.Clone(target.Resources)
			target.RequiredSubjectClaims = slices.Clone(target.RequiredSubjectClaims)
			targets[i] = target
		}
		if t.IDJAG.Targets == nil {
			targets = nil
		}
		cloned.IDJAG = &DelegateClientIDJAG{Targets: targets}
	}
	if t.ActorProfile != nil {
		profile := *t.ActorProfile
		cloned.ActorProfile = &profile
	}
	return &cloned
}

// Restricted reports whether the policy limits self-issued subject tokens to
// the client and its allowed source clients. A nil policy is not restricted.
func (t *DelegateClientTokenExchange) Restricted() bool {
	return t != nil && t.SelfIssuedSubjectTokens == SelfIssuedSubjectTokensRestricted
}

// Validate checks that the on-disk RunConfig is internally consistent. Called
// by the runner before resolving secrets and building the runtime Config; it
// catches operator-supplied misconfiguration early so server startup fails
// loudly instead of degrading silently at runtime.
func (c *RunConfig) Validate() error {
	if err := c.TLSListener.validate(); err != nil {
		return err
	}
	if err := c.validateSPIFFEX509Listener(); err != nil {
		return err
	}
	if err := c.validateClientAdmission(); err != nil {
		return err
	}
	// Also checked by Config.Validate() (same reasoning as
	// validateBaselineClientScopes below): buildUpstreamConfigs performs live
	// RFC 7591 registration against upstream IdPs before authserver.New ever
	// reaches Config.Validate(), so a malformed delegate-client config must
	// fail here, before that side-effecting work runs — not on a crash loop
	// after it, which would also orphan an upstream registration on every
	// restart with the default in-memory DCR store.
	if err := validateAllowedAudiences(c.AllowedAudiences); err != nil {
		return err
	}
	normalized, err := NormalizeInboundGrants(c)
	if err != nil {
		return err
	}
	if err := validateDelegateClients(
		normalized.DelegateClients, c.ScopesSupported, c.AllowedAudiences, c.Issuer, normalized.Capabilities.TokenExchange,
	); err != nil {
		return err
	}
	if err := validateTrustedIssuers(normalized.TrustedIssuers, c.Issuer, c.AllowedAudiences, c.ScopesSupported); err != nil {
		return err
	}
	if err := c.validateResolveIssuers(normalized.TrustedIssuers); err != nil {
		return err
	}
	if err := c.validateSPIFFEClientIDsNotDelegates(normalized.DelegateClients); err != nil {
		return err
	}
	// Every delegate client counts as confidential here, private_key_jwt ones
	// included. They send no secret, but unlike token-exchange-only DCR
	// private_key_jwt clients they can hold authorization_code and refresh_token
	// grants, so codes and long-lived tokens would cross plain HTTP. jti replay
	// checks and the 5-minute assertion cap already limit a captured assertion
	// (neither applies to JWT-SVIDs: there is no jti check, and the cap is six
	// minutes of remaining validity). This is a conservative choice, matches the
	// CRD CEL rules, and can be relaxed later (for example for an in-cluster
	// HTTP issuer). A SPIFFE association that allows the JWT-SVID method and
	// grants client_credentials counts too: one captured JWT-SVID, a bearer
	// credential, then mints access tokens directly. Token-exchange-only
	// JWT-SVID associations do not count.
	if err := ValidateConfidentialClientTransport(
		c.hasConfidentialClients(normalized), c.InsecureAllowHTTP,
		c.Issuer, c.InsecureAllowConfidentialOverLoopbackHTTP); err != nil {
		return err
	}
	if err := ValidateForceConfidentialRedirectURIs(
		c.ForceConfidentialRedirectURIs, c.AllowConfidentialClientRegistration); err != nil {
		return err
	}
	if err := ValidateSPIFFETrust(
		c.SPIFFETrustDomains, c.InboundGrants, c.ScopesSupported, c.AllowedAudiences,
	); err != nil {
		return err
	}
	if err := c.validateRuntimeSPIFFEBundleSources(); err != nil {
		return err
	}
	if err := c.validateUpstreams(); err != nil {
		return err
	}
	return c.validateBaselineClientScopes()
}

// hasConfidentialClients reports whether any confidential client can exist:
// DCR of confidential clients, at least one delegate client in the normalized
// grants, or a SPIFFE association that allows the JWT-SVID method and grants
// client_credentials.
func (c *RunConfig) hasConfidentialClients(normalized *NormalizedInboundGrants) bool {
	return c.AllowConfidentialClientRegistration || len(normalized.DelegateClients) > 0 ||
		c.hasJWTClientCredentialsAssociation()
}

// validateSPIFFEX509Listener requires the TLS listener and an https issuer when
// an association enables spiffe_x509, since only that listener requests a
// client certificate.
func (c *RunConfig) validateSPIFFEX509Listener() error {
	if !c.HasSPIFFEX509ClientAuth() {
		return nil
	}
	if c.TLSListener == nil {
		return fmt.Errorf("tls_listener is required when a SPIFFE client association enables spiffe_x509")
	}
	_, err := ValidateSPIFFEX509Issuer(c.Issuer)
	return err
}

func (c *RunConfig) validateSPIFFEClientIDsNotDelegates(delegates []DelegateClientRunConfig) error {
	if c.InboundGrants == nil {
		return nil
	}
	spiffeIDs := make([]string, 0, len(c.InboundGrants.SPIFFEClientAuth))
	for _, association := range c.InboundGrants.SPIFFEClientAuth {
		spiffeIDs = append(spiffeIDs, association.ClientID)
	}
	delegateIDs := make([]string, 0, len(delegates))
	for _, delegate := range delegates {
		delegateIDs = append(delegateIDs, delegate.ClientID)
	}
	return ValidateSPIFFEClientIDsNotDelegates(spiffeIDs, delegateIDs)
}

// validateRuntimeSPIFFEBundleSources rejects trust domains whose bundle source
// this build cannot load. It applies the same predicate as the Config check.
func (c *RunConfig) validateRuntimeSPIFFEBundleSources() error {
	for i, domain := range c.SPIFFETrustDomains {
		if err := ValidateRuntimeSPIFFEBundleSourceType(
			fmt.Sprintf("spiffe_trust_domains[%d] %q bundle_source", i, domain.Name), domain.BundleSource.Type,
		); err != nil {
			return err
		}
	}
	return nil
}

// ValidateActorProfilesForRunConfig checks validators the way Config.Validate
// does (no empty name, no nil validator, no reserved "toolhive." name, a valid
// ActIssuer that is not cfg.Issuer) and refuses a delegate client in cfg whose
// actor_profile names a validator that is not in validators. It does not check
// a profile's shape; RunConfig.Validate does, so call that first. An embedder or
// the runner uses it to fail before storage and upstream work. It does not
// replace Config.Validate.
func ValidateActorProfilesForRunConfig(
	cfg *RunConfig,
	validators map[string]tokenexchange.ActorValidatorRegistration,
) error {
	var serverIssuer string
	if cfg != nil {
		serverIssuer = cfg.Issuer
	}
	if err := validateActorTokenValidatorMap(validators, serverIssuer); err != nil {
		return err
	}
	normalized, err := NormalizeInboundGrants(cfg)
	if err != nil {
		return fmt.Errorf("normalize inbound grants: %w", err)
	}
	for _, client := range normalized.DelegateClients {
		if err := actorProfileNotRegistered(client.ClientID, client.TokenExchange, validators); err != nil {
			return err
		}
	}
	return nil
}

// validateClientAdmission checks the bounds on how unauthenticated callers
// can create clients: CIMD resolution, the /oauth/register rate, and the DCR
// client cap.
func (c *RunConfig) validateClientAdmission() error {
	if c.CIMD != nil {
		if err := c.CIMD.Validate(); err != nil {
			return fmt.Errorf("cimd: %w", err)
		}
	}
	if err := c.RegistrationRateLimit.Validate(); err != nil {
		return err
	}
	if _, err := c.Storage.ResolvedMaxDCRClients(); err != nil {
		return fmt.Errorf("storage: %w", err)
	}
	return nil
}

// validate requires both certificate paths when a TLS listener is configured.
// A nil receiver means no listener and is valid.
func (l *TLSListenerRunConfig) validate() error {
	if l == nil {
		return nil
	}
	missing := make([]string, 0, 2)
	if l.CertFile == "" {
		missing = append(missing, "tls_listener.cert_file")
	}
	if l.KeyFile == "" {
		missing = append(missing, "tls_listener.key_file")
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s must be set", strings.Join(missing, " and "))
	}
	return nil
}

// validateUpstreams checks the run-config view of the upstream list: which
// upstreams may be optional, the redirect URIs and OAuth 2.0 issuers the
// callback relies on, and the upstream filter. Optional upstreams and the
// callback settings are checked here as well as in Config.Validate(): DCR
// registration runs in buildUpstreamConfigs before Config.Validate() is
// reached, and these checks must fail before it.
func (c *RunConfig) validateUpstreams() error {
	if err := validateOptionalUpstreams(c.Upstreams); err != nil {
		return err
	}
	if err := c.ValidateUpstreamCallbacks(); err != nil {
		return err
	}
	return c.validateUpstreamFilter()
}

// validateUpstreamFilter rejects an UpstreamFilter configuration whose rules or
// defaults reference upstream names that are not configured, that reference the
// mandatory first upstream, or that otherwise violate the filter's static
// invariants. It constructs the filter against the configured upstream names
// and discards the result — successful construction is the validation.
func (c *RunConfig) validateUpstreamFilter() error {
	if c.UpstreamFilter == nil {
		return nil
	}
	configured := make([]string, len(c.Upstreams))
	for i := range c.Upstreams {
		configured[i] = c.Upstreams[i].Name
	}
	if _, err := upstreamfilter.NewGroupBasedFilter(*c.UpstreamFilter, configured); err != nil {
		return fmt.Errorf("upstream_filter: %w", err)
	}
	return nil
}

// HasSPIFFEX509ClientAuth reports whether any SPIFFE client association
// enables spiffe_x509. A nil *RunConfig returns false.
func (c *RunConfig) HasSPIFFEX509ClientAuth() bool {
	return c.hasSPIFFEMethod(SPIFFEAuthenticationMethodX509)
}

// hasSPIFFEMethod reports whether any SPIFFE client association in the
// unvalidated run-config form allows method. A nil *RunConfig or nil
// InboundGrants returns false.
func (c *RunConfig) hasSPIFFEMethod(method SPIFFEAuthenticationMethod) bool {
	if c == nil || c.InboundGrants == nil {
		return false
	}
	return slices.ContainsFunc(c.InboundGrants.SPIFFEClientAuth, func(a SPIFFEClientAuthRunConfig) bool {
		return containsSPIFFEAuthenticationMethod(a.Methods, method)
	})
}

// hasJWTClientCredentialsAssociation reports whether any SPIFFE client
// association in the unvalidated run-config form allows the JWT-SVID method and
// lists the client_credentials grant. A nil *RunConfig or nil InboundGrants
// returns false.
func (c *RunConfig) hasJWTClientCredentialsAssociation() bool {
	if c == nil || c.InboundGrants == nil {
		return false
	}
	return slices.ContainsFunc(c.InboundGrants.SPIFFEClientAuth, func(a SPIFFEClientAuthRunConfig) bool {
		return containsSPIFFEAuthenticationMethod(a.Methods, SPIFFEAuthenticationMethodJWT) &&
			slices.Contains(a.GrantTypes, oauthproto.GrantTypeClientCredentials)
	})
}

// validateBaselineClientScopes ensures every entry in BaselineClientScopes is
// also present in ScopesSupported. If a baseline scope is not advertised by
// ScopesSupported, the embedded DCR handler would later try to register a
// client with a scope the server does not support, which fosite rejects at
// /oauth/authorize with invalid_scope.
//
// When ScopesSupported is empty, the check uses registration.DefaultScopes as
// the superset (matching what applyDefaults would substitute at startup), so
// operators can omit ScopesSupported and still configure standard OIDC scopes
// as baseline without error.
func (c *RunConfig) validateBaselineClientScopes() error {
	effective := c.ScopesSupported
	if len(effective) == 0 {
		effective = registration.DefaultScopes
	}
	return registration.ValidateScopeSubset(c.BaselineClientScopes, effective, "baseline_client_scopes")
}

func validateAllowedAudiences(audiences []string) error {
	for _, audience := range audiences {
		if audience == "" {
			return fmt.Errorf("allowed_audiences must not contain an empty audience")
		}
		if err := oauthserver.ValidateAudienceURI(audience); err != nil {
			return fmt.Errorf("allowed_audiences contains invalid audience %q: %w", audience, err)
		}
	}
	return nil
}

// validateDelegateClients validates the structural and narrowing invariants for
// RunConfig.DelegateClients. Scopes and audiences are required and must be
// subsets of the server-supported values so a declared client never defaults
// to every supported scope or audience.
func validateDelegateClients(
	clients []DelegateClientRunConfig, scopesSupported, allowedAudiences []string, issuer string, exchangeEnabled bool,
) error {
	views := make([]delegateClientView, len(clients))
	for i, client := range clients {
		if _, err := client.AccessTokenLifespanDuration(); err != nil {
			return err
		}
		views[i] = delegateClientView{
			ClientID:      client.ClientID,
			Scopes:        client.Scopes,
			Audiences:     client.Audiences,
			TokenExchange: client.TokenExchange,
			Spec: registration.ConfiguredClientSpec{
				TokenEndpointAuthMethod: client.TokenEndpointAuthMethod,
				SigningAlgorithm:        client.TokenEndpointAuthSigningAlg,
				GrantTypes:              client.GrantTypes,
				RedirectURIs:            client.RedirectURIs,
				HasSecret:               client.ClientSecretFile != "" || client.ClientSecretEnvVar != "",
				JWKSPending:             client.JWKSFile != "",
			},
		}
	}
	return validateDelegateClientViews(views, scopesSupported, allowedAudiences, issuer, exchangeEnabled)
}

// delegateClientView is the part of a delegate client that both the RunConfig
// and the resolved Config validation paths check.
type delegateClientView struct {
	ClientID  string
	Scopes    []string
	Audiences []string
	// TokenExchange is the client's token-exchange source policy, if any.
	TokenExchange *DelegateClientTokenExchange
	// Spec carries the client metadata; validateDelegateClientViews fills in
	// the fields that depend on the whole client list.
	Spec registration.ConfiguredClientSpec
}

func validateDelegateClientViews(
	clients []delegateClientView, scopesSupported, allowedAudiences []string, issuer string, exchangeEnabled bool,
) error {
	tokenEndpoint := issuer + oauthserver.TokenEndpointPath
	effectiveScopes := scopesSupported
	if len(effectiveScopes) == 0 {
		effectiveScopes = registration.DefaultScopes
	}

	delegateIDs := make([]string, len(clients))
	for i, client := range clients {
		delegateIDs[i] = client.ClientID
	}

	seen := make(map[string]struct{}, len(clients))
	idJAGTargetOwners := make(map[idJAGTargetKey]string)
	for _, client := range clients {
		if client.ClientID == "" {
			return fmt.Errorf("delegate_clients: client_id is required")
		}
		// A SPIFFE client's act.sub is its SPIFFE ID, so no OAuth client may
		// have an ID that reads as one. EmbeddedAuthServerConfig.ValidateInboundGrants
		// mirrors this check at reconcile time.
		if spiffeauth.HasSPIFFEPrefix(client.ClientID) {
			return fmt.Errorf(
				"delegate_clients: client_id %q must not start with \"spiffe:\" (reserved for SPIFFE IDs)", client.ClientID)
		}
		if _, ok := seen[client.ClientID]; ok {
			return fmt.Errorf("delegate_clients: duplicate client_id %q", client.ClientID)
		}
		seen[client.ClientID] = struct{}{}
		// A URL-shaped client_id collides with CIMD (see
		// oauthproto.IsClientIDMetadataDocumentURL): when CIMD is enabled, the
		// CIMDStorageDecorator resolves any client_id matching this shape from
		// a live-fetched document instead of this pre-provisioned row, and its
		// write-through persistence (CIMDStorageDecorator.fetch) would then
		// overwrite this confidential delegate client in place — downgrading
		// it to a public client and discarding its hashed secret. Reject the
		// shape outright regardless of whether CIMD is enabled in this
		// particular deployment, since the config is portable across
		// deployments where it may be.
		if oauthproto.IsClientIDMetadataDocumentURL(client.ClientID) {
			return fmt.Errorf(
				"delegate_clients: client_id %q looks like a CIMD client metadata URL, "+
					"which collides with CIMD client resolution — pre-provisioned delegate "+
					"clients must use an opaque, non-URL client_id", client.ClientID)
		}

		spec := client.Spec
		spec.ClientID = client.ClientID
		spec.DelegateClientIDs = delegateIDs
		if client.TokenExchange != nil {
			spec.TokenExchange = true
			spec.SelfIssuedSubjectTokens = string(client.TokenExchange.SelfIssuedSubjectTokens)
			spec.AllowedSourceClients = client.TokenExchange.AllowedSourceClients
			spec.SubjectTokenAudiences = client.TokenExchange.SubjectTokenAudiences
			setExchangeRefreshTokensSpec(&spec, client.TokenExchange.ExchangeRefreshTokens)
		}
		if err := registration.ValidateConfiguredClient(spec); err != nil {
			return fmt.Errorf("delegate_clients: client_id %q: %w", client.ClientID, err)
		}
		if err := requireDeclaredTrustMode(client); err != nil {
			return err
		}
		if err := validateDelegateClientNarrowing(client, effectiveScopes, allowedAudiences); err != nil {
			return err
		}
		if err := validateIDJAG(
			client.ClientID, client.TokenExchange, issuer, tokenEndpoint, allowedAudiences, exchangeEnabled,
		); err != nil {
			return err
		}
		if err := claimIDJAGTargets(idJAGTargetOwners, client.ClientID, client.TokenExchange); err != nil {
			return err
		}
		if err := validateActorProfile(client); err != nil {
			return err
		}
	}
	return nil
}

// validateDelegateClientNarrowing requires a client's scopes and checks that
// they are a subset of the server's, then applies the audience rules and the
// refresh-token scope rule.
func validateDelegateClientNarrowing(client delegateClientView, effectiveScopes, allowedAudiences []string) error {
	if len(client.Scopes) == 0 {
		return fmt.Errorf("delegate_clients: client_id %q: scopes is required", client.ClientID)
	}
	if err := registration.ValidateScopeSubset(
		client.Scopes, effectiveScopes, fmt.Sprintf("delegate_clients[%s].scopes", client.ClientID)); err != nil {
		return err
	}
	if err := validateDelegateClientAudiences(client, allowedAudiences); err != nil {
		return fmt.Errorf("delegate_clients: client_id %q: %w", client.ClientID, err)
	}
	if err := validateExchangeRefreshTokenScopes(client, effectiveScopes); err != nil {
		return fmt.Errorf("delegate_clients: client_id %q: %w", client.ClientID, err)
	}
	return nil
}

// validateActorProfile checks the actor_profile block: it needs an id_jag block,
// a validator name and an absolute actor_token_type. A profile only affects
// ID-JAG issuance, so a client without id_jag can never use it. validateIDJAG
// runs first and requires token exchange to be enabled, the restricted mode and
// exchange_refresh_tokens.id_jag_max_lifetime for any client with an id_jag
// block, so they are not checked again here.
func validateActorProfile(client delegateClientView) error {
	if client.TokenExchange == nil || client.TokenExchange.ActorProfile == nil {
		return nil
	}
	if client.TokenExchange.IDJAG == nil {
		return fmt.Errorf("delegate_clients: client_id %q: actor_profile requires id_jag.targets", client.ClientID)
	}
	profile := client.TokenExchange.ActorProfile
	if profile.Validator == "" {
		return fmt.Errorf("delegate_clients: client_id %q: actor_profile.validator is required", client.ClientID)
	}
	return validateActorTokenType(client.ClientID, profile.ActorTokenType)
}

// validateActorTokenType requires actor_token_type to be an absolute URI.
func validateActorTokenType(clientID, actorTokenType string) error {
	if actorTokenType == "" {
		return fmt.Errorf("delegate_clients: client_id %q: actor_profile.actor_token_type is required", clientID)
	}
	if u, err := url.Parse(actorTokenType); err != nil || !u.IsAbs() {
		return fmt.Errorf("delegate_clients: client_id %q: actor_profile.actor_token_type %q is not an absolute URI",
			clientID, actorTokenType)
	}
	return nil
}

// validateExchangeRefreshTokenScopes refuses exchange_refresh_tokens when
// scopes_supported holds none of the refresh-token scopes. Opening an exchange
// grant needs one of them on the subject token, so with none supported no
// grant could ever open.
func validateExchangeRefreshTokenScopes(client delegateClientView, effectiveScopes []string) error {
	if client.TokenExchange == nil || client.TokenExchange.ExchangeRefreshTokens == nil {
		return nil
	}
	refreshScopes := oauthserver.RefreshTokenScopes()
	for _, scope := range refreshScopes {
		if slices.Contains(effectiveScopes, scope) {
			return nil
		}
	}
	return fmt.Errorf("token_exchange.exchange_refresh_tokens requires one of the refresh-token scopes (%s) in scopes_supported",
		strings.Join(refreshScopes, ", "))
}

// validateDelegateClientAudiences checks a client's output audiences, its
// subject_token_audiences, and that the two stay apart while it can open
// exchange grants. It owns every audience rule: registration cannot apply the
// ones that need the server's audience matching strategy (server imports
// registration). NewStaticDelegateClient does not check audiences.
// Empty audiences are allowed only for a client that opens exchange grants and
// has no other grant: any other grant, such as jwt-bearer or authorization_code,
// would need an audience to be useful.
func validateDelegateClientAudiences(client delegateClientView, allowedAudiences []string) error {
	refreshTokens := client.TokenExchange != nil && client.TokenExchange.ExchangeRefreshTokens != nil
	if len(client.Audiences) == 0 {
		if !refreshTokens {
			return fmt.Errorf("audiences is required unless token_exchange.exchange_refresh_tokens is set")
		}
		if !registration.OnlyTokenExchangeGrant(client.Spec.GrantTypes) {
			return fmt.Errorf("audiences must not be empty when grant_types includes grants other than %s",
				oauthproto.GrantTypeTokenExchange)
		}
	}
	for _, audience := range client.Audiences {
		if !slices.Contains(allowedAudiences, audience) {
			return fmt.Errorf("audience %q is not in allowed_audiences", audience)
		}
	}
	if client.TokenExchange == nil {
		return nil
	}
	for _, input := range client.TokenExchange.SubjectTokenAudiences {
		if !slices.Contains(allowedAudiences, input) {
			return fmt.Errorf("token_exchange.subject_token_audiences %q is not in allowed_audiences", input)
		}
		if !refreshTokens {
			continue
		}
		for _, output := range client.Audiences {
			if audienceCovers(output, input) {
				return fmt.Errorf("token_exchange.subject_token_audiences %q is covered by the client's audience %q: "+
					"while exchange_refresh_tokens is set, an input audience must not be one the client can obtain",
					input, output)
			}
		}
	}
	return nil
}

// audienceCovers reports whether the server would accept input as an audience
// of a client that may use output. Equality always counts, and a value the
// strategy cannot parse counts only through equality. Under the strategy any
// two urn: values cover each other (empty host and path), so such configs are
// refused conservatively.
func audienceCovers(output, input string) bool {
	return output == input || oauthserver.AudienceMatchingStrategy([]string{output}, []string{input}) == nil
}

// setExchangeRefreshTokensSpec copies an exchange_refresh_tokens block into the
// spec that ValidateConfiguredClient checks. A nil block leaves spec unchanged.
func setExchangeRefreshTokensSpec(spec *registration.ConfiguredClientSpec, refresh *DelegateClientExchangeRefreshTokens) {
	if refresh == nil {
		return
	}
	spec.ExchangeRefreshTokens = true
	spec.IDJAGMaxLifetime = refresh.IDJAGMaxLifetime
	spec.RefreshTokenMaxLifetime = refresh.RefreshTokenMaxLifetime
}

// requireDeclaredTrustMode refuses a client that declares grant_types or uses
// private_key_jwt without a token_exchange block. The legacy implicit blanket
// trust is only for secret-authenticated clients with no grant_types; every
// other client must state its trust mode for self-issued subject tokens.
func requireDeclaredTrustMode(client delegateClientView) error {
	if client.TokenExchange != nil || !trustModeRequired(client.Spec.GrantTypes, client.Spec.TokenEndpointAuthMethod) {
		return nil
	}
	if len(client.Spec.GrantTypes) > 0 {
		return fmt.Errorf("delegate_clients: client_id %q: grant_types is set, so a token_exchange block "+
			"with self_issued_subject_tokens (%q or %q) is required",
			client.ClientID, SelfIssuedSubjectTokensAny, SelfIssuedSubjectTokensRestricted)
	}
	return fmt.Errorf("delegate_clients: client_id %q: private_key_jwt clients must declare a token_exchange block "+
		"with self_issued_subject_tokens (%q or %q); to keep the implicit any behaviour of earlier releases, "+
		"set token_exchange.self_issued_subject_tokens to %q",
		client.ClientID, SelfIssuedSubjectTokensAny, SelfIssuedSubjectTokensRestricted, SelfIssuedSubjectTokensAny)
}

// trustModeRequired reports whether a delegate client with these grant types
// and token endpoint auth method must declare a token_exchange block. Only a
// secret-authenticated client without grant_types may omit it.
func trustModeRequired(grantTypes []string, authMethod string) bool {
	return len(grantTypes) > 0 || authMethod == oauthproto.TokenEndpointAuthMethodPrivateKeyJWT
}

// minDelegateClientSecretLength is the minimum accepted length for a resolved
// delegate-client secret. Delegate-client secrets come from the operator (a
// file or environment variable) rather than being minted by this server's own
// DCR path, so — unlike SHA256Hasher's DCR-issued-secret assumption (see that
// type's doc comment) — nothing else guarantees they carry meaningful
// entropy. 32 matches the byte length GenerateClientSecret uses for DCR
// secrets (32 bytes of crypto/rand, base64url-encoded), so this floor accepts
// anything at that scale without requiring a specific encoding.
const minDelegateClientSecretLength = 32

// validateResolvedDelegateClients validates resolved runtime delegate clients
// against their real metadata: auth method, signing algorithm, grants,
// redirect URIs and loaded keys. Clients that authenticate with a secret must
// carry a nonempty one of at least minDelegateClientSecretLength characters,
// because Config callers bypass secret resolution and RunConfig.Validate, and
// unlike DCR-minted secrets, a delegate-client secret's entropy is never
// otherwise checked. private_key_jwt clients carry keys instead of a secret.
func validateResolvedDelegateClients(
	clients []DelegateClient, scopesSupported, allowedAudiences []string, issuer string, exchangeEnabled bool,
) error {
	views := make([]delegateClientView, len(clients))
	for i, client := range clients {
		if client.AccessTokenLifespan != 0 {
			if err := checkDelegateAccessTokenLifespan(client.ClientID, client.AccessTokenLifespan); err != nil {
				return err
			}
		}
		if client.TokenEndpointAuthMethod != oauthproto.TokenEndpointAuthMethodPrivateKeyJWT {
			if client.ClientSecret == "" {
				return fmt.Errorf("delegate_clients: client_id %q: resolved client secret is required", client.ClientID)
			}
			if len(client.ClientSecret) < minDelegateClientSecretLength {
				return fmt.Errorf(
					"delegate_clients: client_id %q: resolved client secret must be at least %d characters",
					client.ClientID, minDelegateClientSecretLength)
			}
		}
		views[i] = delegateClientView{
			ClientID:      client.ClientID,
			Scopes:        client.Scopes,
			Audiences:     client.Audiences,
			TokenExchange: client.TokenExchange,
			Spec: registration.ConfiguredClientSpec{
				TokenEndpointAuthMethod: client.TokenEndpointAuthMethod,
				SigningAlgorithm:        client.TokenEndpointAuthSigningAlg,
				GrantTypes:              client.GrantTypes,
				RedirectURIs:            client.RedirectURIs,
				HasSecret:               client.ClientSecret != "",
				JWKS:                    client.JSONWebKeys,
			},
		}
	}
	return validateDelegateClientViews(views, scopesSupported, allowedAudiences, issuer, exchangeEnabled)
}

// CIMDRunConfig controls client_id metadata document (CIMD) support.
type CIMDRunConfig struct {
	// Enabled activates CIMD client lookup when true.
	Enabled bool `json:"enabled" yaml:"enabled"`

	// CacheMaxSize is the maximum number of CIMD documents held in the LRU cache.
	// Defaults to 256 when Enabled is true and this field is zero.
	CacheMaxSize int `json:"cache_max_size,omitempty" yaml:"cache_max_size,omitempty"`

	// CacheFallbackTTL is the fixed TTL applied to every cached CIMD document.
	// Cache-Control header parsing is not yet implemented; all entries use this value.
	// Format: Go duration string (e.g. "5m", "10m", "1h").
	// Defaults to 5 minutes when Enabled is true and this field is omitted.
	CacheFallbackTTL string `json:"cache_fallback_ttl,omitempty" yaml:"cache_fallback_ttl,omitempty" example:"5m"`
}

// Validate checks that the CIMDRunConfig fields are internally consistent.
func (c *CIMDRunConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if c.CacheMaxSize < 0 {
		return fmt.Errorf("cache_max_size must be non-negative when CIMD is enabled, got %d", c.CacheMaxSize)
	}
	if c.CacheFallbackTTL != "" {
		d, err := time.ParseDuration(c.CacheFallbackTTL)
		if err != nil {
			return fmt.Errorf("cache_fallback_ttl: %w", err)
		}
		if d <= 0 {
			return fmt.Errorf("cache_fallback_ttl must be positive when CIMD is enabled, got %s", c.CacheFallbackTTL)
		}
	}
	return nil
}

// SigningKeyRunConfig configures where to load signing keys from.
// Keys are loaded from PEM-encoded files on disk (typically mounted from secrets).
type SigningKeyRunConfig struct {
	// KeyDir is the directory containing PEM-encoded private key files.
	// All key filenames are relative to this directory.
	// In Kubernetes, this is typically a mounted Secret volume.
	KeyDir string `json:"key_dir,omitempty" yaml:"key_dir,omitempty"`

	// SigningKeyFile is the filename of the primary signing key (relative to KeyDir).
	// This key is used for signing new tokens.
	SigningKeyFile string `json:"signing_key_file,omitempty" yaml:"signing_key_file,omitempty"`

	// FallbackKeyFiles are filenames of additional keys for verification (relative to KeyDir).
	// These keys are included in the JWKS endpoint for token verification but are NOT
	// used for signing new tokens. Useful for key rotation.
	FallbackKeyFiles []string `json:"fallback_key_files,omitempty" yaml:"fallback_key_files,omitempty"`
}

// TokenLifespanRunConfig holds token lifetime configuration.
// All durations are specified as Go duration strings (e.g., "1h", "30m", "168h").
type TokenLifespanRunConfig struct {
	// AccessTokenLifespan is the duration that access tokens are valid.
	// If empty, defaults to 1 hour.
	AccessTokenLifespan string `json:"access_token_lifespan,omitempty" yaml:"access_token_lifespan,omitempty"`

	// RefreshTokenLifespan is the duration that refresh tokens are valid.
	// If empty, defaults to 7 days (168h).
	RefreshTokenLifespan string `json:"refresh_token_lifespan,omitempty" yaml:"refresh_token_lifespan,omitempty"`

	// AuthCodeLifespan is the duration that authorization codes are valid.
	// If empty, defaults to 10 minutes.
	AuthCodeLifespan string `json:"auth_code_lifespan,omitempty" yaml:"auth_code_lifespan,omitempty"`
}

// UpstreamProviderType identifies the type of upstream Identity Provider.
type UpstreamProviderType string

const (
	// UpstreamProviderTypeOIDC is for OIDC providers with discovery support.
	UpstreamProviderTypeOIDC UpstreamProviderType = "oidc"

	// UpstreamProviderTypeOAuth2 is for pure OAuth 2.0 providers with explicit endpoints.
	UpstreamProviderTypeOAuth2 UpstreamProviderType = "oauth2"
)

// DefaultUpstreamName is the name assigned to a single unnamed upstream.
const DefaultUpstreamName = "default"

// ResolveUpstreamName returns the canonical name for an upstream.
// An empty name is resolved to DefaultUpstreamName ("default").
func ResolveUpstreamName(name string) string {
	if name == "" {
		return DefaultUpstreamName
	}
	return name
}

// ResolveFirstUpstreamName returns the resolved name of the first element of
// names, or DefaultUpstreamName when names is empty. It is the single
// implementation of the "first upstream or default" pattern used wherever a
// subject-provider name must be derived from a list of configured upstreams.
func ResolveFirstUpstreamName(names []string) string {
	if len(names) > 0 {
		return ResolveUpstreamName(names[0])
	}
	return DefaultUpstreamName
}

// upstreamNameRegex validates upstream provider names.
// Names must be DNS-label-like to prevent delimiter injection in storage keys.
var upstreamNameRegex = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// UpstreamRunConfig configures an upstream identity provider.
type UpstreamRunConfig struct {
	// Name uniquely identifies this upstream.
	// Used for routing decisions and session binding in multi-upstream scenarios.
	// If empty when only one upstream is configured, defaults to "default".
	Name string `json:"name,omitempty" yaml:"name,omitempty"`

	// DisplayName is an optional human-readable label for this upstream, shown to
	// end users on the consent page in place of Name. It is display-only: never
	// compared, stored, or used to route. It is sanitized at render time and never
	// rejected by validation. It is shown as trusted text, so it must come from
	// operator-controlled configuration only.
	DisplayName string `json:"display_name,omitempty" yaml:"display_name,omitempty"`

	// Type specifies the provider type: "oidc" or "oauth2".
	Type UpstreamProviderType `json:"type" yaml:"type"`

	// Required controls whether this upstream must be reachable at startup.
	// Unset or true keeps the fail-fast behavior. False lets an "oidc" upstream
	// other than the first start unavailable while its discovery is retried in
	// the background; see "Optional Upstreams at Startup" in
	// docs/arch/10-virtual-mcp-architecture.md.
	Required *bool `json:"required,omitempty" yaml:"required,omitempty"`

	// OIDCConfig contains OIDC-specific configuration.
	// Required when Type is "oidc", must be nil when Type is "oauth2".
	OIDCConfig *OIDCUpstreamRunConfig `json:"oidc_config,omitempty" yaml:"oidc_config,omitempty"`

	// OAuth2Config contains OAuth 2.0-specific configuration.
	// Required when Type is "oauth2", must be nil when Type is "oidc".
	OAuth2Config *OAuth2UpstreamRunConfig `json:"oauth2_config,omitempty" yaml:"oauth2_config,omitempty"`
}

// OIDCUpstreamRunConfig contains OIDC provider configuration.
// OIDC providers support automatic endpoint discovery via the issuer URL.
type OIDCUpstreamRunConfig struct {
	// IssuerURL is the OIDC issuer URL for automatic endpoint discovery.
	// Must be a valid HTTPS URL.
	IssuerURL string `json:"issuer_url" yaml:"issuer_url"`

	// ClientID is the OAuth 2.0 client identifier registered with the upstream IDP.
	ClientID string `json:"client_id" yaml:"client_id"`

	// ClientSecretFile is the path to a file containing the OAuth 2.0 client secret.
	// Mutually exclusive with ClientSecretEnvVar. Optional for public clients using PKCE.
	ClientSecretFile string `json:"client_secret_file,omitempty" yaml:"client_secret_file,omitempty"`

	// ClientSecretEnvVar is the name of an environment variable containing the client secret.
	// Mutually exclusive with ClientSecretFile. Optional for public clients using PKCE.
	ClientSecretEnvVar string `json:"client_secret_env_var,omitempty" yaml:"client_secret_env_var,omitempty"`

	// RedirectURI is the callback URL where the upstream IDP will redirect after authentication.
	// For a DCR upstream (dcr_config set) an empty value is resolved to
	// `{issuer}/oauth/callback`; a pre-provisioned client (client_id set) must
	// specify it. A path ending in `/oauth/callback/{segment}` points at that
	// per-upstream callback route and any other path at `/oauth/callback`.
	// With two or more upstreams, the route a response arrives on and its iss
	// are how the callback tells which upstream answered. Give each upstream
	// whose identity provider does not send iss (an OAuth 2.0 upstream without
	// issuer, such as GitHub) its own route, `{base}/oauth/callback/{name}`:
	// upstreams that share a route and send no iss cannot be told apart, and
	// the server logs a warning at startup naming each such upstream and the
	// URI to register. A later release will refuse those layouts and default
	// every upstream after the first to its own route. Separate routes assume
	// each identity provider accepts only the exact redirect URI registered
	// with it: one that also accepts URIs that start with it, or paths below
	// it (as GitHub does), can be made to answer on another upstream's route,
	// which the callback can refuse only when that route's upstream promises
	// iss. With two or more upstreams, validation rejects a per-upstream route
	// followed by a slash, which is not served. Its hostname must match the browser-facing authorize URL
	// (issuer, or authorization_endpoint_base_url when set): the callback is
	// bound to the browser that started the login by a host-only cookie, so a
	// different host rejects every browser login (Config.Validate warns).
	RedirectURI string `json:"redirect_uri,omitempty" yaml:"redirect_uri,omitempty"`

	// Scopes are the OAuth scopes to request from the upstream IDP.
	// If not specified, defaults to ["openid", "offline_access"].
	// When using AdditionalAuthorizationParams with provider-specific refresh
	// token mechanisms (e.g., Google's access_type=offline), set explicit scopes
	// to avoid sending both offline_access and the provider-specific parameter.
	Scopes []string `json:"scopes,omitempty" yaml:"scopes,omitempty"`

	// UserInfoOverride allows customizing UserInfo fetching behavior for OIDC providers.
	// By default, the UserInfo endpoint is discovered automatically via OIDC discovery.
	UserInfoOverride *UserInfoRunConfig `json:"userinfo_override,omitempty" yaml:"userinfo_override,omitempty"`

	// AdditionalAuthorizationParams are extra query parameters to include in
	// authorization requests. Useful for provider-specific parameters like
	// Google's access_type=offline.
	//nolint:lll // field tags require full JSON+YAML names
	AdditionalAuthorizationParams map[string]string `json:"additional_authorization_params,omitempty" yaml:"additional_authorization_params,omitempty"`

	// AdditionalTokenParams are extra form-body parameters to include in
	// token requests (authorization code exchange and refresh). Useful for
	// providers that enforce RFC 8707 resource indicators on token requests.
	//nolint:lll // field tags require full JSON+YAML names
	AdditionalTokenParams map[string]string `json:"additional_token_params,omitempty" yaml:"additional_token_params,omitempty"`

	// OmitScopeOnRefresh stops the `scope` parameter from being sent on
	// refresh_token grant requests. Scopes are still sent on the authorization
	// request. Useful for providers that reject `scope` on refresh, such as
	// Salesforce. See upstream.CommonOAuthConfig.
	OmitScopeOnRefresh bool `json:"omit_scope_on_refresh,omitempty" yaml:"omit_scope_on_refresh,omitempty"`

	// SubjectClaim names the validated ID-token claim to use as the upstream
	// subject. Defaults to "sub" when empty. Set for IdPs where "sub" isn't
	// stable per user (e.g. Entra/Azure AD's "oid"). See upstream.OIDCConfig.
	SubjectClaim string `json:"subject_claim,omitempty" yaml:"subject_claim,omitempty"`

	// DCRConfig enables RFC 7591 Dynamic Client Registration against the
	// upstream authorization server. When set, the client credentials are
	// obtained at runtime rather than being pre-provisioned via ClientID /
	// ClientSecretFile / ClientSecretEnvVar, and ClientID must be left empty.
	// Mutually exclusive with ClientID.
	DCRConfig *DCRUpstreamConfig `json:"dcr_config,omitempty" yaml:"dcr_config,omitempty"`

	// CAFilePath is the path to a PEM CA bundle added to the system roots.
	CAFilePath string `json:"ca_file_path,omitempty" yaml:"ca_file_path,omitempty"`

	// AllowPrivateIPs permits the OIDC discovery and token HTTP clients to
	// connect to private IP ranges (RFC-1918, link-local). Use only when the
	// upstream is hosted inside the same cluster and has no public endpoint.
	// HTTP-scheme restrictions are unchanged — HTTPS is still required for
	// non-localhost hosts. Defaults to false.
	AllowPrivateIPs bool `json:"allow_private_ips,omitempty" yaml:"allow_private_ips,omitempty"`

	// InsecureAllowHTTP permits a plain-HTTP issuer URL and HTTP discovery
	// endpoints for this upstream. Only for in-cluster development environments
	// (e.g. Dex served over HTTP in a kind cluster) where TLS is not available.
	// Never set this in production.
	//nolint:lll // field tags require full JSON+YAML names
	InsecureAllowHTTP bool `json:"insecure_allow_http,omitempty" yaml:"insecure_allow_http,omitempty"`
}

// OAuth2UpstreamRunConfig contains configuration for pure OAuth 2.0 providers.
// OAuth 2.0 providers require explicit endpoint configuration.
type OAuth2UpstreamRunConfig struct {
	// AuthorizationEndpoint is the URL for the OAuth authorization endpoint.
	AuthorizationEndpoint string `json:"authorization_endpoint" yaml:"authorization_endpoint"`

	// TokenEndpoint is the URL for the OAuth token endpoint.
	TokenEndpoint string `json:"token_endpoint" yaml:"token_endpoint"`

	// Issuer is the issuer identifier the upstream puts in the iss parameter
	// of its authorization responses (RFC 9207). Optional. It must be exactly
	// the value the upstream sends in iss, so no trailing slash unless the
	// upstream sends one, and it must not have a query or fragment. There are
	// two cases:
	//   - Set it only for an upstream that sends iss in every authorization
	//     response (GitHub, for one, does not): with two or more upstreams, a
	//     response without iss is then refused. With it, the upstream can
	//     share a callback route with other upstreams, because iss tells its
	//     responses apart (see RedirectURI).
	//   - An upstream that is a second client at the authorization server of
	//     an OIDC upstream (Google sign-in plus an OAuth 2.0 upstream for
	//     Google Drive) does not need it when both use the same token
	//     endpoint: its responses, which carry the OIDC upstream's issuer, are
	//     accepted because the code goes back to the server that issued it.
	//     With a different token endpoint, set it, or those responses are
	//     refused as the other upstream's.
	//
	// Upstreams with the same issuer are not told apart: a code is bound to
	// the client it was issued to.
	Issuer string `json:"issuer,omitempty" yaml:"issuer,omitempty"`

	// ClientID is the OAuth 2.0 client identifier registered with the upstream IDP.
	// Mutually exclusive with DCRConfig: when DCRConfig is set, ClientID is obtained
	// at runtime via RFC 7591 Dynamic Client Registration and must be left empty.
	ClientID string `json:"client_id" yaml:"client_id"`

	// ClientSecretFile is the path to a file containing the OAuth 2.0 client secret.
	// Mutually exclusive with ClientSecretEnvVar. Optional for public clients using PKCE.
	ClientSecretFile string `json:"client_secret_file,omitempty" yaml:"client_secret_file,omitempty"`

	// ClientSecretEnvVar is the name of an environment variable containing the client secret.
	// Mutually exclusive with ClientSecretFile. Optional for public clients using PKCE.
	ClientSecretEnvVar string `json:"client_secret_env_var,omitempty" yaml:"client_secret_env_var,omitempty"`

	// TokenEndpointAuthMethod selects how the client authenticates at the OAuth token
	// endpoint. When empty, credentials are sent in the request body (the historical
	// client_secret_post-shaped default). Set this to client_secret_basic explicitly
	// for providers that require HTTP Basic auth. Public clients without a secret use
	// the "none" method.
	// With DCRConfig, it is the method the client registers with, in place of the one
	// ToolHive picks from the upstream's advertised methods (client_secret_basic, then
	// client_secret_post, then none). Set it for an upstream whose token endpoint does
	// not accept the method ToolHive picks. A cached registration made with another
	// method is replaced with a new one at the next start.
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty" yaml:"token_endpoint_auth_method,omitempty"`

	// RedirectURI is the callback URL where the upstream IDP will redirect after authentication.
	// For a DCR upstream (dcr_config set) an empty value is resolved to
	// `{issuer}/oauth/callback`; a pre-provisioned client (client_id set) must
	// specify it. A path ending in `/oauth/callback/{segment}` points at that
	// per-upstream callback route and any other path at `/oauth/callback`.
	// With two or more upstreams, the route a response arrives on and its iss
	// are how the callback tells which upstream answered. Give each upstream
	// whose identity provider does not send iss (an OAuth 2.0 upstream without
	// issuer, such as GitHub) its own route, `{base}/oauth/callback/{name}`:
	// upstreams that share a route and send no iss cannot be told apart, and
	// the server logs a warning at startup naming each such upstream and the
	// URI to register. A later release will refuse those layouts and default
	// every upstream after the first to its own route. Separate routes assume
	// each identity provider accepts only the exact redirect URI registered
	// with it: one that also accepts URIs that start with it, or paths below
	// it (as GitHub does), can be made to answer on another upstream's route,
	// which the callback can refuse only when that route's upstream promises
	// iss. With two or more upstreams, validation rejects a per-upstream route
	// followed by a slash, which is not served. Its hostname must match the browser-facing authorize URL
	// (issuer, or authorization_endpoint_base_url when set): the callback is
	// bound to the browser that started the login by a host-only cookie, so a
	// different host rejects every browser login (Config.Validate warns).
	RedirectURI string `json:"redirect_uri,omitempty" yaml:"redirect_uri,omitempty"`

	// Scopes are the OAuth scopes to request from the upstream IDP.
	Scopes []string `json:"scopes,omitempty" yaml:"scopes,omitempty"`

	// UserInfo contains configuration for fetching user information.
	// Optional: when nil, the upstream OAuth2 provider derives a deterministic
	// subject by SHA-256-hashing the access token (with a "tk-" prefix) instead
	// of calling a userinfo endpoint. OIDC providers always derive Subject from
	// the ID token and are unaffected.
	UserInfo *UserInfoRunConfig `json:"userinfo,omitempty" yaml:"userinfo,omitempty"`

	// TokenResponseMapping configures custom field extraction from non-standard token responses.
	// When set, the token exchange bypasses golang.org/x/oauth2 and extracts fields using
	// the configured dot-notation paths.
	//nolint:lll // field tags require full JSON+YAML names
	TokenResponseMapping *TokenResponseMappingRunConfig `json:"token_response_mapping,omitempty" yaml:"token_response_mapping,omitempty"`

	// IdentityFromToken extracts user identity (subject, name, email) directly from the
	// OAuth2 token-endpoint response body using gjson dot-notation paths. When set, the
	// embedded auth server skips the userinfo HTTP call entirely. Mirrors the CRD type
	// (cmd/thv-operator/api/v1beta1.IdentityFromTokenConfig) — the authoritative
	// trust-model and uniqueness documentation lives there.
	//nolint:lll // field tags require full JSON+YAML names
	IdentityFromToken *IdentityFromTokenRunConfig `json:"identity_from_token,omitempty" yaml:"identity_from_token,omitempty"`

	// AdditionalAuthorizationParams are extra query parameters to include in
	// authorization requests. Useful for provider-specific parameters like
	// Google's access_type=offline.
	//nolint:lll // field tags require full JSON+YAML names
	AdditionalAuthorizationParams map[string]string `json:"additional_authorization_params,omitempty" yaml:"additional_authorization_params,omitempty"`

	// AdditionalTokenParams are extra form-body parameters to include in
	// token requests (authorization code exchange and refresh). Useful for
	// providers that enforce RFC 8707 resource indicators on token requests.
	//nolint:lll // field tags require full JSON+YAML names
	AdditionalTokenParams map[string]string `json:"additional_token_params,omitempty" yaml:"additional_token_params,omitempty"`

	// OmitScopeOnRefresh stops the `scope` parameter from being sent on
	// refresh_token grant requests. Scopes are still sent on the authorization
	// request. Useful for providers that reject `scope` on refresh, such as
	// Salesforce. See upstream.CommonOAuthConfig.
	OmitScopeOnRefresh bool `json:"omit_scope_on_refresh,omitempty" yaml:"omit_scope_on_refresh,omitempty"`

	// DCRConfig enables RFC 7591 Dynamic Client Registration against the
	// upstream authorization server. When set, the client credentials are
	// obtained at runtime rather than being pre-provisioned via ClientID /
	// ClientSecretFile / ClientSecretEnvVar, and ClientID must be left empty.
	// Mutually exclusive with ClientID.
	DCRConfig *DCRUpstreamConfig `json:"dcr_config,omitempty" yaml:"dcr_config,omitempty"`

	// CAFilePath is the path to a PEM CA bundle added to the system roots.
	CAFilePath string `json:"ca_file_path,omitempty" yaml:"ca_file_path,omitempty"`

	// AllowPrivateIPs permits the upstream provider's HTTP client to connect to
	// private IP ranges (RFC-1918, link-local). When DCRConfig is set, this
	// also gates the DCR discovery and registration calls made on this
	// upstream's behalf (see pkg/authserver/runner/dcr_adapter.go), so a
	// single flag covers the whole upstream rather than needing a separate
	// DCR-specific setting. Use only when the upstream is hosted inside the
	// same cluster and has no public endpoint. HTTP-scheme restrictions are
	// unchanged — HTTPS is still required for non-localhost hosts. Defaults
	// to false.
	AllowPrivateIPs bool `json:"allow_private_ips,omitempty" yaml:"allow_private_ips,omitempty"`

	// InsecureAllowHTTP permits plain-HTTP authorization, token and userinfo
	// endpoint URLs, and a plain-HTTP issuer, for this upstream. Only for
	// in-cluster development environments (e.g. an OAuth2 provider served over
	// HTTP in a kind cluster) where TLS is not available. Never set this in
	// production.
	//nolint:lll // field tags require full JSON+YAML names
	InsecureAllowHTTP bool `json:"insecure_allow_http,omitempty" yaml:"insecure_allow_http,omitempty"`
}

// DCRUpstreamConfig configures RFC 7591 Dynamic Client Registration for an
// OAuth2 or OIDC upstream. When present, the authserver performs registration
// at runtime to obtain client credentials, replacing the need to pre-provision
// a ClientID.
//
// OAuth2 upstreams must set exactly one of DiscoveryURL or
// RegistrationEndpoint; OIDC upstreams may set at most one. DiscoveryURL
// points at RFC 8414 / OIDC Discovery metadata from which the registration
// endpoint is resolved. On an OAuth2 upstream, RegistrationEndpoint is used
// directly when the upstream does not publish discovery metadata. On an OIDC
// upstream, DiscoveryURL is derived from IssuerURL whenever it is omitted, and
// RegistrationEndpoint, when set, replaces the registration endpoint the
// discovery document names.
//
// SSRF guard: DiscoveryURL and RegistrationEndpoint are operator-supplied URLs
// validated only for HTTPS-or-loopback, but the resolver dials both of its
// outbound calls (the discovery fetch and the registration POST, which may
// carry the RFC 7591 initial access token as a bearer header) through a
// private-IP-guarded client. Connections to private (RFC 1918), loopback and
// link-local addresses, which include cloud metadata services such as
// 169.254.169.254, are refused at connect time, so a hostname that rebinds to
// one after validation is also refused. A localhost host stays reachable for
// local development. The upstream's AllowPrivateIPs setting (allow_private_ips
// on the OAuth2 or OIDC upstream config) opts in to private ranges for an
// in-cluster IdP. The registration client also refuses redirects, and the
// discovery fetch follows same-host redirects only.
//
// There is still no allowlist of permitted DCR hosts: the operator role is
// trusted to choose which public host receives the request and the initial
// access token. If the trust boundary ever changes (e.g. a multi-tenant
// operator deployment, or a less-privileged role gains write access to this
// struct via a CRD or YAML surface), a host allowlist or egress policy would
// be needed on top of the address guard.
type DCRUpstreamConfig struct {
	// ClientName is the optional RFC 7591 "client_name" registration metadata
	// sent when ToolHive registers with the upstream. When empty, ToolHive
	// registers as "ToolHive MCP Client". It is display-only metadata: the
	// upstream shows it on its authorization screen, and it is never used as
	// a key. It is capped at 256 characters, matching the client_name bound
	// the authserver enforces on inbound registrations. Names with leading
	// or trailing whitespace, or containing control or format characters,
	// are rejected.
	//
	// Changing it does not rename an already-registered client: the cached
	// registration is keyed without the client name, so the new value applies
	// only the next time ToolHive registers a fresh client — for example
	// after rotating via RotationKey, or when the upstream rejects the cached
	// registration.
	ClientName string `json:"client_name,omitempty" yaml:"client_name,omitempty"`

	// DiscoveryURL is the exact RFC 8414 / OIDC Discovery document URL to
	// fetch at runtime. The resolver issues a single GET against this URL
	// (no well-known-path fallback) and reads registration_endpoint,
	// authorization_endpoint, token_endpoint,
	// token_endpoint_auth_methods_supported, and scopes_supported from the
	// response. Per RFC 8414 §3.3, the document's "issuer" field must
	// exactly match the upstream issuer configured on the parent
	// run-config, except that an origin-only issuer may differ by a
	// trailing "/" (for example https://idp.example.com and
	// https://idp.example.com/ are treated as equal). Scheme, host, port
	// and any path must still match exactly.
	//
	// Use this field when the upstream publishes discovery metadata at a
	// path that differs from the issuer-derived well-known paths — for
	// example a multi-tenant IdP whose metadata lives at
	// https://idp.example.com/tenants/acme/.well-known/openid-configuration.
	//
	// Mutually exclusive with RegistrationEndpoint.
	DiscoveryURL string `json:"discovery_url,omitempty" yaml:"discovery_url,omitempty"`

	// RegistrationEndpoint is the RFC 7591 registration endpoint URL.
	//
	// For an OAuth2 upstream it is used directly, bypassing discovery.
	// Because no discovery is performed, server-capability fields
	// (token_endpoint_auth_methods_supported, scopes_supported) are
	// unavailable on this code path; the caller is expected to also supply
	// AuthorizationEndpoint, TokenEndpoint, and an explicit Scopes list on
	// the parent OAuth2UpstreamRunConfig. Auth method falls back to the
	// resolver's default (client_secret_basic).
	//
	// For an OIDC upstream the client registers here, while the
	// authorization and token endpoints and the advertised auth methods come
	// from the issuer's discovery document
	// ({issuer_url}/.well-known/openid-configuration). This endpoint replaces
	// any registration_endpoint that document names.
	//
	// Mutually exclusive with DiscoveryURL.
	RegistrationEndpoint string `json:"registration_endpoint,omitempty" yaml:"registration_endpoint,omitempty"`

	// RotationKey is an optional operator-chosen label (1-64 characters from
	// [A-Za-z0-9._-]) that becomes part of the cached registration's identity
	// without being sent to the upstream. Changing it makes the next start
	// register a fresh client instead of reusing the cached one. At start the
	// resolver checks the cached client at the upstream (see RegistrationProbe)
	// and replaces it by itself when the upstream rejects it. Use RotationKey
	// when the upstream has dropped the registration and the configured probe
	// cannot tell, so the rejection may not be visible to the resolver, or when
	// a registration must be rotated on request. The row written under the
	// previous value is left in place. Upstream refresh tokens bound to the
	// previous client_id stop refreshing once the client changes; affected
	// users sign in again.
	RotationKey string `json:"rotation_key,omitempty" yaml:"rotation_key,omitempty"`

	// RegistrationProbe selects how the resolver checks a cached registration
	// against the upstream at start. "tokenEndpoint" (the default) redeems a
	// random authorization code with the cached client and reads
	// invalid_client as "registration gone"; it decides only for upstreams
	// that authenticate the client before validating the grant.
	// "authorizationEndpoint" sends an authorization request for the cached
	// client without following redirects and reads a direct 400, 401 or 403
	// that carries an RFC 6749 JSON error object (error invalid_client,
	// unauthorized_client or invalid_request) as "gone" (RFC 6749 §4.1.2.1),
	// for upstreams whose token endpoint answers invalid_grant for any
	// client_id; an HTML page or a bare gateway status is not a verdict. A
	// false rejection re-registers at every start and, when registration also
	// fails, fails startup. "none" skips the check: the upstream is not
	// contacted, but a registration made with another method than a configured
	// TokenEndpointAuthMethod is still replaced. Otherwise the registration is
	// retired only through RotationKey.
	RegistrationProbe string `json:"registration_probe,omitempty" yaml:"registration_probe,omitempty"`

	// RegistrationProbeInterval, when set, repeats the start-time resolution
	// while the server runs, as a Go duration of at least 1m (e.g. "5m"): the
	// cached registration is re-read and checked with RegistrationProbe, a
	// rejected one is replaced, a missing one is registered, and when the
	// result differs from the client the server holds (also when another
	// replica replaced the row) the server switches to it without a restart.
	// Each check sends at most one RegistrationProbe request to the upstream
	// (none with RegistrationProbe none), plus a registration request when
	// the probe rejects the client; 5m to 15m suits most upstreams. Empty
	// keeps the check at start only.
	//nolint:lll // field tags require full JSON+YAML names
	RegistrationProbeInterval string `json:"registration_probe_interval,omitempty" yaml:"registration_probe_interval,omitempty"`

	// InitialAccessTokenFile is the path to a file containing the RFC 7591
	// initial access token presented to the registration endpoint. Mutually
	// exclusive with InitialAccessTokenEnvVar. Both may be omitted for open
	// registration endpoints.
	//nolint:lll // field tags require full JSON+YAML names
	InitialAccessTokenFile string `json:"initial_access_token_file,omitempty" yaml:"initial_access_token_file,omitempty"`

	// InitialAccessTokenEnvVar is the name of an environment variable
	// containing the RFC 7591 initial access token. Mutually exclusive with
	// InitialAccessTokenFile.
	//nolint:lll // field tags require full JSON+YAML names
	InitialAccessTokenEnvVar string `json:"initial_access_token_env_var,omitempty" yaml:"initial_access_token_env_var,omitempty"`

	// SoftwareID is the RFC 7591 "software_id" registration metadata value,
	// identifying the client software independent of any particular
	// registration instance.
	SoftwareID string `json:"software_id,omitempty" yaml:"software_id,omitempty"`

	// SoftwareStatement is the RFC 7591 "software_statement" JWT asserting
	// metadata about the client software, signed by a party the authorization
	// server trusts.
	SoftwareStatement string `json:"software_statement,omitempty" yaml:"software_statement,omitempty"`
}

// TokenResponseMappingRunConfig maps non-standard token response fields to standard fields.
// Paths support dot-notation for nested JSON fields (e.g., "authed_user.access_token").
type TokenResponseMappingRunConfig struct {
	// AccessTokenPath is the dot-notation path to the access token (required).
	// Sign-in fails when the authorization code response has nothing at this path;
	// a refresh response without it is read from its top-level access_token and
	// refresh_token.
	AccessTokenPath string `json:"access_token_path" yaml:"access_token_path"`

	// ScopePath is the dot-notation path to the scope. Defaults to "scope" next
	// to the access token (for "authed_user.access_token", "authed_user.scope").
	// When nothing is at the path, the top-level scope is used.
	ScopePath string `json:"scope_path,omitempty" yaml:"scope_path,omitempty"`

	// RefreshTokenPath is the dot-notation path to the refresh token. Defaults to
	// "refresh_token" next to the access token. When the access token is found
	// at its path, a refresh token missing at this path is left unset rather
	// than taken from the top level of the response.
	RefreshTokenPath string `json:"refresh_token_path,omitempty" yaml:"refresh_token_path,omitempty"`

	// ExpiresInPath is the dot-notation path to the expires_in value. Defaults to
	// "expires_in" next to the access token. When nothing is at the path, the
	// top-level expires_in is used.
	ExpiresInPath string `json:"expires_in_path,omitempty" yaml:"expires_in_path,omitempty"`
}

// IdentityFromTokenRunConfig configures extracting user identity claims directly from
// the token-endpoint response body. Mirrors the CRD type
// (cmd/thv-operator/api/v1beta1.IdentityFromTokenConfig) — the authoritative
// trust-model and uniqueness documentation lives there.
type IdentityFromTokenRunConfig struct {
	// SubjectPath is the dot-notation path to the subject (user ID) field.
	// Required when IdentityFromToken is set.
	SubjectPath string `json:"subject_path" yaml:"subject_path"`

	// NamePath is the dot-notation path to the display name field.
	NamePath string `json:"name_path,omitempty" yaml:"name_path,omitempty"`

	// EmailPath is the dot-notation path to the email address field.
	EmailPath string `json:"email_path,omitempty" yaml:"email_path,omitempty"`
}

// UserInfoRunConfig contains UserInfo endpoint configuration.
// This supports both standard OIDC UserInfo endpoints and custom provider-specific endpoints.
type UserInfoRunConfig struct {
	// EndpointURL is the URL of the userinfo endpoint.
	EndpointURL string `json:"endpoint_url" yaml:"endpoint_url"`

	// HTTPMethod is the HTTP method to use for the userinfo request.
	// If not specified, defaults to GET.
	HTTPMethod string `json:"http_method,omitempty" yaml:"http_method,omitempty"`

	// AdditionalHeaders contains extra headers to include in the userinfo request.
	// Useful for providers that require specific headers (e.g., GitHub's Accept header).
	AdditionalHeaders map[string]string `json:"additional_headers,omitempty" yaml:"additional_headers,omitempty"`

	// FieldMapping contains custom field mapping configuration for non-standard providers.
	// If nil, standard OIDC field names are used ("sub", "name", "email").
	FieldMapping *UserInfoFieldMappingRunConfig `json:"field_mapping,omitempty" yaml:"field_mapping,omitempty"`
}

// UserInfoFieldMappingRunConfig maps provider-specific field names to standard UserInfo fields.
// This allows adapting non-standard provider responses to the canonical UserInfo structure.
type UserInfoFieldMappingRunConfig struct {
	// SubjectFields is an ordered list of field names to try for the user ID.
	// The first non-empty value found will be used.
	// Default: ["sub"]
	SubjectFields []string `json:"subject_fields,omitempty" yaml:"subject_fields,omitempty"`

	// NameFields is an ordered list of field names to try for the display name.
	// The first non-empty value found will be used.
	// Default: ["name"]
	NameFields []string `json:"name_fields,omitempty" yaml:"name_fields,omitempty"`

	// EmailFields is an ordered list of field names to try for the email address.
	// The first non-empty value found will be used.
	// Default: ["email"]
	EmailFields []string `json:"email_fields,omitempty" yaml:"email_fields,omitempty"`
}

// UpstreamConfig wraps an upstream IDP configuration with identifying metadata.
// It supports both OIDC providers (with discovery) and pure OAuth 2.0 providers.
type UpstreamConfig struct {
	// Name uniquely identifies this upstream.
	// Used for routing decisions and session binding in multi-upstream scenarios.
	// If empty when only one upstream is configured, defaults to "default".
	Name string `json:"name,omitempty" yaml:"name,omitempty"`

	// DisplayName is an optional human-readable label for this upstream, shown to
	// end users on the consent page in place of Name. It is display-only: never
	// compared, stored, or used to route. It is sanitized at render time and never
	// rejected by validation. It is shown as trusted text, so it must come from
	// operator-controlled configuration only.
	DisplayName string `json:"display_name,omitempty" yaml:"display_name,omitempty"`

	// Type specifies the provider type: "oidc" or "oauth2".
	Type UpstreamProviderType `json:"type" yaml:"type"`

	// Required controls whether a failure to construct this upstream's provider
	// stops the server. Nil or true keeps the fail-fast behavior. False is
	// allowed only for an "oidc" upstream other than the first: the server then
	// starts with a placeholder that refuses every request with
	// upstream.ErrUpstreamUnavailable and retries construction in the
	// background until it succeeds or the server closes. Each attempt is
	// bounded by a context deadline, which a custom UpstreamFactory must honor
	// for startup and Close to stay bounded. See IsRequired.
	Required *bool `json:"required,omitempty" yaml:"required,omitempty"`

	// OAuth2Config contains OAuth 2.0 provider configuration.
	// Used when Type is "oauth2". Must be nil when Type is "oidc".
	OAuth2Config *upstream.OAuth2Config `json:"oauth2_config,omitempty" yaml:"oauth2_config,omitempty"`

	// OIDCConfig contains OIDC provider configuration (uses discovery).
	// Used when Type is "oidc". Must be nil when Type is "oauth2".
	OIDCConfig *upstream.OIDCConfig `json:"oidc_config,omitempty" yaml:"oidc_config,omitempty"`
}

// Config is the pure configuration for the OAuth authorization server.
// All values must be fully resolved (no file paths, no env vars).
// This is the interface that consumers should use to configure the server.
type Config struct {
	// Issuer is the issuer identifier for this authorization server.
	// This will be included in the "iss" claim of issued tokens.
	Issuer string

	// AuthorizationEndpointBaseURL overrides the base URL used for the authorization_endpoint
	// in the OAuth discovery document. When empty, defaults to Issuer.
	AuthorizationEndpointBaseURL string

	// KeyProvider provides signing keys for JWT operations.
	// Supports key rotation by returning multiple public keys for JWKS.
	// If nil, an ephemeral key will be auto-generated (development only).
	//
	// Production: Use keys.NewFileProvider()
	// Testing: Use a mock or keys.NewGeneratingProvider()
	KeyProvider keys.KeyProvider

	// HMACSecrets contains the symmetric secrets used for signing authorization codes
	// and refresh tokens (opaque tokens). Unlike the asymmetric SigningKey which
	// signs JWTs for distributed verification, these secrets are used internally
	// by the authorization server only.
	// Current secret must be at least 32 bytes and cryptographically random.
	// Must be consistent across all replicas in multi-instance deployments.
	// Supports secret rotation via the Rotated field.
	HMACSecrets *servercrypto.HMACSecrets

	// AccessTokenLifespan is the duration that access tokens are valid.
	// If zero, defaults to 1 hour.
	AccessTokenLifespan time.Duration

	// RefreshTokenLifespan is the duration that refresh tokens are valid.
	// If zero, defaults to 7 days.
	RefreshTokenLifespan time.Duration

	// AuthCodeLifespan is the duration that authorization codes are valid.
	// If zero, defaults to 10 minutes.
	AuthCodeLifespan time.Duration

	// DelegationTokenLifespan is the maximum lifetime for delegated tokens issued
	// via RFC 8693 token exchange. The actual lifetime is the minimum of this value
	// and the subject token's remaining lifetime. If zero, defaults to 15 minutes.
	DelegationTokenLifespan time.Duration

	// Upstreams contains configurations for connecting to upstream IDPs.
	// At least one upstream is required - the server delegates authentication to the upstream IDP.
	// Multiple upstreams form a sequential authorization chain.
	Upstreams []UpstreamConfig

	// ConsentExemptClientIDs preauthorizes listed clients to skip ToolHive's consent page.
	//
	// Listing a client ID preauthorizes whatever registration currently holds that
	// ID, for whichever user completes upstream authentication. It is not per-user
	// consent, and runtime eligibility checks do not prove where the registration
	// came from.
	//
	// The embedder must control registration writes for exempt IDs. Replacing a
	// registration or expanding its permissions transfers or broadens the
	// preauthorization. Removing an ID affects new authorization requests only; it
	// does not revoke tokens or cancel already-approved flows. Upstream
	// authentication still runs.
	ConsentExemptClientIDs []string

	// UpstreamFactory, when set, is used instead of DefaultUpstreamFactory to
	// construct each configured upstream's OAuth2Provider. Two reasons to set it:
	//
	//   - Connection reuse. DefaultUpstreamFactory builds a private HTTP client
	//     per upstream, so a process that reconstructs the server to change its
	//     upstream set creates a fresh connection pool each time. A factory that
	//     passes a shared client via upstream.WithHTTPClient /
	//     upstream.WithOAuth2HTTPClient creates none. Key the sharing by
	//     distinct trust posture rather than by host: two upstreams can share a
	//     host while differing in CAFilePath, AllowPrivateIPs or
	//     InsecureAllowHTTP. An injected client stays owned by the caller — see
	//     upstream.IdleConnectionCloser — who is then responsible for its pool,
	//     its TLS trust and its dial-time SSRF guard.
	//   - Per-upstream failure isolation. Upstream construction inside New is
	//     otherwise all-or-nothing: one unreachable or mistyped issuer_url fails
	//     the whole call. A factory owning construction can apply a per-upstream
	//     deadline and substitute a provider for a single failing upstream while
	//     the rest serve.
	//
	// The factory cannot drop an upstream: every entry in Upstreams must yield a
	// provider, and returning a nil provider with a nil error is rejected by New
	// rather than producing an upstream that panics on the first authorization
	// request. To serve without an upstream, omit it from Upstreams; to keep its
	// slot in the chain, return a substitute provider.
	//
	// SECURITY: the returned provider validates the upstream's ID tokens and
	// resolves user identity. A factory that returns a permissive provider
	// bypasses upstream authentication for that leg of the chain. Delegate to
	// DefaultUpstreamFactory for upstreams you do not need to customize.
	UpstreamFactory UpstreamProviderFactory

	// RefreshGrantHandlers are extra token endpoint handlers that validate a
	// refresh_token grant. They run in order and only on that grant (never on
	// authorization_code, device-code, token exchange, revocation or
	// introspection requests), after the built-in refresh handler has
	// authenticated the client, loaded the refresh session and checked the
	// refresh token's expiry, scope and client binding. The requester's session
	// is then the stored refresh session (a *session.Session whose
	// GetIDPSessionID returns the token session ID, tsid). A handler whose
	// CanHandleTokenEndpointRequest returns false is skipped.
	//
	// Returning an error from HandleTokenEndpointRequest refuses the grant
	// before any tokens are issued and before the refresh token is rotated;
	// later handlers do not run. Return an oauth2 RFC 6749 error:
	// oauth2.ErrInvalidGrant answers HTTP 400 invalid_grant, which sends the
	// client to a full authorization instead of looping on refresh. Another
	// oauth2 error answers with its own status and code. A plain Go error
	// answers HTTP 500 with oauth2's generic "error" code, which clients treat
	// as a server failure and may retry. oauth2.ErrUnknownRequest is treated as no objection,
	// not a refusal, so returning it lets the grant through. The built-in
	// upstream refresh guard already refuses a refresh whose upstream
	// credential is dead; use the seam for checks of your own. When deciding
	// from upstream.ErrGrantRejected, note its doc: under a cross-replica
	// refresh race it can occasionally be reported for a live credential.
	// The shared refresher remembers a rejection for up to 5 minutes, so a
	// handler that decides on ErrGrantRejected may see a remembered one
	// without an IdP call. Only the built-in guard skips that memory.
	//
	// The seam only validates. PopulateTokenEndpointResponse and
	// CanSkipClientAuth are never called, so client authentication still
	// applies. Handlers must treat the requester as read-only: they receive the
	// live request the built-in handler has populated, and changing it would
	// change what is issued. Handlers are called concurrently and must be safe
	// for concurrent use.
	//
	// Handlers are fixed when New is called, before the server exists. A
	// handler that needs the server's upstream state receives it after New
	// returns, for example by wrapping UpstreamTokenRefresher and
	// IDPTokenStorage in a service it holds a pointer to. A nil entry,
	// including a nil pointer of a concrete type, is rejected by Validate.
	//
	// These handlers run after the built-in upstream refresh guard (see
	// DisableUpstreamRefreshGuard), so they see only grants it accepted.
	RefreshGrantHandlers []oauth2.TokenEndpointHandler

	// ActorTokenValidators are the validators an embedder registers for ID-JAG
	// issuance, keyed by name. Each entry also carries the issuer ToolHive
	// writes as act.iss (see tokenexchange.ActorValidatorRegistration). Set them
	// in process. There is no global registry and no YAML or JSON form. A client
	// selects one by name in its actor profile.
	//
	// Issuance calls a validator from many requests at once, so each validator
	// must be safe for concurrent use. The server reads the map only at startup,
	// so changing it afterwards has no effect.
	//
	// Validate refuses an empty name, a nil Validator (including a nil pointer of
	// a concrete type) and a name that starts with "toolhive.", which is reserved
	// for built-in validators. It also refuses an ActIssuer that is empty, is not
	// an absolute URI without query, userinfo or fragment, is not in canonical
	// spelling, is an http(s) URL that is neither https nor on a loopback host,
	// or is this server's own issuer. Registrations may share an ActIssuer. It
	// also refuses a delegate client whose actor_profile names a validator that
	// is not in this map.
	ActorTokenValidators map[string]tokenexchange.ActorValidatorRegistration

	// DisableUpstreamRefreshGuard turns off the built-in refresh-grant guard.
	// When on (the default, with at least one upstream configured), a
	// refresh_token grant is refused with invalid_grant when the token
	// session's upstream credential is definitively dead, and its refresh
	// token revoked when the stored rows prove the credential can never be
	// used again. docs/arch/11-auth-server-storage.md ("Upstream refresh
	// guard") lists every cause and whether it revokes. The guard refreshes
	// expired rows, one provider at a time and within a 10-second budget,
	// before deciding, so an idle session whose upstream refresh succeeds is
	// granted. A transient failure (network, 5xx, 429, storage, the budget
	// running out) grants the refresh.
	//
	// Without the guard, a refreshed access token keeps the token session and
	// therefore its dead upstream credential, so a client that answers the
	// bearer validator's 401 by refreshing loops. The refusal sends it to a
	// full authorization instead. With the guard on, a refresh token stays
	// useful only while the upstream credential does.
	//
	// Only Go embedders can set this: the RunConfig, CLI and operator CRDs do
	// not expose it.
	DisableUpstreamRefreshGuard bool

	// UpstreamFilter, when set, narrows the upstream authorization chain after the
	// first leg resolves (see upstreamfilter.UpstreamFilter). When nil, all
	// configured upstreams are walked — the current behavior. Pass nil itself,
	// not a nil-valued concrete pointer implementing UpstreamFilter — a typed-nil
	// interface value is non-nil and will still be wired in. Has no effect with
	// fewer than 2 configured upstreams; Validate rejects that combination.
	// Validate also rejects it together with UserKeyedUpstreamStorage, because
	// the read side does not apply the filter per user yet.
	UpstreamFilter upstreamfilter.UpstreamFilter

	// ScopesSupported lists the OAuth 2.0 scope values advertised in discovery documents.
	// If nil or empty, defaults to registration.DefaultScopes (["openid", "profile", "email", "offline_access"]).
	// This is advertised in /.well-known/openid-configuration and
	// /.well-known/oauth-authorization-server discovery endpoints.
	ScopesSupported []string

	// BaselineClientScopes is a baseline set of OAuth 2.0 scopes the embedded
	// DCR handler unions into every newly registered client's scope set. Empty
	// means current behavior is preserved (DCR registers exactly what the client
	// requested, or the intersection of registration.DefaultScopes with
	// ScopesSupported if the client requested none).
	// All entries must also be present in ScopesSupported. When ScopesSupported
	// is empty, the validation gate uses registration.DefaultScopes as the
	// superset — so standard OIDC scopes (e.g. "offline_access") work without
	// enumerating ScopesSupported explicitly.
	BaselineClientScopes []string

	// AllowedAudiences is the list of valid resource URIs that tokens can be issued for.
	// Per RFC 8707, the "resource" parameter in authorization and token requests is
	// validated against this list. MCP clients are required to include the resource
	// parameter, so this should be configured with the canonical URIs of all MCP servers
	// this authorization server issues tokens for.
	//
	// Security: An empty list means NO audiences are permitted (secure default).
	// When empty, any request with a "resource" parameter will be rejected with
	// "invalid_target". Configure this for proper MCP specification compliance.
	AllowedAudiences []string

	// SubjectIdentifierAudiences controls disclosure of the RFC 9493 sub_id claim and the
	// https://toolhive.dev/upstream_subject claim on login-derived access tokens.
	// Empty disables both claims. Entries must be exact members of
	// AllowedAudiences. It never grants an audience or client access.
	//
	// A login records the upstream identity only when this list is non-empty. Going
	// from an empty list to a non-empty one adds the claims only for sessions whose
	// login happened while the list was non-empty; other users get them from their
	// next login. Adding an audience to a list that is already non-empty applies at
	// the next refresh. Emptying the list stops the claims at the next refresh.
	SubjectIdentifierAudiences []string

	// AccessTokenType sets the JOSE "typ" header on every JWT access token this server
	// issues: authorization code, refresh, device code, token exchange, JWT-bearer and
	// ID-JAG redemption grants. Empty or "JWT" keeps fosite's default typ: JWT.
	// "at+jwt" types access tokens as RFC 9068 §2.1 requires. Some resource servers
	// reject at+jwt by default, such as Java ones built on Nimbus JOSE+JWT's default
	// type verifier, including Spring Security before 6.5. Enable it only when every
	// resource server accepts it. It is reachable from Go only.
	AccessTokenType string

	// CIMDEnabled enables the CIMD storage decorator so the authorization server
	// accepts HTTPS URLs as client_id values without prior DCR registration.
	//
	// A resolved CIMD client is write-through persisted into the underlying
	// storage (see CIMDStorageDecorator.fetch) so that token-endpoint session
	// rehydration finds it. That row is marked DCR-issued and therefore
	// expires (DefaultDCRClientTTL, currently 30 days), but disabling
	// CIMDEnabled does not itself evict or invalidate any row a prior enabled
	// period already persisted — GetClient is instead wrapped to refuse any
	// URL-shaped client_id outright while CIMDEnabled is false (see
	// decorateStorageForCIMD / storage.NewCIMDShapeGuardStorage), so such a
	// row simply cannot be resolved for as long as CIMD stays disabled.
	// Re-enabling CIMDEnabled before that TTL expires makes the stale
	// snapshot resolvable again without a fresh document fetch, until the row
	// expires or a new fetch overwrites it. Document rotation and revocation
	// generally follow the same rule: an existing persisted row keeps
	// authenticating from its stored snapshot, with no re-validation of
	// scopes, redirect URIs, or auth method, until it is naturally re-fetched
	// or its TTL lapses.
	CIMDEnabled bool

	// CIMDCacheMaxSize is the maximum number of CIMD documents held in the LRU
	// cache. Zero is replaced by a default (256) in applyDefaults when CIMDEnabled
	// is true.
	CIMDCacheMaxSize int

	// CIMDCacheFallbackTTL is the fixed TTL applied to all cached CIMD documents
	// (Cache-Control header parsing is not yet implemented). Zero is replaced by
	// a default (5 minutes) in applyDefaults when CIMDEnabled is true.
	CIMDCacheFallbackTTL time.Duration

	// InsecureAllowHTTP permits an http:// issuer URL for non-localhost hosts.
	// Only set this for in-cluster Kubernetes deployments on a trusted network.
	// Production deployments reachable outside the cluster MUST use https://.
	InsecureAllowHTTP bool

	// TrustedIssuers lists external OIDC issuers whose tokens are accepted as
	// RFC 8693 subject tokens or RFC 7523 JWT-bearer assertions. See the
	// identically named field on RunConfig for the full doc comment, including
	// the fail-closed AllowedActors semantics and the audience/scope constraints
	// operators must account for.
	TrustedIssuers []tokenexchange.TrustedIssuer

	// AuthorizationDetailsRegistry validates RFC 9396 authorization_details on
	// RFC 8693 token-exchange requests, decides which requested entries a
	// token exchange for an ID-JAG signs into the ID-JAG, and decides which
	// entries of an ID-JAG's signed authorization_details claim a redemption
	// grants into the issued token. It is Go-only and is not part of RunConfig.
	AuthorizationDetailsRegistry *authorizationdetails.Registry

	// AllowConfidentialClientRegistration permits DCR of confidential clients
	// (client_secret_basic / client_secret_post). See RunConfig for the full
	// semantics; disabling it does not revoke already-minted secrets.
	AllowConfidentialClientRegistration bool

	// AllowPrivateKeyJWTRegistration permits DCR of clients using
	// private_key_jwt authentication. See RunConfig for the full semantics.
	AllowPrivateKeyJWTRegistration bool

	// DeviceFlowEnabled enables the RFC 8628 device authorization grant. See
	// RunConfig.DeviceFlowEnabled for the full semantics.
	DeviceFlowEnabled bool

	// NonFatalSecondaryLegs makes a failed non-first leg of a multi-upstream
	// authorization chain non-fatal. When false (the default), any failed leg ends
	// the authorization with an error to the client, as before.
	//
	// When true, these failures on a leg after the first record that leg as
	// skipped, continue the walk to the next missing leg, and issue the
	// authorization code without it: an error the upstream IdP returns in place of
	// a code (for example the user cancelling consent with access_denied), a failed
	// code exchange or identity resolution (ID token, userinfo, or token-derived
	// subject) on the leg's callback, and a failure to build the leg's
	// authorization URL. This walk stores nothing for the skipped leg, and a
	// credential stored by an earlier authorization is left in place. The skipped
	// leg is not prompted again in the same walk; tokens stored by earlier legs are
	// kept. ToolHive's token validator and the upstream refresh guard treat an
	// unusable stored credential as fatal for the whole session, so with storage
	// that keeps credentials across authorizations, a kept credential that cannot
	// be refreshed makes the issued token unusable until it is replaced. Each
	// skipped leg is logged once at WARN ("skipping failed upstream chain
	// leg") with the provider name and failure class; an IdP error is also logged
	// by the existing "upstream IDP returned error" WARN.
	//
	// These stay fatal whatever this says: every failure on the first (identity)
	// leg; a missing, unknown, expired or replayed state; a failed browser-binding
	// check; the consent-stage check; a pending whose stored redirect URI cannot be
	// parsed; an upstream provider that is not configured; and a storage failure
	// loading or storing the pending authorization.
	// Skipping past those would let a forwarded callback URL complete an
	// authorization in the wrong browser.
	//
	// Enable it only when the embedder can present a missing upstream to the user
	// later (for example by answering a tool call with a connect link). SingleLeg
	// authorizations are unaffected. Not exposed through RunConfig.
	NonFatalSecondaryLegs bool

	// DeviceCodeInterval is the minimum time a device-flow client must wait
	// between polls of the token endpoint. If zero, defaults to
	// oauthserver.DefaultDeviceCodeInterval.
	//
	// Not yet exposed via RunConfig or set by embeddedauthserver.go's Config
	// construction -- only DeviceFlowEnabled is wired through today, so this
	// field is currently reachable only from tests that construct Config
	// directly. A future increment may add a RunConfig override.
	DeviceCodeInterval time.Duration

	// ForceConfidentialRedirectURIs lists redirect URIs that are always
	// registered as confidential clients, even when the DCR request declares
	// "none". See the identically named field on RunConfig for the full
	// semantics and rationale.
	ForceConfidentialRedirectURIs []string

	// InsecureAllowConfidentialOverLoopbackHTTP opts in to confidential clients
	// when Issuer is a plain-HTTP loopback URL. See the identically named field
	// on RunConfig for the full semantics and rationale.
	InsecureAllowConfidentialOverLoopbackHTTP bool

	// DelegateClients are pre-provisioned confidential OAuth clients in their
	// resolved runtime form. ClientSecret has already been read from its file
	// or environment-variable reference. See RunConfig.DelegateClients for the
	// serialized configuration.
	DelegateClients []DelegateClient

	// DisableTokenExchange prevents registration and advertisement of the RFC
	// 8693 grant. The zero value preserves the released behavior. It is set only
	// when canonical inbound_grants explicitly omits token_exchange.
	DisableTokenExchange bool

	// SPIFFETrust is the validated, immutable runtime SPIFFE trust model. It
	// must be constructed with NewSPIFFETrustConfig; a nil value means no
	// SPIFFE associations are configured. The serialized declarations live on
	// RunConfig and are converted at the RunConfig-to-Config boundary.
	SPIFFETrust *SPIFFETrustConfig

	// RegistrationRateLimit bounds /oauth/register. Nil keeps the default of
	// 1 registration per second with a burst of 5. See the identically named
	// field on RunConfig.
	RegistrationRateLimit *RegistrationRateLimitRunConfig

	// UserKeyedUpstreamStorage stores upstream tokens keyed by the canonical
	// user ID instead of per login session, so a user's second client reuses
	// their connections. The zero value keeps the session-keyed layout. It is
	// an embedder-only option and is not part of RunConfig. Validate refuses it
	// together with UpstreamFilter, because the read side does not apply the
	// filter per user yet.
	//
	// It does not open the connect route: that is separate and off unless
	// ConnectEntryPoint is set.
	//
	// The bearer validator loads upstream tokens for a user only when it is
	// bound to the embedded issuer (auth.WithEmbeddedAuthServerIssuer equal to
	// its issuer), verifies tokens with the in-process key provider
	// (auth.WithKeyProvider), and has an audience configured.
	// auth.NewTokenValidator refuses to start without all three when its
	// upstream token reader reports user-keyed storage
	// (upstreamtoken.UserKeyedReader): an InProcessService over
	// IDPTokenStorage() does, and a reader that wraps another must forward it.
	// Behind a reader that does not report it, a validator bound to the
	// embedded issuer that lacks the key provider or an audience loads no
	// upstream tokens and serves the request without them, and a validator not
	// bound to the embedded issuer fails the load with a 503.
	//
	// The server wraps the storage it is given and refuses storage that
	// already contains the in-tree user-keyed layer. Do not enable it over
	// another decorator that keys rows by user: the server cannot detect it,
	// rows would be keyed twice, and deletes would find nothing. Read upstream
	// tokens through the server's IDPTokenStorage(); a token service built
	// over the raw storage handle bypasses the user keying. Before enabling
	// it, go through "Adopting user-keyed storage in an embedder" in
	// docs/arch/11-auth-server-storage.md.
	UserKeyedUpstreamStorage bool

	// ConnectEntryPoint serves GET /oauth/connect, which connects one upstream
	// provider for whoever signs in at the identity provider. It requires
	// UserKeyedUpstreamStorage; Validate refuses it without. The route is
	// unauthenticated, rate limited on its own, and off by default. See
	// "Connecting one provider" in docs/arch/11-auth-server-storage.md.
	ConnectEntryPoint bool

	// ConnectReturnURL, when set, is where the connect entry point sends the
	// browser when a connect ends: a 303 to this URL with only result=connected
	// or result=not_connected added. Empty shows a fixed auth-server page
	// instead. It must be absolute https (http only on a loopback host), with a
	// host, no userinfo, no fragment and a query that parses. Validate refuses
	// a bad URL, and refuses any URL without ConnectEntryPoint.
	ConnectReturnURL string

	// Auditor writes the server's audit events, the auth_server.* types of
	// pkg/authserver/authaudit: the token endpoint's grants, logins, user
	// creation, the open endpoints (client registration, authorization starts
	// and refusals, consent decisions, device authorization requests), device
	// approval, upstream token refresh and the refresh guard's revocations.
	// Nil, the default, writes
	// none; set it only to a non-nil value, since a nil pointer held in the
	// interface is not nil. The server never closes it: the caller owns it.
	// pkg/audit's AuthServerAuditor implements it; keep one per process
	// across rebuilds of the server so that its refusal limiter holds one
	// anonymous budget. It is Go-only and not part of RunConfig; the runner
	// builds one from the run's audit config.
	Auditor authaudit.Auditor
}

// DelegateClient is the resolved form of DelegateClientRunConfig: the secret
// has already been read from its file or environment variable reference.
type DelegateClient struct {
	// ClientID is the OAuth client_id this client presents at the token endpoint.
	ClientID string

	// ClientSecret is the resolved (plaintext) client secret.
	ClientSecret string //nolint:gosec // G117: field legitimately holds sensitive data

	// Scopes are the OAuth scopes this client may request.
	Scopes []string

	// Audiences are the RFC 8707 resource values this client may request a token for.
	Audiences []string

	// TokenEndpointAuthMethod, TokenEndpointAuthSigningAlg, GrantTypes and
	// RedirectURIs carry the matching DelegateClientRunConfig fields.
	TokenEndpointAuthMethod     string
	TokenEndpointAuthSigningAlg string
	GrantTypes                  []string
	RedirectURIs                []string

	// JSONWebKeys are the public keys loaded from JWKSFile, for private_key_jwt.
	JSONWebKeys *jose.JSONWebKeySet

	// TokenExchange carries the matching DelegateClientRunConfig field.
	TokenExchange *DelegateClientTokenExchange

	// AccessTokenLifespan is the parsed DelegateClientRunConfig field. Zero
	// means unset: the server's access-token lifespan applies. A value below
	// server.MinClientAccessTokenLifespan, or above
	// server.MaxAccessTokenLifespan, is refused.
	AccessTokenLifespan time.Duration
}

// Validate checks that the Config is valid.
func (c *Config) Validate() error {
	slog.Debug("validating authserver config", "issuer", c.Issuer)

	if err := c.validateIssuerAndConsentConfig(); err != nil {
		return err
	}

	// KeyProvider is optional - if nil, applyDefaults() will create a GeneratingProvider

	if c.HMACSecrets == nil {
		return fmt.Errorf("HMAC secrets are required")
	}
	if len(c.HMACSecrets.Current) < servercrypto.MinSecretLength {
		return fmt.Errorf("HMAC secret must be at least %d bytes", servercrypto.MinSecretLength)
	}

	if err := c.validateUpstreams(); err != nil {
		return err
	}
	c.warnOnAuthorizeCallbackHostMismatch()

	if err := c.validateUpstreamFilter(); err != nil {
		return err
	}
	if err := c.validateConnectEntryPoint(); err != nil {
		return err
	}

	for i, h := range c.RefreshGrantHandlers {
		if isNilValue(h) {
			return fmt.Errorf("refresh grant handler %d is nil", i)
		}
	}

	if err := c.validateActorTokenValidators(); err != nil {
		return err
	}

	if err := c.validateAudienceConfiguration(); err != nil {
		return err
	}

	if err := oauthserver.ValidateAccessTokenType(c.AccessTokenType); err != nil {
		return err
	}

	// BaselineClientScopes must be a subset of ScopesSupported. RunConfig.Validate
	// catches this for the YAML-loaded path, but a caller that constructs Config
	// directly bypasses that; failing here gives them a clearer call stack than
	// the inner validateParams in the provider layer.
	// When ScopesSupported is empty, use DefaultScopes as the superset (matching
	// what applyDefaults substitutes at startup).
	if err := c.validateBaselineClientScopes(); err != nil {
		return err
	}

	if err := c.validateClientAdmission(); err != nil {
		return err
	}

	if err := c.validateDelegationTokenLifespan(); err != nil {
		return err
	}

	return c.validateDelegationAndTrustConfig()
}

// validateActorTokenValidators checks the registered validators with
// validateActorTokenValidatorMap.
func (c *Config) validateActorTokenValidators() error {
	return validateActorTokenValidatorMap(c.ActorTokenValidators, c.Issuer)
}

// validateActorTokenValidatorMap checks each registration in sorted name order,
// so the first error is the same on every run. For each name, the checks run in
// this order: the name is not empty, the name is not in the reserved "toolhive."
// namespace, the validator is not nil, and the ActIssuer passes
// validateActIssuer against serverIssuer.
func validateActorTokenValidatorMap(
	validators map[string]tokenexchange.ActorValidatorRegistration, serverIssuer string,
) error {
	for _, name := range slices.Sorted(maps.Keys(validators)) {
		if name == "" {
			return errors.New("actor token validator name must not be empty")
		}
		if strings.HasPrefix(name, "toolhive.") {
			return fmt.Errorf("actor token validator name %q is reserved for built-in validators", name)
		}
		entry := validators[name]
		if isNilValue(entry.Validator) {
			return fmt.Errorf("actor token validator %q is nil", name)
		}
		if err := validateActIssuer(entry.ActIssuer, serverIssuer); err != nil {
			return fmt.Errorf("actor token validator %q: %w", name, err)
		}
	}
	return nil
}

// validateActIssuer checks the issuer ToolHive writes as act.iss. It must be an
// absolute URI (tokenexchange.ActIssuerProblem), spelled in canonical form, name
// a host and use https or http on a loopback host when it is an http(s) URL, and differ from
// the server's own issuer. Other schemes, such as spiffe and urn, are allowed.
// The value is only an identifier, so it is not compared with the token
// endpoint, the allowed audiences or the target issuers.
//
// The canonical-form rule is idJAGIssuerWellFormed, which also fits URIs with no
// host: it lower-cases the scheme, and it looks at host, port and path only
// where they exist. The comparison with the server's issuer folds case and a
// trailing slash, but a non-canonical spelling is refused first.
func validateActIssuer(actIssuer, serverIssuer string) error {
	if actIssuer == "" {
		return errors.New("ActIssuer is required")
	}
	if err := tokenexchange.ActIssuerProblem(actIssuer); err != nil {
		return fmt.Errorf("ActIssuer %q is not an absolute URI: %w", actIssuer, err)
	}
	parsed, err := url.Parse(actIssuer)
	if err != nil {
		return fmt.Errorf("ActIssuer %q is not an absolute URI", actIssuer)
	}
	if !idJAGIssuerWellFormed(actIssuer, parsed) {
		return fmt.Errorf("ActIssuer %q is not in canonical form: lower-case scheme and host, "+
			"no default port, dot segments, empty path segments, unneeded percent-encoding, "+
			"or an empty or zero-padded port", actIssuer)
	}
	if parsed.Scheme == "http" || parsed.Scheme == "https" {
		if parsed.Opaque != "" || parsed.Hostname() == "" {
			return fmt.Errorf("ActIssuer %q must name a host", actIssuer)
		}
		if validateIssuerScheme(parsed, false) != nil {
			return fmt.Errorf("ActIssuer %q must use https, or http on a loopback host", actIssuer)
		}
	}
	if foldIssuerForComparison(actIssuer) == foldIssuerForComparison(serverIssuer) {
		return errors.New("ActIssuer must not be this server's issuer")
	}
	return nil
}

// validateActorProfilesRegistered refuses a delegate client whose actor_profile
// names a validator that is not in ActorTokenValidators, in configured order. It
// runs after validateResolvedDelegateClients, so each profile's shape is already
// valid and the empty-name skip is only defensive.
func (c *Config) validateActorProfilesRegistered() error {
	for _, client := range c.DelegateClients {
		if err := actorProfileNotRegistered(client.ClientID, client.TokenExchange, c.ActorTokenValidators); err != nil {
			return err
		}
	}
	return nil
}

// actorProfileNotRegistered returns an error when the client's actor_profile
// names a validator missing from validators. It returns nil when there is no
// token-exchange policy, no profile or an empty name.
func actorProfileNotRegistered(
	clientID string,
	te *DelegateClientTokenExchange,
	validators map[string]tokenexchange.ActorValidatorRegistration,
) error {
	if te == nil || te.ActorProfile == nil {
		return nil
	}
	name := te.ActorProfile.Validator
	if _, ok := validators[name]; !ok && name != "" {
		return fmt.Errorf(
			"delegate_clients: client_id %q: actor_profile.validator %q is not registered in ActorTokenValidators",
			clientID, name)
	}
	return nil
}

// validateClientAdmission checks the bounds on how unauthenticated callers
// can create clients: CIMD resolution and the /oauth/register rate.
func (c *Config) validateClientAdmission() error {
	if err := c.validateCIMDBounds(); err != nil {
		return err
	}
	return c.RegistrationRateLimit.Validate()
}

// validateIssuerAndConsentConfig validates the issuer, client transport, and
// consent-exemption settings before the remaining runtime configuration checks.
func (c *Config) validateIssuerAndConsentConfig() error {
	if err := validateIssuerURL(c.Issuer, c.InsecureAllowHTTP); err != nil {
		return fmt.Errorf("issuer: %w", err)
	}
	if err := c.validateConfidentialClientConfig(); err != nil {
		return err
	}
	if err := c.validatePrivateKeyJWTRequiresTokenExchange(); err != nil {
		return err
	}
	if err := c.validateAuthorizationDetailsRegistryReachable(); err != nil {
		return err
	}
	if err := c.validateSPIFFEAssociationsRequireTokenExchange(); err != nil {
		return err
	}
	if c.AuthorizationEndpointBaseURL != "" {
		if err := validateIssuerURL(c.AuthorizationEndpointBaseURL, c.InsecureAllowHTTP); err != nil {
			return fmt.Errorf("authorization_endpoint_base_url: %w", err)
		}
	}
	return ValidateConsentPolicy(
		c.ConsentExemptClientIDs, c.AuthorizationEndpointBaseURL, c.Issuer, len(c.Upstreams))
}

// ValidateConsentPolicy checks consent-exempt client IDs and their deployment
// prerequisites without resolving client registrations. An empty list is valid.
func ValidateConsentPolicy(clientIDs []string, authorizationBase, issuer string, upstreamCount int) error {
	return consentpolicy.Validate(clientIDs, authorizationBase, issuer, upstreamCount)
}

// validateDelegationAndTrustConfig groups the delegate-client and SPIFFE
// trust checks. RunConfig.Validate() also runs these checks (see the
// comment there for why), while a caller that constructs Config directly
// bypasses them.
func (c *Config) validateDelegationAndTrustConfig() error {
	if err := c.validateDelegationConfig(); err != nil {
		return err
	}
	if err := c.validateRuntimeSPIFFEBundleSources(); err != nil {
		return err
	}
	c.warnTrustedIssuerAudiences()

	slog.Debug("authserver config validation passed",
		"issuer", c.Issuer,
		"upstream_count", len(c.Upstreams),
	)
	return nil
}

// validateAudienceConfiguration validates resource audiences and the independent
// opt-in policy for including upstream subject identifiers in access tokens.
func (c *Config) validateAudienceConfiguration() error {
	if len(c.AllowedAudiences) == 0 {
		return fmt.Errorf("at least one allowed audience is required for MCP compliance (RFC 8707 resource parameter validation)")
	}
	if err := validateAllowedAudiences(c.AllowedAudiences); err != nil {
		return err
	}
	return oauthserver.ValidateSubjectIdentifierAudiences(c.SubjectIdentifierAudiences, c.AllowedAudiences)
}

// validateRuntimeSPIFFEBundleSources rejects SPIFFE trust domains whose bundle
// source this build cannot load. It applies the same predicate as the
// RunConfig check so the two validation paths cannot drift.
func (c *Config) validateRuntimeSPIFFEBundleSources() error {
	if c.SPIFFETrust == nil {
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(c.SPIFFETrust.trustDomains)) {
		domain := c.SPIFFETrust.trustDomains[name]
		if err := ValidateRuntimeSPIFFEBundleSourceType(
			fmt.Sprintf("spiffe_trust: trust domain %q bundle_source", domain.TrustDomain()), domain.BundleSource().Type(),
		); err != nil {
			return err
		}
	}
	return nil
}

// ValidateRuntimeSPIFFEBundleSourceType is the single rule for which SPIFFE
// bundle source types this build can load. Only the file source has a
// runtime loader; bundle_endpoint and workload_api pass structural validation
// but would fail at auth-server startup, so they are rejected here. The
// operator calls it too, so the config CR and RunConfig.Validate agree.
// fieldPath is the full field path of the bundle_source, used as the error prefix.
func ValidateRuntimeSPIFFEBundleSourceType(fieldPath string, sourceType SPIFFEBundleSourceType) error {
	if sourceType == SPIFFEBundleSourceTypeFile {
		return nil
	}
	return fmt.Errorf("%s: type %q is not supported by this build; only %q is supported",
		fieldPath, sourceType, SPIFFEBundleSourceTypeFile)
}

// validateBaselineClientScopes ensures every baseline scope is advertised by
// ScopesSupported. When it is empty, applyDefaults supplies DefaultScopes.
func (c *Config) validateBaselineClientScopes() error {
	effective := c.ScopesSupported
	if len(effective) == 0 {
		effective = registration.DefaultScopes
	}
	return registration.ValidateScopeSubset(c.BaselineClientScopes, effective, "baseline_client_scopes")
}

// validateDelegationConfig validates delegate clients, their separation from
// SPIFFE client associations, and trusted issuers for callers that construct a runtime Config directly.
func (c *Config) validateDelegationConfig() error {
	if err := validateResolvedDelegateClients(
		c.DelegateClients, c.ScopesSupported, c.AllowedAudiences, c.Issuer, !c.DisableTokenExchange,
	); err != nil {
		return err
	}
	if err := ValidateIDJAGSubjectClaimAudiences(c.DelegateClients, c.SubjectIdentifierAudiences); err != nil {
		return err
	}
	if err := validateDelegateAccessTokenLifespanGrant(c.DelegateClients, idJAGRedeemable(c.TrustedIssuers)); err != nil {
		return err
	}
	spiffeIDs := make([]string, 0, len(c.SPIFFETrust.Associations()))
	for _, association := range c.SPIFFETrust.Associations() {
		spiffeIDs = append(spiffeIDs, association.ClientID())
	}
	delegateIDs := make([]string, 0, len(c.DelegateClients))
	for _, delegate := range c.DelegateClients {
		delegateIDs = append(delegateIDs, delegate.ClientID)
	}
	if err := ValidateSPIFFEClientIDsNotDelegates(spiffeIDs, delegateIDs); err != nil {
		return err
	}
	if err := c.validateActorProfilesRegistered(); err != nil {
		return err
	}
	if err := validateTrustedIssuers(c.TrustedIssuers, c.Issuer, c.AllowedAudiences, c.ScopesSupported); err != nil {
		return err
	}
	return validateResolveIssuerUpstream(c.TrustedIssuers, c.signInUpstream())
}

// signInUpstream returns the first upstream's issuer and subject claim, or nil
// when it is not an OIDC upstream.
func (c *Config) signInUpstream() *signInUpstream {
	if len(c.Upstreams) == 0 || c.Upstreams[0].Type != UpstreamProviderTypeOIDC || c.Upstreams[0].OIDCConfig == nil {
		return nil
	}
	oidc := c.Upstreams[0].OIDCConfig
	issuer, claim := oidcIdentityBinding(oidc.Issuer, oidc.SubjectClaim)
	return &signInUpstream{issuer: issuer, subjectClaim: claim}
}

// validateResolveIssuers runs the resolve-issuer upstream check for the
// run-config. Config.Validate also runs it, but this one fires first: it must
// refuse before upstream registration, for the same reason as the delegate
// clients in Validate. It runs before the upstream configs are validated, so a
// missing oidc_config is refused here as not an OIDC identity provider.
func (c *RunConfig) validateResolveIssuers(issuers []tokenexchange.TrustedIssuer) error {
	if len(c.Upstreams) == 0 || c.Upstreams[0].Type != UpstreamProviderTypeOIDC || c.Upstreams[0].OIDCConfig == nil {
		return validateResolveIssuerUpstream(issuers, nil)
	}
	oidc := c.Upstreams[0].OIDCConfig
	issuer, claim := oidcIdentityBinding(oidc.IssuerURL, oidc.SubjectClaim)
	return validateResolveIssuerUpstream(issuers, &signInUpstream{issuer: issuer, subjectClaim: claim})
}

// signInUpstream is the first upstream's issuer and subject claim, which a
// resolve issuer's subject is matched against. The claim has its default
// applied.
type signInUpstream struct {
	issuer, subjectClaim string
}

// validateResolveIssuerUpstream refuses a resolve issuer unless the first
// upstream is an OIDC identity provider (signIn is nil otherwise) whose
// subject claim is stable. Only the first upstream writes
// provider-identity rows, and only an OIDC upstream has the issuer URL and
// subject claim the resolution matches against. A mutable claim such as email
// would let a user rename themselves into another user's identity. The Okta
// warning ValidateBindingClaim can return is logged once at startup, where the
// resolver is built.
func validateResolveIssuerUpstream(issuers []tokenexchange.TrustedIssuer, signIn *signInUpstream) error {
	for _, issuer := range issuers {
		if issuer.JWTBearerGrant == nil || issuer.JWTBearerGrant.SubjectMode != tokenexchange.SubjectModeResolve {
			continue
		}
		if signIn == nil {
			return fmt.Errorf(
				"trusted_issuers: issuer_url %q: jwt_bearer_grant.subject_mode resolve needs an OIDC identity provider as the first upstream",
				issuer.IssuerURL)
		}
		if _, err := subject.ValidateBindingClaim(signIn.issuer, signIn.subjectClaim); err != nil {
			return fmt.Errorf(
				"trusted_issuers: issuer_url %q: jwt_bearer_grant.subject_mode resolve "+
					"needs a stable subject_claim on the first upstream: %w",
				issuer.IssuerURL, err)
		}
	}
	return nil
}

// hasStaticConfidentialClients reports whether any delegate client is
// configured or a SPIFFE association allows the JWT-SVID method and grants
// client_credentials.
func (c *Config) hasStaticConfidentialClients() bool {
	return len(c.DelegateClients) > 0 || c.SPIFFETrust.permitsJWTClientCredentials()
}

// validateConfidentialClientConfig groups cleartext-transport validation for
// all confidential clients and the force-confidential-redirect-uris override
// behind a single call site, keeping Config.Validate's own cyclomatic
// complexity down.
func (c *Config) validateConfidentialClientConfig() error {
	if err := ValidateConfidentialClientTransport(
		c.AllowConfidentialClientRegistration || c.hasStaticConfidentialClients(), c.InsecureAllowHTTP,
		c.Issuer, c.InsecureAllowConfidentialOverLoopbackHTTP); err != nil {
		return err
	}
	return ValidateForceConfidentialRedirectURIs(c.ForceConfidentialRedirectURIs, c.AllowConfidentialClientRegistration)
}

// validatePrivateKeyJWTRequiresTokenExchange rejects
// AllowPrivateKeyJWTRegistration combined with a disabled token-exchange
// grant. private_key_jwt registrations can only ever request the RFC 8693
// token-exchange grant (see validateGrantTypes/validateResponseTypes in
// pkg/authserver/server/registration/dcr.go): there is no independent use
// of this auth method outside token exchange. Allowing registration while
// token exchange is disabled would admit clients that can never
// successfully authenticate, so reject the combination outright rather
// than let it surface later as a confusing runtime rejection.
func (c *Config) validatePrivateKeyJWTRequiresTokenExchange() error {
	if c.AllowPrivateKeyJWTRegistration && c.DisableTokenExchange {
		return fmt.Errorf(
			"allow_private_key_jwt_registration requires token exchange to be enabled: " +
				"private_key_jwt registrations are token-exchange-only (RFC 8693)")
	}
	return nil
}

// ErrAuthorizationDetailsRegistryUnreachable is returned when an authorization
// details registry is configured but no grant that handles it is enabled.
var ErrAuthorizationDetailsRegistryUnreachable = errors.New(
	"authorization details registry requires token exchange or ID-JAG redemption to be enabled")

// AuthorizationDetailsRegistryReachable reports whether an authorization
// details registry can be reached: token exchange reads the
// authorization_details parameter, and ID-JAG redemption reads the claim of
// the same name. The registry is reachable when token exchange is enabled or
// a trusted issuer accepts ID-JAG assertions. A plain RFC 7523 assertion never
// reaches it: that grant refuses an assertion that carries the claim.
func AuthorizationDetailsRegistryReachable(
	tokenExchangeEnabled bool, trustedIssuers []tokenexchange.TrustedIssuer,
) bool {
	return tokenExchangeEnabled || idJAGRedeemable(trustedIssuers)
}

// validateAuthorizationDetailsRegistryReachable rejects a registry that no
// enabled grant could ever reach.
func (c *Config) validateAuthorizationDetailsRegistryReachable() error {
	if c.AuthorizationDetailsRegistry != nil &&
		!AuthorizationDetailsRegistryReachable(!c.DisableTokenExchange, c.TrustedIssuers) {
		return ErrAuthorizationDetailsRegistryUnreachable
	}
	return nil
}

// validateSPIFFEAssociationsRequireTokenExchange rejects a SPIFFE client
// association that grants token exchange while the token-exchange grant is
// disabled, because that association could never be used. Associations that
// grant only client_credentials do not depend on the token-exchange grant.
func (c *Config) validateSPIFFEAssociationsRequireTokenExchange() error {
	if !c.DisableTokenExchange {
		return nil
	}
	for _, association := range c.SPIFFETrust.Associations() {
		if slices.Contains(association.AuthorizationPolicy().GrantTypes(), oauthproto.GrantTypeTokenExchange) {
			return fmt.Errorf("SPIFFE client association %q grants token exchange, "+
				"but token exchange is disabled", association.ClientID())
		}
	}
	return nil
}

// validateCIMDBounds rejects invalid CIMD cache bounds when CIMD is enabled.
// When CIMD is disabled the cache fields are ignored.
func (c *Config) validateCIMDBounds() error {
	if !c.CIMDEnabled {
		return nil
	}
	if c.CIMDCacheMaxSize < 1 {
		return fmt.Errorf("cimd.cache_max_size must be >= 1 when CIMD is enabled")
	}
	if c.CIMDCacheFallbackTTL < 0 {
		return fmt.Errorf("cimd.cache_fallback_ttl must be non-negative when CIMD is enabled")
	}
	return nil
}

// validateDelegationTokenLifespan rejects negative or excessively long delegation
// token lifespans. Capped at oauthserver.MaxAccessTokenLifespan (the same ceiling
// the token-exchange Factory enforces) so validation and construction agree on a
// single source of truth — delegated tokens should be short-lived. Zero is
// accepted; applyDefaults substitutes the default.
func (c *Config) validateDelegationTokenLifespan() error {
	if c.DelegationTokenLifespan < 0 {
		return fmt.Errorf("delegation token lifespan must not be negative")
	}
	if c.DelegationTokenLifespan > oauthserver.MaxAccessTokenLifespan {
		return fmt.Errorf("delegation token lifespan must not exceed %v", oauthserver.MaxAccessTokenLifespan)
	}
	return nil
}

// validateTrustedIssuers checks every configured TrustedIssuer as early as
// RunConfig.Validate can catch it, so a bad actor_claim, actor_matcher, or
// duplicate issuer_url fails before buildUpstreamConfigs performs live RFC 7591
// registration against upstream IdPs — not after it, on a crash loop that
// orphans an upstream registration on every restart. Shared by
// RunConfig.Validate() and Config.Validate() (mirrors
// validateBaselineClientScopes); NewMultiIssuerTokenValidator repeats these
// checks again at server startup as defence in depth.
//
// issuer_url/jwks_url endpoint shape is validated by
// tokenexchange.ValidateTrustedIssuers itself (via validateTrustedIssuer),
// so both this path and MCPExternalAuthConfig's admission-time
// ValidateInboundGrants get it from the one place, rather than each
// re-implementing the same check.
func validateTrustedIssuers(
	issuers []tokenexchange.TrustedIssuer, selfIssuer string, allowedAudiences, scopesSupported []string,
) error {
	if err := tokenexchange.ValidateTrustedIssuers(issuers, selfIssuer, allowedAudiences); err != nil {
		return fmt.Errorf("trusted_issuers: %w", err)
	}
	effectiveScopes := scopesSupported
	if len(effectiveScopes) == 0 {
		effectiveScopes = registration.DefaultScopes
	}
	for _, issuer := range issuers {
		if issuer.JWTBearerGrant == nil {
			continue
		}
		for _, binding := range issuer.JWTBearerGrant.SubjectBindings {
			for _, resource := range binding.AllowedResources {
				if !slices.Contains(allowedAudiences, resource) {
					return fmt.Errorf(
						"trusted_issuers: issuer_url %q: jwt_bearer_grant %s resource %q is not in allowed_audiences",
						issuer.IssuerURL, binding.Label(), resource)
				}
			}
			scopesLabel := fmt.Sprintf(
				"trusted_issuers: issuer_url %q: jwt_bearer_grant %s scopes", issuer.IssuerURL, binding.Label())
			if err := registration.ValidateScopeSubset(binding.Scopes, effectiveScopes, scopesLabel); err != nil {
				return err
			}
		}
	}
	return nil
}

// warnTrustedIssuerAudiences logs a warning for each TrustedIssuer with an
// RFC 8693 delegation policy (non-empty ExpectedAudience) whose
// ExpectedAudience is absent from AllowedAudiences. This is not a hard
// error: a subject token may carry additional audiences beyond
// ExpectedAudience, so the mismatch is sufficient-but-not-necessary for
// every exchange from that issuer to fail — an operator may know a specific
// subject token will present a matching aud even though ExpectedAudience
// itself is not in AllowedAudiences. But when it's not intentional, this is
// the invalid_target footgun documented on the TrustedIssuers field: warn so
// it surfaces at startup instead of at the first exchange attempt.
//
// When RFC 8693 token exchange is disabled or an issuer has no delegation
// policy (JWT-bearer / ID-JAG / WAG only, where ExpectedAudience is empty),
// the warning is skipped.
func (c *Config) warnTrustedIssuerAudiences() {
	if c.DisableTokenExchange {
		return
	}
	for _, ti := range c.TrustedIssuers {
		if ti.ExpectedAudience == "" {
			continue
		}
		if !slices.Contains(c.AllowedAudiences, ti.ExpectedAudience) {
			slog.Warn("trusted issuer's expected_audience is not in allowed_audiences; "+
				"token exchange will fail with invalid_target unless subject tokens from it "+
				"carry an additional audience matching one",
				"issuer", ti.IssuerURL, "expected_audience", ti.ExpectedAudience)
		}
	}
}

// Validate checks that the OIDCUpstreamRunConfig has either a pre-provisioned
// client ID or a DCR configuration, but not both. OIDC DCR may omit both endpoint
// selectors because discovery is derived from IssuerURL; IssuerURL is therefore
// required whenever the DCR configuration omits DiscoveryURL, including when it
// sets RegistrationEndpoint.
func (c *OIDCUpstreamRunConfig) Validate() error {
	hasClientID := c.ClientID != ""
	hasDCR := c.DCRConfig != nil
	if hasClientID == hasDCR {
		return fmt.Errorf("oidc upstream: exactly one of client_id or dcr_config must be set")
	}
	if !hasDCR {
		return nil
	}
	if c.DCRConfig.DiscoveryURL != "" && c.DCRConfig.RegistrationEndpoint != "" {
		return fmt.Errorf("oidc upstream: dcr_config discovery_url and registration_endpoint are mutually exclusive")
	}
	// Without discovery_url the runner derives the discovery document from
	// issuer_url, also when registration_endpoint is set, so issuer_url is
	// required on both of those paths.
	if c.DCRConfig.DiscoveryURL == "" && c.IssuerURL == "" {
		return fmt.Errorf("oidc upstream: issuer_url is required when dcr_config omits discovery_url")
	}
	if c.DCRConfig.DiscoveryURL == "" && c.DCRConfig.RegistrationEndpoint == "" {
		if c.DCRConfig.InitialAccessTokenFile != "" && c.DCRConfig.InitialAccessTokenEnvVar != "" {
			return fmt.Errorf(
				"oidc upstream: dcr_config initial_access_token_file and initial_access_token_env_var are mutually exclusive")
		}
		return nil
	}
	if err := c.DCRConfig.Validate(); err != nil {
		return fmt.Errorf("oidc upstream: invalid dcr_config: %w", err)
	}
	return nil
}

// Validate checks that the OAuth2UpstreamRunConfig is internally consistent.
// It enforces the mutual exclusivity of ClientID and DCRConfig: exactly one must
// be set. A ClientID is required for pre-provisioned clients; a DCRConfig is
// required when client credentials are obtained at runtime via RFC 7591
// Dynamic Client Registration. When DCRConfig is present, its own validity is
// also checked via DCRUpstreamConfig.Validate.
//
// Validate intentionally does not verify fields handled by the shared
// CommonOAuthConfig or upstream.OAuth2Config validators — it only covers the
// run-config surface area unique to OAuth2UpstreamRunConfig.
//
// Called from buildPureOAuth2Config at the RunConfig → upstream.OAuth2Config
// conversion boundary so that DCR-specific fields are validated before they
// are dropped during conversion.
func (c *OAuth2UpstreamRunConfig) Validate() error {
	hasClientID := c.ClientID != ""
	hasDCR := c.DCRConfig != nil
	switch {
	case !hasClientID && !hasDCR:
		return fmt.Errorf("oauth2 upstream: either client_id or dcr_config is required")
	case hasClientID && hasDCR:
		return fmt.Errorf("oauth2 upstream: client_id and dcr_config are mutually exclusive")
	}

	if hasDCR {
		if err := c.DCRConfig.Validate(); err != nil {
			return fmt.Errorf("oauth2 upstream: invalid dcr_config: %w", err)
		}

		// When the operator configures DCRConfig.RegistrationEndpoint, the
		// resolver bypasses discovery and therefore cannot populate
		// AuthorizationEndpoint or TokenEndpoint from server metadata. The
		// run-config must supply both explicitly or the upstream is
		// unusable: registration would succeed and the first authorize or
		// token-exchange call would silently fail with empty endpoints.
		// Discovery flow (DCRConfig.DiscoveryURL) is unaffected — those
		// fields populate from metadata.
		if c.DCRConfig.RegistrationEndpoint != "" {
			if c.AuthorizationEndpoint == "" || c.TokenEndpoint == "" {
				return fmt.Errorf(
					"oauth2 upstream: authorization_endpoint and token_endpoint are required " +
						"when dcr_config.registration_endpoint is set (no discovery to populate them)")
			}
		}
	}

	if c.IdentityFromToken != nil && c.IdentityFromToken.SubjectPath == "" {
		return fmt.Errorf("oauth2 upstream: identity_from_token.subject_path must not be empty when identity_from_token is configured")
	}

	return c.validateTokenEndpointAuthMethod()
}

// validateTokenEndpointAuthMethod checks TokenEndpointAuthMethod against the
// set of methods buildPureOAuth2Config/authStyleFromMethod support, and that
// the method is consistent with whether a client secret source is configured.
// With DCRConfig the method selects how the client registers and the secret
// comes from the registration, so no secret source is expected.
// Split out of Validate to keep that method's cyclomatic complexity down.
func (c *OAuth2UpstreamRunConfig) validateTokenEndpointAuthMethod() error {
	hasSecretSource := c.ClientSecretFile != "" || c.ClientSecretEnvVar != ""
	usesDCR := c.DCRConfig != nil

	switch c.TokenEndpointAuthMethod {
	case "":
		// Empty means the historical POST-body default; buildPureOAuth2Config
		// passes it through unchanged, it does not resolve to a confidential method.
	case oauthproto.TokenEndpointAuthMethodNone:
		if hasSecretSource {
			return fmt.Errorf("oauth2 upstream: token_endpoint_auth_method none cannot be used with a client secret")
		}
	case oauthproto.TokenEndpointAuthMethodClientSecretBasic, oauthproto.TokenEndpointAuthMethodClientSecretPost:
		if !hasSecretSource && !usesDCR {
			return fmt.Errorf(
				"oauth2 upstream: token_endpoint_auth_method %q requires client_secret_file or client_secret_env_var",
				c.TokenEndpointAuthMethod)
		}
	default:
		return fmt.Errorf("oauth2 upstream: unsupported token_endpoint_auth_method %q", c.TokenEndpointAuthMethod)
	}

	return nil
}

// Validate checks that the DCRUpstreamConfig specifies exactly one of
// DiscoveryURL or RegistrationEndpoint, that the configured URL is well-formed
// and uses HTTPS (or http on a loopback host for local development), and that
// the two initial-access-token sources (InitialAccessTokenFile and
// InitialAccessTokenEnvVar) are not both set.
//
// DiscoveryURL triggers runtime resolution of the registration endpoint via
// RFC 8414 / OIDC Discovery; RegistrationEndpoint names the registration
// endpoint directly, bypassing discovery on an OAuth2 upstream (an OIDC
// upstream still reads its other endpoints from the issuer's discovery
// document). Requiring exactly one prevents ambiguity about which URL the
// authserver should contact for registration.
//
// URL well-formedness and HTTPS are enforced here at the schema-validation
// boundary so misconfiguration fails fast at startup rather than at first DCR
// attempt; the runtime callers (pkg/oauthproto/discovery.go and
// pkg/oauthproto/dcr.go) defend in depth, but this is the natural fail-fast
// point.
//
// Rejecting a config that supplies both an InitialAccessTokenFile and an
// InitialAccessTokenEnvVar prevents a credential-rotation footgun: if both
// were accepted, an operator updating the env-var value would not realize
// the file source still wins (or vice versa) and would silently keep
// presenting a stale token at registration.
func (c *DCRUpstreamConfig) Validate() error {
	hasDiscovery := c.DiscoveryURL != ""
	hasRegistration := c.RegistrationEndpoint != ""
	switch {
	case !hasDiscovery && !hasRegistration:
		return fmt.Errorf("dcr_config: either discovery_url or registration_endpoint is required")
	case hasDiscovery && hasRegistration:
		return fmt.Errorf("dcr_config: discovery_url and registration_endpoint are mutually exclusive")
	case hasDiscovery:
		if err := networking.ValidateEndpointURL(c.DiscoveryURL); err != nil {
			return fmt.Errorf("dcr_config: invalid discovery_url: %w", err)
		}
	case hasRegistration:
		if err := networking.ValidateEndpointURL(c.RegistrationEndpoint); err != nil {
			return fmt.Errorf("dcr_config: invalid registration_endpoint: %w", err)
		}
	}

	if c.InitialAccessTokenFile != "" && c.InitialAccessTokenEnvVar != "" {
		return fmt.Errorf(
			"dcr_config: initial_access_token_file and initial_access_token_env_var are mutually exclusive")
	}

	if err := c.validateRegistrationMetadata(); err != nil {
		return err
	}

	// Mirrors the CRD's Enum marker on registrationProbe; the resolver owns
	// the set of strategies.
	if err := dcr.RegistrationProbe(c.RegistrationProbe).Validate(); err != nil {
		return fmt.Errorf("dcr_config: %w", err)
	}

	if _, err := c.ProbeInterval(); err != nil {
		return fmt.Errorf("dcr_config: %w", err)
	}

	return nil
}

// validateRegistrationMetadata checks the DCR registration metadata fields:
// the rotation key shape and the client name length and character class.
// Split out of Validate to keep that method's cyclomatic complexity down
// instead of suppressing the linter.
func (c *DCRUpstreamConfig) validateRegistrationMetadata() error {
	// Mirrors the CRD's Pattern/MaxLength markers on rotationKey for the
	// YAML and CLI run-config paths, which have no admission-time schema.
	if c.RotationKey != "" && !dcrRotationKeyPattern.MatchString(c.RotationKey) {
		return fmt.Errorf("dcr_config: rotation_key must be 1-64 characters from [A-Za-z0-9._-]")
	}

	// Length and character class are enforced by registration.ValidateClientName,
	// which mirrors the CRD's MaxLength marker on clientName and the inbound
	// registration bound (registration.MaxClientNameLength). The length is
	// counted in characters, matching the CRD's maxLength semantics.
	if err := registration.ValidateClientName(c.ClientName); err != nil {
		return fmt.Errorf("dcr_config: client_name: %w", err)
	}
	return nil
}

// MinRegistrationProbeInterval is the shortest RegistrationProbeInterval
// accepted: each check sends a request to the upstream from every replica.
const MinRegistrationProbeInterval = time.Minute

// ProbeInterval parses RegistrationProbeInterval; zero means start only.
func (c *DCRUpstreamConfig) ProbeInterval() (time.Duration, error) {
	if c.RegistrationProbeInterval == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(c.RegistrationProbeInterval)
	if err != nil {
		return 0, fmt.Errorf("invalid registration_probe_interval: %w", err)
	}
	if d < MinRegistrationProbeInterval {
		return 0, fmt.Errorf("registration_probe_interval must be at least %s", MinRegistrationProbeInterval)
	}
	return d, nil
}

// dcrRotationKeyPattern bounds DCRUpstreamConfig.RotationKey to a short,
// log- and key-safe alphabet; the CRD enforces the same shape at admission.
var dcrRotationKeyPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func validateZeroUpstreamMode(
	upstreamCount, delegateClientCount, spiffeAssociationCount int, issuers []tokenexchange.TrustedIssuer,
) error {
	if upstreamCount > 0 || delegateClientCount > 0 || spiffeAssociationCount > 0 || JWTBearerGrantEnabled(issuers) {
		return nil
	}
	return fmt.Errorf("at least one upstream is required unless delegate clients, SPIFFE client associations " +
		"or a trusted issuer with JWT bearer grant is configured")
}

// validateUpstreams validates the upstream configurations.
func (c *Config) validateUpstreams() error {
	// Track names for uniqueness checking
	seenNames := make(map[string]bool)
	redirects := make([]upstreamRedirect, 0, len(c.Upstreams))

	for i := range c.Upstreams {
		up := &c.Upstreams[i]

		if err := c.validateUpstreamName(i, up); err != nil {
			return err
		}

		// Check for duplicate names
		if seenNames[up.Name] {
			return fmt.Errorf("duplicate upstream name: %q", up.Name)
		}
		seenNames[up.Name] = true

		if err := validateUpstreamType(up, c.InsecureAllowHTTP); err != nil {
			return err
		}

		if err := validateUpstreamRequired(i, up.Name, up.Type, up.IsRequired()); err != nil {
			return err
		}
		redirects = append(redirects, upstreamRedirect{name: up.Name, uri: up.redirectURI()})
	}

	// A Config built without a RunConfig reaches this check only here.
	if err := validateCallbackRoutes(redirects); err != nil {
		return err
	}

	return validateZeroUpstreamMode(
		len(c.Upstreams), len(c.DelegateClients), len(c.SPIFFETrust.Associations()), c.TrustedIssuers)
}

// warnOnAuthorizeCallbackHostMismatch logs a WARN for every upstream whose
// redirect_uri the browser-binding cookie cannot reach from the browser-facing
// authorize URL (AuthorizationEndpointBaseURL, else Issuer). /oauth/callback
// only completes a login for the browser that started it at /oauth/authorize
// or /oauth/device, and that binding is a host-only cookie that is Secure when
// the authorize URL is https (see handlers/browser_binding.go). It therefore
// never reaches a callback on another hostname, nor a plain-http callback on a
// non-loopback host when the cookie is Secure, and every browser login through
// that upstream is rejected at the callback. Ports are ignored, as cookies
// ignore them, and browsers do send Secure cookies to http://localhost.
//
// This is a WARN rather than a validation error: the auth server shares a
// process with the MCP proxy, and refusing to start would also take down token
// refresh and token exchange over a misconfiguration that only affects
// interactive login.
func (c *Config) warnOnAuthorizeCallbackHostMismatch() {
	authorizeBase := c.AuthorizationEndpointBaseURL
	if authorizeBase == "" {
		authorizeBase = c.Issuer
	}
	authorizeURL, err := url.Parse(authorizeBase)
	if err != nil {
		// Already rejected by validateIssuerURL above.
		return
	}
	for i := range c.Upstreams {
		up := &c.Upstreams[i]
		callbackURL, err := url.Parse(up.redirectURI())
		if err != nil || callbackURL.Hostname() == "" {
			// validateUpstreamType has already rejected an unusable redirect_uri.
			continue
		}
		authorizeHost, callbackHost := authorizeURL.Hostname(), callbackURL.Hostname()
		switch {
		case !strings.EqualFold(authorizeHost, callbackHost):
			slog.Warn("upstream redirect_uri host differs from the browser-facing authorize host; "+
				"/oauth/callback binds each login to the browser that started it with a host-only cookie, "+
				"so browser logins through this upstream will be rejected until the two hosts match",
				"upstream", up.Name,
				"authorize_host", authorizeHost,
				"callback_host", callbackHost,
			)
		case strings.EqualFold(authorizeURL.Scheme, "https") &&
			strings.EqualFold(callbackURL.Scheme, "http") &&
			!networking.IsLocalhost(callbackHost):
			slog.Warn("upstream redirect_uri is plain http while the browser-facing authorize URL is https; "+
				"the browser-binding cookie is Secure and browsers will not send it to the callback, "+
				"so browser logins through this upstream will be rejected until the callback uses https",
				"upstream", up.Name,
				"authorize_url", authorizeBase,
				"callback_url", up.redirectURI(),
			)
		}
	}
}

// IsRequired reports whether the upstream must be constructed successfully for
// the server to start. An unset Required means true.
func (u *UpstreamConfig) IsRequired() bool {
	return u.Required == nil || *u.Required
}

// IsRequired reports whether the upstream must be reachable at startup. An
// unset Required means true.
func (u *UpstreamRunConfig) IsRequired() bool {
	return u.Required == nil || *u.Required
}

// validateOptionalUpstreams applies validateUpstreamRequired to the run config
// and additionally rejects required=false with dcr_config: Dynamic Client
// Registration contacts the upstream at startup, before the provider is built,
// and has no deferred path.
func validateOptionalUpstreams(upstreams []UpstreamRunConfig) error {
	for i := range upstreams {
		up := &upstreams[i]
		if err := validateUpstreamRequired(i, up.Name, up.Type, up.IsRequired()); err != nil {
			return err
		}
		if !up.IsRequired() && up.OIDCConfig != nil && up.OIDCConfig.DCRConfig != nil {
			return fmt.Errorf("upstream %q: required=false is not supported with dcr_config", up.Name)
		}
	}
	return nil
}

// validateUpstreamRequired rejects required=false where it cannot work as
// documented: on the first upstream, which leads every authorization chain and
// is never filtered out, and on any type other than "oidc", the only type that
// contacts the upstream while it is constructed.
func validateUpstreamRequired(i int, name string, typ UpstreamProviderType, required bool) error {
	if required {
		return nil
	}
	if i == 0 {
		return fmt.Errorf("upstream %q: required=false is not allowed on the first upstream, "+
			"which leads every authorization chain", name)
	}
	if typ != UpstreamProviderTypeOIDC {
		return fmt.Errorf("upstream %q: required=false is only supported for type %q", name, UpstreamProviderTypeOIDC)
	}
	return nil
}

// redirectURI returns the upstream's configured callback URL for either
// provider type, or "" when no provider config is set.
func (u *UpstreamConfig) redirectURI() string {
	switch {
	case u.OAuth2Config != nil:
		return u.OAuth2Config.RedirectURI
	case u.OIDCConfig != nil:
		return u.OIDCConfig.RedirectURI
	}
	return ""
}

// CallbackConfigError reports an upstream whose redirect URI or OAuth 2.0
// issuer the callback cannot work with: a redirect URI that names a
// per-upstream callback route followed by a slash, which the router does not
// serve, or an issuer that is not a valid URL or has a query or fragment. Only a configuration change can
// fix it.
type CallbackConfigError struct {
	// Upstream names the upstream at fault.
	Upstream string
	// Detail says what is wrong and how to fix it.
	Detail string
}

// Error implements error.
func (e *CallbackConfigError) Error() string {
	return fmt.Sprintf("upstream %q: %s", e.Upstream, e.Detail)
}

// ValidateUpstreamCallbacks checks the settings the callback relies on to
// tell which upstream answered: the redirect URIs (see validateCallbackRoutes)
// and the issuer of each OAuth 2.0 upstream, which must be a valid https URL
// (http with InsecureAllowHTTP) without a query or fragment (RFC 9207 section
// 2, by way of RFC 8414). Validate runs it, and so can a caller that
// builds a RunConfig, so a bad value fails before DCR registers anything at an
// upstream. It returns a *CallbackConfigError.
func (c *RunConfig) ValidateUpstreamCallbacks() error {
	for i := range c.Upstreams {
		up := &c.Upstreams[i]
		if up.OAuth2Config == nil || up.OAuth2Config.Issuer == "" {
			continue
		}
		err := networking.ValidateEndpointURLWithInsecure(
			up.OAuth2Config.Issuer, c.InsecureAllowHTTP || up.OAuth2Config.InsecureAllowHTTP)
		if err != nil {
			return &CallbackConfigError{Upstream: up.Name, Detail: fmt.Sprintf("invalid issuer: %v", err)}
		}
		if strings.ContainsAny(up.OAuth2Config.Issuer, "?#") {
			return &CallbackConfigError{Upstream: up.Name, Detail: "invalid issuer: it must not have a query or fragment"}
		}
	}
	redirects := make([]upstreamRedirect, 0, len(c.Upstreams))
	for i := range c.Upstreams {
		up := &c.Upstreams[i]
		r := upstreamRedirect{name: up.Name}
		switch {
		case up.OIDCConfig != nil:
			r.uri = up.OIDCConfig.RedirectURI
		case up.OAuth2Config != nil:
			r.uri = up.OAuth2Config.RedirectURI
		}
		redirects = append(redirects, r)
	}
	return validateCallbackRoutes(redirects)
}

// upstreamRedirect is an upstream's name and redirect URI.
type upstreamRedirect struct {
	name, uri string
}

// validateCallbackRoutes returns a *CallbackConfigError for an upstream whose
// redirect URI names a per-upstream callback route followed by a slash
// (.../oauth/callback/{name}/), which the router does not serve. An empty
// redirect URI (a DCR upstream's default, {issuer}/oauth/callback) passes. A
// single upstream is not checked, as before per-upstream routes existed.
func validateCallbackRoutes(redirects []upstreamRedirect) error {
	if len(redirects) < 2 {
		return nil
	}
	for _, up := range redirects {
		if handlers.CallbackRouteWithTrailingSlash(up.uri) {
			return &CallbackConfigError{
				Upstream: up.name,
				Detail: fmt.Sprintf("the redirect URI (redirect_uri / redirectUri) %s ends in a slash, "+
					"but the callback routes are served without one; remove the trailing slash and "+
					"register the URI without it at that upstream", redirectURIForLog(up.uri)),
			}
		}
	}
	return nil
}

// redirectURIForLog returns uri reduced to scheme, host and path, which is
// all a log line or error about a redirect URI needs: the query, fragment and
// any user information are dropped. A URI that does not parse is returned as
// "<invalid URI>".
func redirectURIForLog(uri string) string {
	u, err := url.Parse(uri)
	if err != nil {
		return "<invalid URI>"
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}).String()
}

// validateUpstreamFilter rejects an UpstreamFilter configured with fewer than
// 2 upstreams. handlers.computeChain consults the filter only when there is a
// non-first upstream to narrow, so with a single upstream the filter would
// silently never be invoked; this fails loudly instead of letting it no-op
// without any indication to the caller. It also rejects an UpstreamFilter
// together with UserKeyedUpstreamStorage: the read side does not apply the
// filter per user yet. The connect entry point relies on that refusal, because
// handlers.Handler.Connectable does not apply the filter.
func (c *Config) validateUpstreamFilter() error {
	if c.UpstreamFilter != nil && len(c.Upstreams) < 2 {
		return fmt.Errorf("upstream_filter is configured but has no effect with fewer than 2 upstreams")
	}
	if c.UpstreamFilter != nil && c.UserKeyedUpstreamStorage {
		return fmt.Errorf("UpstreamFilter cannot be combined with UserKeyedUpstreamStorage: " +
			"the read side does not apply the filter per user yet")
	}
	return nil
}

// validateConnectEntryPoint checks the connect entry point's settings: it needs
// user-keyed upstream storage, and a return URL needs the entry point and must
// be acceptable to the handler.
func (c *Config) validateConnectEntryPoint() error {
	if c.ConnectEntryPoint && !c.UserKeyedUpstreamStorage {
		return fmt.Errorf("ConnectEntryPoint requires UserKeyedUpstreamStorage")
	}
	if c.ConnectReturnURL == "" {
		return nil
	}
	if !c.ConnectEntryPoint {
		return fmt.Errorf("ConnectReturnURL requires ConnectEntryPoint")
	}
	if err := handlers.ValidateConnectReturnURL(c.ConnectReturnURL); err != nil {
		return fmt.Errorf("connect return URL: %w", err)
	}
	return nil
}

// validateUpstreamName validates and defaults the upstream name.
// For single upstream, empty names default to "default".
// For multi-upstream, explicit non-"default" names are required.
func (c *Config) validateUpstreamName(i int, up *UpstreamConfig) error {
	if len(c.Upstreams) == 1 {
		if up.Name == "" {
			up.Name = DefaultUpstreamName
		}
	} else {
		if up.Name == "" {
			return fmt.Errorf(
				"upstream[%d]: name must be explicitly set when multiple upstreams are configured", i)
		}
		if up.Name == DefaultUpstreamName {
			return fmt.Errorf(
				"upstream[%d]: name %q is reserved for single-upstream configs; use a descriptive name",
				i, up.Name)
		}
	}

	// Validate name format (DNS-label-like) to prevent storage key injection
	if !upstreamNameRegex.MatchString(up.Name) {
		return fmt.Errorf(
			"upstream[%d]: name %q must match %s (lowercase alphanumeric and hyphens)",
			i, up.Name, upstreamNameRegex.String())
	}

	return nil
}

// validateUpstreamType validates the provider type and its type-specific config.
func validateUpstreamType(up *UpstreamConfig, insecureAllowHTTP bool) error {
	switch up.Type {
	case UpstreamProviderTypeOIDC:
		if up.OIDCConfig == nil {
			return fmt.Errorf("upstream %q: oidc_config is required for OIDC provider", up.Name)
		}
		if up.OAuth2Config != nil {
			return fmt.Errorf("upstream %q: oauth2_config must not be set when type is %q", up.Name, up.Type)
		}
		if err := up.OIDCConfig.ValidateWithInsecure(insecureAllowHTTP || up.OIDCConfig.InsecureAllowHTTP); err != nil {
			return fmt.Errorf("upstream %q: %w", up.Name, err)
		}
	case UpstreamProviderTypeOAuth2:
		if up.OAuth2Config == nil {
			return fmt.Errorf("upstream %q: oauth2_config is required for OAuth2 provider", up.Name)
		}
		if up.OIDCConfig != nil {
			return fmt.Errorf("upstream %q: oidc_config must not be set when type is %q", up.Name, up.Type)
		}
		if err := up.OAuth2Config.ValidateWithInsecure(insecureAllowHTTP || up.OAuth2Config.InsecureAllowHTTP); err != nil {
			return fmt.Errorf("upstream %q: %w", up.Name, err)
		}
	default:
		return fmt.Errorf("upstream %q: unsupported provider type: %q", up.Name, up.Type)
	}
	return nil
}

// applyDefaults applies default values to the config where not set.
func (c *Config) applyDefaults() error {
	slog.Debug("applying default values to authserver config")

	if c.AccessTokenLifespan == 0 {
		c.AccessTokenLifespan = time.Hour
		slog.Debug("applied default access token lifespan", "duration", c.AccessTokenLifespan)
	}
	if c.RefreshTokenLifespan == 0 {
		c.RefreshTokenLifespan = 24 * time.Hour * 7 // 7 days
		slog.Debug("applied default refresh token lifespan", "duration", c.RefreshTokenLifespan)
	}
	if c.AuthCodeLifespan == 0 {
		c.AuthCodeLifespan = 10 * time.Minute
		slog.Debug("applied default auth code lifespan", "duration", c.AuthCodeLifespan)
	}
	if c.DelegationTokenLifespan == 0 {
		c.DelegationTokenLifespan = 15 * time.Minute
		slog.Debug("applied default delegation token lifespan", "duration", c.DelegationTokenLifespan)
	}
	if c.HMACSecrets == nil {
		secret := make([]byte, servercrypto.MinSecretLength)
		if _, err := rand.Read(secret); err != nil {
			return fmt.Errorf("failed to generate HMAC secret: %w", err)
		}
		c.HMACSecrets = &servercrypto.HMACSecrets{Current: secret}
		slog.Warn("no HMAC secrets configured, generating ephemeral secret",
			"warning", "auth codes and refresh tokens will be invalid after restart")
	}
	if c.KeyProvider == nil {
		c.KeyProvider = keys.NewGeneratingProvider(keys.DefaultAlgorithm)
		slog.Warn("no key provider configured, using ephemeral signing key",
			"warning", "JWTs will be invalid after restart")
	}
	if len(c.ScopesSupported) == 0 {
		c.ScopesSupported = registration.DefaultScopes
		slog.Debug("applied default scopes_supported", "scopes", c.ScopesSupported)
	}
	// One-time operator-facing signal for the omitted-scope registration
	// behavior (see registration.ValidateScopes and issue #6186). The outcome
	// is fully determined by ScopesSupported, so it is logged once here
	// rather than on every unauthenticated /oauth/register call or CIMD
	// resolution — those record it at Debug.
	if intersection, dropped, dcrErr := registration.ValidateScopes(nil, c.ScopesSupported); dcrErr != nil {
		slog.Warn("scopes_supported shares no scopes with the default set; "+
			"clients that omit scope will be rejected and must declare scope explicitly",
			"scopes_supported", c.ScopesSupported,
			"default_scopes", registration.DefaultScopes)
	} else if len(dropped) > 0 {
		slog.Info("scopes_supported does not cover the default scope set; "+
			"clients that omit scope will register with the intersection",
			"intersection", intersection,
			"dropped_defaults", dropped)
	}
	if c.CIMDEnabled && c.CIMDCacheMaxSize == 0 {
		c.CIMDCacheMaxSize = 256
		slog.Debug("applied default cimd cache_max_size", "size", c.CIMDCacheMaxSize)
	}
	if c.CIMDEnabled && c.CIMDCacheFallbackTTL == 0 {
		c.CIMDCacheFallbackTTL = 5 * time.Minute
		slog.Debug("applied default cimd cache_fallback_ttl", "ttl", c.CIMDCacheFallbackTTL)
	}
	return nil
}

// ValidateConfidentialClientTransport rejects cleartext HTTP configurations
// when any confidential client is enabled. It delegates to the server-layer
// validator so direct AuthorizationServerParams construction cannot bypass the
// same transport policy.
func ValidateConfidentialClientTransport(
	allowConfidential, insecureAllowHTTP bool,
	issuer string, insecureAllowConfidentialOverLoopbackHTTP bool,
) error {
	return oauthserver.ValidateConfidentialClientTransport(
		allowConfidential, insecureAllowHTTP, issuer, insecureAllowConfidentialOverLoopbackHTTP)
}

// ValidateForceConfidentialRedirectURIs rejects a misconfigured
// force_confidential_redirect_uris list: a non-empty list requires
// allowConfidential (there is no confidential-client path to force a
// registration onto otherwise), and every entry must be a valid https
// non-loopback redirect URI. The https-non-loopback requirement mirrors the
// restriction validateAuthMethod (pkg/authserver/server/registration/dcr.go)
// already applies to ordinary confidential DCR: a redirect URI reachable on
// loopback or a private scheme is by construction a public client (OAuth 2.1
// §2.1), and this override must not be a way to punch through that
// restriction and hand a distributed native app a secret.
func ValidateForceConfidentialRedirectURIs(uris []string, allowConfidential bool) error {
	if len(uris) == 0 {
		return nil
	}
	if !allowConfidential {
		return fmt.Errorf(
			"force_confidential_redirect_uris requires allow_confidential_client_registration to be true")
	}
	for _, uri := range uris {
		if err := oauthproto.ValidateRedirectURI(uri, oauthproto.RedirectURIPolicyStrict); err != nil {
			return fmt.Errorf("force_confidential_redirect_uris: %q: %w", uri, err)
		}
		parsed, err := url.Parse(uri)
		if err != nil {
			return fmt.Errorf("force_confidential_redirect_uris: %q: invalid URL: %w", uri, err)
		}
		if networking.IsLocalhost(parsed.Hostname()) {
			return fmt.Errorf(
				"force_confidential_redirect_uris: %q must not be a loopback redirect URI; "+
					"a loopback client is a public client by construction and must not be issued a secret", uri)
		}
	}
	return nil
}

// validateIssuerURL validates that the issuer is a valid URL.
// Per OIDC Core Section 3.1.2.1 and RFC 8414 Section 2, the issuer
// MUST use the "https" scheme, except for localhost during development.
// When insecureAllowHTTP is true, http:// is also permitted for non-localhost
// hosts (for in-cluster Kubernetes deployments on trusted networks).
//
// This server's own issuer is additionally held to a no-trailing-slash rule
// that OIDC itself does not require; we control this value, unlike trusted
// external issuers.
func validateIssuerURL(issuer string, insecureAllowHTTP bool) error {
	return validateIssuerURLCore(issuer, insecureAllowHTTP)
}

// validateIssuerURLCore validates this authorization server's issuer.
func validateIssuerURLCore(issuer string, insecureAllowHTTP bool) error {
	if issuer == "" {
		return fmt.Errorf("issuer is required")
	}

	parsed, err := url.Parse(issuer)
	if err != nil {
		return errors.New("invalid URL")
	}

	if parsed.Scheme == "" {
		return fmt.Errorf("scheme is required")
	}

	if parsed.Hostname() == "" {
		return fmt.Errorf("host is required")
	}

	// Per RFC 8414 Section 2, the issuer identifier has no query or fragment components
	if parsed.RawQuery != "" {
		return fmt.Errorf("must not contain query component")
	}
	if parsed.Fragment != "" {
		return fmt.Errorf("must not contain fragment component")
	}
	// Userinfo is rejected on two independent grounds. It cannot work: OIDC
	// Discovery 1.0 Section 4.3 compares the discovery document's "issuer"
	// against this value by exact string match, and no provider echoes back
	// embedded credentials, so such an issuer always fails discovery. And it
	// must not be stored: a password here would sit in the RunConfig and could
	// be exposed by callers that log the configured endpoint. Rejecting it
	// outright beats relying on every caller to redact it.
	// Note that parsed.User is non-nil even for "https://user@host" with no
	// password, which is equally unusable as an issuer identifier.
	if parsed.User != nil {
		return fmt.Errorf("must not contain userinfo (credentials in the URL)")
	}

	if err := validateIssuerScheme(parsed, insecureAllowHTTP); err != nil {
		return err
	}

	// ToolHive's own issuer is held to this stricter, self-imposed rule
	// since we control the value.
	if strings.HasSuffix(issuer, "/") {
		return fmt.Errorf("must not have trailing slash")
	}

	return nil
}

// validateIssuerScheme requires https, or http on a loopback host. With
// insecureAllowHTTP, http is allowed on any host.
func validateIssuerScheme(parsed *url.URL, insecureAllowHTTP bool) error {
	if parsed.Scheme == "https" {
		return nil
	}
	if parsed.Scheme != "http" {
		return fmt.Errorf("scheme must be https (or http for localhost)")
	}
	if !insecureAllowHTTP && !networking.IsLocalhost(parsed.Host) {
		return fmt.Errorf("http scheme is only allowed for localhost, use https")
	}
	return nil
}

const (
	// defaultIDJAGLifetime is the ID-JAG lifetime of a target that sets none.
	defaultIDJAGLifetime = 60 * time.Second
	// maxIDJAGLifetime is the longest ID-JAG lifetime a target may set.
	maxIDJAGLifetime = 300 * time.Second
)

var (
	errIDJAGRequiresTokenExchange = errors.New("token_exchange.id_jag requires token exchange to be enabled")
	// errAccessTokenLifespanNeedsIDJAGIssuer and
	// errAccessTokenLifespanNeedsClientGrant refuse a per-client lifespan that
	// ID-JAG redemption could never apply.
	errAccessTokenLifespanNeedsIDJAGIssuer = errors.New(
		"access_token_lifespan applies to ID-JAG redemption, which requires a trusted issuer that accepts ID-JAG assertions")
	errAccessTokenLifespanNeedsClientGrant = errors.New(
		"access_token_lifespan applies to ID-JAG redemption, so grant_types must include the JWT-bearer grant")
	errIDJAGRequiresRestricted    = errors.New(`token_exchange.id_jag requires self_issued_subject_tokens "restricted"`)
	errIDJAGRequiresSubjectSource = errors.New("token_exchange.id_jag requires a subject source: " +
		"set token_exchange.exchange_refresh_tokens.id_jag_max_lifetime")
	errIDJAGNoTargets           = errors.New("token_exchange.id_jag.targets must list at least one target")
	errIDJAGIssuerForm          = errors.New("issuer must be an absolute URL with no query, fragment or userinfo")
	errIDJAGIssuerScheme        = errors.New("issuer must use https, or http on a loopback host")
	errIDJAGIssuerNotWellFormed = errors.New("issuer must be well-formed: lower-case scheme and host, " +
		"no default port, dot segments, empty path segments, unneeded percent-encoding or leading zeros in the port")
	errIDJAGIssuerDuplicate           = errors.New("issuer is already listed by another target of this client")
	errIDJAGIssuerIsServerIssuer      = errors.New("issuer must not be this server's own issuer")
	errIDJAGIssuerIsTokenEndpoint     = errors.New("issuer must not be this server's token endpoint")
	errIDJAGIssuerIsAudience          = errors.New("issuer must not be one of this server's allowed_audiences")
	errIDJAGClientIDRequired          = errors.New("client_id is required")
	errIDJAGTargetReused              = errors.New("issuer and client_id are already used by another delegate client")
	errIDJAGResourcesRequired         = errors.New("resources must list at least one resource")
	errIDJAGResourceInvalid           = errors.New("resource is not a valid resource URI")
	errIDJAGResourceDuplicate         = errors.New("resource is listed more than once")
	errIDJAGLifetime                  = errors.New("lifetime must be a positive whole number of seconds, at most 300s")
	errIDJAGSubjectClaimUnknown       = errors.New(`required_subject_claims entry must be "upstream_subject" or "sub_id"`)
	errIDJAGSubjectClaimDuplicate     = errors.New("required_subject_claims entry is listed more than once")
	errIDJAGSubjectClaimsNeedAudience = errors.New(
		"required_subject_claims needs every token_exchange.subject_token_audiences entry in SubjectIdentifierAudiences")
)

// validateIDJAG checks a delegate client's token_exchange.id_jag block. A nil
// policy or a policy without the block is valid.
//
// It lives here and not in registration.ValidateConfiguredClient because it
// compares every target against the values this server accepts as aud on its
// own tokens: its issuer, its token endpoint and its allowed_audiences, which
// registration does not know. A target equal to any of them would make an
// ID-JAG look like one of this server's own tokens. Trusted issuers'
// jwt_bearer_grant.accepted_audiences are not reserved, because they are only
// checked on assertions from external issuers. The reserved comparison folds
// both sides with foldIssuerForComparison; the configured spelling is kept for
// use as the ID-JAG's aud.
func validateIDJAG(
	clientID string, te *DelegateClientTokenExchange,
	issuer, tokenEndpoint string, allowedAudiences []string, exchangeEnabled bool,
) error {
	if te == nil || te.IDJAG == nil {
		return nil
	}
	prefix := fmt.Sprintf("delegate_clients: client_id %q", clientID)
	if !exchangeEnabled {
		return fmt.Errorf("%s: %w", prefix, errIDJAGRequiresTokenExchange)
	}
	if !te.Restricted() {
		return fmt.Errorf("%s: %w", prefix, errIDJAGRequiresRestricted)
	}
	if te.ExchangeRefreshTokens == nil || te.ExchangeRefreshTokens.IDJAGMaxLifetime == "" {
		return fmt.Errorf("%s: %w", prefix, errIDJAGRequiresSubjectSource)
	}
	if len(te.IDJAG.Targets) == 0 {
		return fmt.Errorf("%s: %w", prefix, errIDJAGNoTargets)
	}

	reserved := map[string]error{
		foldIssuerForComparison(issuer):        errIDJAGIssuerIsServerIssuer,
		foldIssuerForComparison(tokenEndpoint): errIDJAGIssuerIsTokenEndpoint,
	}
	for _, audience := range allowedAudiences {
		normalized := foldIssuerForComparison(audience)
		if _, ok := reserved[normalized]; !ok {
			reserved[normalized] = errIDJAGIssuerIsAudience
		}
	}

	issuers := make(map[string]struct{}, len(te.IDJAG.Targets))
	for i, target := range te.IDJAG.Targets {
		if err := validateIDJAGTarget(target, reserved, issuers); err != nil {
			return fmt.Errorf("%s: token_exchange.id_jag.targets[%d]: %w", prefix, i, err)
		}
	}
	return nil
}

// validateIDJAGTarget checks one target. reserved maps folded URLs the issuer
// must not equal to the error to return; issuers collects the issuers of the
// client's earlier targets with one trailing slash trimmed.
func validateIDJAGTarget(
	target DelegateClientIDJAGTarget, reserved map[string]error, issuers map[string]struct{},
) error {
	if err := validateIDJAGTargetIssuer(target.Issuer); err != nil {
		return err
	}
	if err, ok := reserved[foldIssuerForComparison(target.Issuer)]; ok {
		return fmt.Errorf("%w: %q", err, target.Issuer)
	}
	trimmed := strings.TrimSuffix(target.Issuer, "/")
	if _, ok := issuers[trimmed]; ok {
		return fmt.Errorf("%w: %q", errIDJAGIssuerDuplicate, target.Issuer)
	}
	issuers[trimmed] = struct{}{}

	if target.ClientID == "" {
		return errIDJAGClientIDRequired
	}

	if err := validateIDJAGTargetResources(target.Resources); err != nil {
		return err
	}

	if _, err := idJAGTargetLifetime(target.Lifetime); err != nil {
		return err
	}

	claims := make(map[string]struct{}, len(target.RequiredSubjectClaims))
	for _, claim := range target.RequiredSubjectClaims {
		if !tokenexchange.IsIDJAGSubjectClaimToken(claim) {
			return fmt.Errorf("%w: %q", errIDJAGSubjectClaimUnknown, claim)
		}
		if _, ok := claims[claim]; ok {
			return fmt.Errorf("%w: %q", errIDJAGSubjectClaimDuplicate, claim)
		}
		claims[claim] = struct{}{}
	}
	return nil
}

// validateIDJAGTargetResources requires at least one resource, each a valid
// RFC 8707 resource URI and listed once.
func validateIDJAGTargetResources(resources []string) error {
	if len(resources) == 0 {
		return errIDJAGResourcesRequired
	}
	seen := make(map[string]struct{}, len(resources))
	for _, resource := range resources {
		if resource == "" {
			return fmt.Errorf("%w: empty resource", errIDJAGResourceInvalid)
		}
		if err := oauthserver.ValidateAudienceURI(resource); err != nil {
			// The RFC 6749 error's Error() is only the error code; the hint
			// says what is wrong with the URI.
			reason := err.Error()
			var rfcErr *oauth2.RFC6749Error
			if errors.As(err, &rfcErr) && rfcErr.HintField != "" {
				reason = rfcErr.HintField
			}
			return fmt.Errorf("%w: %q: %s", errIDJAGResourceInvalid, resource, reason)
		}
		if _, ok := seen[resource]; ok {
			return fmt.Errorf("%w: %q", errIDJAGResourceDuplicate, resource)
		}
		seen[resource] = struct{}{}
	}
	return nil
}

// validateIDJAGTargetIssuer checks the form and scheme of a target issuer. The
// scheme rule is this server's own: https, or http on a loopback host. Unlike
// this server's issuer, one trailing slash is allowed. The issuer is emitted
// verbatim as the ID-JAG's aud and the other authorization server compares it
// to its own issuer as an exact string, so the spellings it would not produce
// itself are refused: see idJAGIssuerWellFormed.
func validateIDJAGTargetIssuer(issuer string) error {
	parsed, err := url.Parse(issuer)
	if err != nil || !parsed.IsAbs() || parsed.Hostname() == "" ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.User != nil {
		return fmt.Errorf("%w: %q", errIDJAGIssuerForm, issuer)
	}
	if err := validateIssuerScheme(parsed, false); err != nil {
		return fmt.Errorf("%w: %q", errIDJAGIssuerScheme, issuer)
	}
	if !idJAGIssuerWellFormed(issuer, parsed) {
		return fmt.Errorf("%w: %q", errIDJAGIssuerNotWellFormed, issuer)
	}
	return nil
}

// idJAGIssuerWellFormed reports whether an issuer, given as written and
// parsed, has a lower-case scheme and host, no default port, no dot segments,
// no empty path segments, no percent-encoding that differs from Go's default
// encoding, and no empty or zero-padded port. One trailing slash is allowed.
// url.Parse lower-cases the scheme, so the scheme is checked on the raw string.
func idJAGIssuerWellFormed(raw string, parsed *url.URL) bool {
	if scheme, _, _ := strings.Cut(raw, ":"); scheme != strings.ToLower(scheme) {
		return false
	}
	if parsed.Host != strings.ToLower(parsed.Host) {
		return false
	}
	if isDefaultPort(parsed.Scheme, parsed.Port()) {
		return false
	}
	if parsed.RawPath != "" {
		return false
	}
	if strings.HasSuffix(parsed.Host, ":") {
		return false
	}
	if port := parsed.Port(); len(port) > 1 && port[0] == '0' {
		return false
	}
	path := strings.TrimSuffix(parsed.Path, "/")
	if path == "" {
		return true
	}
	for _, segment := range strings.Split(path[1:], "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

// idJAGTargetLifetime parses a target's lifetime. Empty means
// defaultIDJAGLifetime.
func idJAGTargetLifetime(lifetime string) (time.Duration, error) {
	if lifetime == "" {
		return defaultIDJAGLifetime, nil
	}
	d, err := time.ParseDuration(lifetime)
	if err != nil {
		return 0, fmt.Errorf("%w: %q: %w", errIDJAGLifetime, lifetime, err)
	}
	if d <= 0 || d%time.Second != 0 || d > maxIDJAGLifetime {
		return 0, fmt.Errorf("%w: %q", errIDJAGLifetime, lifetime)
	}
	return d, nil
}

// idJAGTargetKey identifies an ID-JAG target across delegate clients.
type idJAGTargetKey struct {
	issuer   string
	clientID string
}

// claimIDJAGTargets records the (issuer, client_id) pairs of a delegate
// client's targets in owners, keyed by the issuer with one trailing slash
// trimmed, and refuses a pair
// another delegate client already uses: the other authorization server could
// not tell their ID-JAGs apart.
func claimIDJAGTargets(owners map[idJAGTargetKey]string, clientID string, te *DelegateClientTokenExchange) error {
	if te == nil || te.IDJAG == nil {
		return nil
	}
	for i, target := range te.IDJAG.Targets {
		key := idJAGTargetKey{issuer: strings.TrimSuffix(target.Issuer, "/"), clientID: target.ClientID}
		if owner, ok := owners[key]; ok && owner != clientID {
			return fmt.Errorf(
				"delegate_clients: client_id %q: token_exchange.id_jag.targets[%d]: %w: issuer %q, client_id %q, used by %q",
				clientID, i, errIDJAGTargetReused, target.Issuer, target.ClientID, owner)
		}
		owners[key] = clientID
	}
	return nil
}

// ValidateIDJAGSubjectClaimAudiences runs validateIDJAGSubjectClaims for every
// client. The runner calls it before upstream registration, so a bad
// configuration fails before any side effect; Config.Validate calls it for Go
// callers that build a Config directly.
func ValidateIDJAGSubjectClaimAudiences(clients []DelegateClient, subjectIdentifierAudiences []string) error {
	for _, client := range clients {
		if err := validateIDJAGSubjectClaims(client.ClientID, client.TokenExchange, subjectIdentifierAudiences); err != nil {
			return err
		}
	}
	return nil
}

// validateIDJAGSubjectClaims refuses a target that lists required_subject_claims
// when one of the client's subject_token_audiences is not in
// subjectIdentifierAudiences. A subject token is accepted when it carries any
// one of those audiences, and an access token for an audience that is not in
// subjectIdentifierAudiences never carries the subject claims, so grants built
// from it could never supply the claim. Every entry must therefore be listed.
// SubjectIdentifierAudiences is not a RunConfig field: the runner takes it from
// its WithSubjectIdentifierAudiences option, and Go callers that build a Config
// set it directly.
func validateIDJAGSubjectClaims(
	clientID string, te *DelegateClientTokenExchange, subjectIdentifierAudiences []string,
) error {
	if te == nil || te.IDJAG == nil {
		return nil
	}
	missing := slices.IndexFunc(te.SubjectTokenAudiences, func(audience string) bool {
		return !slices.Contains(subjectIdentifierAudiences, audience)
	})
	if missing < 0 {
		return nil
	}
	for i, target := range te.IDJAG.Targets {
		if len(target.RequiredSubjectClaims) == 0 {
			continue
		}
		return fmt.Errorf(
			"delegate_clients: client_id %q: token_exchange.id_jag.targets[%d] (issuer %q) requires subject claim %q: "+
				"%w; add %q to SubjectIdentifierAudiences, which is set through the WithSubjectIdentifierAudiences option",
			clientID, i, target.Issuer, target.RequiredSubjectClaims[0], errIDJAGSubjectClaimsNeedAudience,
			te.SubjectTokenAudiences[missing])
	}
	return nil
}

// foldIssuerForComparison returns an issuer URL with a lower-case scheme and
// host, no default port for the scheme (443 for https, 80 for http) and one
// trailing slash dropped. A value that does not parse is returned unchanged.
//
// It is applied to both sides of the reserved check, because this server's own
// issuer, token endpoint and allowed_audiences are not held to the
// well-formed rules that target issuers are, and a target must not equal any
// spelling of them. The result is only compared, never emitted.
func foldIssuerForComparison(issuer string) string {
	parsed, err := url.Parse(issuer)
	if err != nil {
		return issuer
	}
	folded := *parsed
	folded.Scheme = strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if isDefaultPort(folded.Scheme, port) {
		port = ""
	}
	switch {
	case port != "":
		folded.Host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		folded.Host = "[" + host + "]"
	default:
		folded.Host = host
	}
	folded.Path = strings.TrimSuffix(parsed.Path, "/")
	folded.RawPath = strings.TrimSuffix(parsed.RawPath, "/")
	return folded.String()
}

// isDefaultPort reports whether port is the default for scheme.
func isDefaultPort(scheme, port string) bool {
	return (scheme == "https" && port == "443") || (scheme == "http" && port == "80")
}
