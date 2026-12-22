// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package dcr

import "fmt"

// RegistrationProbe selects how ResolveCredentials confirms, on a cache hit,
// that the upstream still recognises the cached client (see
// verifyCachedRegistration). The zero value means ProbeTokenEndpoint.
type RegistrationProbe string

const (
	// ProbeTokenEndpoint redeems a random authorization code at the token
	// endpoint with the cached credentials. invalid_client means the
	// registration is gone; invalid_grant means it is alive. It decides only
	// for upstreams that authenticate the client before validating the grant
	// (a ToolHive auth server does). This is the default.
	ProbeTokenEndpoint RegistrationProbe = "tokenEndpoint"

	// ProbeAuthorizationEndpoint sends an authorization request for the
	// cached client without following redirects and no credentials, so it
	// covers every auth method. RFC 6749 §4.1.2.1 has the server answer an
	// unknown client_id or redirect_uri directly, with no redirect, while a
	// known client is redirected (to login, or back to redirect_uri with an
	// error). A direct 400, 401 or 403 carrying an RFC 6749 JSON error object
	// with error invalid_client, unauthorized_client or invalid_request means
	// the registration is gone; any other direct answer (an HTML page, a
	// gateway's 401/403, another error code) is unverified and keeps the
	// cached client. Use it for upstreams whose token endpoint validates the
	// grant before the client, where ProbeTokenEndpoint cannot decide. A
	// false rejection re-registers at every start and, when registration
	// also fails, fails startup.
	ProbeAuthorizationEndpoint RegistrationProbe = "authorizationEndpoint"

	// ProbeNone never contacts the upstream on a cache hit. It turns off
	// the upstream probe only: a cached registration made with another
	// method than a configured TokenEndpointAuthMethod is still replaced.
	// Otherwise the cached registration is used as-is and retired only
	// through RotationKey.
	ProbeNone RegistrationProbe = "none"
)

// Validate rejects a RegistrationProbe value other than the empty default
// and the three named strategies.
func (p RegistrationProbe) Validate() error {
	switch p {
	case "", ProbeTokenEndpoint, ProbeAuthorizationEndpoint, ProbeNone:
		return nil
	default:
		return fmt.Errorf("registration_probe must be one of %q, %q or %q (got %q)",
			ProbeTokenEndpoint, ProbeAuthorizationEndpoint, ProbeNone, string(p))
	}
}

// effective returns the strategy to run, resolving the empty default.
func (p RegistrationProbe) effective() RegistrationProbe {
	if p == "" {
		return ProbeTokenEndpoint
	}
	return p
}

// Request is the profile-neutral input to ResolveCredentials. Each consumer
// (embedded authserver, CLI OAuth flow) translates its domain types into a
// Request at the call site so the resolver does not import any consumer's
// shapes.
//
// The struct collects exactly the fields the resolver reads:
//
//   - Identity: Issuer (the caller's logical scope — see the Issuer field
//     doc for what each consumer puts there), Scopes, and RedirectURI.
//   - Endpoint discovery: DiscoveryURL, RegistrationEndpoint, or both, with
//     optional explicit AuthorizationEndpoint / TokenEndpoint overrides. With
//     both set, the authorization and token endpoints and the advertised
//     capabilities come from the DiscoveryURL document and the configured
//     RegistrationEndpoint wins over the document's registration_endpoint.
//   - Registration metadata: InitialAccessToken, ClientName. The caller is
//     responsible for resolving any file-or-env reference (e.g. the embedded
//     authserver's InitialAccessTokenFile / InitialAccessTokenEnvVar) into
//     InitialAccessToken before constructing a Request.
//
// Constraints enforced at validation time:
//
//   - At least one of DiscoveryURL / RegistrationEndpoint must be non-empty.
//   - Issuer must be non-empty.
//
// Constructing a Request is the caller's responsibility; the resolver does
// not clone or mutate it.
type Request struct {
	// Issuer is the caller's logical scope for cache keying and (when
	// RedirectURI is empty) the basis for the default redirect URI
	// ({Issuer}/oauth/callback). Required.
	//
	// What each consumer puts here:
	//
	//   - Embedded authserver: its own issuer identifier. The authserver
	//     owns a distinct logical identity from the upstream IdP, and
	//     defaulting RedirectURI to {Issuer}/oauth/callback lands the
	//     callback on the authserver's origin (correct).
	//   - CLI OAuth flow: the upstream OAuth provider's issuer URL,
	//     because the CLI has no separate logical issuer of its own. The
	//     CLI always supplies an explicit loopback RedirectURI per
	//     RFC 8252 §7.3, so the redirect-URI defaulting is never
	//     exercised on this path.
	//
	// The resolver's cache key is (Issuer, UpstreamID, RedirectURI,
	// ScopesHash) plus RotationKey when set, where UpstreamID is derived by
	// the resolver from DiscoveryURL / RegistrationEndpoint (issue #5823).
	// The two consumers
	// do not collide on the key because the embedded authserver's
	// RedirectURI lives on the authserver's origin and the CLI's lives on a
	// loopback (RFC 8252 §7.3) — even when Issuer happens to match between
	// the two profiles, the RedirectURI component keeps the cache key
	// distinct; UpstreamID additionally keeps two upstreams within a single
	// consumer apart. See the cross-consumer caveat on dcrFlight in
	// resolver.go for the wider invariant.
	//
	// Issuer is *not* used for RFC 8414 §3.3 metadata verification —
	// that uses an issuer recovered from DiscoveryURL inside the
	// resolver.
	Issuer string

	// RedirectURI is the redirect URI to register with the upstream. When
	// empty, the resolver derives {Issuer}/oauth/callback. HTTPS is required
	// except for loopback hosts (RFC 8252 §7.3 — the CLI flow uses
	// http://localhost:{port}/callback).
	RedirectURI string

	// Scopes are the OAuth scopes to request in the registration body.
	// May be empty; the resolver will fall back to discovered scopes if the
	// upstream advertises any.
	Scopes []string

	// DiscoveryURL points at the upstream's RFC 8414 / OIDC Discovery
	// document. The resolver fetches this URL exactly once and reads
	// registration_endpoint, authorization_endpoint, token_endpoint,
	// token_endpoint_auth_methods_supported, scopes_supported, and
	// code_challenge_methods_supported from it. On this branch the resolver
	// also derives the cache key's UpstreamID from the upstream issuer
	// recovered from this URL.
	//
	// When RegistrationEndpoint is also set, the document is still fetched
	// and supplies every value above except registration_endpoint: the
	// configured RegistrationEndpoint replaces it, and it is also the cache
	// key's UpstreamID.
	DiscoveryURL string

	// RegistrationEndpoint is the RFC 7591 registration endpoint to register
	// at. It is the cache key's UpstreamID whenever it is set.
	//
	// Set alone, it is used directly, bypassing discovery. The caller is then
	// expected to also supply AuthorizationEndpoint and TokenEndpoint
	// explicitly; the resolver's auth-method selection defaults to
	// client_secret_basic because no server-capability fields are available
	// unless CodeChallengeMethodsSupported is also set.
	//
	// Set together with DiscoveryURL, the document supplies the other
	// endpoints and the capabilities, and this configured endpoint wins over
	// the document's registration_endpoint, whether the document names the
	// same one, another one, or none ({issuer}/register is never synthesised
	// in that case). It is not treated as server-supplied: its client policy
	// follows ServerSuppliedEndpoints, as when it is set alone.
	RegistrationEndpoint string

	// RotationKey is an optional operator-chosen label folded into the cache
	// key (and the in-process singleflight key) when non-empty. It is never
	// sent to the upstream. Changing it forces a fresh RFC 7591 registration
	// on the next resolve, without editing the credential store by hand.
	// ResolveCredentials replaces a registration the upstream rejects on its
	// own when the configured RegistrationProbe can tell (see
	// verifyCachedRegistration); RotationKey is how an operator retires one
	// the probe cannot tell is gone, or rotates one on request. An empty
	// value addresses the same cache row as a Request written before the
	// field existed.
	RotationKey string

	// RegistrationProbe selects how a cached registration is checked against
	// the upstream on a cache hit. Empty means ProbeTokenEndpoint. See the
	// RegistrationProbe constants for when each strategy can decide.
	RegistrationProbe RegistrationProbe

	// Periodic marks a re-check of an already-resolved registration; the
	// staleness warning is logged at Debug so it repeats only at start.
	Periodic bool

	// TokenEndpointAuthMethod, when non-empty, is the token endpoint auth
	// method to register with, in place of the one the resolver picks from
	// the upstream's advertised methods (client_secret_basic, then
	// client_secret_post, then none). It is for an upstream whose token
	// endpoint does not accept the method the resolver would pick, for
	// example one that advertises client_secret_basic but reads client
	// credentials only from the request body. It must be none,
	// client_secret_basic or client_secret_post, and one of the upstream's
	// advertised methods when the upstream advertises any.
	//
	// A cached registration made with a different method is replaced with
	// a new registration on the next resolve, whatever RegistrationProbe
	// says. A registration response that names a different method is
	// refused, and so is a resolution that still names one, such as a row
	// a replica on an older configuration stored first.
	TokenEndpointAuthMethod string

	// CodeChallengeMethodsSupported lists the PKCE challenge methods the
	// upstream advertises. Only consulted when RegistrationEndpoint is set
	// without DiscoveryURL; whenever DiscoveryURL is set the resolver reads
	// this value from the fetched metadata document. Callers that have
	// already performed multi-URL AS metadata discovery (e.g. via
	// oauthproto.FetchAuthorizationServerMetadata) should populate this
	// field so the S256 PKCE gate fires correctly without a redundant
	// round-trip.
	CodeChallengeMethodsSupported []string

	// AuthorizationEndpoint, when non-empty, overrides any value discovered
	// via DiscoveryURL. Explicit caller configuration always wins.
	AuthorizationEndpoint string

	// TokenEndpoint, when non-empty, overrides any value discovered via
	// DiscoveryURL. Explicit caller configuration always wins.
	TokenEndpoint string

	// InitialAccessToken is the RFC 7591 initial access token presented to
	// the registration endpoint as a Bearer header. The caller resolves any
	// file-or-env reference before populating this field.
	InitialAccessToken string

	// ClientName is sent as the RFC 7591 "client_name" registration
	// metadata. When empty, the resolver uses
	// oauthproto.ToolHiveMCPClientName.
	ClientName string

	// PublicClient, when true, instructs the resolver to register as a
	// public PKCE client (token_endpoint_auth_method=none) regardless of
	// what other methods the upstream advertises. This matches the CLI
	// flow's intent (RFC 8252 §8.4 native public clients) and the
	// resolver still enforces the RFC 7636 / OAuth 2.1 S256 PKCE gate:
	// when the upstream's discovery metadata does not advertise S256 in
	// code_challenge_methods_supported, the registration is refused with
	// a clear error rather than silently downgrading.
	//
	// When false (the embedded-authserver default), the resolver picks
	// the most preferred auth method the upstream advertises among the
	// ones our OAuth2 runtime can actually use (client_secret_basic >
	// client_secret_post > none, with the same S256 gate on "none").
	// private_key_jwt is excluded from this preference even when
	// advertised: it requires a signed client assertion the runtime has
	// no way to produce.
	//
	// Has no effect on the RegistrationEndpoint-direct branch when neither
	// DiscoveryURL nor CodeChallengeMethodsSupported is set: without
	// code_challenge_methods_supported the S256 gate cannot be evaluated,
	// so the resolver refuses to register as a public client.
	PublicClient bool

	// CAFilePath is the path to a PEM CA bundle added to the system roots.
	CAFilePath string

	// AllowPrivateIPs permits both of the resolver's outbound calls — the
	// discovery fetch to DiscoveryURL and the registration POST to the
	// resolved registration endpoint — to connect to private IP ranges. For
	// ServerSuppliedEndpoints, this is the only way to permit private,
	// loopback, or link-local dialing; localhost and
	// INSECURE_DISABLE_URL_VALIDATION do not widen that gate. Set this to true
	// only when the upstream authorization server is reachable solely over a
	// private address (e.g. an in-cluster IdP with no public endpoint);
	// defaults to false. Mirrors the AllowPrivateIPs posture already carried
	// by the OAuth2 and OIDC upstream configs so a DCR upstream is not the one
	// outbound-facing path without an SSRF guard.
	AllowPrivateIPs bool

	// ServerSuppliedEndpoints reports that DiscoveryURL or RegistrationEndpoint
	// originated with a remote MCP server rather than with the operator. The
	// resolver then uses the strict server-supplied client policy, which does
	// not grant private-IP access merely because an endpoint is localhost or
	// INSECURE_DISABLE_URL_VALIDATION is set. Leave false for trusted,
	// operator-configured embedded-authserver upstreams.
	//
	// A registration endpoint read out of a fetched metadata document is always
	// treated as server-supplied regardless of this field: the upstream controls
	// that document even when the operator chose the DiscoveryURL that returned it.
	ServerSuppliedEndpoints bool

	// ProxyFromEnvironment routes the resolver's outbound calls (discovery
	// fetch, registration POST and the cached-registration probes) through the
	// forward proxy named by HTTP(S)_PROXY / NO_PROXY. It is off by default so
	// a caller whose other requests in the same flow dial directly does not
	// end up with only some of them proxied. Set it only when every endpoint
	// is operator-configured and the IdP is reached through the proxy.
	//
	// It has no effect on a server-supplied endpoint (see
	// ServerSuppliedEndpoints): a proxy resolves the destination itself, so it
	// would take over the private-IP decision for a host a remote server named.
	ProxyFromEnvironment bool
}
