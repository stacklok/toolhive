// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package v1beta1

import (
	"fmt"
	"slices"
	"sort"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/authserver/oauthparams"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authserver/server/tokenexchange"
	spiffeauth "github.com/stacklok/toolhive/pkg/authserver/spiffe"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// External auth configuration types
const (
	// ExternalAuthTypeTokenExchange is the type for RFC-8693 token exchange
	ExternalAuthTypeTokenExchange ExternalAuthType = "tokenExchange"

	// ExternalAuthTypeHeaderInjection is the type for custom header injection
	ExternalAuthTypeHeaderInjection ExternalAuthType = "headerInjection"

	// ExternalAuthTypeBearerToken is the type for bearer token authentication
	// This allows authenticating to remote MCP servers using bearer tokens stored in Kubernetes Secrets
	ExternalAuthTypeBearerToken ExternalAuthType = "bearerToken"

	// ExternalAuthTypeUnauthenticated is the type for no authentication
	// This should only be used for backends on trusted networks (e.g., localhost, VPC)
	// or when authentication is handled by network-level security
	ExternalAuthTypeUnauthenticated ExternalAuthType = "unauthenticated"

	// ExternalAuthTypeEmbeddedAuthServer is the type for embedded OAuth2/OIDC authorization server
	// This enables running an embedded auth server that delegates to upstream IDPs
	ExternalAuthTypeEmbeddedAuthServer ExternalAuthType = "embeddedAuthServer"

	// ExternalAuthTypeAWSSts is the type for AWS STS authentication
	ExternalAuthTypeAWSSts ExternalAuthType = "awsSts"

	// ExternalAuthTypeUpstreamInject is the type for upstream token injection
	// This injects an upstream IdP access token as the Authorization: Bearer header
	ExternalAuthTypeUpstreamInject ExternalAuthType = "upstreamInject"

	// ExternalAuthTypeOBO is the type for Microsoft Entra on-behalf-of (OBO)
	// flows: the proxy exchanges the authenticated user's token for a
	// backend-scoped token issued for that same user.
	ExternalAuthTypeOBO ExternalAuthType = "obo"

	// ExternalAuthTypeXAA is the type for XAA (Cross-Application Access) auth.
	// XAA performs a two-step token exchange to obtain access tokens for target services:
	//   - IdP exchange (RFC 8693): Exchange the user's ID token at their IdP for an ID-JAG JWT
	//   - Target grant (RFC 7523): Exchange the ID-JAG at the target app's AS for an access token
	ExternalAuthTypeXAA ExternalAuthType = "xaa"
)

// ExternalAuthType represents the type of external authentication
type ExternalAuthType string

// MCPExternalAuthConfigSpec defines the desired state of MCPExternalAuthConfig.
// MCPExternalAuthConfig resources are namespace-scoped and may be referenced by
// MCPServer, MCPRemoteProxy, MCPServerEntry, and VirtualMCPServer resources in
// the same namespace. Each consumer supports only a subset of authentication types.
//
// +kubebuilder:validation:XValidation:rule="self.type == 'tokenExchange' ? has(self.tokenExchange) : !has(self.tokenExchange)",message="tokenExchange configuration must be set if and only if type is 'tokenExchange'"
// +kubebuilder:validation:XValidation:rule="self.type == 'headerInjection' ? has(self.headerInjection) : !has(self.headerInjection)",message="headerInjection configuration must be set if and only if type is 'headerInjection'"
// +kubebuilder:validation:XValidation:rule="self.type == 'bearerToken' ? has(self.bearerToken) : !has(self.bearerToken)",message="bearerToken configuration must be set if and only if type is 'bearerToken'"
// +kubebuilder:validation:XValidation:rule="self.type == 'embeddedAuthServer' ? has(self.embeddedAuthServer) : !has(self.embeddedAuthServer)",message="embeddedAuthServer configuration must be set if and only if type is 'embeddedAuthServer'"
// +kubebuilder:validation:XValidation:rule="self.type == 'awsSts' ? has(self.awsSts) : !has(self.awsSts)",message="awsSts configuration must be set if and only if type is 'awsSts'"
// +kubebuilder:validation:XValidation:rule="self.type == 'upstreamInject' ? has(self.upstreamInject) : !has(self.upstreamInject)",message="upstreamInject configuration must be set if and only if type is 'upstreamInject'"
// +kubebuilder:validation:XValidation:rule="self.type == 'obo' ? has(self.obo) : !has(self.obo)",message="obo configuration must be set if and only if type is 'obo'"
// +kubebuilder:validation:XValidation:rule="self.type == 'xaa' ? has(self.xaa) : !has(self.xaa)",message="xaa configuration must be set if and only if type is 'xaa'"
// +kubebuilder:validation:XValidation:rule="self.type == 'unauthenticated' ? (!has(self.tokenExchange) && !has(self.headerInjection) && !has(self.bearerToken) && !has(self.embeddedAuthServer) && !has(self.awsSts) && !has(self.upstreamInject) && !has(self.obo) && !has(self.xaa)) : true",message="no configuration must be set when type is 'unauthenticated'"
//
//nolint:lll // CEL validation rules exceed line length limit
type MCPExternalAuthConfigSpec struct {
	// Type is the type of external authentication to configure.
	// Consumer support is as follows:
	//   - tokenExchange and unauthenticated: MCPServer, MCPRemoteProxy,
	//     MCPServerEntry, and VirtualMCPServer outgoing authentication.
	//   - headerInjection, upstreamInject, and xaa: MCPServerEntry and
	//     VirtualMCPServer outgoing authentication. An MCPServer or
	//     MCPRemoteProxy may reference them too, but does not apply them
	//     itself: they take effect when a VirtualMCPServer discovers that
	//     backend.
	//   - bearerToken: MCPRemoteProxy.
	//   - embeddedAuthServer: MCPServer and MCPRemoteProxy.
	//   - awsSts: MCPRemoteProxy, MCPServerEntry, and VirtualMCPServer outgoing
	//     authentication.
	//   - obo: all four consumers. An MCPServer or MCPRemoteProxy that
	//     references an obo config must also set oidcConfigRef.
	//
	// Unsupported consumer/type combinations are reported on the consuming
	// resource with Reason: UnsupportedAuthType.
	// +kubebuilder:validation:Enum=tokenExchange;headerInjection;bearerToken;unauthenticated;embeddedAuthServer;awsSts;upstreamInject;obo;xaa
	// +kubebuilder:validation:Required
	Type ExternalAuthType `json:"type"`

	// TokenExchange configures RFC-8693 OAuth 2.0 Token Exchange
	// Only used when Type is "tokenExchange"
	// +optional
	TokenExchange *TokenExchangeConfig `json:"tokenExchange,omitempty"`

	// HeaderInjection configures custom HTTP header injection
	// Only used when Type is "headerInjection"
	// +optional
	HeaderInjection *HeaderInjectionConfig `json:"headerInjection,omitempty"`

	// BearerToken configures bearer token authentication
	// Only used when Type is "bearerToken"
	// +optional
	BearerToken *BearerTokenConfig `json:"bearerToken,omitempty"`

	// EmbeddedAuthServer configures an embedded OAuth2/OIDC authorization server
	// Only used when Type is "embeddedAuthServer"
	// +optional
	EmbeddedAuthServer *EmbeddedAuthServerConfig `json:"embeddedAuthServer,omitempty"`

	// AWSSts configures AWS STS authentication with SigV4 request signing
	// Only used when Type is "awsSts"
	// +optional
	AWSSts *AWSStsConfig `json:"awsSts,omitempty"`

	// UpstreamInject configures upstream token injection for backend requests.
	// Only used when Type is "upstreamInject".
	// +optional
	UpstreamInject *UpstreamInjectSpec `json:"upstreamInject,omitempty"`

	// OBO configures Microsoft Entra On-Behalf-Of (OBO) authentication.
	// Only used when Type is "obo". See OBOConfig for the field-to-runtime
	// contract mapping.
	// +optional
	OBO *OBOConfig `json:"obo,omitempty"`

	// XAA configures XAA (Cross-Application Access) auth for backend requests.
	// Only used when Type is "xaa".
	// +optional
	XAA *XAASpec `json:"xaa,omitempty"`
}

// OBOConfig holds configuration for the On-Behalf-Of (OBO) external auth type.
// Only used when Type is "obo".
//
// This is the user-facing CRD surface for the Microsoft Entra OBO flow. The
// operator translates these fields into the runtime wire contract
// obo.MiddlewareParameters (MCPServer, MCPRemoteProxy) or the vMCP OBOConfig
// (VirtualMCPServer), so the field names and semantics here track that
// contract rather than TokenExchangeConfig (which uses different names, e.g.
// subjectProviderName / externalTokenHeaderName). In particular there is no
// externalTokenHeaderName: the OBO subject is sourced from the authenticated
// Identity, never from an inbound request header. An MCPServer or
// MCPRemoteProxy that references an obo config must also set oidcConfigRef,
// so it has an authenticated user token to exchange.
//
// Field-to-contract mapping performed by the operator:
//   - tenantId (+ optional authority) → tokenUrl
//     (https://login.microsoftonline.com/<tenantId>/oauth2/v2.0/token, or the
//     configured authority base joined with the tenant for sovereign clouds)
//   - clientSecretRef → resolved into a pod env var; only the env var name
//     travels in the contract, as clientSecretEnvVar
//   - audience / scopes → collapsed to a single exchange target by
//     exchange.Target (space-joined scopes win, otherwise <audience>/.default)
//   - cacheSkew → the contract's integer-seconds cacheSkewSeconds
//
// Every field is optional at the CRD level, and the schema deliberately carries
// no required field and no cross-field CEL rule. spec.obo shipped as an empty
// placeholder ({}) in earlier releases, so adding a required field or an
// admission rule that rejects {} would be a backward-incompatible narrowing of
// an already-stored, round-trippable object. Presence and combination
// requirements — a tenant, a client-auth credential, and at least one of
// audience/scopes — are therefore enforced by the operator at reconcile, which
// reports a violation as Valid=False / Reason=InvalidConfig.
// The per-field patterns below still apply, but only to a value that is present.
//
//nolint:lll // the tenantId GUID/domain pattern and cacheSkew rule exceed the line length limit
type OBOConfig struct {
	// TenantID is the Microsoft Entra (Azure AD) directory (tenant) identifier.
	// Optional at the CRD level (see the type doc); the operator enforces its
	// presence, since an OBO confidential-client exchange must target a specific
	// tenant. When set, it must be one of the two forms the Entra v2.0 token
	// endpoint addresses: a directory GUID, or a verified domain name (e.g.
	// contoso.onmicrosoft.com). Well-known aliases such as "common",
	// "organizations", and "consumers" are NOT accepted. The operator
	// interpolates it into the token endpoint
	// (<authority>/<tenantId>/oauth2/v2.0/token), so the value is constrained to
	// the GUID/domain shape (no path metacharacters); the pattern and 253-char
	// cap mirror the Entra exchanger's tenant validation, so any tenantId
	// admitted here is one the runtime can consume.
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,})$`
	// +optional
	TenantID string `json:"tenantId,omitempty"`

	// Authority overrides the default Entra login host
	// (https://login.microsoftonline.com) for sovereign or national clouds, e.g.
	// https://login.microsoftonline.us (US Gov) or
	// https://login.partner.microsoftonline.cn (China). When set, the operator
	// builds the token endpoint by joining <authority>, <tenantId>, and the
	// v2.0 token path. Must be an HTTPS URL with no userinfo, query, fragment,
	// or trailing slash; a path IS permitted and is prefixed before the tenant
	// segment, as some sovereign / B2C / CIAM endpoints require. The OBO exchange
	// POSTs the client secret and the end-user assertion to this host, so it is a
	// credential trust boundary: HTTPS is required and userinfo (user@host) is
	// rejected to prevent host confusion (per RFC 3986 the real host follows the
	// "@", so https://login.microsoftonline.com@attacker.example targets
	// attacker.example). This is intentionally stricter than the downstream
	// exchanger's validateHTTPSURL, which also accepts http for loopback hosts
	// and tolerates a trailing slash — rejecting those at admission is the safe
	// direction.
	// +kubebuilder:validation:Pattern=`^https://[^\s?#@]+[^/\s?#@]$`
	// +optional
	Authority string `json:"authority,omitempty"`

	// ClientID is the confidential client's application (client) ID registered
	// in Entra. Emitted verbatim as the runtime contract's clientId.
	// Optional at the CRD level so future client-authentication methods (e.g.
	// certificate or workload-identity credentials, planned fast-follows) can be
	// added without a breaking schema change. The operator enforces that clientId
	// and clientSecretRef are both present for the v1 shared-secret flow.
	// +optional
	ClientID string `json:"clientId,omitempty"`

	// ClientSecretRef references a Kubernetes Secret containing the confidential
	// client's secret. v1 supports a shared client secret only. The operator
	// injects the resolved value into the proxyrunner pod as an environment
	// variable and emits only that variable's name in the runtime contract, as
	// clientSecretEnvVar — the secret value never travels in the contract.
	// Optional at the CRD level for the same forward-compatibility reason as
	// clientId (a certificate/workload-identity flow needs no client secret);
	// the operator enforces presence for the v1 shared-secret flow.
	// +optional
	ClientSecretRef *SecretKeyRef `json:"clientSecretRef,omitempty"`

	// Audience is the backend resource the exchanged token is for: its
	// Application ID URI (e.g. api://backend) or application (client) ID. Used
	// when Scopes is empty, as the scope <audience>/.default (a trailing "/" is
	// dropped, and a value already ending in /.default is sent as is), because
	// the Entra v2.0 endpoint accepts only scopes. To request specific delegated
	// permissions, use Scopes instead. At least one of audience or scopes must be
	// set; the operator enforces that at reconcile (it is not an admission-time
	// rule — see the type doc).
	// +optional
	Audience string `json:"audience,omitempty"`

	// Scopes are the delegated scopes to request for the exchanged token, e.g.
	// ["api://<backend>/.default"]. When non-empty they take precedence over
	// Audience. At least one of audience or scopes must be set; the operator
	// enforces that at reconcile. The MaxItems and per-item length caps are
	// defensive bounds on an otherwise unbounded list.
	// +kubebuilder:validation:MaxItems=20
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=256
	// +listType=atomic
	// +optional
	Scopes []string `json:"scopes,omitempty"`

	// SubjectTokenProviderName selects the source of the OBO subject (assertion)
	// token from the request's authenticated Identity:
	//   - Omitted, with no embedded auth server: use the inbound end-user token
	//     the client presented (Identity.Token), where the client holds an Entra
	//     token directly.
	//   - Omitted, behind an embedded auth server: defaults to its upstream
	//     provider, since the inbound token is then the proxy's own session
	//     token. A VirtualMCPServer whose embedded auth server has more than one
	//     upstream must set it explicitly.
	//   - Set: use the named upstream provider's token
	//     (Identity.UpstreamTokens[<name>]) — the embedded-auth-server
	//     deployment, where the inbound token is the proxy's own session token.
	//     The value must match a configured upstream provider name.
	// The subject is always sourced from the authenticated Identity, never from
	// an inbound request header, so the upstream auth middleware must run first.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`
	// +optional
	SubjectTokenProviderName string `json:"subjectTokenProviderName,omitempty"`

	// CacheSkew overrides the OBO token cache's default expiry skew (the margin
	// by which a cached token is treated as expired before its real expiry),
	// e.g. "30s". The operator converts it to the runtime contract's
	// integer-seconds cacheSkewSeconds (truncated toward zero). Must be between
	// zero and 2147483647 seconds (math.MaxInt32); admission enforces both
	// bounds, and the operator re-checks them at reconcile (Valid=False,
	// Reason: InvalidConfig). When omitted, the cache default applies.
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`
	// +kubebuilder:validation:XValidation:rule="duration(self) <= duration('2147483647s')",message="cacheSkew must be at most 2147483647s"
	// +optional
	CacheSkew *metav1.Duration `json:"cacheSkew,omitempty"`
}

// TokenExchangeConfig holds configuration for RFC-8693 OAuth 2.0 Token Exchange.
// This configuration is used to exchange incoming authentication tokens for tokens
// that can be used with external services.
// The structure matches the tokenexchange.Config from pkg/auth/tokenexchange/middleware.go
type TokenExchangeConfig struct {
	// TokenURL is the OAuth 2.0 token endpoint URL for token exchange
	// +kubebuilder:validation:Required
	TokenURL string `json:"tokenUrl"`

	// ClientID is the OAuth 2.0 client identifier
	// Optional for some token exchange flows (e.g., Google Cloud Workforce Identity)
	// +optional
	ClientID string `json:"clientId,omitempty"`

	// ClientSecretRef is a reference to a secret containing the OAuth 2.0 client secret
	// Optional for some token exchange flows (e.g., Google Cloud Workforce Identity)
	// +optional
	ClientSecretRef *SecretKeyRef `json:"clientSecretRef,omitempty"`

	// Audience is the target audience for the exchanged token
	// +kubebuilder:validation:Required
	Audience string `json:"audience"`

	// Scopes is a list of OAuth 2.0 scopes to request for the exchanged token
	// +listType=atomic
	// +optional
	Scopes []string `json:"scopes,omitempty"`

	// SubjectTokenType is the type of the incoming subject token.
	// Accepts short forms: "access_token" (default), "id_token", "jwt"
	// Or full URNs: "urn:ietf:params:oauth:token-type:access_token",
	//               "urn:ietf:params:oauth:token-type:id_token",
	//               "urn:ietf:params:oauth:token-type:jwt"
	// For Google Workload Identity Federation with OIDC providers (like Okta), use "id_token"
	// +kubebuilder:validation:Pattern=`^(access_token|id_token|jwt|urn:ietf:params:oauth:token-type:(access_token|id_token|jwt))?$`
	// +optional
	SubjectTokenType string `json:"subjectTokenType,omitempty"`

	// ExternalTokenHeaderName is the name of the custom header to use for the exchanged token.
	// If set, the exchanged token will be added to this custom header (e.g., "X-Upstream-Token").
	// If empty or not set, the exchanged token will replace the Authorization header (default behavior).
	// +optional
	ExternalTokenHeaderName string `json:"externalTokenHeaderName,omitempty"`

	// SubjectProviderName is the name of the upstream provider whose token is used as the
	// RFC 8693 subject token instead of identity.Token when performing token exchange.
	// When left empty and an embedded authorization server is configured on the VirtualMCPServer,
	// the controller automatically populates this field with the first configured upstream
	// provider name. Set it explicitly to override that default or to select a specific
	// provider when multiple upstreams are configured.
	// +optional
	SubjectProviderName string `json:"subjectProviderName,omitempty"`
}

// HeaderInjectionConfig holds configuration for custom HTTP header injection authentication.
// This allows injecting a secret-based header value into requests to backend MCP servers.
// For security reasons, only secret references are supported (no plaintext values).
type HeaderInjectionConfig struct {
	// HeaderName is the name of the HTTP header to inject
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	HeaderName string `json:"headerName"`

	// ValueSecretRef references a Kubernetes Secret containing the header value
	// +kubebuilder:validation:Required
	ValueSecretRef *SecretKeyRef `json:"valueSecretRef"`
}

// BearerTokenConfig holds configuration for bearer token authentication.
// This allows authenticating to remote MCP servers using bearer tokens stored in Kubernetes Secrets.
// For security reasons, only secret references are supported (no plaintext values).
type BearerTokenConfig struct {
	// TokenSecretRef references a Kubernetes Secret containing the bearer token
	// +kubebuilder:validation:Required
	TokenSecretRef *SecretKeyRef `json:"tokenSecretRef"`
}

// DelegateClientConfig configures a pre-provisioned confidential OAuth client
// for RFC 8693 token exchange. Its secret is referenced from a Kubernetes
// Secret and is never represented inline.
//
// +kubebuilder:validation:XValidation:rule="has(self.clientSecretRef) && size(self.clientSecretRef.name) > 0 && size(self.clientSecretRef.key) > 0",message="clientSecretRef.name and clientSecretRef.key are required and must be non-empty"
//
//nolint:lll // CEL validation rule exceeds line length limit
type DelegateClientConfig struct {
	// ClientID is the OAuth client_id presented at the token endpoint. It must
	// not start with "spiffe:" (any case): that namespace is reserved for the
	// SPIFFE IDs of SPIFFE clients.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	ClientID string `json:"clientId"`

	// ClientSecretRef references the Kubernetes Secret key containing the client secret.
	// +kubebuilder:validation:Required
	ClientSecretRef *SecretKeyRef `json:"clientSecretRef"`

	// Scopes is the narrowed set of OAuth scopes this client may request.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=10
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=256
	// +listType=atomic
	Scopes []string `json:"scopes"`

	// Audiences is the narrowed set of RFC 8707 resources this client may request.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=10
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=2048
	// +listType=atomic
	Audiences []string `json:"audiences"`
}

// TrustedIssuerConfig configures an external OIDC issuer whose tokens are
// accepted as RFC 8693 subject tokens or RFC 7523 JWT-bearer assertions. Trust
// fields remain top-level; canonical grant policy references this declaration by
// Name. The embedded grant-policy fields are retained for released CRD compatibility.
//
// +kubebuilder:validation:XValidation:rule="!has(self.allowedDelegateClients) || !('*' in self.allowedDelegateClients) || size(self.allowedDelegateClients) == 1",message="allowedDelegateClients must not combine the wildcard \"*\" with specific client IDs"
// +kubebuilder:validation:XValidation:rule="!(has(self.allowMayAct) && self.allowMayAct && '*' in self.allowedDelegateClients)",message="allowMayAct must not be enabled when allowedDelegateClients contains the wildcard \"*\""
// +kubebuilder:validation:XValidation:rule="!has(self.actorClaim) || !(self.actorClaim in ['sub', 'iss', 'aud', 'exp', 'iat', 'nbf', 'jti', 'name', 'email', 'scope', 'scp', 'may_act'])",message="actorClaim must name a readable claim; use client_id or a non-reserved claim such as azp, appid, or cid"
// +kubebuilder:validation:XValidation:rule="!(has(self.allowPrivateIPs) && self.allowPrivateIPs) || (has(self.jwksUrl) && self.jwksUrl != \"\")",message="allowPrivateIPs requires jwksUrl to be set explicitly"
// +kubebuilder:validation:XValidation:rule="!((has(self.actorClaim) && size(self.actorClaim) > 0) || (has(self.actorMatcher) && size(self.actorMatcher) > 0) || (has(self.allowMayAct) && self.allowMayAct) || (has(self.allowedActors) && size(self.allowedActors) > 0) || (has(self.allowedDelegateClients) && size(self.allowedDelegateClients) > 0)) || (has(self.expectedAudience) && size(self.expectedAudience) > 0)",message="expectedAudience is required when legacy RFC 8693 policy is configured"
// +kubebuilder:validation:XValidation:rule="!((has(self.expectedAudience) && size(self.expectedAudience) > 0) || (has(self.actorClaim) && size(self.actorClaim) > 0) || (has(self.actorMatcher) && size(self.actorMatcher) > 0) || (has(self.allowMayAct) && self.allowMayAct) || (has(self.allowedActors) && size(self.allowedActors) > 0)) || (has(self.allowedDelegateClients) && size(self.allowedDelegateClients) > 0)",message="allowedDelegateClients is required when legacy RFC 8693 policy is configured"
//
//nolint:lll // CEL validation rules exceed line length limit
type TrustedIssuerConfig struct {
	// Name optionally identifies this trust declaration for canonical issuerRef references.
	// Names must be unique within trustedIssuers when set.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +optional
	Name string `json:"name,omitempty"`

	// IssuerURL is the expected "iss" claim value (exact match).
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2048
	IssuerURL string `json:"issuerUrl"`

	// ExpectedAudience is the expected "aud" claim value that must appear in
	// an RFC 8693 subject token's audience list. It is not used by an RFC 7523
	// JWT-bearer assertion, whose audience is the token endpoint.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2048
	// +optional
	// This legacy field is deprecated; configure RFC 8693 policy under
	// inboundGrants.tokenExchange.issuerPolicies.
	ExpectedAudience string `json:"expectedAudience,omitempty"`

	// JWKSURL is the URL to fetch the issuer's JSON Web Key Set from. If
	// empty, it is resolved via OIDC discovery at
	// {issuerUrl}/.well-known/openid-configuration.
	// +optional
	// +kubebuilder:validation:MaxLength=2048
	JWKSURL string `json:"jwksUrl,omitempty"`

	// InsecureAllowHTTP permits plain-HTTP OIDC discovery and JWKS fetches
	// for THIS issuer only. Development and testing only — never set in
	// production.
	// +optional
	InsecureAllowHTTP bool `json:"insecureAllowHTTP,omitempty"`

	// AllowPrivateIPs permits OIDC discovery and JWKS fetches for THIS issuer
	// to resolve to a private or loopback address. Use only when the issuer
	// is hosted inside the same cluster and has no public endpoint. Requires
	// jwksUrl to be set explicitly (enforced at admission and by shared
	// validation), since otherwise OIDC discovery — fetched from the external
	// issuer itself — would choose the private dial target.
	// +optional
	AllowPrivateIPs bool `json:"allowPrivateIPs,omitempty"`

	// CABundleRef references a ConfigMap containing PEM CA certificates used when
	// fetching this issuer's OIDC discovery document and JWKS. The bundle is added
	// to the system roots for this issuer's client only; public roots still apply
	// and other issuers are unaffected. Write access to the referenced ConfigMap is
	// equivalent to controlling this issuer's trust anchor for subject-token
	// validation — restrict it with the same care as a signing-key Secret.
	// +optional
	CABundleRef *CABundleSource `json:"caBundleRef,omitempty"`

	// ActorClaim names the claim identifying the client that requested the
	// subject token from this external issuer (used by allowedActors below).
	// Defaults to "azp" when empty; use "appid" for Microsoft Entra v1, "cid"
	// for Okta. The special value "client_id" reads the subject token's
	// client_id claim instead.
	// +optional
	// +kubebuilder:validation:MaxLength=64
	// This legacy field is deprecated; configure RFC 8693 policy under
	// inboundGrants.tokenExchange.issuerPolicies.
	ActorClaim string `json:"actorClaim,omitempty"`

	// AllowedActors is the allowlist of actorClaim values authorized to
	// exchange a subject token from this issuer when it carries no
	// "may_act" claim, in addition to (not instead of) actorMatcher below —
	// either signal is sufficient. Empty denies every token unless
	// actorMatcher is set, or allowMayAct is true and the token carries a
	// permitted may_act claim.
	// +kubebuilder:validation:MaxItems=50
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=256
	// +listType=atomic
	// +optional
	// This legacy field is deprecated; configure RFC 8693 policy under
	// inboundGrants.tokenExchange.issuerPolicies.
	AllowedActors []string `json:"allowedActors,omitempty"`

	// ActorMatcher is a CEL expression evaluated against the subject token's
	// complete signature-verified claims map (bound as "claims") to authorize
	// a class of external actors, in addition to (not instead of)
	// allowedActors — either signal is sufficient. Must evaluate to a
	// boolean; a non-boolean result denies the token at evaluation time, not
	// at reconcile time. A syntactically invalid expression, or one outside
	// the shape rules described in docs/arch/17-token-exchange-delegation.md
	// (macros range only over claims fields, no empty [] or {} literals,
	// nesting at most 24 levels deep), fails reconciliation, not admission —
	// there is no validating webhook for this field. An MCPExternalAuthConfig
	// reports it as Valid=False (reason ValidationFailed), a VirtualMCPServer
	// as AuthServerConfigValidated=False, and an MCPServer or MCPRemoteProxy
	// as Phase=Failed.
	// +optional
	// +kubebuilder:validation:MaxLength=4096
	// This legacy field is deprecated; configure RFC 8693 policy under
	// inboundGrants.tokenExchange.issuerPolicies.
	ActorMatcher string `json:"actorMatcher,omitempty"`

	// AllowedDelegateClients restricts which ToolHive client IDs may exchange
	// an RFC 8693 subject token from this issuer. Required unless only
	// jwtBearerGrant is configured; set it to ["*"] to permit any confidential
	// client holding the token-exchange grant, or list specific client IDs to
	// bind delegation to them.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=50
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=256
	// +listType=atomic
	// +optional
	// This legacy field is deprecated; configure RFC 8693 policy under
	// inboundGrants.tokenExchange.issuerPolicies.
	AllowedDelegateClients []string `json:"allowedDelegateClients,omitempty"`

	// AllowMayAct permits this external issuer's may_act claim to authorize
	// delegation. Defaults to false; external issuers must be opted in
	// explicitly because may_act bypasses allowedActors and actorMatcher.
	// Does not affect self-issued subject tokens. The wildcard is never
	// permitted alongside specific allowedDelegateClients, regardless of
	// this setting.
	// +kubebuilder:default=false
	// +optional
	// This legacy field is deprecated; configure RFC 8693 policy under
	// inboundGrants.tokenExchange.issuerPolicies.
	AllowMayAct bool `json:"allowMayAct,omitempty"`

	// JWTBearerGrant enables the plain RFC 7523 JWT-bearer grant for this
	// issuer. It is independent of RFC 8693 delegation policy.
	// +optional
	// This legacy field is deprecated; configure RFC 7523 policy under
	// inboundGrants.jwtBearer.issuerPolicies.
	JWTBearerGrant *JWTBearerGrantConfig `json:"jwtBearerGrant,omitempty"`
}

// JWTBearerAssertionType identifies one assertion form the RFC 7523
// jwt-bearer grant may accept for a trusted issuer.
type JWTBearerAssertionType string

const (
	// JWTBearerAssertionTypeJWTBearer accepts plain RFC 7523 assertions
	// (typ absent, empty, or "JWT") — e.g. service-account/machine credentials.
	JWTBearerAssertionTypeJWTBearer JWTBearerAssertionType = "jwt_bearer"
	// JWTBearerAssertionTypeIDJAG accepts Identity Assertion Authorization
	// Grant assertions (typ: oauth-id-jag+jwt) — cross-app-access grants
	// minted by this issuer acting as IdP for a different resource owner.
	JWTBearerAssertionTypeIDJAG JWTBearerAssertionType = "id_jag"
	// JWTBearerAssertionTypeWAG accepts Workload Authorization Grants
	// (typ: oauth-wag+jwt) from an agent platform. Never part of the default.
	JWTBearerAssertionTypeWAG JWTBearerAssertionType = "wag"
)

// JWTBearerGrantConfig limits RFC 7523 JWT-bearer assertions for one trusted
// issuer. Each assertion must match a binding, by exact subject or (WAG only) by
// an asserted claim, and request one of that binding's allowed resources.
//
// +kubebuilder:validation:XValidation:rule="duration(self.maxAssertionAge) > duration('0s')",message="maxAssertionAge must be greater than zero"
// +kubebuilder:validation:XValidation:rule="self.subjectBindings.all(binding, !has(binding.subject) || self.subjectBindings.filter(other, has(other.subject) && other.subject == binding.subject).size() == 1)",message="subjectBindings must not contain duplicate subjects"
// +kubebuilder:validation:XValidation:rule="!self.subjectBindings.exists(binding, has(binding.claim)) || (has(self.acceptedAssertionTypes) && self.acceptedAssertionTypes.all(t, t == 'wag'))",message="claim bindings require acceptedAssertionTypes to be exactly [\"wag\"]"
// +kubebuilder:validation:XValidation:rule="!(has(self.acceptedAssertionTypes) && 'wag' in self.acceptedAssertionTypes) || has(self.tenantClaim) || (has(self.singleTenantIssuer) && self.singleTenantIssuer)",message="acceptedAssertionTypes lists wag, so set tenantClaim (the claim that names this server's tenant at a shared agent platform) or singleTenantIssuer: true (the issuer signs for this server's tenant only)"
// +kubebuilder:validation:XValidation:rule="!(has(self.tenantClaim) && has(self.singleTenantIssuer) && self.singleTenantIssuer)",message="tenantClaim and singleTenantIssuer are mutually exclusive; set only one"
// +kubebuilder:validation:XValidation:rule="!has(self.tenantClaim) || (has(self.acceptedAssertionTypes) && self.acceptedAssertionTypes.all(t, t == 'wag'))",message="tenantClaim requires acceptedAssertionTypes to be exactly [\"wag\"]"
// +kubebuilder:validation:XValidation:rule="!(has(self.singleTenantIssuer) && self.singleTenantIssuer) || (has(self.acceptedAssertionTypes) && 'wag' in self.acceptedAssertionTypes)",message="singleTenantIssuer requires wag in acceptedAssertionTypes"
// +kubebuilder:validation:XValidation:rule="!(has(self.acceptedAssertionTypes) && 'jwt_bearer' in self.acceptedAssertionTypes && 'wag' in self.acceptedAssertionTypes) || !has(self.acceptedAudiences) || size(self.acceptedAudiences) == 0",message="acceptedAudiences must be omitted or empty when acceptedAssertionTypes lists both jwt_bearer and wag; a configured list would also let plain assertions name the issuer"
//
//nolint:lll // CEL validation rules exceed line length limit
type JWTBearerGrantConfig struct {
	// MaxAssertionAge caps the exp-iat interval independently of exp.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`
	MaxAssertionAge *metav1.Duration `json:"maxAssertionAge"`

	// SubjectBindings maps an exact external subject, or for WAG an asserted
	// claim value, to allowed RFC 8707 resources. Matching bindings combine.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=50
	// +listType=atomic
	SubjectBindings []JWTBearerSubjectBinding `json:"subjectBindings"`

	// AcceptedAudiences identifies this authorization server's accepted
	// assertion audiences. When omitted, plain JWT-bearer assertions must name
	// the token endpoint, and ID-JAG assertions may name the token endpoint or
	// this server's issuer identifier, unless the issuer is also an allowed
	// resource audience. WAG assertions use the same defaults as ID-JAG. A
	// configured list replaces these defaults.
	// +kubebuilder:validation:MaxItems=50
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=2048
	// +kubebuilder:validation:items:Pattern=`^https?://[^[:space:]]+$`
	// +listType=atomic
	// +optional
	AcceptedAudiences []string `json:"acceptedAudiences,omitempty"`

	// AcceptedAssertionTypes selects which assertion form(s) this issuer's
	// jwt-bearer grant accepts. When omitted, both "jwt_bearer" and "id_jag"
	// are accepted, which is the behavior before this field existed. Set
	// ["id_jag"] to restrict an IdP issuer (e.g. Okta acting as a
	// Cross-App-Access IdP) to ID-JAG grants, so its other signed JWTs cannot
	// be redeemed on the credential-free plain jwt-bearer path. Set
	// ["jwt_bearer"] to refuse ID-JAG.
	//
	// When "id_jag" or "wag" is listed explicitly and acceptedAudiences is set,
	// it must include this AS's own issuer identifier (the assertion's "aud",
	// per draft-ietf-oauth-identity-assertion-authz-grant §4.4.1 for ID-JAG),
	// not just the token endpoint URL. When acceptedAudiences is empty the
	// issuer is accepted by default, unless it is also listed as an allowed
	// audience (resource), which fails startup. Subject bindings are shared between the
	// listed forms, so each binding also authorizes a plain jwt-bearer assertion
	// from that subject whenever "jwt_bearer" is accepted. When both
	// "jwt_bearer" and "wag" are listed, acceptedAudiences must be omitted or
	// empty, because a configured list would also let plain assertions name the
	// issuer.
	//
	// "wag" accepts Workload Authorization Grants (typ oauth-wag+jwt) and is
	// never part of the default. Claim bindings require exactly ["wag"]. Each
	// assertion is single use by jti; with in-memory auth server storage that
	// holds per pod, so use Redis storage when the server runs more than one
	// replica.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=3
	// +kubebuilder:validation:items:Enum=jwt_bearer;id_jag;wag
	// +listType=set
	// +optional
	AcceptedAssertionTypes []JWTBearerAssertionType `json:"acceptedAssertionTypes,omitempty"`

	// TenantClaim names the claim that tells this server's tenant apart from
	// the other customers of a shared agent platform issuer. Every WAG from
	// this issuer is refused unless the claim, taken from the verified
	// assertion, is a JSON string exactly equal to value, before any subject
	// or claim binding is evaluated. The comparison is case-sensitive, with no
	// trimming or normalization; arrays (even with one element), numbers,
	// booleans, null, objects and a missing claim never match. Unlike claim
	// bindings, a tenant claim does not match array members.
	//
	// Use it when the issuer is shared by several customers (the usual case for
	// an agent platform). Prefer the platform's partition claim, such as
	// "tenant", and an immutable identifier over a display name. Be careful with
	// claims the customer can set themselves, such as aud_tenant. Use a value
	// that belongs to one customer only: a value that several customers of the
	// platform share does not separate them. Reserved claim names (sub, iss, aud and the like) are refused. Requires
	// acceptedAssertionTypes to be exactly ["wag"], and is mutually exclusive
	// with singleTenantIssuer. No subject binding may select on this claim name;
	// the auth server refuses that when it validates the policy.
	// +optional
	TenantClaim *JWTBearerClaimMatch `json:"tenantClaim,omitempty"`

	// SingleTenantIssuer declares that this issuer signs assertions for this
	// server's tenant only (for example a dedicated issuer URL per customer), so
	// no tenant claim is needed. Use it instead of tenantClaim only when the
	// issuer URL itself identifies the tenant. Requires wag in
	// acceptedAssertionTypes (so ["jwt_bearer", "wag"] is possible only with
	// this field) and is mutually exclusive with tenantClaim.
	// +optional
	SingleTenantIssuer bool `json:"singleTenantIssuer,omitempty"`
}

// JWTBearerSubjectBinding authorizes RFC 7523 assertions for a set of
// resources. It matches either an exact subject or one asserted claim value.
//
// +gendoc
// +kubebuilder:validation:XValidation:rule="has(self.subject) != has(self.claim)",message="exactly one of subject or claim must be set"
//
//nolint:lll // CEL validation rules exceed line length limit
type JWTBearerSubjectBinding struct {
	// Subject is an exact assertion sub value. Wildcards are not supported.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^[^*]+$`
	// +optional
	Subject string `json:"subject,omitempty"`

	// Claim matches a claim the agent platform asserts instead of the subject,
	// so any agent with that claim value is authorized without being listed.
	// Only allowed when acceptedAssertionTypes is exactly ["wag"].
	// +optional
	Claim *JWTBearerClaimMatch `json:"claim,omitempty"`

	// AllowedResources is the exact set of RFC 8707 resources this binding may
	// request.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=50
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=2048
	// +kubebuilder:validation:items:Pattern=`^https?://[^[:space:]]+$`
	// +listType=atomic
	AllowedResources []string `json:"allowedResources"`

	// Scopes are the scopes this binding may grant for each of its
	// allowedResources. Only allowed when acceptedAssertionTypes is exactly
	// ["wag"]; the auth server refuses it otherwise when it validates the
	// policy. Every value must be in the server's supported scopes: the
	// oidcConfigRef scopes of the MCPServer or VirtualMCPServer that uses this
	// config, or openid, profile, email and offline_access when those are empty.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=50
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=256
	// +listType=set
	// +optional
	Scopes []string `json:"scopes,omitempty"`
}

// The reserved names in the rule below mirror reservedBindingClaimNames in
// pkg/authserver/server/tokenexchange (actorClaimsNotInExtra plus nickname,
// act, cnf, authorization_details, at_hash, c_hash); keep in sync.

// JWTBearerClaimMatch names one top-level claim of a verified assertion and a
// value. Names and values compare exactly and are case-sensitive. A subject
// binding's claim matches a string equal to Value or an array of strings
// containing it; a tenantClaim matches only a string equal to Value.
//
// +gendoc
// +kubebuilder:validation:XValidation:rule="!(self.name in ['sub', 'iss', 'aud', 'exp', 'iat', 'nbf', 'jti', 'name', 'email', 'scope', 'scp', 'may_act', 'nickname', 'act', 'cnf', 'authorization_details', 'at_hash', 'c_hash'])",message="claim name is reserved; use a claim the agent platform asserts"
// +kubebuilder:validation:XValidation:rule="self.name == self.name.trim()",message="claim name must not have leading or trailing white space"
//
//nolint:lll // CEL validation rules exceed line length limit
type JWTBearerClaimMatch struct {
	// Name is the claim name.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	Name string `json:"name"`

	// Value is the claim value to match. See the type description for how a
	// subject binding and a tenantClaim compare it.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	Value string `json:"value"`
}

// SPIFFEAuthenticationMethod identifies the credential type permitted for a
// SPIFFE workload. Mirrors authserver.SPIFFEAuthenticationMethod field-for-field;
// runtime parsing remains authoritative.
type SPIFFEAuthenticationMethod string

// SPIFFEBundleSourceType identifies the selected trust-bundle source. Mirrors
// authserver.SPIFFEBundleSourceType.
type SPIFFEBundleSourceType string

// SPIFFEBundleEndpointProfile identifies how a SPIFFE Bundle Endpoint's TLS
// connection is authenticated. Mirrors authserver.SPIFFEBundleEndpointProfile.
type SPIFFEBundleEndpointProfile string

const (
	// SPIFFEAuthenticationMethodX509 authenticates a workload with an X.509-SVID.
	SPIFFEAuthenticationMethodX509 SPIFFEAuthenticationMethod = "spiffe_x509"
	// SPIFFEAuthenticationMethodJWT authenticates a workload with a JWT-SVID.
	SPIFFEAuthenticationMethodJWT SPIFFEAuthenticationMethod = "spiffe_jwt"

	// SPIFFEBundleSourceTypeEndpoint selects a HTTPS SPIFFE Bundle Endpoint.
	SPIFFEBundleSourceTypeEndpoint SPIFFEBundleSourceType = "bundle_endpoint"
	// SPIFFEBundleSourceTypeFile selects a ConfigMap-mounted SPIFFE trust bundle.
	SPIFFEBundleSourceTypeFile SPIFFEBundleSourceType = "file"
	// SPIFFEBundleSourceTypeWorkloadAPI selects the local SPIFFE Workload API.
	SPIFFEBundleSourceTypeWorkloadAPI SPIFFEBundleSourceType = "workload_api"

	// SPIFFEBundleEndpointProfileHTTPSWeb authenticates the bundle endpoint's
	// TLS connection with a Web PKI certificate.
	SPIFFEBundleEndpointProfileHTTPSWeb SPIFFEBundleEndpointProfile = "https_web"
	// SPIFFEBundleEndpointProfileHTTPSSPIFFE authenticates the bundle
	// endpoint's TLS connection with a separately distributed X.509-SVID root.
	SPIFFEBundleEndpointProfileHTTPSSPIFFE SPIFFEBundleEndpointProfile = "https_spiffe"
)

// SPIFFEBundleSourceConfig is a discriminated bundle-source declaration. Type
// determines which, and only which, source payload may be set. Only the file
// source has a loader in this build; bundle_endpoint and workload_api pass CRD
// validation but are rejected when the auth-server configuration is validated.
//
// +kubebuilder:validation:XValidation:rule="self.type == 'bundle_endpoint' ? has(self.endpoint) : !has(self.endpoint)",message="endpoint configuration must be set if and only if type is 'bundle_endpoint'"
// +kubebuilder:validation:XValidation:rule="self.type == 'file' ? has(self.file) : !has(self.file)",message="file configuration must be set if and only if type is 'file'"
// +kubebuilder:validation:XValidation:rule="self.type == 'workload_api' ? has(self.workloadAPI) : !has(self.workloadAPI)",message="workloadAPI configuration must be set if and only if type is 'workload_api'"
//
//nolint:lll // CEL validation rules exceed line length limit
type SPIFFEBundleSourceConfig struct {
	// Type selects the trust-bundle source.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Enum=bundle_endpoint;file;workload_api
	Type SPIFFEBundleSourceType `json:"type"`

	// Endpoint declares a HTTPS SPIFFE Bundle Endpoint. Required when Type is
	// "bundle_endpoint".
	// +optional
	Endpoint *SPIFFEBundleEndpointSourceConfig `json:"endpoint,omitempty"`

	// File declares a SPIFFE trust bundle projected from a ConfigMap.
	// Required when Type is "file".
	// +optional
	File *SPIFFEFileBundleSourceConfig `json:"file,omitempty"`

	// WorkloadAPI selects the local SPIFFE Workload API. Required when Type
	// is "workload_api".
	// +optional
	WorkloadAPI *SPIFFEWorkloadAPIBundleSourceConfig `json:"workloadAPI,omitempty"`
}

// SPIFFEFileBundleSourceConfig selects one ConfigMap key containing a SPIFFE
// trust-bundle JWKS document, typically projected as a mounted file. The
// ConfigMap name and key follow Kubernetes ConfigMap naming constraints.
type SPIFFEFileBundleSourceConfig struct {
	// ConfigMapName is the name of the ConfigMap containing the trust bundle.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	ConfigMapName string `json:"configMapName"`

	// ConfigMapKey is the key within the ConfigMap holding the SPIFFE JWKS
	// trust-bundle document. It must not be "." or start with "..".
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9._-]+$`
	// +kubebuilder:validation:XValidation:rule="self != '.' && !self.startsWith('..')"
	ConfigMapKey string `json:"configMapKey"`
}

// SPIFFEBundleEndpointSourceConfig declares a HTTPS SPIFFE Bundle Endpoint.
type SPIFFEBundleEndpointSourceConfig struct {
	// URL is the HTTPS SPIFFE Bundle Endpoint URL.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2048
	URL string `json:"url"`

	// Profile selects how the endpoint's TLS connection is authenticated:
	// SPIFFEBundleEndpointProfileHTTPSWeb (Web PKI) or
	// SPIFFEBundleEndpointProfileHTTPSSPIFFE (a separately distributed
	// X.509-SVID root).
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Enum=https_web;https_spiffe
	Profile SPIFFEBundleEndpointProfile `json:"profile"`
}

// SPIFFEWorkloadAPIBundleSourceConfig selects the local SPIFFE Workload API.
// It deliberately has no payload; loading and deployment details are
// deferred to the bundle-loading implementation.
type SPIFFEWorkloadAPIBundleSourceConfig struct{}

// SPIFFETrustDomainConfig declares one SPIFFE trust domain accepted by the
// embedded authorization server. A declared domain becomes usable only after
// the configured source supplies trust material during auth-server startup.
type SPIFFETrustDomainConfig struct {
	// Name uniquely identifies this declaration and is referenced by
	// inboundGrants.spiffeClientAuth[].trustDomainRef.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`

	// TrustDomain is the SPIFFE trust domain accepted by this declaration.
	// This pattern is a best-effort CRD-level approximation of the SPIFFE
	// trust-domain grammar; runtime parsing via
	// spiffeid.TrustDomainFromString remains authoritative.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	// +kubebuilder:validation:Pattern=`^([a-z0-9_]|[a-z0-9_]([a-z0-9_-]|\.[a-z0-9_-])*[a-z0-9_])$`
	TrustDomain string `json:"trustDomain"`

	// Methods explicitly enables the supported credential types for this
	// trust domain.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=2
	// +kubebuilder:validation:items:Enum=spiffe_x509;spiffe_jwt
	// +listType=set
	Methods []SPIFFEAuthenticationMethod `json:"methods"`

	// BundleSource declares exactly one trust-bundle source and is validated for
	// shape here. Only the file source is loaded in this build; bundle_endpoint
	// and workload_api are rejected when the auth-server configuration is
	// validated.
	// +kubebuilder:validation:Required
	BundleSource SPIFFEBundleSourceConfig `json:"bundleSource"`
}

// SPIFFEClientConfig associates one SPIFFE principal pattern from a declared
// trust domain with an explicit OAuth client identity and permissions.
// Declaring a client does not grant access by itself. SPIFFE clients
// authenticate with a JWT-SVID or an X.509-SVID and have no client secret.
// Trust material comes from the declared bundle source (see
// SPIFFETrustDomainConfig's doc comment).
//
// +kubebuilder:validation:XValidation:rule="self.principalPattern.split('/').all(segment, segment != '.' && segment != '..')",message="principalPattern path must not contain . or .. segments"
// +kubebuilder:validation:XValidation:rule="has(self.resources) && size(self.resources) > 0",message="resources is required"
//
//nolint:lll // CEL validation rule exceeds line length limit
type SPIFFEClientConfig struct {
	// TrustDomainRef references spiffeTrustDomains[].name.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	TrustDomainRef string `json:"trustDomainRef"`

	// PrincipalPattern is a concrete SPIFFE ID or a terminal /* pattern within
	// the declared trust domain. This pattern is a best-effort CRD-level
	// approximation; runtime parsing via spiffeid.FromString remains
	// authoritative.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^spiffe://[a-z0-9._-]+((/[a-zA-Z0-9._-]+)+(/\*)?|/\*)$`
	PrincipalPattern string `json:"principalPattern"`

	// ClientID is the explicit OAuth client_id. It is never derived from a
	// SPIFFE ID, and must not start with "spiffe:" (any case): that namespace is
	// reserved for the SPIFFE IDs of SPIFFE clients.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	ClientID string `json:"clientId"`

	// Methods are the credential types this association may authenticate
	// with. Must be a subset of the referenced trust domain's methods.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=2
	// +kubebuilder:validation:items:Enum=spiffe_x509;spiffe_jwt
	// +listType=set
	Methods []SPIFFEAuthenticationMethod `json:"methods"`

	// Resources are RFC 8707 resource indicators this association may
	// request. Must be a subset of the server's allowed_audiences allowlist,
	// which is derived at reconcile time and not available on this CRD, so
	// allowlist membership is validated at reconcile time, not admission.
	// Shape (a well-formed absolute HTTP(S) URI) is independent of that
	// derived allowlist and is validated here. Required, with at least one
	// entry, for every association: client_credentials and token exchange each
	// take exactly one resource per request and grant it as the token
	// audience.
	// +optional
	// +kubebuilder:validation:MaxItems=50
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=2048
	// +kubebuilder:validation:items:Pattern=`^https?://[^@#[:space:]]+$`
	// +listType=set
	Resources []string `json:"resources,omitempty"`

	// Deprecated: ignored; use resources.
	//
	// The field was required in earlier releases and is still accepted so
	// existing objects keep validating. A non-empty value is reported by the
	// DeprecatedInboundGrantConfiguration condition and has no effect on token
	// targeting.
	// +optional
	// +kubebuilder:validation:MaxItems=50
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=2048
	// +listType=set
	Audiences []string `json:"audiences,omitempty"`

	// Scopes are OAuth scopes granted to this association. Must be a subset
	// of the server's effective supported scopes.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=50
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=256
	// +listType=set
	Scopes []string `json:"scopes"`

	// GrantTypes contains the OAuth grants permitted for this association.
	// It defaults to the token-exchange grant when omitted, which is what the
	// operator configured before this field existed. List client_credentials
	// to opt in to the SPIFFE-bound client credentials grant. The list alone
	// decides which grants the association may use: client authentication does
	// not confer any grant, and there is no separate per-grant enable switch.
	// Use urn:ietf:params:oauth:grant-type:token-exchange for RFC 8693 token
	// exchange.
	// +optional
	// +kubebuilder:default={"urn:ietf:params:oauth:grant-type:token-exchange"}
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=2
	// +kubebuilder:validation:items:Enum={"client_credentials","urn:ietf:params:oauth:grant-type:token-exchange"}
	// +listType=set
	GrantTypes []string `json:"grantTypes,omitempty"`
}

// InboundGrantsConfig groups canonical inbound OAuth grant-family configuration.
type InboundGrantsConfig struct {
	// SPIFFEClientAuth associates SPIFFE principal patterns with explicit
	// OAuth client identities and permissions. A sibling of TokenExchange and
	// JWTBearer below, not nested under either: client authentication does
	// not by itself confer a grant. See SPIFFEClientConfig.
	// +kubebuilder:validation:MaxItems=100
	// +listType=atomic
	// +optional
	SPIFFEClientAuth []SPIFFEClientConfig `json:"spiffeClientAuth,omitempty"`

	// TokenExchange configures RFC 8693 clients and issuer policies.
	// +optional
	TokenExchange *TokenExchangeInboundGrantConfig `json:"tokenExchange,omitempty"`

	// JWTBearer configures RFC 7523 issuer policies.
	// +optional
	JWTBearer *JWTBearerInboundGrantConfig `json:"jwtBearer,omitempty"`
}

// TokenExchangeInboundGrantConfig configures canonical RFC 8693 inbound grants.
type TokenExchangeInboundGrantConfig struct {
	// DelegateClients configures pre-provisioned confidential clients.
	// +kubebuilder:validation:MaxItems=10
	// +listType=atomic
	// +optional
	DelegateClients []DelegateClientConfig `json:"delegateClients,omitempty"`

	// IssuerPolicies binds RFC 8693 policy to named trusted issuers.
	// +kubebuilder:validation:MaxItems=20
	// +listType=atomic
	// +optional
	IssuerPolicies []TokenExchangeIssuerPolicyConfig `json:"issuerPolicies,omitempty"`
}

// TokenExchangeIssuerPolicyConfig binds RFC 8693 policy to a named trusted issuer.
//
// +kubebuilder:validation:XValidation:rule="!('*' in self.allowedDelegateClients) || size(self.allowedDelegateClients) == 1",message="allowedDelegateClients must not combine the wildcard \"*\" with specific client IDs"
// +kubebuilder:validation:XValidation:rule="!(has(self.allowMayAct) && self.allowMayAct && '*' in self.allowedDelegateClients)",message="allowMayAct must not be enabled when allowedDelegateClients contains the wildcard \"*\""
// +kubebuilder:validation:XValidation:rule="!has(self.actorClaim) || !(self.actorClaim in ['sub', 'iss', 'aud', 'exp', 'iat', 'nbf', 'jti', 'name', 'email', 'scope', 'scp', 'may_act'])",message="actorClaim must name a readable claim; use client_id or a non-reserved claim such as azp, appid, or cid"
//
//nolint:lll // CEL validation rules exceed line length limits.
type TokenExchangeIssuerPolicyConfig struct {
	// IssuerRef references trustedIssuers[].name.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	IssuerRef string `json:"issuerRef"`

	// ExpectedAudience is the required RFC 8693 subject-token audience.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2048
	ExpectedAudience string `json:"expectedAudience"`

	// ActorClaim names the claim containing the external actor identity.
	// +kubebuilder:validation:MaxLength=64
	// +optional
	ActorClaim string `json:"actorClaim,omitempty"`

	// +kubebuilder:validation:MaxItems=50
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=256
	// +listType=atomic
	// +optional
	AllowedActors []string `json:"allowedActors,omitempty"`

	// ActorMatcher is a CEL expression over the subject token's verified
	// claims map (bound as "claims") that authorizes a class of external
	// actors alongside allowedActors. An expression that does not compile,
	// or falls outside the shape rules described in
	// docs/arch/17-token-exchange-delegation.md (macros range only over
	// claims fields, no empty [] or {} literals, nesting at most 24 levels
	// deep), fails reconciliation.
	// +kubebuilder:validation:MaxLength=4096
	// +optional
	ActorMatcher string `json:"actorMatcher,omitempty"`

	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=50
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=256
	// +listType=atomic
	AllowedDelegateClients []string `json:"allowedDelegateClients"`

	// +optional
	AllowMayAct bool `json:"allowMayAct,omitempty"`
}

// JWTBearerInboundGrantConfig configures canonical RFC 7523 inbound grants.
type JWTBearerInboundGrantConfig struct {
	// IssuerPolicies binds RFC 7523 policy to named trusted issuers.
	// +kubebuilder:validation:MaxItems=20
	// +listType=atomic
	// +optional
	IssuerPolicies []JWTBearerIssuerPolicyConfig `json:"issuerPolicies,omitempty"`
}

// JWTBearerIssuerPolicyConfig binds RFC 7523 policy to a named trusted issuer.
type JWTBearerIssuerPolicyConfig struct {
	// IssuerRef references trustedIssuers[].name.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	IssuerRef string `json:"issuerRef"`

	JWTBearerGrantConfig `json:",inline"` // nolint:revive
}

// EmbeddedAuthServerConfig holds configuration for the embedded OAuth2/OIDC authorization server.
// This enables running an authorization server that delegates authentication to upstream IDPs
// or accepts token exchange without an interactive authorization flow.
// This type is shared by MCPExternalAuthConfig.Spec.EmbeddedAuthServer and
// VirtualMCPServer.Spec.AuthServerConfig, so the XValidation rules below are
// enforced at admission for both CRDs. CEL only requires the explicit opt-in for
// delegate clients and JWT-SVID SPIFFE client_credentials associations using an
// HTTP issuer; the shared Go validator performs the precise loopback-host
// security check.
//
// +kubebuilder:validation:XValidation:rule="(has(self.upstreamProviders) && size(self.upstreamProviders) > 0) || (has(self.delegateClients) && size(self.delegateClients) > 0) || (has(self.trustedIssuers) && self.trustedIssuers.exists(issuer, has(issuer.jwtBearerGrant))) || (has(self.inboundGrants) && (has(self.inboundGrants.tokenExchange) || has(self.inboundGrants.jwtBearer) || (has(self.inboundGrants.spiffeClientAuth) && size(self.inboundGrants.spiffeClientAuth) > 0)))",message="at least one upstream provider or inbound grant family is required"
//
// +kubebuilder:validation:XValidation:rule="((has(self.spiffeTrustDomains) && size(self.spiffeTrustDomains) > 0) == (has(self.inboundGrants) && has(self.inboundGrants.spiffeClientAuth) && size(self.inboundGrants.spiffeClientAuth) > 0))",message="spiffeTrustDomains and inboundGrants.spiffeClientAuth must be configured together"
// +kubebuilder:validation:XValidation:rule="!has(self.spiffeTrustDomains) || self.spiffeTrustDomains.all(domain, self.spiffeTrustDomains.filter(other, other.name == domain.name).size() == 1)",message="spiffeTrustDomains must not contain duplicate names"
// +kubebuilder:validation:XValidation:rule="!has(self.spiffeTrustDomains) || self.spiffeTrustDomains.all(domain, self.spiffeTrustDomains.filter(other, other.trustDomain == domain.trustDomain).size() == 1)",message="spiffeTrustDomains must not contain duplicate trust domains"
// +kubebuilder:validation:XValidation:rule="!has(self.spiffeTrustDomains) || self.spiffeTrustDomains.all(domain, has(self.inboundGrants) && has(self.inboundGrants.spiffeClientAuth) && self.inboundGrants.spiffeClientAuth.exists(client, client.trustDomainRef == domain.name))",message="every SPIFFE trust domain must be referenced by a SPIFFE client"
// +kubebuilder:validation:XValidation:rule="!has(self.inboundGrants) || !has(self.inboundGrants.spiffeClientAuth) || self.inboundGrants.spiffeClientAuth.all(client, has(self.spiffeTrustDomains) && self.spiffeTrustDomains.exists(domain, domain.name == client.trustDomainRef))",message="every SPIFFE client trustDomainRef must reference a declared trust domain"
// +kubebuilder:validation:XValidation:rule="!has(self.inboundGrants) || !has(self.inboundGrants.spiffeClientAuth) || self.inboundGrants.spiffeClientAuth.all(client, !has(self.spiffeTrustDomains) || !self.spiffeTrustDomains.exists(domain, domain.name == client.trustDomainRef) || self.spiffeTrustDomains.exists(domain, domain.name == client.trustDomainRef && client.methods.all(method, method in domain.methods)))",message="spiffeClientAuth methods must be enabled by the referenced trust domain"
// +kubebuilder:validation:XValidation:rule="!has(self.inboundGrants) || !has(self.inboundGrants.spiffeClientAuth) || self.inboundGrants.spiffeClientAuth.all(client, !has(self.spiffeTrustDomains) || !self.spiffeTrustDomains.exists(domain, domain.name == client.trustDomainRef) || self.spiffeTrustDomains.exists(domain, domain.name == client.trustDomainRef && client.principalPattern.startsWith('spiffe://' + domain.trustDomain + '/')))",message="spiffeClientAuth principalPattern trust domain must match the referenced trust domain"
// +kubebuilder:validation:XValidation:rule="!has(self.inboundGrants) || !has(self.inboundGrants.spiffeClientAuth) || self.inboundGrants.spiffeClientAuth.all(client, self.inboundGrants.spiffeClientAuth.filter(other, other.clientId == client.clientId).size() == 1)",message="spiffeClientAuth must not contain duplicate client IDs"
// +kubebuilder:validation:XValidation:rule="!has(self.inboundGrants) || !has(self.inboundGrants.spiffeClientAuth) || self.inboundGrants.spiffeClientAuth.all(client, self.inboundGrants.spiffeClientAuth.filter(other, other.principalPattern == client.principalPattern).size() == 1)",message="spiffeClientAuth must not contain duplicate principal patterns"
// +kubebuilder:validation:XValidation:rule="!has(self.inboundGrants) || !has(self.inboundGrants.spiffeClientAuth) || self.inboundGrants.spiffeClientAuth.all(client, !client.clientId.startsWith('synthetic:'))",message="spiffeClientAuth clientId must not use the reserved synthetic: prefix"
// +kubebuilder:validation:XValidation:rule="!has(self.inboundGrants) || !has(self.inboundGrants.spiffeClientAuth) || self.inboundGrants.spiffeClientAuth.all(client, !client.clientId.matches('^[A-Za-z][A-Za-z0-9+.-]*://.+'))",message="spiffeClientAuth clientId must not be an absolute URL"
//
// +kubebuilder:validation:XValidation:rule="!(has(self.insecureAllowHTTP) && self.insecureAllowHTTP && ((has(self.allowConfidentialClientRegistration) && self.allowConfidentialClientRegistration) || (has(self.delegateClients) && size(self.delegateClients) > 0) || (has(self.inboundGrants) && has(self.inboundGrants.tokenExchange) && has(self.inboundGrants.tokenExchange.delegateClients) && size(self.inboundGrants.tokenExchange.delegateClients) > 0) || (has(self.inboundGrants) && has(self.inboundGrants.spiffeClientAuth) && self.inboundGrants.spiffeClientAuth.exists(a, 'spiffe_jwt' in a.methods && has(a.grantTypes) && 'client_credentials' in a.grantTypes))))",message="insecureAllowHTTP cannot be combined with confidential client registration, delegateClients or JWT-SVID SPIFFE associations that grant client_credentials; client secrets or JWT-SVIDs would be issued or used in cleartext over an unauthenticated endpoint"
// +kubebuilder:validation:XValidation:rule="(!has(self.forceConfidentialRedirectUris) || size(self.forceConfidentialRedirectUris) == 0) || (has(self.allowConfidentialClientRegistration) && self.allowConfidentialClientRegistration)",message="forceConfidentialRedirectUris requires allowConfidentialClientRegistration to be true"
// +kubebuilder:validation:XValidation:rule="!self.issuer.startsWith('http://') || (has(self.insecureAllowConfidentialOverLoopbackHTTP) && self.insecureAllowConfidentialOverLoopbackHTTP) || ((!has(self.allowConfidentialClientRegistration) || !self.allowConfidentialClientRegistration) && (!has(self.delegateClients) || size(self.delegateClients) == 0) && (!has(self.inboundGrants) || !has(self.inboundGrants.tokenExchange) || !has(self.inboundGrants.tokenExchange.delegateClients) || size(self.inboundGrants.tokenExchange.delegateClients) == 0) && !(has(self.inboundGrants) && has(self.inboundGrants.spiffeClientAuth) && self.inboundGrants.spiffeClientAuth.exists(a, 'spiffe_jwt' in a.methods && has(a.grantTypes) && 'client_credentials' in a.grantTypes)))",message="confidential client registration, delegateClients or JWT-SVID SPIFFE associations that grant client_credentials with an HTTP issuer require insecureAllowConfidentialOverLoopbackHTTP to be explicitly enabled; the issuer must still be loopback"
// +kubebuilder:validation:XValidation:rule="!has(self.inboundGrants) || !has(self.inboundGrants.tokenExchange) || ((!has(self.delegateClients) || size(self.delegateClients) == 0) && (!has(self.trustedIssuers) || !self.trustedIssuers.exists(issuer, has(issuer.expectedAudience) || has(issuer.actorClaim) || has(issuer.allowedActors) || has(issuer.actorMatcher) || has(issuer.allowedDelegateClients) || (has(issuer.allowMayAct) && issuer.allowMayAct))))",message="canonical tokenExchange conflicts with legacy delegateClients or RFC 8693 trusted issuer policy"
// +kubebuilder:validation:XValidation:rule="!has(self.inboundGrants) || !has(self.inboundGrants.jwtBearer) || !has(self.trustedIssuers) || !self.trustedIssuers.exists(issuer, has(issuer.jwtBearerGrant))",message="canonical jwtBearer conflicts with legacy jwtBearerGrant"
// +kubebuilder:validation:XValidation:rule="!has(self.trustedIssuers) || self.trustedIssuers.all(issuer, !has(issuer.name) || self.trustedIssuers.filter(other, has(other.name) && other.name == issuer.name).size() == 1)",message="trustedIssuers must not contain duplicate names"
// +kubebuilder:validation:XValidation:rule="!has(self.inboundGrants) || !has(self.inboundGrants.tokenExchange) || !has(self.inboundGrants.tokenExchange.issuerPolicies) || self.inboundGrants.tokenExchange.issuerPolicies.all(policy, has(self.trustedIssuers) && self.trustedIssuers.exists(issuer, has(issuer.name) && issuer.name == policy.issuerRef))",message="every tokenExchange issuerRef must reference a named trusted issuer"
// +kubebuilder:validation:XValidation:rule="!has(self.inboundGrants) || !has(self.inboundGrants.tokenExchange) || !has(self.inboundGrants.tokenExchange.issuerPolicies) || self.inboundGrants.tokenExchange.issuerPolicies.all(policy, self.inboundGrants.tokenExchange.issuerPolicies.filter(other, other.issuerRef == policy.issuerRef).size() == 1)",message="tokenExchange issuerPolicies must not contain duplicate issuerRef values"
// +kubebuilder:validation:XValidation:rule="!has(self.inboundGrants) || !has(self.inboundGrants.jwtBearer) || !has(self.inboundGrants.jwtBearer.issuerPolicies) || self.inboundGrants.jwtBearer.issuerPolicies.all(policy, has(self.trustedIssuers) && self.trustedIssuers.exists(issuer, has(issuer.name) && issuer.name == policy.issuerRef))",message="every jwtBearer issuerRef must reference a named trusted issuer"
// +kubebuilder:validation:XValidation:rule="!has(self.inboundGrants) || !has(self.inboundGrants.jwtBearer) || !has(self.inboundGrants.jwtBearer.issuerPolicies) || self.inboundGrants.jwtBearer.issuerPolicies.all(policy, self.inboundGrants.jwtBearer.issuerPolicies.filter(other, other.issuerRef == policy.issuerRef).size() == 1)",message="jwtBearer issuerPolicies must not contain duplicate issuerRef values"
// +kubebuilder:validation:XValidation:rule="!has(self.upstreamProviders) || size(self.upstreamProviders) == 0 || !has(self.upstreamProviders[0].required) || self.upstreamProviders[0].required",message="the first upstream provider leads every authorization chain and must not set required=false"
//
// The shared Go-level ValidateConfidentialClientTransport validator remains the
// source of truth for confidential-client transport and loopback policy,
// including delegate clients. Trusted issuer endpoint shape is validated by
// ValidateInboundGrants; audience and outbound DNS/private-IP checks remain
// runtime-only.
//
//nolint:lll // CEL validation rules exceed line length limits.
type EmbeddedAuthServerConfig struct {
	// Issuer is the issuer identifier for this authorization server.
	// This will be included in the "iss" claim of issued tokens.
	// Must be a valid HTTPS URL (or HTTP for localhost, or HTTP for trusted in-cluster hosts when
	// insecureAllowHTTP is true) without query, fragment, or trailing slash (per RFC 8414).
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Pattern=`^https?://[^\s?#]+[^/\s?#]$`
	Issuer string `json:"issuer"`

	// AuthorizationEndpointBaseURL overrides the base URL used for the authorization_endpoint
	// in the OAuth discovery document. When set, the discovery document will advertise
	// `{authorizationEndpointBaseUrl}/oauth/authorize` instead of `{issuer}/oauth/authorize`.
	// All other endpoints (token, registration, JWKS) remain derived from the issuer.
	// This is useful when the browser-facing authorization endpoint needs to be on a
	// different host than the issuer used for backend-to-backend calls.
	// The upstream callback (`redirectUri` on each upstream provider, defaulting to
	// `{resourceUrl}/oauth/callback`) must share this hostname: the callback only
	// completes a login for the browser that started it, bound by a host-only cookie
	// set on this endpoint, so a different callback host rejects every browser login.
	// Must be a valid HTTPS URL (or HTTP for localhost, or HTTP for trusted in-cluster hosts
	// when insecureAllowHTTP is true) without query, fragment, or trailing slash.
	// +kubebuilder:validation:Pattern=`^https?://[^\s?#]+[^/\s?#]$`
	// +optional
	AuthorizationEndpointBaseURL string `json:"authorizationEndpointBaseUrl,omitempty"`

	// SigningKeySecretRefs references Kubernetes Secrets containing signing keys for JWT operations.
	// Supports key rotation by allowing multiple keys (oldest keys are used for verification only).
	// If not specified, an ephemeral signing key will be auto-generated (development only -
	// JWTs will be invalid after restart).
	// +kubebuilder:validation:MaxItems=5
	// +listType=atomic
	// +optional
	SigningKeySecretRefs []SecretKeyRef `json:"signingKeySecretRefs,omitempty"`

	// HMACSecretRefs references Kubernetes Secrets containing symmetric secrets for signing
	// authorization codes and refresh tokens (opaque tokens).
	// Current secret must be at least 32 bytes and cryptographically random.
	// Supports secret rotation via multiple entries (first is current, rest are for verification).
	// If not specified, an ephemeral secret will be auto-generated (development only -
	// auth codes and refresh tokens will be invalid after restart).
	// +listType=atomic
	// +optional
	HMACSecretRefs []SecretKeyRef `json:"hmacSecretRefs,omitempty"`

	// TokenLifespans configures the duration that various tokens are valid.
	// If not specified, defaults are applied (access: 1h, refresh: 7d, authCode: 10m).
	// +optional
	TokenLifespans *TokenLifespanConfig `json:"tokenLifespans,omitempty"`

	// SPIFFETrustDomains declares SPIFFE trust domains for
	// inboundGrants.spiffeClientAuth associations. Each declaration must be
	// referenced by an inboundGrants.spiffeClientAuth entry.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=50
	// +listType=atomic
	// +optional
	SPIFFETrustDomains []SPIFFETrustDomainConfig `json:"spiffeTrustDomains,omitempty"`

	// InboundGrants configures canonical inbound OAuth grant families.
	// +optional
	InboundGrants *InboundGrantsConfig `json:"inboundGrants,omitempty"`

	// TLSListener configures an additional TLS listener on port 8443 that
	// serves the embedded authorization server's routes. MCP traffic, health
	// probes and metrics stay on plain HTTP. Both certificateSecretRef and
	// privateKeySecretRef are required. It is required when
	// inboundGrants.spiffeClientAuth enables spiffe_x509. That requirement is
	// checked when the resource is reconciled and reported in status conditions;
	// the API server does not reject it. The operator exposes the listener as an
	// https-auth container port and Service port 8443. Updates to the referenced
	// Secret contents are picked up without a pod restart.
	// +optional
	TLSListener *TLSListenerConfig `json:"tlsListener,omitempty"`

	// UpstreamProviders configures connections to upstream Identity Providers.
	// When configured, the embedded auth server delegates interactive authentication
	// to these providers. It may be omitted only when token-only operation is
	// enabled by delegateClients (also under inboundGrants.tokenExchange),
	// inboundGrants.spiffeClientAuth, or a trusted issuer with jwtBearerGrant
	// (also under inboundGrants.jwtBearer).
	// MCPServer and MCPRemoteProxy support a single upstream; VirtualMCPServer supports multiple.
	// +listType=map
	// +listMapKey=name
	// +optional
	UpstreamProviders []UpstreamProviderConfig `json:"upstreamProviders,omitempty"`

	// PrimaryUpstreamProvider names the upstream IDP whose access token Cedar
	// should read claims from when authorising a request. Must match the name
	// of one of the entries in UpstreamProviders. When empty, the controller
	// auto-selects the first entry of UpstreamProviders.
	//
	// Only meaningful on VirtualMCPServer, where multiple upstream providers
	// can be configured and Cedar needs to pick which token's claims to
	// evaluate. The VirtualMCPServer controller validates this field against
	// UpstreamProviders at admission and rejects unresolvable values.
	//
	// On MCPServer and MCPRemoteProxy this field is structurally present (the
	// EmbeddedAuthServerConfig struct is shared) but has no runtime effect:
	// those CRDs are restricted to a single upstream so there is no choice to
	// make. Setting it on those CRDs is silently ignored.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`
	PrimaryUpstreamProvider string `json:"primaryUpstreamProvider,omitempty"`

	// Storage configures the storage backend for the embedded auth server.
	// If not specified, defaults to in-memory storage.
	// +optional
	Storage *AuthServerStorageConfig `json:"storage,omitempty"`

	// DisableUpstreamTokenInjection prevents the embedded auth server from injecting
	// upstream IdP tokens into requests forwarded to the backend MCP server.
	// When true, the embedded auth server still handles OAuth flows for clients,
	// but instead of swapping ToolHive JWTs for upstream tokens the proxy STRIPS
	// the client's credential headers (Authorization, Cookie, Proxy-Authorization)
	// after validating the JWT — the backend receives an unauthenticated request.
	// Use headerForward to attach static credentials (e.g. an API key) if the
	// backend needs them. Cannot be combined with token exchange, AWS STS, or OBO
	// middleware, which would re-add credentials after the strip.
	// This is useful when the backend MCP server does not require authentication
	// (e.g., public documentation servers) but you still want client authentication.
	// +kubebuilder:default=false
	// +optional
	DisableUpstreamTokenInjection bool `json:"disableUpstreamTokenInjection,omitempty"`

	// InsecureAllowHTTP permits an http:// issuer URL for non-localhost hosts.
	// Only set this for in-cluster Kubernetes deployments where traffic between
	// pods traverses a trusted network (e.g. the in-cluster service mesh).
	// Production deployments reachable outside the cluster MUST use https://.
	//
	// On VirtualMCPServer: when false (the default), http:// issuers for non-localhost
	// hosts are rejected at reconcile time with an AuthServerConfigValidated=False condition.
	//
	// On MCPServer and MCPRemoteProxy (via MCPExternalAuthConfig): this field is
	// structurally present but enforcement is deferred to pod startup via Config.Validate();
	// a misconfigured issuer will cause the pod to crash at startup rather than surface
	// as an operator condition.
	//
	// One combination is rejected at admission on all three CRDs regardless of the
	// above: setting this field alongside confidential client registration or
	// delegate clients, or a SPIFFE association that has spiffe_jwt in methods and
	// client_credentials in grantTypes on the same association, which would issue
	// or use client secrets or JWT-SVIDs in cleartext over an unauthenticated
	// endpoint (see the XValidation rule on
	// EmbeddedAuthServerConfig).
	// +kubebuilder:default=false
	// +optional
	InsecureAllowHTTP bool `json:"insecureAllowHTTP,omitempty"`

	// BaselineClientScopes is a baseline set of OAuth 2.0 scopes guaranteed to be
	// included in every client registration. The embedded auth server unions these
	// scopes into the registered set returned by RFC 7591 Dynamic Client
	// Registration, so a client that narrows the `scope` field at /oauth/register
	// can still request the baseline scopes at /oauth/authorize. All values must
	// be present in the upstream-derived scopesSupported set; the auth server
	// fails to start if any value is missing.
	//
	// Security: every client registered via /oauth/register will gain the
	// ability to request these scopes at /oauth/authorize, regardless of what
	// the client itself requested. Keep the baseline narrow (typically
	// "openid" and "offline_access"). Adding a privileged scope here — e.g.
	// "admin:read" — would grant it to every DCR-registered client, including
	// public clients like Claude Code, Cursor, and VS Code.
	// When cimd.enabled is true, every dynamically resolved CIMD client will
	// also gain the ability to request these scopes, including third-party
	// clients resolved from arbitrary HTTPS URLs.
	// +kubebuilder:validation:MaxItems=10
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:Pattern=`^[\x21\x23-\x5B\x5D-\x7E]+$`
	// +listType=atomic
	// +optional
	BaselineClientScopes []string `json:"baselineClientScopes,omitempty"`

	// AllowConfidentialClientRegistration permits RFC 7591 Dynamic Client
	// Registration of confidential clients: when true, /oauth/register
	// accepts token_endpoint_auth_method values client_secret_basic and
	// client_secret_post in addition to "none" (still the default on
	// omission) and mints a client_secret returned exactly once.
	// Confidential registrations are restricted to https non-loopback
	// redirect URIs, and on the Redis storage backend all DCR-issued
	// registrations are evicted after 30 days of inactivity and must
	// re-register. This gates registration only: disabling it does not
	// revoke or reject already-minted secrets at the token endpoint.
	//
	// Security: registration is unauthenticated, so enabling this lets any
	// caller who can reach the endpoint obtain a client credential.
	// Combining it with insecureAllowHTTP is rejected at validation.
	// +kubebuilder:default=false
	// +optional
	AllowConfidentialClientRegistration bool `json:"allowConfidentialClientRegistration,omitempty"`

	// AllowPrivateKeyJWTRegistration permits Dynamic Client Registration of
	// clients using private_key_jwt authentication. Registration behavior is
	// intentionally configured separately from confidential-client registration.
	//
	// Security: registration is unauthenticated, so enabling this lets any
	// caller who can reach the endpoint register a private_key_jwt client.
	// Unlike allowConfidentialClientRegistration, this is NOT rejected when
	// combined with insecureAllowHTTP: registration never returns a secret
	// for a private_key_jwt client, so there is nothing for cleartext HTTP
	// to expose.
	// +kubebuilder:default=false
	// +optional
	AllowPrivateKeyJWTRegistration bool `json:"allowPrivateKeyJWTRegistration,omitempty"`

	// InsecureAllowConfidentialOverLoopbackHTTP opts in to confidential
	// Dynamic Client Registration (DCR), delegate clients and SPIFFE
	// associations that have spiffe_jwt in methods and client_credentials in
	// grantTypes on the same association, when issuer is a plain-HTTP loopback
	// URL (e.g. "http://localhost:8080"). Without this
	// flag, that combination is rejected at admission, and reconcile additionally
	// requires the issuer host to be loopback. A loopback http://
	// issuer is normally fine for local development since the traffic never
	// leaves the machine, but confidential clients send secrets over cleartext.
	// Forcing TLS onto every loopback deployment instead would just push
	// operators toward insecureAllowHTTP, which is worse: that also disables
	// the non-loopback host check. Has no effect when there are no confidential
	// clients or issuer is https.
	//
	// private_key_jwt registration has no equivalent flag or transport
	// restriction: unlike confidential registration, it never returns a
	// client_secret (or any other secret) in the DCR response, so there is
	// nothing here for cleartext HTTP to expose.
	// +kubebuilder:default=false
	// +optional
	InsecureAllowConfidentialOverLoopbackHTTP bool `json:"insecureAllowConfidentialOverLoopbackHTTP,omitempty"`

	// DelegateClients configures pre-provisioned confidential clients for RFC 8693
	// token exchange. Each secret is referenced from a Kubernetes Secret; no
	// plaintext secret, redirect URI, or grant selection is accepted here. The
	// operator always supplies the token-exchange grant when it converts this
	// configuration to the runtime contract.
	//
	// This is independent of allowConfidentialClientRegistration: it neither
	// enables nor requires unauthenticated confidential dynamic client
	// registration.
	// +kubebuilder:validation:MaxItems=10
	// +listType=atomic
	// +optional
	// This legacy field is deprecated; use inboundGrants.tokenExchange.delegateClients.
	DelegateClients []DelegateClientConfig `json:"delegateClients,omitempty"`

	// TrustedIssuers configures external OIDC issuers whose tokens are
	// accepted as RFC 8693 subject tokens during token exchange, in addition
	// to self-issued subject tokens. Empty (the default) means only
	// self-issued subject tokens are accepted. See
	// docs/arch/17-token-exchange-delegation.md for the trust model.
	// +kubebuilder:validation:MaxItems=20
	// +listType=atomic
	// +optional
	TrustedIssuers []TrustedIssuerConfig `json:"trustedIssuers,omitempty"`

	// ForceConfidentialRedirectURIs lists redirect URIs that must be
	// registered as confidential clients regardless of the
	// token_endpoint_auth_method the DCR request declares. A registration
	// whose redirectUris contains an EXACT match for one of these entries is
	// issued a real client_secret and reported back as
	// token_endpoint_auth_method "client_secret_post", even if the request
	// said "none" or omitted the field.
	//
	// Intended for MCP clients that declare themselves public
	// (token_endpoint_auth_method: "none") per RFC 7591 but then refuse to
	// proceed because the response carries no client_secret — a
	// self-contradictory request. RFC 7591 §3.2.1 permits the server to
	// substitute client metadata, so this takes such a client at its word
	// that it wants a secret. Remove an entry once the client is fixed to
	// handle "none" registrations correctly.
	//
	// Exact matching is deliberate: an attacker who registers with someone
	// else's callback URI is issued a secret for a client whose
	// authorization codes are delivered to that someone else's redirect
	// endpoint, not to the attacker, so this is not a way to obtain a usable
	// credential for another client.
	//
	// Requires allowConfidentialClientRegistration to be true. Every entry
	// must be an https non-loopback URI — a loopback client is a public
	// client by construction (OAuth 2.1 §2.1) and must not be issued a
	// secret; this is enforced at reconcile time since CEL cannot express
	// the loopback-hostname check.
	// +kubebuilder:validation:MaxItems=10
	// +kubebuilder:validation:items:Pattern=`^https://[^\s?#]+$`
	// +listType=atomic
	// +optional
	ForceConfidentialRedirectURIs []string `json:"forceConfidentialRedirectUris,omitempty"`

	// CIMD configures Client ID Metadata Document support. When omitted, CIMD is disabled.
	// +optional
	CIMD *EmbeddedAuthServerCIMDConfig `json:"cimd,omitempty"`

	// RegistrationRateLimit bounds the unauthenticated /oauth/register
	// endpoint with a token bucket: up to maxTokens registrations at once,
	// refilled at maxTokens per refillPeriod. For a sustained rate of R per
	// second with a burst of B, set maxTokens to B and refillPeriod to B/R;
	// for example, 10 per minute with a burst of 3 is maxTokens 3,
	// refillPeriod 18s. If omitted, defaults to 1 registration per second
	// with a burst of 5 (maxTokens 5, refillPeriod 5s). The limit is per
	// replica, so the effective rate is the configured rate multiplied by the
	// replica count. Every successful registration stores a client, so a
	// higher rate fills storage.maxDCRClients sooner, and with maxDCRClients
	// 0 this limit is the only bound on stored clients.
	// +kubebuilder:validation:XValidation:rule="duration(self.refillPeriod) > duration('0s')",message="registrationRateLimit.refillPeriod must be positive"
	// +optional
	RegistrationRateLimit *RateLimitBucket `json:"registrationRateLimit,omitempty"`
}

// effectiveInboundGrants is the folded validation view of legacy and canonical
// inbound grant configuration. Its slice fields are cloned from the source
// EmbeddedAuthServerConfig when built, so mutating them cannot affect it.
type effectiveInboundGrants struct {
	tokenExchange   bool
	jwtBearer       bool
	delegateClients []DelegateClientConfig
	trustedIssuers  []tokenexchange.TrustedIssuer
}

// EffectiveGrants folds legacy and canonical inbound grants using the same
// conflict and overlay semantics as authserver.NormalizeInboundGrants.
func (c *EmbeddedAuthServerConfig) EffectiveGrants() (effectiveInboundGrants, error) {
	if err := c.validateJWTBearerMaxAssertionAges(); err != nil {
		return effectiveInboundGrants{}, err
	}
	result := effectiveInboundGrants{
		tokenExchange:   c.InboundGrants == nil,
		delegateClients: cloneDelegateClientConfigs(c.DelegateClients),
		trustedIssuers:  buildTrustedIssuerConfigs(c.TrustedIssuers),
	}
	issuerByName, legacyTokenExchange, legacyJWTBearer, err := c.indexEffectiveTrustedIssuers(result.trustedIssuers)
	if err != nil {
		return effectiveInboundGrants{}, err
	}
	result.jwtBearer = legacyJWTBearer
	if c.InboundGrants == nil {
		return result, nil
	}
	if err := applyEffectiveTokenExchange(&result, c.InboundGrants.TokenExchange, issuerByName, legacyTokenExchange); err != nil {
		return effectiveInboundGrants{}, err
	}
	if err := applyEffectiveJWTBearer(&result, c.InboundGrants.JWTBearer, issuerByName, legacyJWTBearer); err != nil {
		return effectiveInboundGrants{}, err
	}
	return result, nil
}

func (c *EmbeddedAuthServerConfig) validateJWTBearerMaxAssertionAges() error {
	for i, issuer := range c.TrustedIssuers {
		if issuer.JWTBearerGrant != nil && issuer.JWTBearerGrant.MaxAssertionAge == nil {
			return fmt.Errorf("trustedIssuers[%d].jwtBearerGrant.maxAssertionAge is required", i)
		}
	}
	if c.InboundGrants == nil || c.InboundGrants.JWTBearer == nil {
		return nil
	}
	for i, policy := range c.InboundGrants.JWTBearer.IssuerPolicies {
		if policy.MaxAssertionAge == nil {
			return fmt.Errorf("inboundGrants.jwtBearer.issuerPolicies[%d].maxAssertionAge is required", i)
		}
	}
	return nil
}

func (c *EmbeddedAuthServerConfig) indexEffectiveTrustedIssuers(
	issuers []tokenexchange.TrustedIssuer,
) (map[string]int, bool, bool, error) {
	byName := make(map[string]int, len(issuers))
	byURL := make(map[string]int, len(issuers))
	legacyTokenExchange := len(c.DelegateClients) > 0
	legacyJWTBearer := false
	for i, issuer := range issuers {
		if previous, ok := byURL[issuer.IssuerURL]; ok {
			return nil, false, false, fmt.Errorf(
				"trustedIssuers[%d].issuerUrl duplicates trustedIssuers[%d].issuerUrl", i, previous)
		}
		byURL[issuer.IssuerURL] = i
		if issuer.Name != "" {
			if previous, ok := byName[issuer.Name]; ok {
				return nil, false, false, fmt.Errorf(
					"trustedIssuers[%d].name duplicates trustedIssuers[%d].name %q", i, previous, issuer.Name)
			}
			byName[issuer.Name] = i
		}
		legacyTokenExchange = legacyTokenExchange || hasLegacyTokenExchangePolicy(c.TrustedIssuers[i])
		legacyJWTBearer = legacyJWTBearer || issuer.JWTBearerGrant != nil
	}
	return byName, legacyTokenExchange, legacyJWTBearer, nil
}

func applyEffectiveTokenExchange(
	result *effectiveInboundGrants,
	config *TokenExchangeInboundGrantConfig,
	issuerByName map[string]int,
	legacy bool,
) error {
	if config == nil {
		result.tokenExchange = legacy
		return nil
	}
	if legacy {
		return fmt.Errorf("inboundGrants.tokenExchange conflicts with legacy delegateClients or RFC 8693 policy in trustedIssuers")
	}
	result.tokenExchange = true
	result.delegateClients = cloneDelegateClientConfigs(config.DelegateClients)
	seen := make(map[string]int, len(config.IssuerPolicies))
	for i, policy := range config.IssuerPolicies {
		issuerIndex, err := resolveEffectiveIssuerRef(issuerByName, seen, policy.IssuerRef,
			fmt.Sprintf("inboundGrants.tokenExchange.issuerPolicies[%d]", i))
		if err != nil {
			return err
		}
		seen[policy.IssuerRef] = i
		issuer := &result.trustedIssuers[issuerIndex]
		issuer.ExpectedAudience = policy.ExpectedAudience
		issuer.ActorClaim = policy.ActorClaim
		issuer.AllowedActors = slices.Clone(policy.AllowedActors)
		issuer.ActorMatcher = policy.ActorMatcher
		issuer.AllowedDelegateClients = slices.Clone(policy.AllowedDelegateClients)
		issuer.AllowMayAct = policy.AllowMayAct
	}
	return nil
}

func applyEffectiveJWTBearer(
	result *effectiveInboundGrants,
	config *JWTBearerInboundGrantConfig,
	issuerByName map[string]int,
	legacy bool,
) error {
	if config == nil {
		return nil
	}
	if legacy {
		return fmt.Errorf("inboundGrants.jwtBearer conflicts with legacy trustedIssuers[*].jwtBearerGrant")
	}
	result.jwtBearer = true
	seen := make(map[string]int, len(config.IssuerPolicies))
	for i, policy := range config.IssuerPolicies {
		issuerIndex, err := resolveEffectiveIssuerRef(issuerByName, seen, policy.IssuerRef,
			fmt.Sprintf("inboundGrants.jwtBearer.issuerPolicies[%d]", i))
		if err != nil {
			return err
		}
		seen[policy.IssuerRef] = i
		result.trustedIssuers[issuerIndex].JWTBearerGrant = BuildJWTBearerGrantPolicy(&policy.JWTBearerGrantConfig)
	}
	return nil
}

// hasConfidentialClients reports whether DCR of confidential clients is
// enabled, the effective grants include a delegate client, or a SPIFFE
// association allows the JWT-SVID method and grants client_credentials.
func (c *EmbeddedAuthServerConfig) hasConfidentialClients(grants effectiveInboundGrants) bool {
	return c.AllowConfidentialClientRegistration || len(grants.delegateClients) > 0 ||
		c.hasSPIFFEJWTClientCredentials()
}

// ValidateInboundGrants validates the effective grant projection shared by
// MCPExternalAuthConfig and inline VirtualMCPServer auth configuration.
func (c *EmbeddedAuthServerConfig) ValidateInboundGrants() error {
	grants, err := c.EffectiveGrants()
	if err != nil {
		return err
	}
	if err := authserver.ValidateConfidentialClientTransport(
		c.hasConfidentialClients(grants),
		c.InsecureAllowHTTP,
		c.Issuer,
		c.InsecureAllowConfidentialOverLoopbackHTTP,
	); err != nil {
		return err
	}
	if err := tokenexchange.ValidateTrustedIssuers(grants.trustedIssuers, c.Issuer, nil); err != nil {
		return fmt.Errorf("trustedIssuers: %w", err)
	}
	if c.hasSPIFFEMethod(SPIFFEAuthenticationMethodX509) {
		if _, err := authserver.ValidateSPIFFEX509Issuer(c.Issuer); err != nil {
			return err
		}
	}
	// Reserved "spiffe:" prefix checks run in Go here (and in authserver
	// runtime validation) rather than as CEL rules, because VirtualMCPServer is
	// near the apiserver's per-CRD CEL cost budget.
	var spiffeIDs, delegateIDs []string
	if c.InboundGrants != nil {
		for i, association := range c.InboundGrants.SPIFFEClientAuth {
			if spiffeauth.HasSPIFFEPrefix(association.ClientID) {
				return fmt.Errorf(
					"inboundGrants.spiffeClientAuth[%d]: clientId must not start with \"spiffe:\" (reserved for SPIFFE IDs): %q",
					i, association.ClientID,
				)
			}
			spiffeIDs = append(spiffeIDs, association.ClientID)
		}
	}
	for _, delegate := range grants.delegateClients {
		if spiffeauth.HasSPIFFEPrefix(delegate.ClientID) {
			return fmt.Errorf(
				"delegateClients: clientId %q must not start with \"spiffe:\" (reserved for SPIFFE IDs)",
				delegate.ClientID,
			)
		}
		delegateIDs = append(delegateIDs, delegate.ClientID)
	}
	if err := authserver.ValidateSPIFFEClientIDsNotDelegates(spiffeIDs, delegateIDs); err != nil {
		return err
	}
	return validateSPIFFEResourcesPresent(c.InboundGrants)
}

// ValidateTLSListener rejects a tlsListener whose certificate or private key
// Secret reference is missing or has an empty name or key, and a SPIFFE X.509
// client association configured without a tlsListener. Only
// inboundGrants.spiffeClientAuth[].methods counts for the second rule;
// spiffeTrustDomains alone does not require a listener. It runs at reconcile
// time, not in the API server.
//
// The X.509 rule is enforced in Go because a nested exists() over
// spiffeClientAuth[].methods pushed the schema's estimated CEL cost over the
// apiserver budget. There is no CEL mirror.
func (c *EmbeddedAuthServerConfig) ValidateTLSListener() error {
	if c.TLSListener != nil {
		if c.TLSListener.CertificateSecretRef == nil || c.TLSListener.PrivateKeySecretRef == nil {
			return fmt.Errorf("tlsListener.certificateSecretRef and tlsListener.privateKeySecretRef are required")
		}
		for _, f := range []struct {
			field string
			ref   *SecretKeyRef
		}{
			{"certificateSecretRef", c.TLSListener.CertificateSecretRef},
			{"privateKeySecretRef", c.TLSListener.PrivateKeySecretRef},
		} {
			if f.ref.Name == "" || f.ref.Key == "" {
				return fmt.Errorf("tlsListener.%[1]s.name and tlsListener.%[1]s.key are required", f.field)
			}
		}
		return nil
	}
	if c.hasSPIFFEMethod(SPIFFEAuthenticationMethodX509) {
		return fmt.Errorf("tlsListener is required when SPIFFE X.509 client authentication is configured")
	}
	return nil
}

// hasSPIFFEMethod reports whether any SPIFFE client association allows method.
func (c *EmbeddedAuthServerConfig) hasSPIFFEMethod(method SPIFFEAuthenticationMethod) bool {
	if c.InboundGrants == nil {
		return false
	}
	return slices.ContainsFunc(c.InboundGrants.SPIFFEClientAuth, func(a SPIFFEClientConfig) bool {
		return slices.Contains(a.Methods, method)
	})
}

// hasSPIFFEJWTClientCredentials reports whether any single SPIFFE association
// allows the JWT-SVID method and lists the client_credentials grant.
func (c *EmbeddedAuthServerConfig) hasSPIFFEJWTClientCredentials() bool {
	if c.InboundGrants == nil {
		return false
	}
	return slices.ContainsFunc(c.InboundGrants.SPIFFEClientAuth, func(a SPIFFEClientConfig) bool {
		return slices.Contains(a.Methods, SPIFFEAuthenticationMethodJWT) &&
			slices.Contains(a.GrantTypes, oauthproto.GrantTypeClientCredentials)
	})
}

func hasLegacyTokenExchangePolicy(issuer TrustedIssuerConfig) bool {
	return issuer.ExpectedAudience != "" || issuer.ActorClaim != "" || len(issuer.AllowedActors) > 0 ||
		issuer.ActorMatcher != "" || len(issuer.AllowedDelegateClients) > 0 || issuer.AllowMayAct
}

func resolveEffectiveIssuerRef(byName, seen map[string]int, ref, path string) (int, error) {
	if ref == "" {
		return 0, fmt.Errorf("%s.issuerRef is required", path)
	}
	if previous, ok := seen[ref]; ok {
		return 0, fmt.Errorf("%s.issuerRef duplicates issuer policy [%d] for %q", path, previous, ref)
	}
	index, ok := byName[ref]
	if !ok {
		return 0, fmt.Errorf("%s.issuerRef references unknown or unnamed trusted issuer %q", path, ref)
	}
	return index, nil
}

func cloneDelegateClientConfigs(clients []DelegateClientConfig) []DelegateClientConfig {
	cloned := slices.Clone(clients)
	for i := range cloned {
		cloned[i].Scopes = slices.Clone(cloned[i].Scopes)
		cloned[i].Audiences = slices.Clone(cloned[i].Audiences)
		if cloned[i].ClientSecretRef != nil {
			secretRef := *cloned[i].ClientSecretRef
			cloned[i].ClientSecretRef = &secretRef
		}
	}
	return cloned
}

// TokenLifespanConfig holds configuration for token lifetimes.
type TokenLifespanConfig struct {
	// AccessTokenLifespan is the duration that access tokens are valid.
	// Format: Go duration string (e.g., "1h", "30m", "24h").
	// If empty, defaults to 1 hour.
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="must be a valid duration"
	// +optional
	AccessTokenLifespan string `json:"accessTokenLifespan,omitempty"`

	// RefreshTokenLifespan is the duration that refresh tokens are valid.
	// Format: Go duration string (e.g., "168h", "7d" as "168h").
	// If empty, defaults to 7 days (168h).
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="must be a valid duration"
	// +optional
	RefreshTokenLifespan string `json:"refreshTokenLifespan,omitempty"`

	// AuthCodeLifespan is the duration that authorization codes are valid.
	// Format: Go duration string (e.g., "10m", "5m").
	// If empty, defaults to 10 minutes.
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="must be a valid duration"
	// +optional
	AuthCodeLifespan string `json:"authCodeLifespan,omitempty"`
}

// EmbeddedAuthServerCIMDConfig configures Client ID Metadata Document (CIMD) support
// on the embedded authorization server. When enabled, the AS accepts HTTPS URLs as
// client_id values and resolves them via the CIMD protocol, allowing clients such as
// VS Code to authenticate without prior Dynamic Client Registration.
type EmbeddedAuthServerCIMDConfig struct {
	// Enabled activates CIMD client lookup. When false (the default), the AS only
	// accepts client_id values that were registered via DCR.
	// +kubebuilder:default=false
	Enabled bool `json:"enabled"`

	// CacheMaxSize is the maximum number of CIMD documents held in the LRU cache.
	// Defaults to 256 when Enabled is true and this field is omitted.
	// +kubebuilder:validation:Minimum=1
	// +optional
	CacheMaxSize int `json:"cacheMaxSize,omitempty"`

	// CacheFallbackTTL is the fixed TTL applied to every cached CIMD document.
	// Cache-Control header parsing is not yet implemented; all entries use this value.
	// Format: Go duration string (e.g. "5m", "10m", "1h").
	// Defaults to 5 minutes when Enabled is true and this field is omitted.
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="must be a valid duration"
	// +optional
	CacheFallbackTTL string `json:"cacheFallbackTtl,omitempty"`
}

// UpstreamProviderType identifies the type of upstream Identity Provider.
type UpstreamProviderType string

const (
	// UpstreamProviderTypeOIDC is for OIDC providers with discovery support
	UpstreamProviderTypeOIDC UpstreamProviderType = "oidc"

	// UpstreamProviderTypeOAuth2 is for pure OAuth 2.0 providers with explicit endpoints
	UpstreamProviderTypeOAuth2 UpstreamProviderType = "oauth2"
)

// UpstreamProviderConfig defines configuration for an upstream Identity Provider.
//
// Exactly one of OIDCConfig or OAuth2Config must be set and must match the
// declared Type: oidc-typed providers set OIDCConfig, oauth2-typed providers
// set OAuth2Config. The CEL rule below enforces the pairing at admission; the
// matching Go-level check in validateUpstreamProvider provides defense-in-depth
// for stored objects.
//
// The rule is structured as a chain of equality checks ending in an explicit
// `false`, so adding a new UpstreamProviderType value without extending this
// rule fails admission instead of silently demanding the OAuth2 shape. When
// adding a new type, extend both this rule and validateUpstreamProvider.
//
// +kubebuilder:validation:XValidation:rule="self.type == 'oidc' ? (has(self.oidcConfig) && !has(self.oauth2Config)) : self.type == 'oauth2' ? (has(self.oauth2Config) && !has(self.oidcConfig)) : false",message="type must be 'oidc' or 'oauth2'; oidcConfig must be set when type is 'oidc' and oauth2Config must be set when type is 'oauth2' (and the other must not be set)"
//
//nolint:lll // CEL validation rules exceed line length limit
type UpstreamProviderConfig struct {
	// Name uniquely identifies this upstream provider.
	// Used for routing decisions and session binding in multi-upstream scenarios.
	// Must be lowercase alphanumeric with hyphens (DNS-label-like).
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`
	Name string `json:"name"`

	// DisplayName is an optional human-readable label for this upstream, shown to
	// end users on the consent page ("You will sign in with ... next.") in place
	// of Name. The page presents it as trusted text, so anyone allowed to edit
	// this resource controls what users are told about where they sign in.
	// It is display-only: never compared, used for routing, or persisted by the
	// auth server, so it can change without invalidating sessions or remembered
	// consent. The page strips control and format characters and trims
	// whitespace at render time; when the result is empty, it shows Name.
	// The maximum length matches the cap the consent page applies.
	// +kubebuilder:validation:MaxLength=80
	// +optional
	DisplayName string `json:"displayName,omitempty"`

	// Type specifies the provider type: "oidc" or "oauth2"
	// +kubebuilder:validation:Enum=oidc;oauth2
	// +kubebuilder:validation:Required
	Type UpstreamProviderType `json:"type"`

	// OIDCConfig contains OIDC-specific configuration.
	// Required when Type is "oidc", must be nil when Type is "oauth2".
	// +optional
	OIDCConfig *OIDCUpstreamConfig `json:"oidcConfig,omitempty"`

	// OAuth2Config contains OAuth 2.0-specific configuration.
	// Required when Type is "oauth2", must be nil when Type is "oidc".
	// +optional
	OAuth2Config *OAuth2UpstreamConfig `json:"oauth2Config,omitempty"`

	// Required controls whether the embedded auth server must reach this
	// upstream when it starts. When false, a failed OIDC discovery at startup
	// does not stop the server: it starts without the upstream, retries
	// discovery in the background, and answers authorization requests that
	// need the upstream with temporarily_unavailable until discovery succeeds.
	// Only supported for type "oidc" without dcrConfig, and never on the first
	// upstream provider or the one named by primaryUpstreamProvider.
	// +kubebuilder:default=true
	// +optional
	Required *bool `json:"required,omitempty"`
}

// IsRequired reports whether the upstream must be reachable at startup.
// An unset Required means true.
func (p *UpstreamProviderConfig) IsRequired() bool {
	return p.Required == nil || *p.Required
}

// OIDCUpstreamConfig contains configuration for OIDC providers.
// +kubebuilder:validation:XValidation:rule="(has(self.clientId) && size(self.clientId) > 0) ? !has(self.dcrConfig) : has(self.dcrConfig)",message="exactly one of clientId or dcrConfig must be set"
// +kubebuilder:validation:XValidation:rule="!(has(self.dcrConfig) && has(self.clientSecretRef))",message="clientSecretRef must not be set when dcrConfig is set; the client_secret is obtained at runtime via Dynamic Client Registration"
// +kubebuilder:validation:XValidation:rule="!(has(self.dcrConfig) && has(self.dcrConfig.discoveryUrl) && has(self.dcrConfig.registrationEndpoint))",message="at most one of discoveryUrl or registrationEndpoint may be set"
//
//nolint:lll // CEL validation rules exceed line length limit
type OIDCUpstreamConfig struct {
	// IssuerURL is the OIDC issuer URL for automatic endpoint discovery.
	// Must be a valid HTTPS URL.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Pattern=`^https://.*$`
	IssuerURL string `json:"issuerUrl"`

	// ClientID is the OAuth 2.0 client identifier registered with the upstream IdP.
	// +optional
	ClientID string `json:"clientId,omitempty"`

	// DCRConfig enables RFC 7591 Dynamic Client Registration. When set, ClientID
	// and ClientSecretRef must be omitted. If discoveryUrl is not set, discovery
	// is derived from issuerUrl, also when registrationEndpoint is set; the
	// client then registers at registrationEndpoint instead of the endpoint the
	// discovery document names.
	// +optional
	DCRConfig *DCRUpstreamConfig `json:"dcrConfig,omitempty"`

	// ClientSecretRef references a Kubernetes Secret containing the OAuth 2.0 client secret.
	// Optional for public clients using PKCE instead of client secret.
	// +optional
	ClientSecretRef *SecretKeyRef `json:"clientSecretRef,omitempty"`

	// RedirectURI is the callback URL where the upstream IdP will redirect after authentication.
	// When not specified, defaults to `{resourceUrl}/oauth/callback` where `resourceUrl` is the
	// URL associated with the resource (e.g., MCPServer or vMCP) using this config.
	// A path ending in `/oauth/callback/{segment}` points at that per-provider callback route.
	// With more than one provider, the route a response arrives on and its RFC 9207 iss are
	// how the auth server tells which provider answered. Give each provider whose IdP does
	// not send iss (an OAuth 2.0 provider without `issuer`, such as GitHub) its own route,
	// `{resourceUrl}/oauth/callback/{name}`: providers that share a route and send no iss
	// cannot be told apart, and the auth server logs a warning at startup naming each such
	// provider and the URI to register. A later release will refuse those layouts and default
	// every provider after the first to its own route. With two or more providers, a
	// per-provider route followed by a slash fails validation.
	// Register this URI with the upstream IdP. Its hostname must match the browser-facing authorization endpoint (the auth server's `issuer`, or
	// `authorizationEndpointBaseUrl` when set): the callback is bound to the browser that
	// started the login by a host-only cookie, so a different host rejects every browser login.
	// +optional
	RedirectURI string `json:"redirectUri,omitempty"`

	// Scopes are the OAuth scopes to request from the upstream IdP.
	// If not specified, defaults to ["openid", "offline_access"].
	// When using additionalAuthorizationParams with provider-specific refresh token
	// mechanisms (e.g., Google's access_type=offline), set explicit scopes to avoid
	// sending both offline_access and the provider-specific parameter.
	// +listType=atomic
	// +optional
	Scopes []string `json:"scopes,omitempty"`

	// UserInfoOverride allows customizing UserInfo fetching behavior for OIDC providers.
	// By default, the UserInfo endpoint is discovered automatically via OIDC discovery.
	// Use this to override the endpoint URL, HTTP method, or field mappings for providers
	// that return non-standard claim names in their UserInfo response.
	// +optional
	UserInfoOverride *UserInfoConfig `json:"userInfoOverride,omitempty"`

	// AdditionalAuthorizationParams are extra query parameters to include in
	// authorization requests sent to the upstream provider.
	// This is useful for providers that require custom parameters, such as
	// Google's access_type=offline for obtaining refresh tokens.
	// Note: when using access_type=offline, also set explicit scopes to avoid
	// the default offline_access scope being sent alongside it.
	// Framework-managed parameters (response_type, client_id, redirect_uri,
	// scope, state, code_challenge, code_challenge_method, nonce) are not allowed.
	// +kubebuilder:validation:MaxProperties=16
	// +optional
	AdditionalAuthorizationParams map[string]string `json:"additionalAuthorizationParams,omitempty"`

	// AdditionalTokenParams are extra form-body parameters to include in
	// token requests (authorization code exchange and refresh) sent to the
	// upstream provider's token endpoint.
	// This is useful for providers that enforce RFC 8707 resource indicators
	// on token requests, where the resource parameter must accompany the code
	// exchange and refresh, not only the authorization request.
	// Framework-managed parameters (grant_type, code, redirect_uri, client_id,
	// client_secret, code_verifier, refresh_token, scope) are not allowed.
	// +kubebuilder:validation:MaxProperties=16
	// +optional
	AdditionalTokenParams map[string]string `json:"additionalTokenParams,omitempty"`

	// OmitScopeOnRefresh stops the scope parameter from being sent on
	// refresh_token grant requests to the upstream provider's token endpoint.
	// Scopes are still sent on the authorization request.
	// By default (false), the configured scopes are sent on refresh as well,
	// which some providers require to avoid narrowing the refreshed token.
	// Set it for providers that reject scope on refresh, such as Salesforce
	// ("invalid_request - scope parameter not supported").
	// +optional
	OmitScopeOnRefresh bool `json:"omitScopeOnRefresh,omitempty"`

	// SubjectClaim names the validated ID-token claim to use as the upstream
	// subject. Defaults to "sub" when empty. Set it for IdPs where "sub" isn't
	// stable per user — e.g. Entra/Azure AD, whose "sub" rotates per application
	// and whose stable identifier is "oid".
	//
	// The value is looked up verbatim as a top-level claim name, so it is
	// constrained to a claim-name shape: it must start with a letter or
	// underscore and contain only letters, digits, and underscores. This rejects
	// dotted, colon-namespaced, or whitespace-containing values at admission
	// rather than letting a typo silently miss the claim at login, and keeps the
	// field aligned with the directory service's per-issuer bindingClaim.
	//
	// Changing this on a live deployment re-keys existing users (the value
	// resolves to the internal user ID), so treat it as immutable once users
	// exist.
	//
	// Per-IdP notes:
	//   - Entra/Azure AD: use "oid"; it is only emitted when the upstream scopes
	//     include "profile". "oid" is unique within a single tenant — multi-tenant
	//     apps need oid+tid, which this single-claim field cannot express.
	//   - Okta: the org auth server already puts the stable id in "sub" (default
	//     works). A custom auth server's "sub" is the mutable login/email and the
	//     stable "uid" lives only in the access token, not the ID token — map a
	//     custom ID-token claim and point subjectClaim at it.
	// The pattern matches the claim-name shape and allows empty (defaults to
	// "sub"). Using Pattern rather than a CEL XValidation rule keeps this off the
	// CRD's CEL cost budget — a single-field format check via CEL is rejected by
	// the apiserver as too expensive once multiplied across the upstreams list.
	// +optional
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^([a-zA-Z_][a-zA-Z0-9_]*)?$`
	SubjectClaim string `json:"subjectClaim,omitempty"`

	// CABundleRef references a ConfigMap containing a CA bundle added to the
	// system roots when connecting to this upstream; it does not restrict trust
	// to this bundle or disable public-root trust. The selected key is projected
	// as ca.crt.
	// +optional
	CABundleRef *CABundleSource `json:"caBundleRef,omitempty"`

	// AllowPrivateIPs permits the upstream provider's HTTP client to connect to
	// private IP ranges (RFC-1918, link-local). Use only when the upstream is
	// hosted inside the same cluster and has no public endpoint.
	// +optional
	AllowPrivateIPs bool `json:"allowPrivateIPs,omitempty"`
}

// OAuth2UpstreamConfig contains configuration for pure OAuth 2.0 providers.
// OAuth 2.0 providers require explicit endpoint configuration.
//
// Exactly one of ClientID or DCRConfig must be set: ClientID is used when the
// client is pre-provisioned out of band, DCRConfig enables RFC 7591 Dynamic
// Client Registration at runtime.
//
// ClientSecretRef is mutually exclusive with DCRConfig: when DCRConfig is set,
// the client_secret is obtained from the registration response (RFC 7591
// §3.2.1) and any static ClientSecretRef would be either dead config or a
// competing source of truth. The XValidation rule below rejects the
// combination at admission; ValidateOAuth2DCRConfig is the matching
// reconcile-time backstop.
//
// Layered XOR behavior: the ClientID/DCRConfig rule treats `clientId: ""` as
// absent (size>0) but treats `dcrConfig: {}` as present (has() is true for an
// empty object). For input `{ clientId: "", dcrConfig: {} }` the outer rule
// passes and the inner DCRUpstreamConfig XOR fires with "exactly one of
// discoveryUrl or registrationEndpoint must be set". This is intentional —
// adding a non-empty subfield check (e.g.,
// `has(self.dcrConfig.discoveryUrl) || has(self.dcrConfig.registrationEndpoint)`)
// would inflate CEL cost on an already-budget-bound rule, and the inner
// message is still actionable.
//
// +kubebuilder:validation:XValidation:rule="(has(self.clientId) && size(self.clientId) > 0) ? !has(self.dcrConfig) : has(self.dcrConfig)",message="exactly one of clientId or dcrConfig must be set"
// +kubebuilder:validation:XValidation:rule="!has(self.dcrConfig) || (has(self.dcrConfig.discoveryUrl) != has(self.dcrConfig.registrationEndpoint))",message="exactly one of discoveryUrl or registrationEndpoint must be set when dcrConfig is set"
// +kubebuilder:validation:XValidation:rule="!(has(self.dcrConfig) && has(self.clientSecretRef))",message="clientSecretRef must not be set when dcrConfig is set; the client_secret is obtained at runtime via Dynamic Client Registration"
//
//nolint:lll // CEL validation rules exceed line length limit
type OAuth2UpstreamConfig struct {
	// AuthorizationEndpoint is the URL for the OAuth authorization endpoint.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Pattern=`^https?://.*$`
	AuthorizationEndpoint string `json:"authorizationEndpoint"`

	// TokenEndpoint is the URL for the OAuth token endpoint.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Pattern=`^https?://.*$`
	TokenEndpoint string `json:"tokenEndpoint"`

	// Issuer is the issuer identifier the upstream puts in the iss parameter of its
	// authorization responses (RFC 9207). It must be exactly the value the IdP sends in
	// iss, so no trailing slash unless the IdP sends one, and must not have a query or
	// fragment. There are two cases:
	// - Set it only for an upstream that sends iss in every authorization response
	//   (GitHub, for one, does not): with more than one provider, a response without iss
	//   is then refused. With it, the provider can share a callback route with other
	//   providers, because iss tells its responses apart (see redirectUri).
	// - A provider that is a second client at the authorization server of an OIDC
	//   provider (Google sign-in plus an OAuth 2.0 provider for Google Drive) does not need
	//   it when both use the same token endpoint: its responses, which carry the OIDC
	//   provider's issuer, are accepted. With a different token endpoint, set it, or those
	//   responses are refused as the other provider's.
	// +kubebuilder:validation:Pattern=`^https?://.*$`
	// +optional
	Issuer string `json:"issuer,omitempty"`

	// UserInfo contains configuration for fetching user information from the upstream provider.
	// When omitted and IdentityFromToken is also unset, the embedded auth server runs in
	// synthesis mode for this upstream: a non-PII subject derived from the access token, no
	// Name/Email. Use this shape for upstreams with no userinfo surface and no identity in
	// the token response (e.g., MCP authorization servers per the MCP spec). When
	// IdentityFromToken is set instead, identity is resolved from the token response body
	// (e.g., Snowflake's "username" field, Slack's "authed_user.id"); the userinfo HTTP call
	// is skipped entirely.
	// +optional
	UserInfo *UserInfoConfig `json:"userInfo,omitempty"`

	// ClientID is the OAuth 2.0 client identifier registered with the upstream IDP.
	// Mutually exclusive with DCRConfig: when DCRConfig is set, ClientID is obtained
	// at runtime via RFC 7591 Dynamic Client Registration and must be left empty.
	// +optional
	ClientID string `json:"clientId,omitempty"`

	// ClientSecretRef references a Kubernetes Secret containing the OAuth 2.0 client secret.
	// Optional for public clients using PKCE instead of client secret.
	// +optional
	ClientSecretRef *SecretKeyRef `json:"clientSecretRef,omitempty"`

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
	// +kubebuilder:validation:Enum=none;client_secret_basic;client_secret_post
	// +optional
	TokenEndpointAuthMethod string `json:"tokenEndpointAuthMethod,omitempty"`

	// RedirectURI is the callback URL where the upstream IdP will redirect after authentication.
	// When not specified, defaults to `{resourceUrl}/oauth/callback` where `resourceUrl` is the
	// URL associated with the resource (e.g., MCPServer or vMCP) using this config.
	// A path ending in `/oauth/callback/{segment}` points at that per-provider callback route.
	// With more than one provider, the route a response arrives on and its RFC 9207 iss are
	// how the auth server tells which provider answered. Give each provider whose IdP does
	// not send iss (an OAuth 2.0 provider without `issuer`, such as GitHub) its own route,
	// `{resourceUrl}/oauth/callback/{name}`: providers that share a route and send no iss
	// cannot be told apart, and the auth server logs a warning at startup naming each such
	// provider and the URI to register. A later release will refuse those layouts and default
	// every provider after the first to its own route. With two or more providers, a
	// per-provider route followed by a slash fails validation.
	// Register this URI with the upstream IdP. Its hostname must match the browser-facing authorization endpoint (the auth server's `issuer`, or
	// `authorizationEndpointBaseUrl` when set): the callback is bound to the browser that
	// started the login by a host-only cookie, so a different host rejects every browser login.
	// +optional
	RedirectURI string `json:"redirectUri,omitempty"`

	// Scopes are the OAuth scopes to request from the upstream IdP.
	// +listType=atomic
	// +optional
	Scopes []string `json:"scopes,omitempty"`

	// TokenResponseMapping configures custom field extraction from non-standard token responses.
	// Some OAuth providers (e.g., GovSlack) nest token fields under non-standard paths
	// instead of returning them at the top level. When set, ToolHive performs the token
	// exchange HTTP call directly and extracts fields using the configured dot-notation paths.
	// If nil, standard OAuth 2.0 token response parsing is used.
	// For extracting user identity from the token response, see IdentityFromToken.
	// +optional
	TokenResponseMapping *TokenResponseMapping `json:"tokenResponseMapping,omitempty"`

	// IdentityFromToken extracts user identity (subject, name, email) directly
	// from the OAuth2 token-endpoint response body using gjson dot-notation paths.
	// When set, the embedded auth server skips the userinfo HTTP call entirely
	// and resolves identity from the token response. See IdentityFromTokenConfig
	// for trust-model and uniqueness considerations.
	// +optional
	IdentityFromToken *IdentityFromTokenConfig `json:"identityFromToken,omitempty"`

	// AdditionalAuthorizationParams are extra query parameters to include in
	// authorization requests sent to the upstream provider.
	// This is useful for providers that require custom parameters, such as
	// Google's access_type=offline for obtaining refresh tokens.
	// Framework-managed parameters (response_type, client_id, redirect_uri,
	// scope, state, code_challenge, code_challenge_method, nonce) are not allowed.
	// +kubebuilder:validation:MaxProperties=16
	// +optional
	AdditionalAuthorizationParams map[string]string `json:"additionalAuthorizationParams,omitempty"`

	// AdditionalTokenParams are extra form-body parameters to include in
	// token requests (authorization code exchange and refresh) sent to the
	// upstream provider's token endpoint.
	// This is useful for providers that enforce RFC 8707 resource indicators
	// on token requests, where the resource parameter must accompany the code
	// exchange and refresh, not only the authorization request.
	// Framework-managed parameters (grant_type, code, redirect_uri, client_id,
	// client_secret, code_verifier, refresh_token, scope) are not allowed.
	// +kubebuilder:validation:MaxProperties=16
	// +optional
	AdditionalTokenParams map[string]string `json:"additionalTokenParams,omitempty"`

	// OmitScopeOnRefresh stops the scope parameter from being sent on
	// refresh_token grant requests to the upstream provider's token endpoint.
	// Scopes are still sent on the authorization request.
	// By default (false), the configured scopes are sent on refresh as well,
	// which some providers require to avoid narrowing the refreshed token.
	// Set it for providers that reject scope on refresh, such as Salesforce
	// ("invalid_request - scope parameter not supported").
	// +optional
	OmitScopeOnRefresh bool `json:"omitScopeOnRefresh,omitempty"`

	// CABundleRef references a ConfigMap containing a CA bundle added to the
	// system roots when connecting to this upstream; it does not restrict trust
	// to this bundle or disable public-root trust. The selected key is projected
	// as ca.crt.
	// +optional
	CABundleRef *CABundleSource `json:"caBundleRef,omitempty"`

	// InsecureAllowHTTP permits plain-HTTP authorization, token and userinfo
	// endpoint URLs, and a plain-HTTP issuer, for this upstream. Only for
	// in-cluster development environments (e.g. an OAuth2 provider served over
	// HTTP in a kind cluster) where TLS is not available. Never set this in
	// production.
	// +optional
	InsecureAllowHTTP bool `json:"insecureAllowHTTP,omitempty"`

	// AllowPrivateIPs permits the upstream provider's HTTP client to connect to
	// private IP ranges (RFC-1918, link-local). Use only when the upstream is
	// hosted inside the same cluster and has no public endpoint. HTTP-scheme
	// restrictions are unchanged — HTTPS is still required for non-localhost
	// hosts unless InsecureAllowHTTP is set. Defaults to false.
	// +optional
	AllowPrivateIPs bool `json:"allowPrivateIPs,omitempty"`

	// DCRConfig enables RFC 7591 Dynamic Client Registration against the upstream
	// authorization server. When set, the client credentials are obtained at
	// runtime rather than being pre-provisioned, and ClientID must be left empty.
	// Mutually exclusive with ClientID.
	// +optional
	DCRConfig *DCRUpstreamConfig `json:"dcrConfig,omitempty"`
}

// DCRUpstreamConfig configures RFC 7591 Dynamic Client Registration for an
// OAuth2 or OIDC upstream. At most one of DiscoveryURL or RegistrationEndpoint
// may be set. OAuth2 requires one of them; OIDC may omit both.
//
// DiscoveryURL points at an RFC 8414 / OIDC Discovery document from which the
// registration endpoint is resolved. On an OAuth2 upstream,
// RegistrationEndpoint is used directly when the upstream does not publish
// discovery metadata. On an OIDC upstream, discovery is derived from IssuerURL
// whenever DiscoveryURL is omitted, and RegistrationEndpoint, when set,
// replaces the registration endpoint the discovery document names.
//
// The XOR rule uses has() alone (not has() + size() > 0) to keep the rule's
// estimated CEL cost under the apiserver's per-rule static budget. With
// `omitempty` on both fields, an unset field is absent on the wire and has()
// returns false; the explicit-empty-string edge case is rejected at reconcile
// time by ValidateOAuth2DCRConfig.
//
// +kubebuilder:validation:XValidation:rule="!(has(self.discoveryUrl) && has(self.registrationEndpoint))",message="at most one of discoveryUrl or registrationEndpoint may be set"
//
//nolint:lll // CEL validation rules exceed line length limit
type DCRUpstreamConfig struct {
	// ClientName is the optional RFC 7591 "client_name" registration metadata
	// sent when ToolHive registers with the upstream. When empty, ToolHive
	// registers as "ToolHive MCP Client". It is display-only metadata: the
	// upstream shows it on its authorization screen, and it is never used as
	// a key. Changing it does not rename an already-registered client; the
	// new value applies only the next time ToolHive registers a fresh client,
	// for example after rotating via RotationKey, or when the upstream
	// rejects the cached registration. Names with leading or trailing
	// whitespace, or containing control or format characters, are rejected.
	// +optional
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^[^\p{Cc}\p{Cf}\p{Z}]([^\p{Cc}\p{Cf}]*[^\p{Cc}\p{Cf}\p{Z}])?$`
	ClientName string `json:"clientName,omitempty"`

	// DiscoveryURL is the RFC 8414 / OIDC Discovery document URL. The resolver
	// issues a single GET against this URL (no well-known-path fallback) and
	// reads registration_endpoint, authorization_endpoint, token_endpoint,
	// token_endpoint_auth_methods_supported, and scopes_supported from the
	// response.
	// Mutually exclusive with RegistrationEndpoint.
	// HTTPS is required because the registration endpoint resolved from this
	// document carries the initial access token and the issued client_secret
	// (RFC 7591 §3, RFC 8414 §3). MaxLength is a defensive size cap (etcd
	// object budget, regex evaluation cost) and matches the conventional URL
	// length cap.
	// +optional
	// +kubebuilder:validation:Pattern=`^https://[^\s?#]+[^/\s?#]$`
	// +kubebuilder:validation:MaxLength=2048
	DiscoveryURL string `json:"discoveryUrl,omitempty"`

	// RegistrationEndpoint is the RFC 7591 registration endpoint URL.
	// For an OAuth2 upstream it is used directly, bypassing discovery, and the
	// caller is expected to also supply AuthorizationEndpoint, TokenEndpoint,
	// and an explicit Scopes list on the parent OAuth2UpstreamConfig. For an
	// OIDC upstream the client registers here, while the authorization and
	// token endpoints come from the issuer's discovery document
	// ({issuerUrl}/.well-known/openid-configuration); this endpoint replaces
	// any registration_endpoint that document names.
	// Mutually exclusive with DiscoveryURL.
	// HTTPS is required because the registration endpoint carries the initial
	// access token and the issued client_secret (RFC 7591 §3, RFC 8414 §3).
	// MaxLength is a defensive size cap (etcd object budget, regex evaluation
	// cost) and matches the conventional URL length cap.
	// +optional
	// +kubebuilder:validation:Pattern=`^https://[^\s?#]+[^/\s?#]$`
	// +kubebuilder:validation:MaxLength=2048
	RegistrationEndpoint string `json:"registrationEndpoint,omitempty"`

	// RotationKey is an optional operator-chosen label that is part of the
	// cached registration's identity but is never sent to the upstream.
	// Change it to make the proxies register a fresh client at their next
	// start instead of reusing the cached one: for example after the
	// upstream has dropped the registration, or when a rotation is required.
	// At start ToolHive checks the cached client at the upstream (see
	// RegistrationProbe) and registers a new one by itself when the upstream
	// rejects it. Where the configured probe cannot tell, the stale client_id
	// may only be rejected in the user's browser, and changing this key is
	// the remedy. The previous registration's row stays in storage, and
	// upstream refresh tokens bound to the previous client_id stop
	// refreshing, so affected users sign in again.
	// +optional
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9._-]+$`
	// +kubebuilder:validation:MaxLength=64
	RotationKey string `json:"rotationKey,omitempty"`

	// RegistrationProbe selects how ToolHive checks the cached upstream client
	// at start. tokenEndpoint (the default) redeems a random authorization
	// code with the cached client and reads invalid_client as "registration
	// gone"; it decides only for upstreams that authenticate the client
	// before validating the grant. authorizationEndpoint sends an
	// authorization request for the cached client without following
	// redirects and reads a direct 400, 401 or 403 that carries an RFC 6749
	// JSON error object (error invalid_client, unauthorized_client or
	// invalid_request) as "gone" (RFC 6749 §4.1.2.1), for upstreams whose
	// token endpoint answers invalid_grant for any client_id; an HTML page or
	// a bare gateway status is not a verdict. A false rejection re-registers
	// at every start and, when registration also fails, fails startup. none
	// skips the check: the upstream is not contacted, but a registration made
	// with another method than a configured tokenEndpointAuthMethod is still
	// replaced. Otherwise the registration is retired only through
	// RotationKey.
	// +optional
	// +kubebuilder:validation:Enum=tokenEndpoint;authorizationEndpoint;none
	RegistrationProbe string `json:"registrationProbe,omitempty"`

	// RegistrationProbeInterval, when set, repeats the start-time check while
	// the proxy runs, as a duration of at least 1m; 5m to 15m suits most
	// upstreams. ToolHive re-reads the cached registration, checks it with
	// RegistrationProbe, replaces a rejected one or registers a missing one,
	// and switches to the result in place when it differs from the client in
	// use, including when another replica replaced it. Without it, a
	// registration the upstream drops stays in use until the proxy restarts.
	// Each check sends at most one RegistrationProbe request to the upstream
	// from every replica (none with RegistrationProbe none), plus a
	// registration request when the probe rejects the client; the
	// tokenEndpoint probe appears in upstream logs as a failed code
	// redemption. A re-registration presents the initial access token the pod
	// read at start, so an upstream that issues single-use initial access
	// tokens still needs a restart to recover.
	// +optional
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('1m')",message="registrationProbeInterval must be at least 1m"
	RegistrationProbeInterval *metav1.Duration `json:"registrationProbeInterval,omitempty"`

	// InitialAccessTokenRef is an optional reference to a Kubernetes Secret
	// carrying an RFC 7591 §3 initial access token. When set, the resolver
	// presents the token value as a Bearer credential on the registration
	// request. Mirrors the ClientSecretRef pattern.
	// +optional
	InitialAccessTokenRef *SecretKeyRef `json:"initialAccessTokenRef,omitempty"`

	// SoftwareID is the RFC 7591 "software_id" registration metadata value,
	// identifying the client software independent of any particular
	// registration instance. Typically a UUID or short identifier.
	// +optional
	// +kubebuilder:validation:MaxLength=255
	SoftwareID string `json:"softwareId,omitempty"`

	// SoftwareStatement is the RFC 7591 "software_statement" JWT asserting
	// metadata about the client software, signed by a party the authorization
	// server trusts.
	//
	// Stored inline on the CR. The JWT is signed but not encrypted, so its
	// contents are visible to anyone with get/list/watch on this resource and
	// appear in etcd backups in plaintext. Treat the value as non-confidential
	// (signed attestation, not a secret). Operators that rotate software
	// statements like bearer credentials should keep them at the authorization
	// server side and rely on the registration endpoint's initial access
	// token (see InitialAccessTokenRef) instead of placing them on the CR.
	//
	// Bounded to 16384 characters as a defensive size cap (etcd object
	// budget, regex evaluation cost). Real-world signed statements with
	// embedded x5c certificate chains, JWKS keys, or OIDC-Federation
	// trust-framework metadata routinely exceed 4 KB.
	// +optional
	// +kubebuilder:validation:MaxLength=16384
	SoftwareStatement string `json:"softwareStatement,omitempty"`
}

// IdentityFromTokenConfig extracts user identity (subject, name, email) directly from the
// OAuth2 token-endpoint response body using gjson dot-notation paths. When configured on an
// OAuth2UpstreamConfig, the embedded auth server skips the userinfo HTTP call entirely and
// resolves identity from the token response.
//
// Paths use gjson dot-notation, where each segment is a JSON object key. For example,
// "username" extracts a top-level field, and "authed_user.id" extracts a nested field.
//
// Trust-model warning: Identity claims extracted via this block are not cryptographically
// verified — they are trusted only via the TLS connection to the token endpoint. Prefer
// OIDC + ID token validation when verifiable claims are required.
//
// Subject uniqueness is scoped to the upstream provider entry. To keep identity namespaces
// separate across multiple instances of the same provider (e.g., two Snowflake accounts),
// use distinct upstream provider entries.
type IdentityFromTokenConfig struct {
	// SubjectPath is the dot-notation path to the subject (user ID) field in the token response.
	// Warning: claims read from the token response are trusted only via TLS, not
	// cryptographically verified; prefer OIDC ID tokens when verifiable claims are required.
	// Example: "authed_user.id" for Slack (top-level token-response field). For providers
	// whose token response embeds the access token as a JWT (e.g. Snowflake), use the
	// "@upstreamjwt" modifier to decode the payload, e.g. "access_token|@upstreamjwt|sub".
	// The "@upstreamjwt" modifier performs no signature verification either.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	SubjectPath string `json:"subjectPath"`

	// NamePath is the dot-notation path to the display name field in the token response.
	// If not specified or if the path does not resolve to a string, the display name is omitted.
	// Omit the field entirely rather than setting it to an empty string.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	NamePath string `json:"namePath,omitempty"`

	// EmailPath is the dot-notation path to the email address field in the token response.
	// If not specified or if the path does not resolve to a string, the email is omitted.
	// Omit the field entirely rather than setting it to an empty string.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	EmailPath string `json:"emailPath,omitempty"`
}

// TokenResponseMapping maps non-standard token response fields to standard OAuth 2.0 fields
// using dot-notation JSON paths. This supports upstream providers like GovSlack that nest
// the access token under paths like "authed_user.access_token".
//
// For extracting user identity from the token response, see IdentityFromToken.
type TokenResponseMapping struct {
	// AccessTokenPath is the dot-notation path to the access token in the response.
	// Example: "authed_user.access_token"
	// Sign-in fails when the authorization code response has nothing at this path;
	// a refresh response without it is read from its top-level access_token and
	// refresh_token.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	AccessTokenPath string `json:"accessTokenPath"`

	// ScopePath is the dot-notation path to the scope string in the response.
	// If not specified, defaults to "scope" next to the access token (for
	// accessTokenPath "authed_user.access_token", "authed_user.scope").
	// When nothing is at the path, the top-level scope is used.
	// +optional
	ScopePath string `json:"scopePath,omitempty"`

	// RefreshTokenPath is the dot-notation path to the refresh token in the response.
	// If not specified, defaults to "refresh_token" next to the access token (for
	// accessTokenPath "authed_user.access_token", "authed_user.refresh_token").
	// When the access token is found at its path, a refresh token missing at this
	// path is left unset rather than taken from the top level of the response.
	// +optional
	RefreshTokenPath string `json:"refreshTokenPath,omitempty"`

	// ExpiresInPath is the dot-notation path to the expires_in value (in seconds).
	// If not specified, defaults to "expires_in" next to the access token.
	// When nothing is at the path, the top-level expires_in is used.
	// +optional
	ExpiresInPath string `json:"expiresInPath,omitempty"`
}

// UserInfoConfig contains configuration for fetching user information from an upstream provider.
// This supports both standard OIDC UserInfo endpoints and custom provider-specific endpoints
// like GitHub's /user API. For providers that do not expose a usable userinfo endpoint but
// include identity in the OAuth2 token response, use IdentityFromToken on OAuth2UpstreamConfig
// instead.
type UserInfoConfig struct {
	// EndpointURL is the URL of the userinfo endpoint.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Pattern=`^https?://.*$`
	EndpointURL string `json:"endpointUrl"`

	// HTTPMethod is the HTTP method to use for the userinfo request.
	// If not specified, defaults to GET.
	// +kubebuilder:validation:Enum=GET;POST
	// +optional
	HTTPMethod string `json:"httpMethod,omitempty"`

	// AdditionalHeaders contains extra headers to include in the userinfo request.
	// Useful for providers that require specific headers (e.g., GitHub's Accept header).
	// +optional
	AdditionalHeaders map[string]string `json:"additionalHeaders,omitempty"`

	// FieldMapping contains custom field mapping configuration for non-standard providers.
	// If nil, standard OIDC field names are used ("sub", "name", "email").
	// +optional
	FieldMapping *UserInfoFieldMapping `json:"fieldMapping,omitempty"`
}

// UserInfoFieldMapping maps provider-specific field names to standard UserInfo fields.
// This allows adapting non-standard provider responses to the canonical UserInfo structure.
// Each field supports an ordered list of claim names to try. The first non-empty value
// found will be used.
//
// Example for GitHub:
//
//	fieldMapping:
//	  subjectFields: ["id", "login"]
//	  nameFields: ["name", "login"]
//	  emailFields: ["email"]
type UserInfoFieldMapping struct {
	// SubjectFields is an ordered list of field names to try for the user ID.
	// The first non-empty value found will be used.
	// Default: ["sub"]
	// +listType=atomic
	// +optional
	SubjectFields []string `json:"subjectFields,omitempty"`

	// NameFields is an ordered list of field names to try for the display name.
	// The first non-empty value found will be used.
	// Default: ["name"]
	// +listType=atomic
	// +optional
	NameFields []string `json:"nameFields,omitempty"`

	// EmailFields is an ordered list of field names to try for the email address.
	// The first non-empty value found will be used.
	// Default: ["email"]
	// +listType=atomic
	// +optional
	EmailFields []string `json:"emailFields,omitempty"`
}

// Auth server storage types
const (
	// AuthServerStorageTypeMemory is the in-memory storage backend (default)
	AuthServerStorageTypeMemory AuthServerStorageType = "memory"

	// AuthServerStorageTypeRedis is the Redis storage backend
	AuthServerStorageTypeRedis AuthServerStorageType = "redis"
)

// AuthServerStorageType represents the type of storage backend for the embedded auth server
type AuthServerStorageType string

// AuthServerStorageConfig configures the storage backend for the embedded auth server.
type AuthServerStorageConfig struct {
	// Type specifies the storage backend type.
	// Valid values: "memory" (default), "redis".
	// +kubebuilder:validation:Enum=memory;redis
	// +kubebuilder:default=memory
	Type AuthServerStorageType `json:"type,omitempty"`

	// Redis configures the Redis storage backend.
	// Required when type is "redis".
	// +optional
	Redis *RedisStorageConfig `json:"redis,omitempty"`

	// MaxDCRClients caps the number of live clients created by Dynamic Client
	// Registration (/oauth/register). At the cap, registration fails with HTTP
	// 503 until a client expires; no existing client is evicted. If omitted,
	// defaults to 10000. Operator-configured and CIMD clients are not counted.
	// On Redis the count is shared by every replica; with memory storage each
	// replica keeps its own count.
	//
	// A client never used for a token exchange lives 24 hours, so a caller
	// registering at the full registrationRateLimit keeps up to
	// rate x replicas x 86400 unused clients alive; at the default rate one
	// replica fills the default cap in about 2.8 hours.
	//
	// 0 means unlimited. The endpoint is unauthenticated, so 0 leaves stored
	// clients bounded only by the per-replica registrationRateLimit, about
	// 86400 per replica per day at the default rate. Use 0 only temporarily,
	// for example while an existing client population above the cap drains;
	// a large finite value, such as two to three times the observed live
	// client count, keeps some protection.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=2147483647
	// +optional
	MaxDCRClients *int32 `json:"maxDCRClients,omitempty"`
}

// RedisStorageConfig configures Redis connection for auth server storage.
// Exactly one of addr or sentinelConfig must be set. Set clusterMode to true when
// addr points to a Redis Cluster discovery endpoint (GCP Memorystore Cluster,
// AWS ElastiCache cluster mode enabled).
//
// +kubebuilder:validation:XValidation:rule="(has(self.addr) && self.addr.size() > 0) != has(self.sentinelConfig)",message="exactly one of addr or sentinelConfig must be set"
// +kubebuilder:validation:XValidation:rule="!(has(self.clusterMode) && self.clusterMode) || (has(self.addr) && self.addr.size() > 0)",message="clusterMode requires addr to be set"
//
//nolint:lll // CEL validation rules exceed line length limit
type RedisStorageConfig struct {
	// Addr is the Redis server address (host:port). Required for standalone and cluster modes.
	// Use for managed Redis services that expose a single endpoint (GCP Memorystore basic tier,
	// AWS ElastiCache without cluster mode, or cluster-mode services when clusterMode is true).
	// Mutually exclusive with sentinelConfig.
	// +optional
	Addr string `json:"addr,omitempty"`

	// ClusterMode enables the Redis Cluster protocol. Set to true when addr points to a
	// Redis Cluster discovery endpoint (e.g., GCP Memorystore Cluster, AWS ElastiCache
	// cluster mode enabled). Requires addr to be set.
	// +optional
	ClusterMode bool `json:"clusterMode,omitempty"`

	// SentinelConfig holds Redis Sentinel configuration.
	// Use for self-managed Redis with Sentinel-based HA. Mutually exclusive with addr.
	// +optional
	SentinelConfig *RedisSentinelConfig `json:"sentinelConfig,omitempty"`

	// ACLUserConfig configures Redis ACL user authentication.
	// +kubebuilder:validation:Required
	ACLUserConfig *RedisACLUserConfig `json:"aclUserConfig"`

	// DialTimeout is the timeout for establishing connections.
	// Format: Go duration string (e.g., "5s", "1m").
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="must be a valid duration"
	// +kubebuilder:default="5s"
	// +optional
	DialTimeout string `json:"dialTimeout,omitempty"`

	// ReadTimeout is the timeout for socket reads.
	// Format: Go duration string (e.g., "3s", "1m").
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="must be a valid duration"
	// +kubebuilder:default="3s"
	// +optional
	ReadTimeout string `json:"readTimeout,omitempty"`

	// WriteTimeout is the timeout for socket writes.
	// Format: Go duration string (e.g., "3s", "1m").
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="must be a valid duration"
	// +kubebuilder:default="3s"
	// +optional
	WriteTimeout string `json:"writeTimeout,omitempty"`

	// TLS configures TLS for connections to the Redis/Valkey master or cluster nodes.
	// Presence of this field enables TLS. Omit to use plaintext.
	// +optional
	TLS *RedisTLSConfig `json:"tls,omitempty"`

	// SentinelTLS configures TLS for connections to Sentinel instances.
	// Only applies when sentinelConfig is set. Presence of this field enables TLS.
	// +optional
	SentinelTLS *RedisTLSConfig `json:"sentinelTls,omitempty"`
}

// RedisSentinelConfig configures Redis Sentinel connection.
type RedisSentinelConfig struct {
	// MasterName is the name of the Redis master monitored by Sentinel.
	// +kubebuilder:validation:Required
	MasterName string `json:"masterName"`

	// SentinelAddrs is a list of Sentinel host:port addresses.
	// Mutually exclusive with SentinelService.
	// +listType=atomic
	// +optional
	SentinelAddrs []string `json:"sentinelAddrs,omitempty"`

	// SentinelService enables automatic discovery from a Kubernetes Service.
	// Mutually exclusive with SentinelAddrs.
	// +optional
	SentinelService *SentinelServiceRef `json:"sentinelService,omitempty"`

	// DB is the Redis database number.
	// +kubebuilder:default=0
	// +kubebuilder:validation:Minimum=-2147483648
	// +kubebuilder:validation:Maximum=2147483647
	// +optional
	DB int32 `json:"db,omitempty"`
}

// SentinelServiceRef references a Kubernetes Service for Sentinel discovery.
type SentinelServiceRef struct {
	// Name of the Sentinel Service.
	// +kubebuilder:validation:Required
	Name string `json:"name"`

	// Namespace of the Sentinel Service (defaults to same namespace).
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// Port of the Sentinel service.
	// +kubebuilder:default=26379
	// +kubebuilder:validation:Minimum=-2147483648
	// +kubebuilder:validation:Maximum=2147483647
	// +optional
	Port int32 `json:"port,omitempty"`
}

// RedisTLSConfig configures TLS for Redis connections.
// Presence of this struct on a connection type enables TLS for that connection.
type RedisTLSConfig struct {
	// InsecureSkipVerify disables server certificate and hostname verification.
	// The connection is encrypted but not authenticated, so anyone able to
	// impersonate the server can read the credentials and data sent over it.
	// Intended for testing only; for self-signed or private CAs set
	// caCertSecretRef instead.
	// +optional
	InsecureSkipVerify bool `json:"insecureSkipVerify,omitempty"`

	// CACertSecretRef references a Secret containing a PEM-encoded CA certificate
	// for verifying the server. When not specified, system root CAs are used.
	// If the Secret or key does not exist, the pod cannot start (it stays in
	// ContainerCreating) rather than connecting without verification.
	// +optional
	CACertSecretRef *SecretKeyRef `json:"caCertSecretRef,omitempty"`
}

// RedisACLUserConfig configures Redis ACL user authentication.
type RedisACLUserConfig struct {
	// UsernameSecretRef references a Secret containing the Redis ACL username.
	// When omitted, connections use legacy password-only AUTH. Omit for managed
	// Redis tiers that do not support ACL users (e.g. GCP Memorystore Basic/Standard
	// HA, Azure Cache for Redis). Set for services that support ACL users (e.g. AWS
	// ElastiCache non-cluster with Redis 6+ RBAC).
	// +optional
	UsernameSecretRef *SecretKeyRef `json:"usernameSecretRef,omitempty"`

	// PasswordSecretRef references a Secret containing the Redis ACL password.
	// +kubebuilder:validation:Required
	PasswordSecretRef *SecretKeyRef `json:"passwordSecretRef"`
}

// TLSListenerConfig configures the certificate served by the embedded auth
// server's TLS listener. Both secret references are required.
type TLSListenerConfig struct {
	// CertificateSecretRef references the PEM-encoded TLS certificate.
	// +kubebuilder:validation:Required
	CertificateSecretRef *SecretKeyRef `json:"certificateSecretRef"`

	// PrivateKeySecretRef references the PEM-encoded TLS private key.
	// +kubebuilder:validation:Required
	PrivateKeySecretRef *SecretKeyRef `json:"privateKeySecretRef"`
}

// SecretKeyRef is a reference to a key within a Secret
type SecretKeyRef struct {
	// Name is the name of the secret
	// +kubebuilder:validation:Required
	Name string `json:"name"`

	// Key is the key within the secret
	// +kubebuilder:validation:Required
	Key string `json:"key"`
}

// AWSStsConfig holds configuration for AWS STS authentication with SigV4 request signing.
// This configuration exchanges incoming authentication tokens (typically OIDC JWT) for AWS STS
// temporary credentials, then signs requests to AWS services using SigV4.
type AWSStsConfig struct {
	// Region is the AWS region for the STS endpoint and service (e.g., "us-east-1", "eu-west-1")
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:Pattern=`^[a-z]{2}(-[a-z]+)+-\d+$`
	Region string `json:"region"`

	// Service is the AWS service name for SigV4 signing
	// Defaults to "aws-mcp" for AWS MCP Server endpoints
	// +kubebuilder:default="aws-mcp"
	// +optional
	Service string `json:"service,omitempty"`

	// FallbackRoleArn is the IAM role ARN to assume when no role mappings match
	// Used as the default role when RoleMappings is empty or no mapping matches
	// At least one of FallbackRoleArn or RoleMappings must be configured (enforced by webhook)
	// +kubebuilder:validation:Pattern=`^arn:(aws|aws-cn|aws-us-gov):iam::\d{12}:role/[\w+=,.@\-_/]+$`
	// +optional
	FallbackRoleArn string `json:"fallbackRoleArn,omitempty"`

	// RoleMappings defines claim-based role selection rules
	// Allows mapping JWT claims (e.g., groups, roles) to specific IAM roles
	// Lower priority values are evaluated first (higher priority)
	// +listType=atomic
	// +optional
	RoleMappings []RoleMapping `json:"roleMappings,omitempty"`

	// RoleClaim is the JWT claim to use for role mapping evaluation
	// Defaults to "groups" to match common OIDC group claims
	// +kubebuilder:default="groups"
	// +optional
	RoleClaim string `json:"roleClaim,omitempty"`

	// SessionDuration is the duration in seconds for the STS session
	// Must be between 900 (15 minutes) and 43200 (12 hours)
	// Defaults to 3600 (1 hour) if not specified
	// +kubebuilder:validation:Minimum=900
	// +kubebuilder:validation:Maximum=43200
	// +kubebuilder:default=3600
	// +optional
	SessionDuration *int32 `json:"sessionDuration,omitempty"`

	// SessionNameClaim is the JWT claim to use for role session name
	// Defaults to "sub" to use the subject claim
	// +kubebuilder:default="sub"
	// +optional
	SessionNameClaim string `json:"sessionNameClaim,omitempty"`

	// SubjectProviderName is the name of the upstream provider whose access token
	// is used as the web identity token for STS AssumeRoleWithWebIdentity.
	// This field is used exclusively by VirtualMCPServer, where there is no
	// upstream swap middleware to replace the bearer token before the strategy runs.
	// When left empty and an embedded authorization server is configured on the
	// VirtualMCPServer, the controller automatically populates this field with
	// the first configured upstream provider name. Set it explicitly to override
	// that default or to select a specific provider when multiple upstreams are
	// configured.
	// When no embedded auth server is present, the bearer token from the incoming
	// request's Authorization header is used instead.
	// +optional
	SubjectProviderName string `json:"subjectProviderName,omitempty"`
}

// RoleMapping defines a rule for mapping JWT claims to IAM roles.
// Mappings are evaluated in priority order (lower number = higher priority), and the first
// matching rule determines which IAM role to assume.
// Exactly one of Claim or Matcher must be specified.
type RoleMapping struct {
	// Claim is a simple claim value to match against
	// The claim type is specified by AWSStsConfig.RoleClaim
	// For example, if RoleClaim is "groups", this would be a group name
	// Internally compiled to a CEL expression: "<claim_value>" in claims["<role_claim>"]
	// Mutually exclusive with Matcher
	// +kubebuilder:validation:MinLength=1
	// +optional
	Claim string `json:"claim,omitempty"`

	// Matcher is a CEL expression for complex matching against JWT claims
	// The expression has access to a "claims" variable containing all JWT claims as map[string]any
	// Examples:
	//   - "admins" in claims["groups"]
	//   - claims["sub"] == "user123" && !("act" in claims)
	// An expression outside the shape rules described in
	// docs/arch/17-token-exchange-delegation.md (macros range only over
	// claims fields, no empty [] or {} literals, nesting at most 24 levels
	// deep) is rejected when the workload starts.
	// Mutually exclusive with Claim
	// +kubebuilder:validation:MinLength=1
	// +optional
	Matcher string `json:"matcher,omitempty"`

	// RoleArn is the IAM role ARN to assume when this mapping matches
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Pattern=`^arn:(aws|aws-cn|aws-us-gov):iam::\d{12}:role/[\w+=,.@\-_/]+$`
	RoleArn string `json:"roleArn"`

	// Priority determines evaluation order (lower values = higher priority)
	// Allows fine-grained control over role selection precedence
	// When omitted, this mapping has the lowest possible priority and
	// configuration order acts as tie-breaker via stable sort
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=2147483647
	// +optional
	Priority *int32 `json:"priority,omitempty"`
}

// UpstreamInjectSpec holds configuration for upstream token injection.
// This strategy injects an upstream IdP access token obtained by the embedded
// authorization server into backend requests as the Authorization: Bearer header.
type UpstreamInjectSpec struct {
	// ProviderName is the name of the upstream IdP provider whose access token
	// should be injected as the Authorization: Bearer header.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	ProviderName string `json:"providerName"`
}

// Condition types specific to MCPExternalAuthConfig and the inline embedded
// auth server config it shares with VirtualMCPServer.
const (
	// ConditionTypeIdentitySynthesized is an advisory set to True when at
	// least one OAuth2 upstream has no real-identity source configured
	// (neither userInfo nor identityFromToken). The embedded auth server
	// then synthesizes its subject from the access token, with no
	// Name/Email claims. Surfaces on resources that own the upstream
	// declaration so a missing identity source is visible in
	// `kubectl describe` instead of only in proxyrunner logs.
	ConditionTypeIdentitySynthesized = "IdentitySynthesized"

	// ConditionTypeDeprecatedInboundGrantConfiguration reports whether released
	// legacy inbound grant fields remain populated.
	ConditionTypeDeprecatedInboundGrantConfiguration = "DeprecatedInboundGrantConfiguration"
)

// Condition reasons for the deprecated inbound grant advisory.
const (
	ConditionReasonLegacyInboundGrantFields           = "LegacyInboundGrantFields"
	ConditionReasonCanonicalInboundGrantConfiguration = "CanonicalInboundGrantConfiguration"
)

// Condition reasons for ConditionTypeIdentitySynthesized.
const (
	// ConditionReasonIdentitySynthesizedActive: one or more OAuth2 upstreams
	// have neither userInfo nor identityFromToken configured. The condition
	// message names the affected upstream(s).
	ConditionReasonIdentitySynthesizedActive = "OAuth2UpstreamWithoutUserInfo"

	// ConditionReasonIdentitySynthesizedInactive: every OAuth2 upstream has
	// a real-identity source (userInfo or identityFromToken); real identity
	// is being resolved.
	ConditionReasonIdentitySynthesizedInactive = "AllUpstreamsHaveUserInfo"
)

// Condition reasons for ConditionTypeValid on OBO-typed configs. These
// literals are part of the user-facing contract — external consumers and
// downstream tooling pattern-match on them.
const (
	// ConditionReasonInvalidConfig: an obo-typed MCPExternalAuthConfig is
	// well-formed at the CRD level but fails the operator's OBO validation
	// (for example a missing tenant, client ID, client secret reference, or
	// both audience and scopes). Also used on a consuming MCPServer or
	// MCPRemoteProxy that references an obo config without oidcConfigRef.
	ConditionReasonInvalidConfig = "InvalidConfig"

	// ConditionReasonInvalidCABundle: a referenced CA bundle ConfigMap is
	// missing its key or holds content that is not a PEM certificate.
	//
	// Distinct from ConditionReasonInvalidConfig because the failing input is
	// ConfigMap *content*, which is covered by neither metadata.generation nor
	// the referenced config's spec hash. The guards that hold a terminal
	// ConditionReasonInvalidConfig steady across reconciles key off those two
	// values, so reusing that reason here would pin the failure in place even
	// after the ConfigMap is repaired.
	ConditionReasonInvalidCABundle = "InvalidCABundle"
)

// XAASpec holds configuration for the XAA (Cross-Application Access) auth strategy.
// XAA implements draft-ietf-oauth-identity-assertion-authz-grant (ID-JAG) — a
// two-step token exchange to obtain access tokens for target services:
//   - IdP exchange (RFC 8693): Exchange the user's ID token at their IdP for an ID-JAG JWT
//   - Target grant (RFC 7523): Exchange the ID-JAG at the target app's AS for an access token
type XAASpec struct {
	// IDPTokenURL is the IdP token endpoint for IdP exchange (RFC 8693).
	// Must be a valid HTTPS URL.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Pattern=`^https://.*$`
	IDPTokenURL string `json:"idpTokenUrl"`

	// IDPClientID is the OAuth client ID at the IdP for IdP exchange.
	// +optional
	IDPClientID string `json:"idpClientId,omitempty"`

	// IDPClientSecretRef references a Kubernetes Secret containing the IdP client secret.
	// +optional
	IDPClientSecretRef *SecretKeyRef `json:"idpClientSecretRef,omitempty"`

	// TargetTokenURL is the target AS token endpoint for target grant (RFC 7523).
	// +kubebuilder:validation:Required
	TargetTokenURL string `json:"targetTokenUrl"`

	// InsecureTargetTokenURL allows plain HTTP for TargetTokenURL.
	// WARNING: this is insecure and must only be set for in-cluster or
	// development/testing endpoints — never in production.
	// +optional
	InsecureTargetTokenURL bool `json:"insecureTargetTokenUrl,omitempty"`

	// TargetClientID is the OAuth client ID at the target AS for target grant.
	// ID-JAG draft §9.1 RECOMMENDS confidential clients for target grant; most
	// conformant target authorization servers will reject an unauthenticated
	// JWT-bearer grant per the §4.4.1 client_id continuity requirement.
	// +optional
	TargetClientID string `json:"targetClientId,omitempty"`

	// TargetClientSecretRef references a Kubernetes Secret for the target AS client secret.
	// +optional
	TargetClientSecretRef *SecretKeyRef `json:"targetClientSecretRef,omitempty"`

	// TargetAudience is the resource AS URL for the ID-JAG audience claim.
	// +kubebuilder:validation:Required
	TargetAudience string `json:"targetAudience"`

	// TargetResource is the RFC 8707 resource indicator sent as the `resource`
	// parameter in IdP exchange (RFC 8693, draft §4.3, OPTIONAL). It
	// identifies the target resource server — not the access-token audience, which
	// is governed by TargetAudience. For MCP backends, set to the MCP server URL.
	// Some authorization servers (e.g. Okta's early ID-JAG implementation) require
	// this parameter in practice despite the draft marking it optional — set it
	// when your IdP needs it.
	// +optional
	TargetResource string `json:"targetResource,omitempty"`

	// Scopes are the requested scopes for the XAA exchange (IdP exchange and target grant).
	// +listType=atomic
	// +optional
	Scopes []string `json:"scopes,omitempty"`

	// SubjectProviderName selects which upstream provider's ID token to use.
	// When left empty and an embedded authorization server is configured,
	// the controller automatically populates this field with the first configured
	// upstream provider name.
	// +optional
	SubjectProviderName string `json:"subjectProviderName,omitempty"`

	// SubjectTokenType is the token-type URN of the upstream subject token
	// used in IdP exchange. Defaults to "urn:ietf:params:oauth:token-type:id_token"
	// when empty.
	// +kubebuilder:validation:Enum="urn:ietf:params:oauth:token-type:id_token"
	// +optional
	SubjectTokenType string `json:"subjectTokenType,omitempty"`
}

// MCPExternalAuthConfigStatus defines the observed state of MCPExternalAuthConfig
type MCPExternalAuthConfigStatus struct {
	// Conditions represent the latest available observations of the MCPExternalAuthConfig's state
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// ObservedGeneration is the most recent generation observed for this MCPExternalAuthConfig.
	// It corresponds to the MCPExternalAuthConfig's generation, which is updated on mutation by the API Server.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// ConfigHash is a hash of the current configuration for change detection
	// +optional
	ConfigHash string `json:"configHash,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:storageversion
// +kubebuilder:subresource:status
// +kubebuilder:metadata:labels=toolhive.stacklok.dev/auto-migrate-storage-version=true
// +kubebuilder:resource:shortName=extauth;mcpextauth,categories=toolhive
// +kubebuilder:printcolumn:name="Type",type=string,JSONPath=`.spec.type`
// +kubebuilder:printcolumn:name="Valid",type=string,JSONPath=`.status.conditions[?(@.type=='Valid')].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// MCPExternalAuthConfig is the Schema for the mcpexternalauthconfigs API.
// MCPExternalAuthConfig resources are namespace-scoped and may be referenced by
// MCPServer, MCPRemoteProxy, MCPServerEntry, and VirtualMCPServer resources in
// the same namespace. Cross-namespace references are not supported for security
// and isolation reasons. Each consumer supports only a subset of authentication types.
type MCPExternalAuthConfig struct {
	metav1.TypeMeta   `json:",inline"` // nolint:revive
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   MCPExternalAuthConfigSpec   `json:"spec,omitempty"`
	Status MCPExternalAuthConfigStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// MCPExternalAuthConfigList contains a list of MCPExternalAuthConfig
type MCPExternalAuthConfigList struct {
	metav1.TypeMeta `json:",inline"` // nolint:revive
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []MCPExternalAuthConfig `json:"items"`
}

// Validate performs validation on the MCPExternalAuthConfig spec.
// This method is called by the controller during reconciliation.
//
// Note: These validations provide defense-in-depth alongside the
// +kubebuilder:validation:XValidation markers on MCPExternalAuthConfigSpec.
// CEL catches issues at API admission time, but this method also validates stored objects
// to catch any that bypassed CEL or were stored before CEL rules were added.
func (r *MCPExternalAuthConfig) Validate() error {
	// First, validate type/config consistency (defense-in-depth with CEL)
	if err := r.validateTypeConfigConsistency(); err != nil {
		return err
	}

	// Then perform type-specific complex validation
	switch r.Spec.Type {
	case ExternalAuthTypeEmbeddedAuthServer:
		return r.validateEmbeddedAuthServer()
	case ExternalAuthTypeAWSSts:
		return r.validateAWSSts()
	case ExternalAuthTypeUpstreamInject:
		if r.Spec.UpstreamInject == nil || r.Spec.UpstreamInject.ProviderName == "" {
			return fmt.Errorf("upstreamInject requires a non-empty providerName")
		}
		return nil
	case ExternalAuthTypeXAA:
		if r.Spec.XAA == nil {
			return fmt.Errorf("xaa requires configuration")
		}
		return nil
	case ExternalAuthTypeTokenExchange,
		ExternalAuthTypeHeaderInjection,
		ExternalAuthTypeBearerToken,
		ExternalAuthTypeUnauthenticated:
		// No complex validation needed for these types
		return nil
	case ExternalAuthTypeOBO:
		// Structural validation (the OBO field is set iff Type is "obo")
		// has already run via r.validateTypeConfigConsistency() at the top
		// of this method, so this arm is reached only when the structural
		// invariant holds — and the matching CEL rule on the spec catches
		// it at admission time. OBOConfig carries no required field and no
		// cross-field CEL rule: spec.obo shipped as an empty placeholder in an
		// earlier release, so a required field or a rule rejecting {} would be a
		// backward-incompatible narrowing. The kubebuilder markers check only
		// per-field shape (tenantId GUID/domain, authority URL,
		// subjectTokenProviderName, scopes/cacheSkew bounds) at admission, and
		// only for values that are present. All presence and combination
		// requirements (a tenant, a client-auth credential, at least one of
		// audience/scopes) and protocol-level checks are owned by the operator's
		// reconcile-time OBO validation (controllerutil.ValidateOBO), which maps
		// a violation to status.conditions[Valid] = False / Reason:
		// InvalidConfig. Splitting the tiers this way keeps the CRD schema
		// backward compatible with the earlier empty placeholder.
		return nil
	default:
		// Unknown type - should be caught by enum validation, but handle defensively
		return fmt.Errorf("unsupported auth type: %s", r.Spec.Type)
	}
}

// typeConfigEntry maps an ExternalAuthType to its corresponding config field presence check.
type typeConfigEntry struct {
	authType  ExternalAuthType
	fieldName string
	isSet     bool
}

// validateTypeConfigConsistency validates that the correct config is set for the selected type.
// This mirrors the CEL validation rules but provides defense-in-depth for stored objects.
//
// Each ExternalAuthType with a config sub-field is one row in the typeConfigEntry
// table, checked by a uniform biconditional in the loop below ("config set iff
// type matches"). OBO gets the same biconditional, checked before the table
// loop; the unauthenticated guard then asserts no config is set for the
// unauthenticated type. Each row still maps one-to-one onto the corresponding
// CEL XValidation rule on MCPExternalAuthConfigSpec, so a reviewer can audit
// the structural-validation contract by comparing the table against the
// markers.
// See issue #5329 for the broader discussion.
func (r *MCPExternalAuthConfig) validateTypeConfigConsistency() error {
	entries := []typeConfigEntry{
		{ExternalAuthTypeTokenExchange, "tokenExchange", r.Spec.TokenExchange != nil},
		{ExternalAuthTypeHeaderInjection, "headerInjection", r.Spec.HeaderInjection != nil},
		{ExternalAuthTypeBearerToken, "bearerToken", r.Spec.BearerToken != nil},
		{ExternalAuthTypeEmbeddedAuthServer, "embeddedAuthServer", r.Spec.EmbeddedAuthServer != nil},
		{ExternalAuthTypeAWSSts, "awsSts", r.Spec.AWSSts != nil},
		{ExternalAuthTypeUpstreamInject, "upstreamInject", r.Spec.UpstreamInject != nil},
		{ExternalAuthTypeXAA, "xaa", r.Spec.XAA != nil},
	}
	if (r.Spec.OBO == nil) == (r.Spec.Type == ExternalAuthTypeOBO) {
		return fmt.Errorf("obo configuration must be set if and only if type is 'obo'")
	}

	for _, e := range entries {
		wantSet := r.Spec.Type == e.authType
		if e.isSet != wantSet {
			return fmt.Errorf("%s configuration must be set if and only if type is '%s'", e.fieldName, e.authType)
		}
	}

	// Redundant with the per-type biconditionals above — each fires first for
	// Type=Unauthenticated with any non-nil field — but retained as a single
	// readable invariant so a contributor adding a new ExternalAuthType extends
	// the "no configuration must be set" check here too.
	if r.Spec.Type == ExternalAuthTypeUnauthenticated {
		if r.Spec.OBO != nil {
			return fmt.Errorf("no configuration must be set when type is 'unauthenticated'")
		}
		for _, e := range entries {
			if e.isSet {
				return fmt.Errorf("no configuration must be set when type is 'unauthenticated'")
			}
		}
	}

	return nil
}

// validateEmbeddedAuthServer validates embeddedAuthServer type configuration.
// This performs complex business logic validation that CEL cannot express.
func (r *MCPExternalAuthConfig) validateEmbeddedAuthServer() error {
	// Validate upstream providers
	cfg := r.Spec.EmbeddedAuthServer
	if cfg == nil {
		return nil
	}

	if len(cfg.UpstreamProviders) == 0 && len(cfg.DelegateClients) == 0 && cfg.InboundGrants == nil &&
		!hasJWTBearerTrustedIssuer(cfg.TrustedIssuers) {
		return fmt.Errorf("at least one upstream provider or inbound grant family is required")
	}
	// Note: multi-upstream is accepted at the CRD level. Consumer controllers
	// (MCPServer, MCPRemoteProxy) enforce single-upstream restrictions;
	// VirtualMCPServer allows multiple upstreams.

	// Reject an incomplete tlsListener, or an X.509 association without one.
	if err := cfg.ValidateTLSListener(); err != nil {
		return err
	}
	// Defense-in-depth with the shared runtime policy. This folds legacy and
	// canonical grant declarations before checking confidential transport and
	// trusted issuer policy.
	if err := cfg.ValidateInboundGrants(); err != nil {
		return err
	}

	// The "requires allowConfidentialClientRegistration" half is also
	// enforced by the type-level XValidation rule above (defense-in-depth,
	// same reasoning as ValidateConfidentialClientTransport). The
	// https-non-loopback-per-entry check has no CEL equivalent here since it
	// needs the loopback-hostname helper, so it lives only in Go.
	//
	// The permission-shaped half of SPIFFE trust/client-auth config (grant
	// types, scopes, resources) has no equivalent Go-level pre-check here,
	// matching the DelegateClients precedent below — a meaningful check needs
	// AllowedAudiences/ScopesSupported, which are only known once derived at
	// reconcile time. controllerutil.validateDelegateClientsAndTrustedIssuers
	// revalidates the full SPIFFE trust config (via RunConfig.Validate) once
	// those derived values exist. Only the resources-present check runs
	// earlier, inside ValidateInboundGrants.
	//
	// The checks below are admission-time-safe: they depend only on this
	// object's own spec, so they run here instead of waiting for reconcile.
	if err := cfg.ValidateSPIFFEBundleSourceTypes(); err != nil {
		return err
	}
	// Only matters once a bundle_endpoint loader exists: every non-file source is rejected above.
	if err := validateSPIFFEBundleEndpoints(cfg.SPIFFETrustDomains); err != nil {
		return err
	}
	if err := validateSPIFFEPrincipalPatternOverlap(cfg.InboundGrants); err != nil {
		return err
	}
	if err := authserver.ValidateForceConfidentialRedirectURIs(
		cfg.ForceConfidentialRedirectURIs, cfg.AllowConfidentialClientRegistration,
	); err != nil {
		return err
	}

	if err := r.validateUpstreamProviders(cfg.UpstreamProviders); err != nil {
		return err
	}
	if err := cfg.ValidateUpstreamRequired(); err != nil {
		return err
	}
	return validateTrustedIssuerCABundles(cfg.TrustedIssuers)
}

func (r *MCPExternalAuthConfig) validateUpstreamProviders(providers []UpstreamProviderConfig) error {
	seen := make(map[string]bool, len(providers))
	for i, provider := range providers {
		if seen[provider.Name] {
			return fmt.Errorf("upstreamProviders[%d]: duplicate name %q", i, provider.Name)
		}
		seen[provider.Name] = true

		if err := r.validateUpstreamProvider(i, &provider); err != nil {
			return err
		}
	}
	return nil
}

// ValidateUpstreamRequired checks UpstreamProviderConfig.Required. It is shared
// by MCPExternalAuthConfig and the inline VirtualMCPServer AuthServerConfig. An
// optional upstream must be an OIDC provider without DCR, must not be the first
// upstream, which leads every authorization chain, and must not be the
// primaryUpstreamProvider, whose token Cedar reads claims from.
//
// Only the first-upstream check is also a CEL rule (this mirrors it for stored
// objects). The other checks are Go only: as CEL rules they push the
// VirtualMCPServer CRD, which embeds this config, over the apiserver's
// estimated CEL cost budget for the whole schema.
func (c *EmbeddedAuthServerConfig) ValidateUpstreamRequired() error {
	for i := range c.UpstreamProviders {
		provider := &c.UpstreamProviders[i]
		if err := validateUpstreamProviderRequired(i, provider); err != nil {
			return err
		}
		if c.PrimaryUpstreamProvider != "" && provider.Name == c.PrimaryUpstreamProvider && !provider.IsRequired() {
			return fmt.Errorf("primaryUpstreamProvider %q must name a required upstream provider",
				c.PrimaryUpstreamProvider)
		}
	}
	return nil
}

// validateUpstreamProviderRequired checks one provider for ValidateUpstreamRequired.
func validateUpstreamProviderRequired(index int, provider *UpstreamProviderConfig) error {
	if provider.IsRequired() {
		return nil
	}
	prefix := fmt.Sprintf("upstreamProviders[%d]", index)
	if index == 0 {
		return fmt.Errorf("%s: the first upstream provider leads every authorization chain "+
			"and must not set required=false", prefix)
	}
	if provider.Type != UpstreamProviderTypeOIDC || provider.OIDCConfig == nil || provider.OIDCConfig.DCRConfig != nil {
		return fmt.Errorf("%s: required=false is only supported for type 'oidc' without dcrConfig", prefix)
	}
	return nil
}

func validateTrustedIssuerCABundles(issuers []TrustedIssuerConfig) error {
	for i := range issuers {
		if err := validateUpstreamCABundleRef(issuers[i].CABundleRef); err != nil {
			return fmt.Errorf("trustedIssuers[%d] (%q) caBundleRef: %w", i, issuers[i].IssuerURL, err)
		}
	}
	return nil
}

// validateSPIFFEBundleEndpoints rejects a structurally invalid SPIFFE Bundle
// Endpoint URL (wrong scheme, an IP-literal or loopback host, credentials,
// a query, or a fragment) at admission time. Not CEL-expressible: it needs
// real IP-literal and loopback-range detection, not a best-effort regex.
func validateSPIFFEBundleEndpoints(domains []SPIFFETrustDomainConfig) error {
	for i, domain := range domains {
		if domain.BundleSource.Type != SPIFFEBundleSourceTypeEndpoint || domain.BundleSource.Endpoint == nil {
			continue
		}
		endpoint := domain.BundleSource.Endpoint
		if err := authserver.ValidateSPIFFEBundleEndpoint(authserver.SPIFFEBundleEndpointSourceRunConfig{
			URL:     endpoint.URL,
			Profile: authserver.SPIFFEBundleEndpointProfile(endpoint.Profile),
		}); err != nil {
			return fmt.Errorf("spiffeTrustDomains[%d].bundleSource: %w", i, err)
		}
	}
	return nil
}

// ValidateSPIFFEBundleSourceTypes rejects trust domains whose bundle source
// type this build cannot load, using the same rule as RunConfig.Validate so a
// config is not reported valid while every workload that uses it fails. It
// runs at reconcile time, not in the API server.
func (c *EmbeddedAuthServerConfig) ValidateSPIFFEBundleSourceTypes() error {
	for i, domain := range c.SPIFFETrustDomains {
		if err := authserver.ValidateRuntimeSPIFFEBundleSourceType(
			fmt.Sprintf("spiffeTrustDomains[%d].bundleSource", i),
			authserver.SPIFFEBundleSourceType(domain.BundleSource.Type),
		); err != nil {
			return err
		}
	}
	return nil
}

// validateSPIFFEPrincipalPatternOverlap validates each SPIFFE client-auth
// entry's own principalPattern and resources, then rejects two entries whose
// principalPattern values overlap (e.g. a "/agent/*" wildcard and a concrete
// "/agent/one"), all at admission time. Not CEL-expressible: real overlap
// semantics need the go-spiffe parser for normalization, the same
// runtime-parser dependency this epic has deliberately kept in Go elsewhere;
// resource shape is folded in here (rather than its own top-level call) to
// keep validateEmbeddedAuthServer's own branching within the complexity
// budget, since both are per-entry, admission-time-safe checks over the same
// slice.
func validateSPIFFEPrincipalPatternOverlap(inboundGrants *InboundGrantsConfig) error {
	if inboundGrants == nil {
		return nil
	}
	entries := inboundGrants.SPIFFEClientAuth
	// Validate each entry's own pattern and resources first, in its own
	// index, so a malformed value is always attributed to the entry that
	// owns it rather than to whichever earlier index the pairwise loop below
	// happened to be comparing it against.
	for i := range entries {
		if err := authserver.ValidateSPIFFEPrincipalPattern(entries[i].PrincipalPattern); err != nil {
			return fmt.Errorf("inboundGrants.spiffeClientAuth[%d].principalPattern: %w", i, err)
		}
		if err := authserver.ValidateResourceIndicators(
			entries[i].Resources, fmt.Sprintf("inboundGrants.spiffeClientAuth[%d].resources", i),
		); err != nil {
			return err
		}
	}
	for i := range entries {
		for j := i + 1; j < len(entries); j++ {
			// Patterns were already validated above, so the error return
			// here is unreachable in practice.
			overlaps, err := authserver.SPIFFEPatternsOverlap(entries[i].PrincipalPattern, entries[j].PrincipalPattern)
			if err != nil {
				return fmt.Errorf("inboundGrants.spiffeClientAuth[%d].principalPattern: %w", i, err)
			}
			if overlaps {
				return fmt.Errorf(
					"inboundGrants.spiffeClientAuth[%d].principalPattern %q overlaps spiffeClientAuth[%d].principalPattern %q",
					i, entries[i].PrincipalPattern, j, entries[j].PrincipalPattern,
				)
			}
		}
	}
	return nil
}

// validateSPIFFEResourcesPresent requires resources on every SPIFFE
// association. The CRD rule already does at admission; this reports an object
// stored by an earlier release, which may have no resources, as invalid. It
// runs from ValidateInboundGrants, so MCPExternalAuthConfig and inline
// VirtualMCPServer configuration both report it on their own validation
// condition instead of failing later in the converter. Shape and allowlist
// checks are left to the schema and to RunConfig.Validate.
func validateSPIFFEResourcesPresent(inboundGrants *InboundGrantsConfig) error {
	if inboundGrants == nil {
		return nil
	}
	for i, association := range inboundGrants.SPIFFEClientAuth {
		if len(association.Resources) == 0 {
			return fmt.Errorf("inboundGrants.spiffeClientAuth[%d].resources is required", i)
		}
	}
	return nil
}

func hasJWTBearerTrustedIssuer(issuers []TrustedIssuerConfig) bool {
	return slices.ContainsFunc(issuers, func(issuer TrustedIssuerConfig) bool {
		return issuer.JWTBearerGrant != nil
	})
}

// buildTrustedIssuerConfigs converts CRD entries to the authoritative runtime
// type without sharing caller-owned slices.
func buildTrustedIssuerConfigs(issuers []TrustedIssuerConfig) []tokenexchange.TrustedIssuer {
	configs := make([]tokenexchange.TrustedIssuer, len(issuers))
	for i, issuer := range issuers {
		configs[i] = tokenexchange.TrustedIssuer{
			Name:                   issuer.Name,
			IssuerURL:              issuer.IssuerURL,
			ExpectedAudience:       issuer.ExpectedAudience,
			JWKSURL:                issuer.JWKSURL,
			InsecureAllowHTTP:      issuer.InsecureAllowHTTP,
			AllowPrivateIPs:        issuer.AllowPrivateIPs,
			ActorClaim:             issuer.ActorClaim,
			AllowedActors:          slices.Clone(issuer.AllowedActors),
			ActorMatcher:           issuer.ActorMatcher,
			AllowedDelegateClients: slices.Clone(issuer.AllowedDelegateClients),
			AllowMayAct:            issuer.AllowMayAct,
			JWTBearerGrant:         BuildJWTBearerGrantPolicy(issuer.JWTBearerGrant),
		}
	}
	return configs
}

// BuildJWTBearerSubjectBindings converts CRD subject bindings to the runtime
// type without sharing caller-owned slices or pointers. It is the only CRD
// binding converter: the legacy and canonical paths both call it.
func BuildJWTBearerSubjectBindings(bindings []JWTBearerSubjectBinding) []tokenexchange.JWTBearerSubjectBinding {
	converted := make([]tokenexchange.JWTBearerSubjectBinding, len(bindings))
	for i, binding := range bindings {
		converted[i] = tokenexchange.JWTBearerSubjectBinding{
			Subject:          binding.Subject,
			AllowedResources: slices.Clone(binding.AllowedResources),
			Scopes:           slices.Clone(binding.Scopes),
		}
		if binding.Claim != nil {
			converted[i].Claim = &tokenexchange.JWTBearerClaimMatch{Name: binding.Claim.Name, Value: binding.Claim.Value}
		}
	}
	return converted
}

// BuildJWTBearerGrantPolicy converts the CRD's JWT-bearer grant config to the
// runtime policy type without sharing caller-owned slices. Reconcile-time
// validation and the legacy trustedIssuers RunConfig path use it. The canonical
// inboundGrants path builds its RunConfig policy in buildInboundGrantsRunConfig
// (controllerutil), so a new policy field must be copied in both places.
func BuildJWTBearerGrantPolicy(grant *JWTBearerGrantConfig) *tokenexchange.JWTBearerGrantPolicy {
	if grant == nil {
		return nil
	}
	policy := &tokenexchange.JWTBearerGrantPolicy{
		SubjectBindings:    BuildJWTBearerSubjectBindings(grant.SubjectBindings),
		AcceptedAudiences:  slices.Clone(grant.AcceptedAudiences),
		SingleTenantIssuer: grant.SingleTenantIssuer,
	}
	if grant.TenantClaim != nil {
		policy.TenantClaim = &tokenexchange.JWTBearerClaimMatch{Name: grant.TenantClaim.Name, Value: grant.TenantClaim.Value}
	}
	if grant.MaxAssertionAge != nil {
		policy.MaxAssertionAge = grant.MaxAssertionAge.Duration.String()
	}
	if grant.AcceptedAssertionTypes != nil {
		policy.AcceptedAssertionTypes = make([]tokenexchange.JWTBearerAssertionType, len(grant.AcceptedAssertionTypes))
		for i, assertionType := range grant.AcceptedAssertionTypes {
			policy.AcceptedAssertionTypes[i] = tokenexchange.JWTBearerAssertionType(assertionType)
		}
	}
	return policy
}

// validateUpstreamProvider validates a single upstream provider configuration.
// The discriminator check mirrors the combined CEL XValidation rule on
// UpstreamProviderConfig: a single boolean test produces a single message that
// matches what admission emits, so reconcile-time and admission-time errors
// stay aligned.
func (*MCPExternalAuthConfig) validateUpstreamProvider(index int, provider *UpstreamProviderConfig) error {
	prefix := fmt.Sprintf("upstreamProviders[%d]", index)

	typeOK := provider.Type == UpstreamProviderTypeOIDC || provider.Type == UpstreamProviderTypeOAuth2
	configOK := (provider.Type == UpstreamProviderTypeOIDC && provider.OIDCConfig != nil && provider.OAuth2Config == nil) ||
		(provider.Type == UpstreamProviderTypeOAuth2 && provider.OAuth2Config != nil && provider.OIDCConfig == nil)
	if !typeOK || !configOK {
		return fmt.Errorf("%s: type must be 'oidc' or 'oauth2'; oidcConfig must be set when type is 'oidc' "+
			"and oauth2Config must be set when type is 'oauth2' (and the other must not be set)", prefix)
	}

	if err := validateUpstreamProviderCABundle(prefix, provider); err != nil {
		return err
	}

	if err := validateUpstreamProviderTypeConfig(prefix, provider); err != nil {
		return err
	}

	// Validate additionalAuthorizationParams does not contain reserved keys
	if err := ValidateAdditionalAuthorizationParams(prefix, provider.AdditionalAuthorizationParams()); err != nil {
		return err
	}

	// Validate additionalTokenParams does not contain reserved keys
	return ValidateAdditionalTokenParams(prefix, provider.AdditionalTokenParams())
}

// validateUpstreamProviderTypeConfig runs the checks that only apply to the
// provider's declared type. Split out of validateUpstreamProvider to keep that
// function under the cyclomatic limit, in the same shape as
// validateUpstreamProviderCABundle below.
func validateUpstreamProviderTypeConfig(prefix string, provider *UpstreamProviderConfig) error {
	// The discriminator checked by the caller guarantees the type-matched
	// config is non-nil here.
	switch provider.Type {
	case UpstreamProviderTypeOIDC:
		if err := ValidateOIDCDCRConfig(provider.OIDCConfig); err != nil {
			return fmt.Errorf("%s: %w", prefix, err)
		}
	case UpstreamProviderTypeOAuth2:
		if err := ValidateOAuth2DCRConfig(provider.OAuth2Config); err != nil {
			return fmt.Errorf("%s: %w", prefix, err)
		}
		if err := validateOAuth2UpstreamConfig(provider.OAuth2Config); err != nil {
			return fmt.Errorf("%s: %w", prefix, err)
		}
	}
	return nil
}

func validateUpstreamProviderCABundle(prefix string, provider *UpstreamProviderConfig) error {
	field := "oidcConfig.caBundleRef"
	if provider.Type == UpstreamProviderTypeOAuth2 {
		field = "oauth2Config.caBundleRef"
	}
	if err := validateUpstreamCABundleRef(provider.CABundleRef()); err != nil {
		return fmt.Errorf("%s: %s: %w", prefix, field, err)
	}
	return nil
}

// Length caps for DCR-related string fields. Mirror the
// +kubebuilder:validation:MaxLength markers on DCRUpstreamConfig so that
// ValidateOAuth2DCRConfig is a true reconcile-time backstop for length
// constraints, not just for the XOR rules.
const (
	// MaxDCRURLLength matches the MaxLength marker on
	// DCRUpstreamConfig.DiscoveryURL and DCRUpstreamConfig.RegistrationEndpoint.
	MaxDCRURLLength = 2048

	// MaxSoftwareStatementLength matches the MaxLength marker on
	// DCRUpstreamConfig.SoftwareStatement.
	MaxSoftwareStatementLength = 16384

	// MaxDCRClientNameLength matches the MaxLength marker on
	// DCRUpstreamConfig.ClientName.
	MaxDCRClientNameLength = 256
)

// validateUpstreamCABundleRef validates the source shape shared by OIDC and
// OAuth2 upstream CA bundles. ConfigMap existence and key contents are
// resolved by Kubernetes when the generated Pod is scheduled.
func validateUpstreamCABundleRef(ref *CABundleSource) error {
	if ref == nil {
		return nil
	}
	if ref.ConfigMapRef == nil {
		return fmt.Errorf("configMapRef must be specified")
	}
	if ref.ConfigMapRef.Name == "" {
		return fmt.Errorf("configMapRef.name must not be empty")
	}
	return nil
}

// ValidateOIDCDCRConfig enforces OIDC client/DCR exclusivity and DCR field
// limits. OIDC permits an empty endpoint selector because the issuer-derived
// well-known discovery URL is used at runtime.
func ValidateOIDCDCRConfig(cfg *OIDCUpstreamConfig) error {
	hasClientID := cfg.ClientID != ""
	hasDCR := cfg.DCRConfig != nil
	if hasClientID == hasDCR {
		return fmt.Errorf("oidcConfig: exactly one of clientId or dcrConfig must be set")
	}
	if !hasDCR {
		return nil
	}
	if cfg.ClientSecretRef != nil {
		return fmt.Errorf(
			"oidcConfig: clientSecretRef must not be set when dcrConfig is set; " +
				"the client_secret is obtained at runtime via Dynamic Client Registration")
	}
	if cfg.DCRConfig.DiscoveryURL != "" && cfg.DCRConfig.RegistrationEndpoint != "" {
		return fmt.Errorf("oidcConfig.dcrConfig: at most one of discoveryUrl or registrationEndpoint may be set")
	}
	if l := len(cfg.DCRConfig.DiscoveryURL); l > MaxDCRURLLength {
		return fmt.Errorf("oidcConfig.dcrConfig.discoveryUrl: length %d exceeds maximum %d", l, MaxDCRURLLength)
	}
	if l := len(cfg.DCRConfig.RegistrationEndpoint); l > MaxDCRURLLength {
		return fmt.Errorf("oidcConfig.dcrConfig.registrationEndpoint: length %d exceeds maximum %d", l, MaxDCRURLLength)
	}
	if l := len(cfg.DCRConfig.SoftwareStatement); l > MaxSoftwareStatementLength {
		return fmt.Errorf("oidcConfig.dcrConfig.softwareStatement: length %d exceeds maximum %d", l, MaxSoftwareStatementLength)
	}
	if err := registration.ValidateClientName(cfg.DCRConfig.ClientName); err != nil {
		return fmt.Errorf("oidcConfig.dcrConfig.clientName: %w", err)
	}
	return nil
}

// ValidateOAuth2DCRConfig enforces the mutual exclusivity between ClientID and
// DCRConfig, between ClientSecretRef and DCRConfig, and (when DCRConfig is
// present) between DiscoveryURL and RegistrationEndpoint. It also enforces the
// MaxLength caps declared on DCRUpstreamConfig so reconcile-time matches
// admission-time. These rules mirror the CEL validation on OAuth2UpstreamConfig
// and DCRUpstreamConfig and provide defense-in-depth for stored objects (e.g.,
// objects stored before CEL rules were added or validated through code paths
// that bypass admission).
//
// Errors are scoped to "oauth2Config[.dcrConfig[.field]]" so callers can wrap
// with their own outer scope (e.g. "upstreamProviders[i]: %w" or
// "upstream %q: %w") without duplicating the field name.
//
// Exported so the controllerutil conversion layer can reuse the same
// invariants when building runtime configs, rejecting malformed objects at
// reconcile time rather than waiting until the authserver process parses them.
func ValidateOAuth2DCRConfig(cfg *OAuth2UpstreamConfig) error {
	hasClientID := cfg.ClientID != ""
	hasDCR := cfg.DCRConfig != nil

	if hasClientID == hasDCR {
		return fmt.Errorf("oauth2Config: exactly one of clientId or dcrConfig must be set")
	}

	if !hasDCR {
		return nil
	}

	if cfg.ClientSecretRef != nil {
		return fmt.Errorf(
			"oauth2Config: clientSecretRef must not be set when dcrConfig is set; " +
				"the client_secret is obtained at runtime via Dynamic Client Registration")
	}

	hasDiscoveryURL := cfg.DCRConfig.DiscoveryURL != ""
	hasRegistrationEndpoint := cfg.DCRConfig.RegistrationEndpoint != ""
	if hasDiscoveryURL == hasRegistrationEndpoint {
		return fmt.Errorf("oauth2Config.dcrConfig: exactly one of discoveryUrl or registrationEndpoint must be set")
	}

	if l := len(cfg.DCRConfig.DiscoveryURL); l > MaxDCRURLLength {
		return fmt.Errorf("oauth2Config.dcrConfig.discoveryUrl: length %d exceeds maximum %d", l, MaxDCRURLLength)
	}
	if l := len(cfg.DCRConfig.RegistrationEndpoint); l > MaxDCRURLLength {
		return fmt.Errorf("oauth2Config.dcrConfig.registrationEndpoint: length %d exceeds maximum %d", l, MaxDCRURLLength)
	}
	if l := len(cfg.DCRConfig.SoftwareStatement); l > MaxSoftwareStatementLength {
		return fmt.Errorf(
			"oauth2Config.dcrConfig.softwareStatement: length %d exceeds maximum %d",
			l, MaxSoftwareStatementLength)
	}
	if err := registration.ValidateClientName(cfg.DCRConfig.ClientName); err != nil {
		return fmt.Errorf("oauth2Config.dcrConfig.clientName: %w", err)
	}
	return nil
}

// validateOAuth2UpstreamConfig validates OAuth2-specific upstream provider configuration
// beyond the DCR / ClientID constraints handled by ValidateOAuth2DCRConfig. Errors are
// scoped to "oauth2Config[.field]" so callers can wrap with their own outer scope (e.g.
// "upstreamProviders[i]: %w") without duplicating the field name, matching the contract
// of ValidateOAuth2DCRConfig.
func validateOAuth2UpstreamConfig(cfg *OAuth2UpstreamConfig) error {
	if cfg.IdentityFromToken != nil && cfg.IdentityFromToken.SubjectPath == "" {
		return fmt.Errorf("oauth2Config.identityFromToken.subjectPath must not be empty when identityFromToken is set")
	}
	return nil
}

// AdditionalAuthorizationParams returns the additional authorization parameters
// from whichever upstream config is set, or nil if none.
func (p *UpstreamProviderConfig) AdditionalAuthorizationParams() map[string]string {
	if p.OIDCConfig != nil {
		return p.OIDCConfig.AdditionalAuthorizationParams
	}
	if p.OAuth2Config != nil {
		return p.OAuth2Config.AdditionalAuthorizationParams
	}
	return nil
}

// AdditionalTokenParams returns the additional token-request parameters
// from whichever upstream config is set, or nil if none.
func (p *UpstreamProviderConfig) AdditionalTokenParams() map[string]string {
	if p.OIDCConfig != nil {
		return p.OIDCConfig.AdditionalTokenParams
	}
	if p.OAuth2Config != nil {
		return p.OAuth2Config.AdditionalTokenParams
	}
	return nil
}

// CABundleRef returns the CA bundle reference for the provider's configured
// type, or nil when the type-matched config or the reference is absent.
func (p *UpstreamProviderConfig) CABundleRef() *CABundleSource {
	switch p.Type {
	case UpstreamProviderTypeOIDC:
		if p.OIDCConfig != nil {
			return p.OIDCConfig.CABundleRef
		}
	case UpstreamProviderTypeOAuth2:
		if p.OAuth2Config != nil {
			return p.OAuth2Config.CABundleRef
		}
	}
	return nil
}

// SyntheticIdentityUpstreams returns the names of OAuth2 upstreams running
// in synthesis mode (neither userInfo nor identityFromToken configured),
// sorted lexically for deterministic condition messages. OIDC upstreams are
// skipped — they always have an ID-token-derived subject. Upstreams with
// identityFromToken are also skipped — the subject is extracted from the
// token response, not synthesized. Source of truth for the
// ConditionTypeIdentitySynthesized advisory.
func (c *EmbeddedAuthServerConfig) SyntheticIdentityUpstreams() []string {
	if c == nil {
		return nil
	}
	var names []string
	for i := range c.UpstreamProviders {
		p := &c.UpstreamProviders[i]
		if p.Type != UpstreamProviderTypeOAuth2 || p.OAuth2Config == nil {
			continue
		}
		if p.OAuth2Config.UserInfo == nil && p.OAuth2Config.IdentityFromToken == nil {
			names = append(names, p.Name)
		}
	}
	sort.Strings(names)
	return names
}

// ValidateAdditionalAuthorizationParams checks that no reserved OAuth2 parameters
// are present in the additional authorization params map.
func ValidateAdditionalAuthorizationParams(prefix string, params map[string]string) error {
	if err := oauthparams.Validate(params); err != nil {
		return fmt.Errorf("%s.additionalAuthorizationParams: %w", prefix, err)
	}
	return nil
}

// ValidateAdditionalTokenParams checks that no reserved OAuth2 token-request
// parameters are present in the additional token params map.
func ValidateAdditionalTokenParams(prefix string, params map[string]string) error {
	if err := oauthparams.ValidateTokenParams(params); err != nil {
		return fmt.Errorf("%s.additionalTokenParams: %w", prefix, err)
	}
	return nil
}

// validateAWSSts validates awsSts type configuration.
// This performs complex business logic validation that CEL cannot express.
func (r *MCPExternalAuthConfig) validateAWSSts() error {
	cfg := r.Spec.AWSSts
	if cfg == nil {
		return nil
	}

	// Region is required
	if cfg.Region == "" {
		return fmt.Errorf("awsSts.region is required")
	}

	// At least one of fallbackRoleArn or roleMappings must be configured
	// Both can be set: fallbackRoleArn is used when no mapping matches
	hasRoleArn := cfg.FallbackRoleArn != ""
	hasRoleMappings := len(cfg.RoleMappings) > 0

	if !hasRoleArn && !hasRoleMappings {
		return fmt.Errorf("awsSts: at least one of fallbackRoleArn or roleMappings must be configured")
	}

	// Validate role mappings if present
	for i, mapping := range cfg.RoleMappings {
		if mapping.RoleArn == "" {
			return fmt.Errorf("awsSts.roleMappings[%d].roleArn is required", i)
		}
		// Exactly one of claim or matcher must be set
		if mapping.Claim == "" && mapping.Matcher == "" {
			return fmt.Errorf("awsSts.roleMappings[%d]: exactly one of claim or matcher must be set", i)
		}
		if mapping.Claim != "" && mapping.Matcher != "" {
			return fmt.Errorf("awsSts.roleMappings[%d]: claim and matcher are mutually exclusive", i)
		}
	}

	// Validate session duration if set
	// Bounds match AWS STS limits: 900s (15 min) to 43200s (12 hours)
	if cfg.SessionDuration != nil {
		duration := *cfg.SessionDuration
		const (
			minSessionDuration int32 = 900   // 15 minutes
			maxSessionDuration int32 = 43200 // 12 hours
		)
		if duration < minSessionDuration || duration > maxSessionDuration {
			return fmt.Errorf("awsSts.sessionDuration must be between %d and %d seconds",
				minSessionDuration, maxSessionDuration)
		}
	}

	return nil
}

func init() {
	SchemeBuilder.Register(&MCPExternalAuthConfig{}, &MCPExternalAuthConfigList{})
}
