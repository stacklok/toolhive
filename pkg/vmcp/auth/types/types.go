// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package types provides shared auth-related types for Virtual MCP Server.
//
// This package is designed as a leaf package with no dependencies on other
// pkg/vmcp/* packages, breaking potential import cycles between config,
// strategies, and other auth-related packages.
//
// Types defined here include:
//   - Strategy type constants (StrategyTypeUnauthenticated, etc.)
//   - Backend auth configuration structs (BackendAuthStrategy, etc.)
package types

import "errors"

// ErrUpstreamTokenNotFound is returned when a required upstream provider token
// is absent or empty in the identity's UpstreamTokens or UpstreamIDTokens map.
var ErrUpstreamTokenNotFound = errors.New("upstream token not found")

// ErrDirectCredentialNotForwardable is returned when an outgoing strategy
// attempts to forward or present a direct identity's own-provider token in a
// role other than an exchange subject token (for example upstream_inject or xaa).
var ErrDirectCredentialNotForwardable = errors.New("direct credential cannot be forwarded")

// Strategy type identifiers used to identify authentication strategies.
const (
	// StrategyTypeUnauthenticated identifies the unauthenticated strategy.
	// This strategy performs no authentication and is used when a backend
	// requires no authentication.
	StrategyTypeUnauthenticated = "unauthenticated"

	// StrategyTypeHeaderInjection identifies the header injection strategy.
	// This strategy injects a static header value into request headers.
	StrategyTypeHeaderInjection = "header_injection"

	// StrategyTypeTokenExchange identifies the token exchange strategy.
	// This strategy exchanges an incoming token for a new token to use
	// when authenticating to the backend service.
	StrategyTypeTokenExchange = "token_exchange"

	// StrategyTypeUpstreamInject identifies the upstream inject strategy.
	// This strategy injects an upstream IDP token obtained by the embedded
	// authorization server into requests to the backend service.
	StrategyTypeUpstreamInject = "upstream_inject"

	// StrategyTypeAwsSts identifies the AWS STS authentication strategy.
	// This strategy exchanges incoming tokens for AWS STS temporary credentials
	// and signs requests using SigV4.
	StrategyTypeAwsSts = "aws_sts"

	// StrategyTypeOBO identifies the Microsoft Entra on-behalf-of (OBO)
	// authentication strategy.
	StrategyTypeOBO = "obo"

	// StrategyTypeXAA identifies the XAA (Cross-Application Access) strategy.
	// This strategy implements cross-application access using the Identity
	// Assertion JWT Authorization Grant (draft-ietf-oauth-identity-assertion-authz-grant,
	// also known as ID-JAG). It performs a two-step token exchange:
	// (A) exchange an ID token for an ID-JAG at the IdP, then
	// (B) exchange the ID-JAG for an access token at the target AS.
	StrategyTypeXAA = "xaa"

	// StrategyTypeDiscovered marks an outgoingAuth.backends entry that defers to
	// the auth the backend's own workload references (its externalAuthConfigRef).
	// It is a configuration marker, not a runtime strategy: it is only valid as a
	// per-backend entry when outgoingAuth.source is "discovered", and
	// OutgoingAuthConfig.ApplyToBackend replaces it before the backend is used. No
	// strategy is ever registered under this name.
	StrategyTypeDiscovered = "discovered"
)

// BackendAuthStrategy defines how to authenticate to a specific backend.
//
// This struct provides type-safe configuration for different authentication strategies
// using HeaderInjection or TokenExchange fields based on the Type field.
// +kubebuilder:object:generate=true
// +gendoc
type BackendAuthStrategy struct {
	// Type is the auth strategy: "unauthenticated", "header_injection", "token_exchange", "upstream_inject", "aws_sts", "obo", "xaa"
	Type string `json:"type" yaml:"type"`

	// HeaderInjection contains configuration for header injection auth strategy.
	// Used when Type = "header_injection".
	HeaderInjection *HeaderInjectionConfig `json:"headerInjection,omitempty" yaml:"headerInjection,omitempty"`

	// TokenExchange contains configuration for token exchange auth strategy.
	// Used when Type = "token_exchange".
	TokenExchange *TokenExchangeConfig `json:"tokenExchange,omitempty" yaml:"tokenExchange,omitempty"`

	// UpstreamInject contains configuration for upstream inject auth strategy.
	// Used when Type = "upstream_inject".
	UpstreamInject *UpstreamInjectConfig `json:"upstreamInject,omitempty" yaml:"upstreamInject,omitempty"`

	// AwsSts contains configuration for AWS STS auth strategy.
	// Used when Type = "aws_sts".
	AwsSts *AwsStsConfig `json:"awsSts,omitempty" yaml:"awsSts,omitempty"`

	// OBO contains configuration for on-behalf-of (OBO) auth strategy.
	// Used when Type = "obo".
	OBO *OBOConfig `json:"obo,omitempty" yaml:"obo,omitempty"`

	// XAA contains configuration for XAA (Cross-Application Access) auth strategy.
	// Used when Type = "xaa".
	XAA *XAAConfig `json:"xaa,omitempty" yaml:"xaa,omitempty"`
}

// HeaderInjectionConfig configures the header injection auth strategy.
// This strategy injects a static or environment-sourced header value into requests.
// +kubebuilder:object:generate=true
// +gendoc
type HeaderInjectionConfig struct {
	// HeaderName is the name of the header to inject (e.g., "Authorization").
	HeaderName string `json:"headerName" yaml:"headerName"`

	// HeaderValue is the static header value to inject.
	// Either HeaderValue or HeaderValueEnv should be set, not both.
	HeaderValue string `json:"headerValue,omitempty" yaml:"headerValue,omitempty"`

	// HeaderValueEnv is the environment variable name containing the header value.
	// The value will be resolved at runtime from this environment variable.
	// Either HeaderValue or HeaderValueEnv should be set, not both.
	HeaderValueEnv string `json:"headerValueEnv,omitempty" yaml:"headerValueEnv,omitempty"`
}

// TokenExchangeConfig configures the OAuth 2.0 token exchange auth strategy.
// This strategy exchanges incoming tokens for backend-specific tokens using RFC 8693.
// +kubebuilder:object:generate=true
// +gendoc
type TokenExchangeConfig struct {
	// TokenURL is the OAuth token endpoint URL for token exchange.
	TokenURL string `json:"tokenUrl" yaml:"tokenUrl"`

	// ClientID is the OAuth client ID for the token exchange request.
	ClientID string `json:"clientId,omitempty" yaml:"clientId,omitempty"`

	// ClientSecret is the OAuth client secret (use ClientSecretEnv for security).
	//nolint:gosec // G117: field legitimately holds sensitive data
	ClientSecret string `json:"clientSecret,omitempty" yaml:"clientSecret,omitempty"`

	// ClientSecretEnv is the environment variable name containing the client secret.
	// The value will be resolved at runtime from this environment variable.
	ClientSecretEnv string `json:"clientSecretEnv,omitempty" yaml:"clientSecretEnv,omitempty"`

	// Audience is the target audience for the exchanged token.
	Audience string `json:"audience,omitempty" yaml:"audience,omitempty"`

	// Scopes are the requested scopes for the exchanged token.
	// +listType=atomic
	Scopes []string `json:"scopes,omitempty" yaml:"scopes,omitempty"`

	// SubjectTokenType is the token type of the incoming subject token.
	// Defaults to "urn:ietf:params:oauth:token-type:access_token" if not specified.
	SubjectTokenType string `json:"subjectTokenType,omitempty" yaml:"subjectTokenType,omitempty"`

	// SubjectProviderName selects the provider for the exchange subject token.
	// An unnamed provider, or a direct identity's own provider, uses Identity.Token.
	// The direct token is not stored in Identity.UpstreamTokens or Identity.UpstreamIDTokens.
	// Other named providers use the delegated credential reader on the delegated
	// route and Identity.UpstreamTokens on the other supported routes.
	// When left empty and an embedded authorization server is configured, the system
	// automatically populates this field with the first configured upstream provider name.
	// Set it explicitly to override that default or to select a specific provider when
	// multiple upstreams are configured.
	SubjectProviderName string `json:"subjectProviderName,omitempty" yaml:"subjectProviderName,omitempty"`
}

// UpstreamInjectConfig configures the upstream inject auth strategy.
// This strategy uses the embedded authorization server to obtain and inject
// upstream IDP tokens into backend requests.
// +kubebuilder:object:generate=true
// +gendoc
type UpstreamInjectConfig struct {
	// ProviderName is the name of the upstream provider configured in the
	// embedded authorization server. Must match an entry in AuthServer.Upstreams.
	// On the direct route, the own-provider token stays in Identity.Token, not
	// in either upstream token map, and upstream_inject refuses that provider
	// with ErrDirectCredentialNotForwardable.
	ProviderName string `json:"providerName" yaml:"providerName"`
}

// RoleMapping defines a rule for mapping JWT claims to IAM roles.
// Mappings are evaluated in priority order (lower number = higher priority).
// +kubebuilder:object:generate=true
// +gendoc
type RoleMapping struct {
	// Claim is a simple claim value to match against the RoleClaim field.
	Claim string `json:"claim,omitempty" yaml:"claim,omitempty"`

	// Matcher is a CEL expression for complex matching against JWT claims.
	// An expression outside the shape rules described in
	// docs/arch/17-token-exchange-delegation.md (macros range only over
	// claims fields, no empty [] or {} literals, nesting at most 24 levels
	// deep) is rejected when the role mapper is built.
	Matcher string `json:"matcher,omitempty" yaml:"matcher,omitempty"`

	// RoleArn is the IAM role ARN to assume when this mapping matches.
	RoleArn string `json:"roleArn" yaml:"roleArn"`

	// Priority determines evaluation order (lower values = higher priority).
	// Mirrors awssts.RoleMapping.Priority, which is *int because the role mapper
	// uses math.MaxInt for nil-priority semantics in effectivePriority.
	Priority *int `json:"priority,omitempty" yaml:"priority,omitempty"`
}

// OBOConfig configures the on-behalf-of (OBO) authentication strategy.
// This strategy uses the Entra jwt-bearer / on_behalf_of grant to exchange
// the incoming user token for a backend-scoped token on behalf of the user.
//
// Field names follow the OBO runtime contract (obo.MiddlewareParameters),
// not the RFC-8693 TokenExchangeConfig, because OBO uses a distinct Entra-specific grant.
// +kubebuilder:object:generate=true
// +gendoc
type OBOConfig struct {
	// TokenURL is the Entra token endpoint URL for the OBO exchange.
	// +kubebuilder:validation:Required
	TokenURL string `json:"tokenUrl" yaml:"tokenUrl"`

	// ClientID is the OAuth client ID for the OBO request.
	ClientID string `json:"clientId,omitempty" yaml:"clientId,omitempty"`

	// ClientSecret is the OAuth client secret (use ClientSecretEnv for security).
	//nolint:gosec // G117: field legitimately holds sensitive data
	ClientSecret string `json:"clientSecret,omitempty" yaml:"clientSecret,omitempty"`

	// ClientSecretEnv is the environment variable name containing the client secret.
	// The value will be resolved at runtime from this environment variable.
	ClientSecretEnv string `json:"clientSecretEnv,omitempty" yaml:"clientSecretEnv,omitempty"`

	// Audience is the backend resource (Application ID URI or client ID) for the
	// exchanged token. Used when Scopes is empty, sent to Entra as
	// <audience>/.default (see exchange.Target).
	Audience string `json:"audience,omitempty" yaml:"audience,omitempty"`

	// Scopes are the requested scopes for the exchanged token.
	// +listType=atomic
	Scopes []string `json:"scopes,omitempty" yaml:"scopes,omitempty"`

	// SubjectTokenProviderName selects the provider for the OBO assertion token.
	// An unnamed provider, or a direct identity's own provider, uses Identity.Token.
	// The direct token is not stored in Identity.UpstreamTokens or Identity.UpstreamIDTokens.
	// Other named providers use the delegated credential reader on the delegated
	// route and Identity.UpstreamTokens on the other supported routes. Behind an embedded
	// auth server an omitted value defaults to its upstream provider, and is an
	// error when it has more than one (see DefaultSubjectProviderName).
	// Matches the operator CRD's SubjectTokenProviderName field; the OBO
	// converter maps it to the runtime contract without renaming.
	SubjectTokenProviderName string `json:"subjectTokenProviderName,omitempty" yaml:"subjectTokenProviderName,omitempty"`

	// CacheSkewSeconds is the number of seconds to subtract from a cached token's
	// expiry when deciding whether to refresh it. When nil or zero the token
	// cache's default skew (60 seconds) applies; negative values are rejected.
	// The int32 type caps it at math.MaxInt32, the bound the operator enforces
	// on the CRD's CacheSkew.
	// The operator CRD stores this as CacheSkew *metav1.Duration and converts it
	// to an integer-seconds value for the vMCP runtime contract.
	// +kubebuilder:validation:Minimum=-2147483648
	// +kubebuilder:validation:Maximum=2147483647
	CacheSkewSeconds *int32 `json:"cacheSkewSeconds,omitempty" yaml:"cacheSkewSeconds,omitempty"`
}

// AwsStsConfig configures AWS STS authentication with SigV4 request signing.
// This strategy exchanges incoming tokens for AWS STS temporary credentials.
// +kubebuilder:object:generate=true
// +gendoc
type AwsStsConfig struct {
	// Region is the AWS region for the STS endpoint and service.
	Region string `json:"region" yaml:"region"`

	// Service is the AWS service name for SigV4 signing.
	Service string `json:"service,omitempty" yaml:"service,omitempty"`

	// FallbackRoleArn is the IAM role ARN to assume when no role mappings match.
	FallbackRoleArn string `json:"fallbackRoleArn,omitempty" yaml:"fallbackRoleArn,omitempty"`

	// RoleMappings defines claim-based role selection rules.
	// +listType=atomic
	RoleMappings []RoleMapping `json:"roleMappings,omitempty" yaml:"roleMappings,omitempty"`

	// RoleClaim is the JWT claim to use for role mapping evaluation.
	RoleClaim string `json:"roleClaim,omitempty" yaml:"roleClaim,omitempty"`

	// SessionDuration is the duration in seconds for the STS session.
	// +kubebuilder:validation:Minimum=-2147483648
	// +kubebuilder:validation:Maximum=2147483647
	SessionDuration *int32 `json:"sessionDuration,omitempty" yaml:"sessionDuration,omitempty"`

	// SessionNameClaim is the JWT claim to use for the role session name.
	SessionNameClaim string `json:"sessionNameClaim,omitempty" yaml:"sessionNameClaim,omitempty"`

	// SubjectProviderName selects the provider for the web identity token used by
	// AssumeRoleWithWebIdentity. An unnamed provider, or a direct identity's own
	// provider, uses Identity.Token. The direct token is not stored in
	// Identity.UpstreamTokens or Identity.UpstreamIDTokens. Other named providers
	// use the delegated credential reader or Identity.UpstreamTokens, depending
	// on the route.
	SubjectProviderName string `json:"subjectProviderName,omitempty" yaml:"subjectProviderName,omitempty"`
}

// XAAConfig configures the XAA (Cross-Application Access) auth strategy.
// XAA implements draft-ietf-oauth-identity-assertion-authz-grant (ID-JAG) as a
// two-step flow:
//   - IdP exchange (RFC 8693): Exchange the user's ID token at their IdP for an ID-JAG JWT
//   - Target grant (RFC 7523): Exchange the ID-JAG at the target app's AS for an access token
//
// +kubebuilder:object:generate=true
// +gendoc
type XAAConfig struct {
	// IDPTokenURL is the IdP token endpoint for IdP exchange (RFC 8693 exchange).
	IDPTokenURL string `json:"idpTokenUrl" yaml:"idpTokenUrl"`

	// IDPClientID is the OAuth client ID at the IdP for IdP exchange.
	IDPClientID string `json:"idpClientId,omitempty" yaml:"idpClientId,omitempty"`

	// IDPClientSecret is the client secret at the IdP for IdP exchange.
	//nolint:gosec // G101: field legitimately holds sensitive data
	IDPClientSecret string `json:"idpClientSecret,omitempty" yaml:"idpClientSecret,omitempty"`

	// IDPClientSecretEnv is the env var containing the IdP client secret.
	IDPClientSecretEnv string `json:"idpClientSecretEnv,omitempty" yaml:"idpClientSecretEnv,omitempty"`

	// TargetTokenURL is the target AS token endpoint for target grant (JWT Bearer grant).
	TargetTokenURL string `json:"targetTokenUrl" yaml:"targetTokenUrl"`

	// InsecureTargetTokenURL allows plain HTTP for TargetTokenURL.
	// WARNING: this is insecure and must only be set for in-cluster or
	// development/testing endpoints — never in production.
	InsecureTargetTokenURL bool `json:"insecureTargetTokenUrl,omitempty" yaml:"insecureTargetTokenUrl,omitempty"`

	// TargetClientID is the OAuth client ID at the target AS for target grant.
	TargetClientID string `json:"targetClientId,omitempty" yaml:"targetClientId,omitempty"`

	// TargetClientSecret is the client secret at the target AS for target grant.
	//nolint:gosec // G101: field legitimately holds sensitive data
	TargetClientSecret string `json:"targetClientSecret,omitempty" yaml:"targetClientSecret,omitempty"`

	// TargetClientSecretEnv is the env var containing the target AS client secret.
	TargetClientSecretEnv string `json:"targetClientSecretEnv,omitempty" yaml:"targetClientSecretEnv,omitempty"`

	// TargetAudience is the resource AS URL for the ID-JAG audience claim (required).
	TargetAudience string `json:"targetAudience" yaml:"targetAudience"`

	// TargetResource is the RFC 8707 resource indicator sent as the `resource`
	// parameter in IdP exchange's RFC 8693 token exchange (draft §4.3, OPTIONAL). It
	// identifies the target resource server — not the access-token audience, which
	// is governed by TargetAudience. For MCP backends, set to the MCP server URL.
	TargetResource string `json:"targetResource,omitempty" yaml:"targetResource,omitempty"`

	// Scopes are the requested scopes for IdP exchange and target grant.
	// +listType=atomic
	Scopes []string `json:"scopes,omitempty" yaml:"scopes,omitempty"`

	// SubjectProviderName selects which upstream provider's ID token to use.
	// A direct identity's own-provider access token stays in Identity.Token, not
	// in either upstream token map. xaa refuses that provider with
	// ErrDirectCredentialNotForwardable instead of using it as an ID token.
	// Auto-populated when embedded AS is active.
	SubjectProviderName string `json:"subjectProviderName,omitempty" yaml:"subjectProviderName,omitempty"`

	// SubjectTokenType is the token-type URN of the upstream subject token
	// used in IdP exchange. Defaults to TokenTypeIDToken when empty. Currently only
	// urn:ietf:params:oauth:token-type:id_token is accepted; the field exists
	// to allow future expansion to SAML upstreams without an API break.
	SubjectTokenType string `json:"subjectTokenType,omitempty" yaml:"subjectTokenType,omitempty"`
}
