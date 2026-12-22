// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"log/slog"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/stacklok/toolhive/pkg/authserver/authorizationdetails"
	servercrypto "github.com/stacklok/toolhive/pkg/authserver/server/crypto"
	"github.com/stacklok/toolhive/pkg/authserver/server/keys"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authserver/server/tokenexchange"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/subject"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
	"github.com/stacklok/toolhive/pkg/authserver/upstreamfilter"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

func TestValidateIssuerURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		issuer            string
		insecureAllowHTTP bool
		wantErr           bool
		errMsg            string
	}{
		// Valid — strict mode (insecureAllowHTTP=false)
		{name: "https", issuer: "https://example.com"},
		{name: "https with port", issuer: "https://example.com:8443"},
		{name: "https with path", issuer: "https://example.com/auth"},
		{name: "http localhost", issuer: "http://localhost"},
		{name: "http localhost with port", issuer: "http://localhost:8080"},
		{name: "http 127.0.0.1", issuer: "http://127.0.0.1:8080"},
		{name: "http IPv6 loopback", issuer: "http://[::1]:8080"},

		// Valid — insecureAllowHTTP=true permits http for non-localhost
		{name: "http cluster-local insecure", issuer: "http://vmcp-foo.default.svc.cluster.local:4483", insecureAllowHTTP: true},
		{name: "http private IP insecure", issuer: "http://10.0.0.1:4483", insecureAllowHTTP: true},
		{name: "http non-localhost insecure", issuer: "http://example.com", insecureAllowHTTP: true},

		// Invalid — strict mode
		{name: "empty", issuer: "", wantErr: true, errMsg: "issuer is required"},
		{name: "missing scheme", issuer: "example.com", wantErr: true, errMsg: "scheme is required"},
		{name: "missing host", issuer: "https://", wantErr: true, errMsg: "host is required"},
		{name: "query component", issuer: "https://example.com?foo=bar", wantErr: true, errMsg: "must not contain query"},
		{name: "fragment component", issuer: "https://example.com#section", wantErr: true, errMsg: "must not contain fragment"},
		{
			name: "userinfo with password", issuer: "https://user:hunter2@example.com",
			wantErr: true, errMsg: "must not contain userinfo",
		},
		{
			// url.Parse populates User for a bare username too.
			name: "userinfo without password", issuer: "https://user@example.com",
			wantErr: true, errMsg: "must not contain userinfo",
		},
		{name: "http non-localhost", issuer: "http://example.com", wantErr: true, errMsg: "http scheme is only allowed for localhost"},
		{name: "ftp scheme", issuer: "ftp://example.com", wantErr: true, errMsg: "scheme must be https"},
		{name: "trailing slash", issuer: "https://example.com/", wantErr: true, errMsg: "must not have trailing slash"},

		// Valid — insecureAllowHTTP=true permits http for non-localhost
		{name: "http in-cluster insecure allowed", issuer: "http://vmcp-test.default.svc.cluster.local:4483", insecureAllowHTTP: true},
		{name: "http non-localhost insecure allowed", issuer: "http://example.com", insecureAllowHTTP: true},
		{name: "https still valid with insecure flag", issuer: "https://example.com", insecureAllowHTTP: true},
		{name: "http localhost still valid with insecure flag", issuer: "http://localhost:8080", insecureAllowHTTP: true},

		// Invalid — insecureAllowHTTP=true still enforces other rules
		{name: "trailing slash insecure", issuer: "http://example.com/", insecureAllowHTTP: true, wantErr: true, errMsg: "must not have trailing slash"},
		{name: "ftp scheme insecure", issuer: "ftp://example.com", insecureAllowHTTP: true, wantErr: true, errMsg: "scheme must be https"},
		{name: "empty insecure", issuer: "", insecureAllowHTTP: true, wantErr: true, errMsg: "issuer is required"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validateIssuerURL(tt.issuer, tt.insecureAllowHTTP)
			assertError(t, err, tt.wantErr, tt.errMsg)
		})
	}
}

// validFileBundleSource is a bundle source the runtime can load. Validation
// only checks the path shape, so the file need not exist.
func validFileBundleSource() SPIFFEBundleSourceRunConfig {
	return SPIFFEBundleSourceRunConfig{
		Type: SPIFFEBundleSourceTypeFile,
		File: &SPIFFEFileBundleSourceRunConfig{Path: "/etc/spiffe/bundle.json"},
	}
}

// mustNewSPIFFETrustConfig builds a well-formed, non-empty *SPIFFETrustConfig
// for tests that need a populated trust configuration.
func mustNewSPIFFETrustConfig(t *testing.T) *SPIFFETrustConfig {
	t.Helper()
	return mustNewSPIFFETrustConfigWithSource(t, validFileBundleSource())
}

// testSPIFFEWildcardAssociation returns a valid token-exchange association for
// the "production" trust domain that matches any workload in the default
// namespace and allows audience as a resource.
func testSPIFFEWildcardAssociation(audience string) SPIFFEClientAuthRunConfig {
	association := testSPIFFEAssociation("agent-client", "openid")
	association.PrincipalPattern = "spiffe://example.org/ns/default/*"
	association.Resources = []string{audience}
	return association
}

func mustNewSPIFFETrustConfigWithSource(t *testing.T, source SPIFFEBundleSourceRunConfig) *SPIFFETrustConfig {
	t.Helper()
	trust, err := NewSPIFFETrustConfig(
		[]SPIFFETrustDomainRunConfig{{
			Name:         "production",
			TrustDomain:  "example.org",
			Methods:      []SPIFFEAuthenticationMethod{SPIFFEAuthenticationMethodX509},
			BundleSource: source,
		}},
		&InboundGrantsRunConfig{SPIFFEClientAuth: []SPIFFEClientAuthRunConfig{testSPIFFEWildcardAssociation("https://mcp.example.com")}},
		[]string{"openid"}, []string{"https://mcp.example.com"},
	)
	require.NoError(t, err)
	return trust
}

func mustNewSPIFFEJWTTrustConfig(t *testing.T, grants ...string) *SPIFFETrustConfig {
	t.Helper()
	association := testSPIFFEWildcardAssociation("https://mcp.example.com")
	association.Methods = []SPIFFEAuthenticationMethod{SPIFFEAuthenticationMethodJWT}
	association.GrantTypes = grants
	trust, err := NewSPIFFETrustConfig(
		[]SPIFFETrustDomainRunConfig{{
			Name:         "production",
			TrustDomain:  "example.org",
			Methods:      []SPIFFEAuthenticationMethod{SPIFFEAuthenticationMethodJWT},
			BundleSource: validFileBundleSource(),
		}},
		&InboundGrantsRunConfig{SPIFFEClientAuth: []SPIFFEClientAuthRunConfig{association}},
		[]string{"openid"}, []string{"https://mcp.example.com"},
	)
	require.NoError(t, err)
	return trust
}

func mustNewSPIFFETrustConfigWithGrants(t *testing.T, grants []string) *SPIFFETrustConfig {
	t.Helper()
	trust, err := NewSPIFFETrustConfig(
		[]SPIFFETrustDomainRunConfig{{
			Name:         "production",
			TrustDomain:  "example.org",
			Methods:      []SPIFFEAuthenticationMethod{SPIFFEAuthenticationMethodX509},
			BundleSource: validFileBundleSource(),
		}},
		&InboundGrantsRunConfig{SPIFFEClientAuth: []SPIFFEClientAuthRunConfig{{
			TrustDomainRef:   "production",
			PrincipalPattern: "spiffe://example.org/ns/default/*",
			ClientID:         "agent-client",
			Methods:          []SPIFFEAuthenticationMethod{SPIFFEAuthenticationMethodX509},
			Resources:        []string{"https://mcp.example.com"},
			Scopes:           []string{"openid"},
			GrantTypes:       grants,
		}}},
		[]string{"openid"}, []string{"https://mcp.example.com"},
	)
	require.NoError(t, err)
	return trust
}

func TestConfigValidate(t *testing.T) {
	t.Parallel()

	validKeyProvider := keys.NewGeneratingProvider(keys.DefaultAlgorithm)
	validHMAC := &servercrypto.HMACSecrets{Current: make([]byte, 32)}
	shortHMAC := &servercrypto.HMACSecrets{Current: make([]byte, 16)}
	validUpstream := &upstream.OAuth2Config{
		CommonOAuthConfig:     upstream.CommonOAuthConfig{ClientID: "c", RedirectURI: "https://example.com/cb"},
		AuthorizationEndpoint: "https://idp.example.com/authorize",
		TokenEndpoint:         "https://idp.example.com/token",
	}
	validUpstreams := []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}}
	// A second upstream on its own callback route, and the same route followed
	// by a slash, which is not served.
	validSecondUpstream := &upstream.OAuth2Config{
		CommonOAuthConfig:     upstream.CommonOAuthConfig{ClientID: "c", RedirectURI: "https://example.com/oauth/callback/second"},
		AuthorizationEndpoint: "https://idp.example.com/authorize",
		TokenEndpoint:         "https://idp.example.com/token",
	}
	validSecondUpstreamTrailingSlash := &upstream.OAuth2Config{
		CommonOAuthConfig: upstream.CommonOAuthConfig{
			ClientID: "c", RedirectURI: "https://example.com/oauth/callback/second/?x=1",
		},
		AuthorizationEndpoint: "https://idp.example.com/authorize",
		TokenEndpoint:         "https://idp.example.com/token",
	}
	detailsRegistry := newTokenExchangeDetailsRegistry(t)
	validOIDCUpstream := &upstream.OIDCConfig{
		CommonOAuthConfig: upstream.CommonOAuthConfig{ClientID: "c", RedirectURI: "https://example.com/cb"},
		Issuer:            "https://accounts.google.com",
	}
	validOIDCUpstreams := []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOIDC, OIDCConfig: validOIDCUpstream}}

	tests := []struct {
		name    string
		config  Config
		wantErr bool
		errMsg  string
	}{
		{name: "missing issuer", config: Config{KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams}, wantErr: true, errMsg: "issuer is required"},
		{name: "nil HMAC secrets", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, Upstreams: validUpstreams}, wantErr: true, errMsg: "HMAC secrets are required"},
		{name: "HMAC too short", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: shortHMAC, Upstreams: validUpstreams}, wantErr: true, errMsg: "HMAC secret must be at least 32 bytes"},
		{name: "no upstreams", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC}, wantErr: true, errMsg: "at least one upstream is required"},
		{name: "SPIFFE-only config without an upstream passes", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, AllowedAudiences: []string{"https://mcp.example.com"}, SPIFFETrust: mustNewSPIFFETrustConfig(t)}},
		{name: "delegate access_token_lifespan with only a plain JWT-bearer issuer rejected", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, AllowedAudiences: []string{"https://mcp.example.com"}, TrustedIssuers: []tokenexchange.TrustedIssuer{{IssuerURL: "https://idp.example.com", JWTBearerGrant: &tokenexchange.JWTBearerGrantPolicy{MaxAssertionAge: "1m", SubjectBindings: []tokenexchange.JWTBearerSubjectBinding{{Subject: "workload", AllowedResources: []string{"https://mcp.example.com"}}}, AcceptedAudiences: []string{"https://example.com/oauth/token"}, AcceptedAssertionTypes: []tokenexchange.JWTBearerAssertionType{tokenexchange.JWTBearerAssertionTypeJWTBearer}}}}, DelegateClients: []DelegateClient{{ClientID: "delegate", ClientSecret: strings.Repeat("s", minDelegateClientSecretLength), Scopes: []string{"openid"}, Audiences: []string{"https://mcp.example.com"}, AccessTokenLifespan: time.Minute}}}, wantErr: true, errMsg: errAccessTokenLifespanNeedsIDJAGIssuer.Error()},
		{name: "delegate access_token_lifespan without the JWT-bearer grant rejected", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, AllowedAudiences: []string{"https://mcp.example.com"}, DelegateClients: []DelegateClient{{ClientID: "delegate", ClientSecret: strings.Repeat("s", minDelegateClientSecretLength), Scopes: []string{"openid"}, Audiences: []string{"https://mcp.example.com"}, AccessTokenLifespan: time.Minute}}}, wantErr: true, errMsg: errAccessTokenLifespanNeedsIDJAGIssuer.Error()},
		{name: "SPIFFE client_id equal to a delegate client_id rejected", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, AllowedAudiences: []string{"https://mcp.example.com"}, SPIFFETrust: mustNewSPIFFETrustConfig(t), DelegateClients: []DelegateClient{{ClientID: "agent-client", ClientSecret: "delegate-secret-0123456789-abcdefghij", Scopes: []string{"openid"}, Audiences: []string{"https://mcp.example.com"}}}}, wantErr: true, errMsg: `client_id "agent-client" is configured both as a SPIFFE client association and as a delegate client`},
		{name: "nil upstream config", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "test", Type: UpstreamProviderTypeOAuth2}}}, wantErr: true, errMsg: "oauth2_config is required"},
		{name: "multiple upstreams", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "first", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}, {Name: "second", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validSecondUpstream}}, AllowedAudiences: []string{"https://mcp.example.com"}}},
		{name: "upstream_filter with single upstream rejected", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, UpstreamFilter: &stubChainFilter{}}, wantErr: true, errMsg: "upstream_filter is configured but has no effect"},
		{name: "upstream_filter with multiple upstreams allowed", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "first", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}, {Name: "second", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validSecondUpstream}}, AllowedAudiences: []string{"https://mcp.example.com"}, UpstreamFilter: &stubChainFilter{}}},
		{name: "upstream_filter with user-keyed upstream storage rejected", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "first", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}, {Name: "second", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validSecondUpstream}}, AllowedAudiences: []string{"https://mcp.example.com"}, UpstreamFilter: &stubChainFilter{}, UserKeyedUpstreamStorage: true}, wantErr: true, errMsg: "cannot be combined with UserKeyedUpstreamStorage"},
		{name: "duplicate upstream names", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "same", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}, {Name: "same", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}}}, wantErr: true, errMsg: "duplicate upstream name"},
		{name: "multi-upstream with empty name on second", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "first", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}, {Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}}}, wantErr: true, errMsg: "upstream[1]: name must be explicitly set"},
		{name: "multi-upstream with empty name on first", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}, {Name: "second", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}}}, wantErr: true, errMsg: "upstream[0]: name must be explicitly set"},
		{name: "OAuth2 upstreams without issuer sharing a callback route allowed", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "first", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}, {Name: "second", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}}, AllowedAudiences: []string{"https://mcp.example.com"}}},
		{name: "OAuth2 upstream without issuer with another route under its own allowed", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "first", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}, {Name: "second", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validSecondUpstream}}, AllowedAudiences: []string{"https://mcp.example.com"}}},
		{name: "per-upstream callback route with a trailing slash rejected", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "first", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}, {Name: "second", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validSecondUpstreamTrailingSlash}}, AllowedAudiences: []string{"https://mcp.example.com"}}, wantErr: true, errMsg: `upstream "second": the redirect URI (redirect_uri / redirectUri) https://example.com/oauth/callback/second/ ends in a slash`},
		{name: "OIDC upstreams sharing a callback route allowed", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "first", Type: UpstreamProviderTypeOIDC, OIDCConfig: validOIDCUpstream}, {Name: "second", Type: UpstreamProviderTypeOIDC, OIDCConfig: validOIDCUpstream}}, AllowedAudiences: []string{"https://mcp.example.com"}}},
		{name: "multi-upstream with default name", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "first", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}, {Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}}}, wantErr: true, errMsg: `reserved for single-upstream`},
		{name: "upstream name with uppercase", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "GitHub", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}}, AllowedAudiences: []string{"https://mcp.example.com"}}, wantErr: true, errMsg: "must match"},
		{name: "upstream name with underscore", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "my_provider", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}}, AllowedAudiences: []string{"https://mcp.example.com"}}, wantErr: true, errMsg: "must match"},
		{name: "upstream name with leading hyphen", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "-github", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}}, AllowedAudiences: []string{"https://mcp.example.com"}}, wantErr: true, errMsg: "must match"},
		{name: "upstream name with trailing hyphen", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "github-", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}}, AllowedAudiences: []string{"https://mcp.example.com"}}, wantErr: true, errMsg: "must match"},
		{name: "valid upstream name with hyphens", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "my-provider", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}}, AllowedAudiences: []string{"https://mcp.example.com"}}},
		{name: "valid single-char upstream name", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "a", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}}, AllowedAudiences: []string{"https://mcp.example.com"}}},
		{name: "missing allowed audiences", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams}, wantErr: true, errMsg: "at least one allowed audience is required"},
		{name: "empty allowed audiences slice", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{}}, wantErr: true, errMsg: "at least one allowed audience is required"},

		// AuthorizationEndpointBaseURL validation
		{name: "invalid authorization_endpoint_base_url", config: Config{Issuer: "https://example.com", AuthorizationEndpointBaseURL: "ftp://bad.example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}}, wantErr: true, errMsg: "authorization_endpoint_base_url"},
		{name: "authorization_endpoint_base_url with trailing slash", config: Config{Issuer: "https://example.com", AuthorizationEndpointBaseURL: "https://login.example.com/", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}}, wantErr: true, errMsg: "authorization_endpoint_base_url"},
		{name: "valid authorization_endpoint_base_url", config: Config{Issuer: "https://example.com", AuthorizationEndpointBaseURL: "https://login.example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}}},

		// OIDC upstream validation
		{name: "OIDC nil oidc_config", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "test", Type: UpstreamProviderTypeOIDC}}, AllowedAudiences: []string{"https://mcp.example.com"}}, wantErr: true, errMsg: "oidc_config is required"},
		{name: "unsupported upstream type", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "test", Type: UpstreamProviderType("saml")}}, AllowedAudiences: []string{"https://mcp.example.com"}}, wantErr: true, errMsg: "unsupported provider type"},
		{name: "OIDC with oauth2_config set rejects", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "test", Type: UpstreamProviderTypeOIDC, OIDCConfig: validOIDCUpstream, OAuth2Config: validUpstream}}, AllowedAudiences: []string{"https://mcp.example.com"}}, wantErr: true, errMsg: "oauth2_config must not be set"},
		{name: "OAuth2 with oidc_config set rejects", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "test", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream, OIDCConfig: validOIDCUpstream}}, AllowedAudiences: []string{"https://mcp.example.com"}}, wantErr: true, errMsg: "oidc_config must not be set"},

		{name: "OAuth2 HTTP endpoints require an upstream or global insecure allow flag", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: &upstream.OAuth2Config{CommonOAuthConfig: upstream.CommonOAuthConfig{ClientID: "c", RedirectURI: "https://example.com/cb"}, AuthorizationEndpoint: "http://idp.default.svc.cluster.local/authorize", TokenEndpoint: "http://idp.default.svc.cluster.local/token", InsecureAllowHTTP: true}}}, AllowedAudiences: []string{"https://mcp.example.com"}}},
		{name: "OAuth2 HTTP userinfo endpoint passes with the upstream insecure allow flag", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: &upstream.OAuth2Config{CommonOAuthConfig: upstream.CommonOAuthConfig{ClientID: "c", RedirectURI: "https://example.com/cb"}, AuthorizationEndpoint: "https://idp.example.com/authorize", TokenEndpoint: "https://idp.example.com/token", UserInfo: &upstream.UserInfoConfig{EndpointURL: "http://identity-shim.default.svc.cluster.local/userinfo"}, InsecureAllowHTTP: true}}}, AllowedAudiences: []string{"https://mcp.example.com"}}},
		{name: "OAuth2 HTTP userinfo endpoint passes with the global insecure allow flag", config: Config{Issuer: "https://example.com", InsecureAllowHTTP: true, KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: &upstream.OAuth2Config{CommonOAuthConfig: upstream.CommonOAuthConfig{ClientID: "c", RedirectURI: "https://example.com/cb"}, AuthorizationEndpoint: "https://idp.example.com/authorize", TokenEndpoint: "https://idp.example.com/token", UserInfo: &upstream.UserInfoConfig{EndpointURL: "http://identity-shim.default.svc.cluster.local/userinfo"}}}}, AllowedAudiences: []string{"https://mcp.example.com"}}},
		{name: "OAuth2 HTTP userinfo endpoint without an insecure allow flag rejects", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: &upstream.OAuth2Config{CommonOAuthConfig: upstream.CommonOAuthConfig{ClientID: "c", RedirectURI: "https://example.com/cb"}, AuthorizationEndpoint: "https://idp.example.com/authorize", TokenEndpoint: "https://idp.example.com/token", UserInfo: &upstream.UserInfoConfig{EndpointURL: "http://identity-shim.default.svc.cluster.local/userinfo"}}}}, AllowedAudiences: []string{"https://mcp.example.com"}}, wantErr: true, errMsg: `upstream "default": invalid userinfo config: endpoint_url with http scheme requires loopback address`},
		{name: "OIDC HTTP issuer requires an upstream or global insecure allow flag", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOIDC, OIDCConfig: &upstream.OIDCConfig{CommonOAuthConfig: upstream.CommonOAuthConfig{ClientID: "c", RedirectURI: "https://example.com/cb"}, Issuer: "http://idp.default.svc.cluster.local", InsecureAllowHTTP: true}}}, AllowedAudiences: []string{"https://mcp.example.com"}}},

		// BaselineClientScopes subset gate (mirrors RunConfig.Validate but on the
		// runtime Config — catches direct constructors that bypass YAML loading).
		{name: "baseline scope not in scopes_supported", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, ScopesSupported: []string{"openid"}, BaselineClientScopes: []string{"offline_access"}}, wantErr: true, errMsg: `baseline_client_scopes contains "offline_access"`},
		{name: "nil supported with baseline in DefaultScopes passes", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, ScopesSupported: nil, BaselineClientScopes: []string{"offline_access"}}},

		// CIMD validation
		{name: "CIMD enabled zero cache_max_size rejected", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, CIMDEnabled: true, CIMDCacheMaxSize: 0}, wantErr: true, errMsg: "cache_max_size must be >= 1"},
		{name: "CIMD enabled negative cache_max_size rejected", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, CIMDEnabled: true, CIMDCacheMaxSize: -1}, wantErr: true, errMsg: "cache_max_size must be >= 1"},
		{name: "CIMD enabled negative cache_fallback_ttl rejected", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, CIMDEnabled: true, CIMDCacheMaxSize: 256, CIMDCacheFallbackTTL: -time.Second}, wantErr: true, errMsg: "cache_fallback_ttl must be non-negative"},
		{name: "CIMD disabled ignores invalid cache fields", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, CIMDEnabled: false, CIMDCacheMaxSize: -1, CIMDCacheFallbackTTL: -time.Second}},
		{name: "CIMD enabled with valid bounds passes", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, CIMDEnabled: true, CIMDCacheMaxSize: 256, CIMDCacheFallbackTTL: 5 * time.Minute}},

		// Confidential-client transport gate (same predicate RunConfig.Validate uses)
		{name: "confidential clients combined with insecure HTTP rejects", config: Config{Issuer: "http://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, AllowConfidentialClientRegistration: true, InsecureAllowHTTP: true}, wantErr: true, errMsg: "confidential clients (allow_confidential_client_registration, delegate clients or JWT-SVID SPIFFE associations that grant client_credentials) cannot be combined with insecure_allow_http"},
		{name: "private-key JWT registration combined with insecure HTTP passes (no secret to protect)", config: Config{Issuer: "http://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, AllowPrivateKeyJWTRegistration: true, InsecureAllowHTTP: true}},
		{name: "private-key JWT registration combined with token exchange disabled rejects", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, AllowPrivateKeyJWTRegistration: true, DisableTokenExchange: true}, wantErr: true, errMsg: "token-exchange-only"},

		{name: "JWT-SVID client_credentials association with a plain-HTTP loopback issuer rejects without the opt-in", config: Config{Issuer: "http://localhost:8080", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, SPIFFETrust: mustNewSPIFFEJWTTrustConfig(t, oauthproto.GrantTypeClientCredentials)}, wantErr: true, errMsg: "insecure_allow_confidential_over_loopback_http"},
		{name: "JWT-SVID client_credentials association with a plain-HTTP loopback issuer passes with the opt-in", config: Config{Issuer: "http://localhost:8080", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, SPIFFETrust: mustNewSPIFFEJWTTrustConfig(t, oauthproto.GrantTypeClientCredentials), InsecureAllowConfidentialOverLoopbackHTTP: true}},
		{name: "JWT-SVID client_credentials association combined with insecure HTTP rejects", config: Config{Issuer: "http://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, SPIFFETrust: mustNewSPIFFEJWTTrustConfig(t, oauthproto.GrantTypeClientCredentials), InsecureAllowHTTP: true}, wantErr: true, errMsg: "cannot be combined with insecure_allow_http"},
		{name: "JWT-SVID association with both grants combined with insecure HTTP rejects", config: Config{Issuer: "http://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, SPIFFETrust: mustNewSPIFFEJWTTrustConfig(t, oauthproto.GrantTypeTokenExchange, oauthproto.GrantTypeClientCredentials), InsecureAllowHTTP: true}, wantErr: true, errMsg: "cannot be combined with insecure_allow_http"},
		{name: "JWT-SVID token-exchange-only association combined with insecure HTTP passes", config: Config{Issuer: "http://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, SPIFFETrust: mustNewSPIFFEJWTTrustConfig(t, oauthproto.GrantTypeTokenExchange), InsecureAllowHTTP: true}},
		{name: "JWT-SVID token-exchange-only association with a plain-HTTP loopback issuer passes without the opt-in", config: Config{Issuer: "http://localhost:8080", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, SPIFFETrust: mustNewSPIFFEJWTTrustConfig(t, oauthproto.GrantTypeTokenExchange)}},
		{name: "SPIFFE association combined with token exchange disabled rejects", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, AllowedAudiences: []string{"https://mcp.example.com"}, SPIFFETrust: mustNewSPIFFETrustConfig(t), DisableTokenExchange: true}, wantErr: true, errMsg: "grants token exchange, but token exchange is disabled"},
		{name: "SPIFFE client-credentials-only association combined with token exchange disabled passes", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, AllowedAudiences: []string{"https://mcp.example.com"}, SPIFFETrust: mustNewSPIFFETrustConfigWithGrants(t, []string{oauthproto.GrantTypeClientCredentials}), DisableTokenExchange: true}},

		// RefreshGrantHandlers
		{name: "nil refresh grant handler rejected", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, RefreshGrantHandlers: []oauth2.TokenEndpointHandler{&recordingRefreshHandler{}, nil}}, wantErr: true, errMsg: "refresh grant handler 1 is nil"},
		{name: "typed-nil refresh grant handler rejected", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, RefreshGrantHandlers: []oauth2.TokenEndpointHandler{(*recordingRefreshHandler)(nil)}}, wantErr: true, errMsg: "refresh grant handler 0 is nil"},
		{name: "refresh grant handler accepted", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, RefreshGrantHandlers: []oauth2.TokenEndpointHandler{&recordingRefreshHandler{}}}},

		{name: "authorization details registry combined with token exchange disabled rejects", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, AuthorizationDetailsRegistry: detailsRegistry, DisableTokenExchange: true}, wantErr: true, errMsg: "authorization details registry requires token exchange or ID-JAG redemption to be enabled"},
		{name: "authorization details registry with token exchange enabled passes", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}, AuthorizationDetailsRegistry: detailsRegistry}},
		// Valid configs
		{name: "valid minimal", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}}},
		{name: "valid nil key provider", config: Config{Issuer: "https://example.com", HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}}},
		{name: "valid empty upstream name defaults", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: []UpstreamConfig{{Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstream}}, AllowedAudiences: []string{"https://mcp.example.com"}}},
		{name: "valid OIDC upstream", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validOIDCUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}}},

		// SPIFFETrust is accepted by NewSPIFFETrustConfig as well-formed, and
		// passes here too since a caller that constructs Config directly
		// (e.g. authserver.New) bypasses RunConfig entirely.
		{name: "nil SPIFFETrust passes", config: Config{Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC, Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"}}},
		{
			name: "well-formed Config.SPIFFETrust passes",
			config: Config{
				Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC,
				Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"},
				SPIFFETrust: mustNewSPIFFETrustConfig(t),
			},
		},
		{
			name: "SPIFFE workload_api bundle source rejected",
			config: Config{
				Issuer: "https://example.com", KeyProvider: validKeyProvider, HMACSecrets: validHMAC,
				Upstreams: validUpstreams, AllowedAudiences: []string{"https://mcp.example.com"},
				SPIFFETrust: mustNewSPIFFETrustConfigWithSource(t, SPIFFEBundleSourceRunConfig{
					Type: SPIFFEBundleSourceTypeWorkloadAPI, WorkloadAPI: &SPIFFEWorkloadAPIBundleSourceRunConfig{},
				}),
			},
			wantErr: true,
			errMsg:  `type "workload_api" is not supported by this build`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.config.Validate()
			assertError(t, err, tt.wantErr, tt.errMsg)
		})
	}
}

// minimalValidConfig returns a Config that passes Validate, for tests that vary one field.
func minimalValidConfig(t *testing.T) Config {
	t.Helper()

	return Config{
		Issuer:      "https://issuer.example.com",
		HMACSecrets: &servercrypto.HMACSecrets{Current: make([]byte, 32)},
		Upstreams: []UpstreamConfig{{
			Name: "default", Type: UpstreamProviderTypeOAuth2,
			OAuth2Config: &upstream.OAuth2Config{
				CommonOAuthConfig:     upstream.CommonOAuthConfig{ClientID: "client", RedirectURI: "https://issuer.example.com/callback"},
				AuthorizationEndpoint: "https://idp.example.com/authorize",
				TokenEndpoint:         "https://idp.example.com/token",
			},
		}},
		AllowedAudiences: []string{"https://resource.example.com"},
	}
}

// newTokenExchangeDetailsRegistry returns a registry with one type accepted on
// token exchange, whose hook grants the entries unchanged.
func newTokenExchangeDetailsRegistry(t *testing.T) *authorizationdetails.Registry {
	t.Helper()
	registry, err := authorizationdetails.New(map[string]authorizationdetails.Type{
		"example": {
			GrantTypes: []string{oauthproto.GrantTypeTokenExchange},
			Grant: func(_ context.Context, req authorizationdetails.Request) (authorizationdetails.Result, error) {
				return authorizationdetails.Result{Entries: req.Entries}, nil
			},
		},
	})
	require.NoError(t, err)
	return registry
}

func TestAuthorizationDetailsRegistryReachable(t *testing.T) {
	t.Parallel()

	jwtBearerIssuer := []tokenexchange.TrustedIssuer{{
		IssuerURL:      "https://idp.example.com",
		JWTBearerGrant: &tokenexchange.JWTBearerGrantPolicy{},
	}}
	idJAGOnlyIssuer := []tokenexchange.TrustedIssuer{{
		IssuerURL: "https://idp.example.com",
		JWTBearerGrant: &tokenexchange.JWTBearerGrantPolicy{
			AcceptedAssertionTypes: []tokenexchange.JWTBearerAssertionType{tokenexchange.JWTBearerAssertionTypeIDJAG},
		},
	}}
	plainOnlyIssuer := []tokenexchange.TrustedIssuer{{
		IssuerURL: "https://idp.example.com",
		JWTBearerGrant: &tokenexchange.JWTBearerGrantPolicy{
			AcceptedAssertionTypes: []tokenexchange.JWTBearerAssertionType{tokenexchange.JWTBearerAssertionTypeJWTBearer},
		},
	}}
	exchangeOnlyIssuer := []tokenexchange.TrustedIssuer{{IssuerURL: "https://idp.example.com"}}

	tests := []struct {
		name                 string
		tokenExchangeEnabled bool
		trustedIssuers       []tokenexchange.TrustedIssuer
		want                 bool
	}{
		{name: "token exchange enabled", tokenExchangeEnabled: true, want: true},
		{name: "token exchange disabled", tokenExchangeEnabled: false, want: false},
		{name: "token exchange disabled, JWT-bearer grant enabled for both assertion types", trustedIssuers: jwtBearerIssuer, want: true},
		{name: "token exchange disabled, issuer accepting ID-JAG only", trustedIssuers: idJAGOnlyIssuer, want: true},
		{name: "token exchange disabled, issuer accepting plain assertions only", trustedIssuers: plainOnlyIssuer, want: false},
		{name: "token exchange disabled, issuer without the JWT-bearer grant", trustedIssuers: exchangeOnlyIssuer, want: false},
		{name: "both enabled", tokenExchangeEnabled: true, trustedIssuers: jwtBearerIssuer, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, AuthorizationDetailsRegistryReachable(tt.tokenExchangeEnabled, tt.trustedIssuers))
		})
	}

	t.Run("config validation returns the sentinel", func(t *testing.T) {
		t.Parallel()
		cfg := Config{AuthorizationDetailsRegistry: newTokenExchangeDetailsRegistry(t), DisableTokenExchange: true}
		require.ErrorIs(t, cfg.validateAuthorizationDetailsRegistryReachable(), ErrAuthorizationDetailsRegistryUnreachable)
	})

	t.Run("config validation accepts ID-JAG redemption without token exchange", func(t *testing.T) {
		t.Parallel()
		cfg := Config{
			AuthorizationDetailsRegistry: newTokenExchangeDetailsRegistry(t),
			DisableTokenExchange:         true,
			TrustedIssuers:               idJAGOnlyIssuer,
		}
		require.NoError(t, cfg.validateAuthorizationDetailsRegistryReachable())
	})

	t.Run("config validation refuses plain JWT-bearer issuers without token exchange", func(t *testing.T) {
		t.Parallel()
		cfg := Config{
			AuthorizationDetailsRegistry: newTokenExchangeDetailsRegistry(t),
			DisableTokenExchange:         true,
			TrustedIssuers:               plainOnlyIssuer,
		}
		require.ErrorIs(t, cfg.validateAuthorizationDetailsRegistryReachable(), ErrAuthorizationDetailsRegistryUnreachable)
	})
}

func TestConfigValidateSubjectIdentifierAudiences(t *testing.T) {
	t.Parallel()

	base := minimalValidConfig(t)

	tests := []struct {
		name      string
		audiences []string
		wantErr   bool
	}{
		{name: "exact allowed URI", audiences: []string{"https://resource.example.com"}},
		{name: "all is not special", audiences: []string{"all"}, wantErr: true},
		{name: "URI outside allowed audiences", audiences: []string{"https://other.example.com"}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := base
			cfg.SubjectIdentifierAudiences = tc.audiences
			err := cfg.Validate()
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestConfigValidateAccessTokenType(t *testing.T) {
	t.Parallel()

	base := minimalValidConfig(t)

	tests := []struct {
		name    string
		typ     string
		wantErr bool
	}{
		{name: "at+jwt is accepted", typ: "at+jwt"},
		{name: "media type prefix is rejected", typ: "application/at+jwt", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := base
			cfg.AccessTokenType = tc.typ
			err := cfg.Validate()
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestConfigValidate_ZeroUpstreamAlternatives(t *testing.T) {
	t.Parallel()

	secret := []byte("0123456789abcdef0123456789abcdef")
	configs := []struct {
		name string
		cfg  Config
	}{
		{
			name: "delegate client",
			cfg: Config{
				Issuer:           "https://example.com",
				HMACSecrets:      servercrypto.NewHMACSecrets(secret),
				AllowedAudiences: []string{"https://mcp.example.com"},
				DelegateClients: []DelegateClient{{
					ClientID:     "delegate",
					ClientSecret: strings.Repeat("a", minDelegateClientSecretLength),
					Scopes:       []string{"openid"},
					Audiences:    []string{"https://mcp.example.com"},
				}},
			},
		},
		{
			name: "JWT bearer trusted issuer",
			cfg: Config{
				Issuer:           "https://example.com",
				HMACSecrets:      servercrypto.NewHMACSecrets(secret),
				AllowedAudiences: []string{"https://mcp.example.com"},
				TrustedIssuers: []tokenexchange.TrustedIssuer{{
					IssuerURL: "https://idp.example.com",
					JWTBearerGrant: &tokenexchange.JWTBearerGrantPolicy{
						MaxAssertionAge: "1m",
						SubjectBindings: []tokenexchange.JWTBearerSubjectBinding{{
							Subject:          "workload",
							AllowedResources: []string{"https://mcp.example.com"},
						}},
						AcceptedAudiences: []string{"https://example.com/oauth/token"},
					},
				}},
			},
		},
	}

	for _, tt := range configs {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			require.NoError(t, tt.cfg.Validate())
		})
	}
}

func TestConfigApplyDefaults(t *testing.T) {
	t.Parallel()

	t.Run("HMAC secret generation", func(t *testing.T) {
		t.Parallel()
		cfg := Config{Issuer: "https://example.com"}

		if err := cfg.applyDefaults(); err != nil {
			t.Fatalf("applyDefaults failed: %v", err)
		}

		if cfg.HMACSecrets == nil || len(cfg.HMACSecrets.Current) < servercrypto.MinSecretLength {
			t.Errorf("expected HMAC secret >= %d bytes", servercrypto.MinSecretLength)
		}
	})

	t.Run("HMAC secret preservation", func(t *testing.T) {
		t.Parallel()
		secret := []byte("0123456789abcdef0123456789abcdef")
		cfg := Config{Issuer: "https://example.com", HMACSecrets: &servercrypto.HMACSecrets{Current: secret}}

		if err := cfg.applyDefaults(); err != nil {
			t.Fatalf("applyDefaults failed: %v", err)
		}

		if !bytes.Equal(cfg.HMACSecrets.Current, secret) {
			t.Error("HMAC secret was overwritten")
		}
	})

	t.Run("KeyProvider generation", func(t *testing.T) {
		t.Parallel()
		cfg := Config{Issuer: "https://example.com"}

		if err := cfg.applyDefaults(); err != nil {
			t.Fatalf("applyDefaults failed: %v", err)
		}

		if cfg.KeyProvider == nil {
			t.Fatal("expected KeyProvider to be generated")
		}
	})

	t.Run("KeyProvider preservation", func(t *testing.T) {
		t.Parallel()
		existingProvider := keys.NewGeneratingProvider("ES384")
		cfg := Config{Issuer: "https://example.com", KeyProvider: existingProvider}

		if err := cfg.applyDefaults(); err != nil {
			t.Fatalf("applyDefaults failed: %v", err)
		}

		if cfg.KeyProvider != existingProvider {
			t.Error("KeyProvider was overwritten")
		}
	})

	// Lifespan defaults - table-driven
	lifespanTests := []struct {
		name                                  string
		input                                 Config
		wantAccess, wantRefresh, wantAuthCode time.Duration
	}{
		{
			name:         "applies defaults",
			input:        Config{Issuer: "https://example.com"},
			wantAccess:   time.Hour,
			wantRefresh:  7 * 24 * time.Hour,
			wantAuthCode: 10 * time.Minute,
		},
		{
			name: "preserves custom values",
			input: Config{
				Issuer:               "https://example.com",
				AccessTokenLifespan:  5 * time.Minute,
				RefreshTokenLifespan: 24 * time.Hour,
				AuthCodeLifespan:     2 * time.Minute,
			},
			wantAccess:   5 * time.Minute,
			wantRefresh:  24 * time.Hour,
			wantAuthCode: 2 * time.Minute,
		},
	}

	for _, tt := range lifespanTests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := tt.input
			if err := cfg.applyDefaults(); err != nil {
				t.Fatalf("applyDefaults failed: %v", err)
			}
			if cfg.AccessTokenLifespan != tt.wantAccess {
				t.Errorf("AccessTokenLifespan = %v, want %v", cfg.AccessTokenLifespan, tt.wantAccess)
			}
			if cfg.RefreshTokenLifespan != tt.wantRefresh {
				t.Errorf("RefreshTokenLifespan = %v, want %v", cfg.RefreshTokenLifespan, tt.wantRefresh)
			}
			if cfg.AuthCodeLifespan != tt.wantAuthCode {
				t.Errorf("AuthCodeLifespan = %v, want %v", cfg.AuthCodeLifespan, tt.wantAuthCode)
			}
		})
	}
}

// assertError is a test helper for consistent error checking.
func assertError(t *testing.T, err error, wantErr bool, errMsg string) {
	t.Helper()
	if wantErr {
		if errMsg == "" {
			t.Fatal("wantErr is true but errMsg is empty: strings.Contains(x, \"\") is always true, so this case would pass unconditionally")
		}
		if err == nil {
			t.Errorf("expected error containing %q, got nil", errMsg)
		} else if !strings.Contains(err.Error(), errMsg) {
			t.Errorf("expected error containing %q, got %q", errMsg, err.Error())
		}
	} else if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestOAuth2UpstreamRunConfigValidate(t *testing.T) {
	t.Parallel()

	validDCR := &DCRUpstreamConfig{
		DiscoveryURL: "https://idp.example.com/.well-known/oauth-authorization-server",
	}

	tests := []struct {
		name    string
		config  OAuth2UpstreamRunConfig
		wantErr bool
		errMsg  string
	}{
		// Four ClientID x DCRConfig combinations.
		{
			name:    "empty ClientID and nil DCRConfig rejects",
			config:  OAuth2UpstreamRunConfig{},
			wantErr: true,
			errMsg:  "either client_id or dcr_config is required",
		},
		{
			name:    "non-empty ClientID and non-nil DCRConfig rejects",
			config:  OAuth2UpstreamRunConfig{ClientID: "c", DCRConfig: validDCR},
			wantErr: true,
			errMsg:  "client_id and dcr_config are mutually exclusive",
		},
		{
			name:   "non-empty ClientID and nil DCRConfig is valid",
			config: OAuth2UpstreamRunConfig{ClientID: "c"},
		},
		{
			name:   "empty ClientID and non-nil DCRConfig is valid",
			config: OAuth2UpstreamRunConfig{DCRConfig: validDCR},
		},

		// DCRConfig exactly-one-of rule propagates.
		{
			name: "DCRConfig with both discovery_url and registration_endpoint rejects",
			config: OAuth2UpstreamRunConfig{
				DCRConfig: &DCRUpstreamConfig{
					DiscoveryURL:         "https://idp.example.com/.well-known/oauth-authorization-server",
					RegistrationEndpoint: "https://idp.example.com/register",
				},
			},
			wantErr: true,
			errMsg:  "discovery_url and registration_endpoint are mutually exclusive",
		},
		{
			name: "DCRConfig with neither discovery_url nor registration_endpoint rejects",
			config: OAuth2UpstreamRunConfig{
				DCRConfig: &DCRUpstreamConfig{},
			},
			wantErr: true,
			errMsg:  "either discovery_url or registration_endpoint is required",
		},
		{
			name: "DCRConfig with only registration_endpoint is valid when authorization_endpoint and token_endpoint are also set",
			config: OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://idp.example.com/authorize",
				TokenEndpoint:         "https://idp.example.com/token",
				DCRConfig: &DCRUpstreamConfig{
					RegistrationEndpoint: "https://idp.example.com/register",
				},
			},
		},

		// registration_endpoint requires explicit authorize/token endpoints.
		// Discovery would have populated them; bypassing discovery means the
		// run-config must supply them or the upstream is unusable.
		{
			name: "DCRConfig.registration_endpoint without authorization_endpoint rejects",
			config: OAuth2UpstreamRunConfig{
				TokenEndpoint: "https://idp.example.com/token",
				DCRConfig: &DCRUpstreamConfig{
					RegistrationEndpoint: "https://idp.example.com/register",
				},
			},
			wantErr: true,
			errMsg:  "authorization_endpoint and token_endpoint are required",
		},
		{
			name: "DCRConfig.registration_endpoint without token_endpoint rejects",
			config: OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://idp.example.com/authorize",
				DCRConfig: &DCRUpstreamConfig{
					RegistrationEndpoint: "https://idp.example.com/register",
				},
			},
			wantErr: true,
			errMsg:  "authorization_endpoint and token_endpoint are required",
		},
		{
			name: "DCRConfig.discovery_url is valid without explicit endpoints (discovery populates them)",
			config: OAuth2UpstreamRunConfig{
				DCRConfig: &DCRUpstreamConfig{
					DiscoveryURL: "https://idp.example.com/.well-known/oauth-authorization-server",
				},
			},
		},

		// IdentityFromToken subject_path requirement.
		{
			name: "IdentityFromToken with empty SubjectPath rejects",
			config: OAuth2UpstreamRunConfig{
				ClientID:          "c",
				IdentityFromToken: &IdentityFromTokenRunConfig{},
			},
			wantErr: true,
			errMsg:  "identity_from_token.subject_path must not be empty",
		},
		{
			name: "IdentityFromToken with non-empty SubjectPath is valid",
			config: OAuth2UpstreamRunConfig{
				ClientID: "c",
				IdentityFromToken: &IdentityFromTokenRunConfig{
					SubjectPath: "username",
				},
			},
		},
		{
			name: "nil IdentityFromToken is valid",
			config: OAuth2UpstreamRunConfig{
				ClientID: "c",
			},
		},

		// TokenEndpointAuthMethod / client secret source consistency.
		{
			name: "unrecognized TokenEndpointAuthMethod rejects",
			config: OAuth2UpstreamRunConfig{
				ClientID:                "c",
				TokenEndpointAuthMethod: "not_a_real_method",
			},
			wantErr: true,
			errMsg:  "unsupported token_endpoint_auth_method",
		},
		{
			name: "none with a configured client secret file rejects",
			config: OAuth2UpstreamRunConfig{
				ClientID:                "c",
				ClientSecretFile:        "/tmp/secret",
				TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodNone,
			},
			wantErr: true,
			errMsg:  "token_endpoint_auth_method none cannot be used with a client secret",
		},
		{
			name: "client_secret_basic without a secret source rejects",
			config: OAuth2UpstreamRunConfig{
				ClientID:                "c",
				TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretBasic,
			},
			wantErr: true,
			errMsg:  `token_endpoint_auth_method "client_secret_basic" requires client_secret_file or client_secret_env_var`,
		},
		{
			name: "client_secret_post without a secret source rejects",
			config: OAuth2UpstreamRunConfig{
				ClientID:                "c",
				TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretPost,
			},
			wantErr: true,
			errMsg:  `token_endpoint_auth_method "client_secret_post" requires client_secret_file or client_secret_env_var`,
		},
		{
			name: "client_secret_basic with a client secret env var configured is valid",
			config: OAuth2UpstreamRunConfig{
				ClientID:                "c",
				ClientSecretEnvVar:      "MY_CLIENT_SECRET",
				TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretBasic,
			},
		},
		{
			// The secret comes from the registration, so the method only
			// selects how the client registers.
			name: "client_secret_post with dcr_config and no secret source is valid",
			config: OAuth2UpstreamRunConfig{
				DCRConfig: &DCRUpstreamConfig{
					DiscoveryURL: "https://idp.example.com/.well-known/oauth-authorization-server",
				},
				TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretPost,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.config.Validate()
			assertError(t, err, tt.wantErr, tt.errMsg)
		})
	}
}

func TestOIDCUpstreamRunConfigValidate(t *testing.T) {
	t.Parallel()

	const issuer = "https://idp.example.com"

	tests := []struct {
		name    string
		config  OIDCUpstreamRunConfig
		wantErr bool
		errMsg  string
	}{
		{
			name:    "neither client_id nor dcr_config rejects",
			config:  OIDCUpstreamRunConfig{IssuerURL: issuer},
			wantErr: true,
			errMsg:  "exactly one of client_id or dcr_config must be set",
		},
		{
			name:   "dcr_config with no endpoint selectors derives discovery from issuer_url",
			config: OIDCUpstreamRunConfig{IssuerURL: issuer, DCRConfig: &DCRUpstreamConfig{}},
		},
		{
			name:    "dcr_config with no endpoint selectors and no issuer_url rejects",
			config:  OIDCUpstreamRunConfig{DCRConfig: &DCRUpstreamConfig{}},
			wantErr: true,
			errMsg:  "issuer_url is required when dcr_config omits discovery_url",
		},
		{
			name: "dcr_config registration_endpoint with issuer_url is valid",
			config: OIDCUpstreamRunConfig{
				IssuerURL: issuer,
				DCRConfig: &DCRUpstreamConfig{RegistrationEndpoint: issuer + "/dcr"},
			},
		},
		{
			// The runner reads endpoints from {issuer_url}/.well-known/openid-configuration
			// on this path, so a missing issuer_url must be refused here rather
			// than surface later as a malformed discovery URL.
			name: "dcr_config registration_endpoint without issuer_url rejects",
			config: OIDCUpstreamRunConfig{
				DCRConfig: &DCRUpstreamConfig{RegistrationEndpoint: issuer + "/dcr"},
			},
			wantErr: true,
			errMsg:  "issuer_url is required when dcr_config omits discovery_url",
		},
		{
			name: "dcr_config discovery_url without issuer_url passes run-config validation",
			config: OIDCUpstreamRunConfig{
				DCRConfig: &DCRUpstreamConfig{DiscoveryURL: issuer + "/.well-known/openid-configuration"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assertError(t, tt.config.Validate(), tt.wantErr, tt.errMsg)
		})
	}
}

func TestRunConfigValidate(t *testing.T) {
	t.Parallel()

	x509Config := func(mutate func(*RunConfig)) RunConfig {
		config := RunConfig{
			Issuer:           "https://auth.example.org",
			AllowedAudiences: []string{"https://mcp.example.org/resource"},
			TLSListener:      &TLSListenerRunConfig{CertFile: "cert", KeyFile: "key"},
			SPIFFETrustDomains: []SPIFFETrustDomainRunConfig{{
				Name:         "production",
				TrustDomain:  "example.org",
				Methods:      []SPIFFEAuthenticationMethod{SPIFFEAuthenticationMethodX509},
				BundleSource: validFileBundleSource(),
			}},
			InboundGrants: &InboundGrantsRunConfig{SPIFFEClientAuth: []SPIFFEClientAuthRunConfig{testSPIFFEWildcardAssociation("https://mcp.example.org/resource")}},
		}
		if mutate != nil {
			mutate(&config)
		}
		return config
	}

	// jwtConfig is an http-issuer JWT-SVID configuration whose single
	// association lists grants.
	jwtConfig := func(grants []string, mutate func(*RunConfig)) RunConfig {
		return x509Config(func(c *RunConfig) {
			c.TLSListener = nil
			c.SPIFFETrustDomains[0].Methods = []SPIFFEAuthenticationMethod{SPIFFEAuthenticationMethodJWT}
			c.InboundGrants.SPIFFEClientAuth[0].Methods = []SPIFFEAuthenticationMethod{SPIFFEAuthenticationMethodJWT}
			c.InboundGrants.SPIFFEClientAuth[0].GrantTypes = grants
			if mutate != nil {
				mutate(c)
			}
		})
	}
	tokenExchange := []string{oauthproto.GrantTypeTokenExchange}
	clientCredentials := []string{oauthproto.GrantTypeClientCredentials}
	bothGrants := []string{oauthproto.GrantTypeTokenExchange, oauthproto.GrantTypeClientCredentials}

	tests := []struct {
		name    string
		config  RunConfig
		wantErr bool
		errMsg  string
	}{
		{
			name:   "nil baseline scopes passes",
			config: RunConfig{ScopesSupported: []string{"openid", "profile"}, BaselineClientScopes: nil},
		},
		{
			name:   "empty baseline scopes passes",
			config: RunConfig{ScopesSupported: []string{"openid", "profile"}, BaselineClientScopes: []string{}},
		},
		{
			name:   "single baseline entry in supported set passes",
			config: RunConfig{ScopesSupported: []string{"openid", "profile", "email"}, BaselineClientScopes: []string{"openid"}},
		},
		{
			name:   "all baseline entries in supported set passes",
			config: RunConfig{ScopesSupported: []string{"openid", "profile", "email", "offline_access"}, BaselineClientScopes: []string{"openid", "offline_access"}},
		},
		{
			name:    "baseline contains scope not in supported rejects with specific error",
			config:  RunConfig{ScopesSupported: []string{"openid"}, BaselineClientScopes: []string{"openid", "offline_access"}},
			wantErr: true,
			errMsg:  `"offline_access" which is not in scopes_supported`,
		},
		{
			name:   "nil supported with baseline in DefaultScopes passes",
			config: RunConfig{ScopesSupported: nil, BaselineClientScopes: []string{"offline_access"}},
		},
		{
			name:    "nil supported with baseline outside DefaultScopes rejects",
			config:  RunConfig{ScopesSupported: nil, BaselineClientScopes: []string{"custom_scope"}},
			wantErr: true,
			errMsg:  `"custom_scope"`,
		},
		{
			name:    "first missing scope is reported when multiple are missing",
			config:  RunConfig{ScopesSupported: []string{"openid"}, BaselineClientScopes: []string{"foo", "bar"}},
			wantErr: true,
			errMsg:  "foo",
		},
		// CIMD RunConfig validation
		{name: "CIMD nil passes", config: RunConfig{CIMD: nil}},
		{name: "CIMD disabled passes even with invalid fields", config: RunConfig{CIMD: &CIMDRunConfig{Enabled: false, CacheMaxSize: -1, CacheFallbackTTL: "-1s"}}},
		{name: "CIMD enabled negative cache_max_size rejected", config: RunConfig{CIMD: &CIMDRunConfig{Enabled: true, CacheMaxSize: -1}}, wantErr: true, errMsg: "cache_max_size"},
		{name: "CIMD enabled invalid TTL string rejected", config: RunConfig{CIMD: &CIMDRunConfig{Enabled: true, CacheFallbackTTL: "not-a-duration"}}, wantErr: true, errMsg: "cache_fallback_ttl"},
		{name: "CIMD enabled negative TTL rejected", config: RunConfig{CIMD: &CIMDRunConfig{Enabled: true, CacheFallbackTTL: "-5m"}}, wantErr: true, errMsg: "cache_fallback_ttl"},
		{name: "CIMD enabled valid passes", config: RunConfig{CIMD: &CIMDRunConfig{Enabled: true, CacheMaxSize: 64, CacheFallbackTTL: "5m"}}},
		{name: "CIMD enabled omitted optional fields pass", config: RunConfig{CIMD: &CIMDRunConfig{Enabled: true}}},
		// Confidential-client transport gate
		{name: "confidential clients without insecure HTTP passes", config: RunConfig{AllowConfidentialClientRegistration: true}},
		{name: "private-key JWT registration defaults to false", config: RunConfig{}},
		{name: "private-key JWT registration without insecure HTTP passes", config: RunConfig{AllowPrivateKeyJWTRegistration: true}},
		{name: "insecure HTTP without confidential clients passes", config: RunConfig{InsecureAllowHTTP: true}},
		{
			name:    "confidential clients with malformed issuer reject before startup",
			config:  RunConfig{Issuer: "http://[::1", AllowConfidentialClientRegistration: true},
			wantErr: true,
			errMsg:  "confidential clients require a valid issuer URL",
		},
		{
			name: "loopback confidential opt-in rejects structurally invalid issuer before startup",
			config: RunConfig{
				Issuer:                              "http://user@localhost",
				AllowConfidentialClientRegistration: true,
				InsecureAllowConfidentialOverLoopbackHTTP: true,
			},
			wantErr: true,
			errMsg:  "confidential clients require a valid issuer URL",
		},
		{
			name:   "private-key JWT registration combined with insecure HTTP passes (no secret to protect)",
			config: RunConfig{AllowPrivateKeyJWTRegistration: true, InsecureAllowHTTP: true},
		},
		{
			name: "confidential clients with plain-HTTP loopback issuer rejects without the opt-in",
			config: RunConfig{
				Issuer:                              "http://localhost:8080",
				AllowConfidentialClientRegistration: true,
			},
			wantErr: true,
			errMsg:  "insecure_allow_confidential_over_loopback_http",
		},
		{
			name: "confidential clients with plain-HTTP loopback issuer passes with the opt-in",
			config: RunConfig{
				Issuer:                              "http://localhost:8080",
				AllowConfidentialClientRegistration: true,
				InsecureAllowConfidentialOverLoopbackHTTP: true,
			},
		},
		{
			name: "confidential clients with https loopback issuer is unaffected",
			config: RunConfig{
				Issuer:                              "https://localhost:8080",
				AllowConfidentialClientRegistration: true,
			},
		},
		{
			name: "confidential clients disabled with plain-HTTP loopback issuer is unaffected",
			config: RunConfig{
				Issuer: "http://localhost:8080",
			},
		},
		{
			name: "private-key JWT registration with plain-HTTP loopback issuer is unaffected (no secret to protect)",
			config: RunConfig{
				Issuer:                         "http://localhost:8080",
				AllowPrivateKeyJWTRegistration: true,
			},
		},
		// SPIFFE trust is accepted by ValidateSPIFFETrust as well-formed and
		// passes here too.
		{
			name:   "no SPIFFE trust domains passes",
			config: RunConfig{},
		},
		{
			name:   "well-formed SPIFFE trust configuration passes",
			config: x509Config(nil),
		},
		{
			name:    "X.509 association with an http issuer is rejected",
			config:  x509Config(func(c *RunConfig) { c.Issuer = "http://auth.example.org" }),
			wantErr: true,
			errMsg:  "SPIFFE X.509 authentication requires an https issuer",
		},
		{
			name: "JWT-SVID client_credentials association with a non-loopback http issuer is rejected",
			config: jwtConfig(clientCredentials, func(c *RunConfig) {
				c.Issuer = "http://auth.example.org"
			}),
			wantErr: true,
			errMsg:  "plain-HTTP non-loopback issuer",
		},
		{
			name: "JWT-SVID association with both grants and insecure_allow_http is rejected",
			config: jwtConfig(bothGrants, func(c *RunConfig) {
				c.InsecureAllowHTTP = true
			}),
			wantErr: true,
			errMsg:  "insecure_allow_http",
		},
		{
			name: "JWT-SVID client_credentials association with insecure_allow_http is rejected",
			config: jwtConfig(clientCredentials, func(c *RunConfig) {
				c.InsecureAllowHTTP = true
			}),
			wantErr: true,
			errMsg:  "insecure_allow_http",
		},
		{
			name: "JWT-SVID client_credentials association with a loopback http issuer is rejected without the opt-in",
			config: jwtConfig(clientCredentials, func(c *RunConfig) {
				c.Issuer = "http://localhost:8080"
			}),
			wantErr: true,
			errMsg:  "insecure_allow_confidential_over_loopback_http",
		},
		{
			name: "JWT-SVID client_credentials association with a loopback http issuer passes with the opt-in",
			config: jwtConfig(clientCredentials, func(c *RunConfig) {
				c.Issuer = "http://localhost:8080"
				c.InsecureAllowConfidentialOverLoopbackHTTP = true
			}),
		},
		{
			name: "JWT-SVID token-exchange-only association with insecure_allow_http passes",
			config: jwtConfig(tokenExchange, func(c *RunConfig) {
				c.InsecureAllowHTTP = true
			}),
		},
		{
			name: "JWT-SVID token-exchange-only association with a non-loopback http issuer passes",
			config: jwtConfig(tokenExchange, func(c *RunConfig) {
				c.Issuer = "http://auth.example.org"
			}),
		},
		{
			name: "JWT-SVID token-exchange-only association with a loopback http issuer passes without the opt-in",
			config: jwtConfig(tokenExchange, func(c *RunConfig) {
				c.Issuer = "http://localhost:8080"
			}),
		},
		{
			name: "X.509 client_credentials association with insecure_allow_http passes because X.509 is not counted as confidential",
			config: x509Config(func(c *RunConfig) {
				c.InboundGrants.SPIFFEClientAuth[0].GrantTypes = clientCredentials
				c.InsecureAllowHTTP = true
			}),
		},
		{
			name: "SPIFFE client_id equal to a delegate client_id is rejected",
			config: x509Config(func(c *RunConfig) {
				c.AllowedAudiences = []string{"https://mcp.example.org/resource"}
				c.DelegateClients = []DelegateClientRunConfig{{
					ClientID: "agent-client", ClientSecretEnvVar: "SECRET",
					Scopes: []string{"openid"}, Audiences: []string{"https://mcp.example.org/resource"},
				}}
			}),
			wantErr: true,
			errMsg:  `client_id "agent-client" is configured both as a SPIFFE client association and as a delegate client`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.config.Validate()
			assertError(t, err, tt.wantErr, tt.errMsg)
		})
	}
}

func TestUpstreamConfig_DisplayNameNeverFailsValidation(t *testing.T) {
	t.Parallel()

	newConfig := func(name, displayName string) Config {
		return Config{
			Issuer: "https://example.com", KeyProvider: keys.NewGeneratingProvider(keys.DefaultAlgorithm),
			HMACSecrets:      &servercrypto.HMACSecrets{Current: make([]byte, 32)},
			AllowedAudiences: []string{"https://mcp.example.com"},
			Upstreams: []UpstreamConfig{{
				Name: name, DisplayName: displayName, Type: UpstreamProviderTypeOAuth2,
				OAuth2Config: &upstream.OAuth2Config{
					CommonOAuthConfig:     upstream.CommonOAuthConfig{ClientID: "c", RedirectURI: "https://example.com/cb"},
					AuthorizationEndpoint: "https://idp.example.com/authorize",
					TokenEndpoint:         "https://idp.example.com/token",
				},
			}},
		}
	}
	for name, displayName := range map[string]string{
		"empty":           "",
		"plain":           "Acme Okta",
		"control runes":   "Acme\u202e\u200b\nOkta",
		"whitespace only": " \t ",
		"html":            "<script>alert(1)</script>",
		"very long":       strings.Repeat("é", 1000),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := newConfig("ffffffff-ffff-ffff-ffff-ffffffffffff", displayName)
			require.NoError(t, cfg.Validate())
		})
	}
	t.Run("name is still validated", func(t *testing.T) {
		t.Parallel()
		cfg := newConfig("Not_A_Label", "Acme Okta")
		require.Error(t, cfg.Validate())
	})
}

// TestRunConfig_DisplayNameRoundTrip pins the display_name key in YAML and JSON,
// the form operators write in config files and ConfigMaps, and checks that an
// unset display name is omitted on encode.
func TestRunConfig_DisplayNameRoundTrip(t *testing.T) {
	t.Parallel()

	const yamlDoc = `
upstreams:
  - name: okta
    display_name: Acme Okta
`
	const jsonDoc = `{"upstreams":[{"name":"okta","display_name":"Acme Okta"}]}`
	for _, tc := range []struct {
		name      string
		unmarshal func([]byte, any) error
		marshal   func(any) ([]byte, error)
		doc       string
	}{
		{name: "yaml", unmarshal: yaml.Unmarshal, marshal: yaml.Marshal, doc: yamlDoc},
		{name: "json", unmarshal: json.Unmarshal, marshal: json.Marshal, doc: jsonDoc},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var decoded RunConfig
			require.NoError(t, tc.unmarshal([]byte(tc.doc), &decoded))
			require.Len(t, decoded.Upstreams, 1)
			assert.Equal(t, "okta", decoded.Upstreams[0].Name)
			assert.Equal(t, "Acme Okta", decoded.Upstreams[0].DisplayName)

			encoded, err := tc.marshal(&decoded)
			require.NoError(t, err)
			assert.Contains(t, string(encoded), "display_name")
			var reDecoded RunConfig
			require.NoError(t, tc.unmarshal(encoded, &reDecoded))
			assert.Equal(t, decoded.Upstreams, reDecoded.Upstreams)

			decoded.Upstreams[0].DisplayName = ""
			encoded, err = tc.marshal(&decoded)
			require.NoError(t, err)
			assert.NotContains(t, string(encoded), "display_name")
		})
	}
}

// TestRunConfigValidate_UpstreamFilter covers RunConfig.Validate()'s
// enforcement of UpstreamFilter static invariants against the configured
// upstream list. Thorough matching/union/claim behavior is covered in
// pkg/authserver/upstreamfilter — these cases only verify that invalid filter
// configurations are rejected at startup rather than deferred to a runtime
// surprise.
func TestRunConfigValidate_UpstreamFilter(t *testing.T) {
	t.Parallel()

	okta := UpstreamRunConfig{Name: "okta"}
	jira := UpstreamRunConfig{Name: "jira"}
	slack := UpstreamRunConfig{Name: "slack"}

	validRule := upstreamfilter.GroupRule{
		Groups:            []string{"engineering"},
		UpstreamProviders: []string{"jira"},
	}

	tests := []struct {
		name    string
		cfg     RunConfig
		wantErr bool
		errMsg  string
	}{
		{
			name: "nil UpstreamFilter passes",
			cfg: RunConfig{
				Upstreams: []UpstreamRunConfig{okta, jira, slack},
			},
		},
		{
			name: "valid UpstreamFilter passes",
			cfg: RunConfig{
				Upstreams: []UpstreamRunConfig{okta, jira, slack},
				UpstreamFilter: &upstreamfilter.GroupBasedFilterConfig{
					Rules:            []upstreamfilter.GroupRule{validRule},
					DefaultUpstreams: []string{"slack"},
				},
			},
		},
		{
			name: "fewer than two upstreams is rejected",
			cfg: RunConfig{
				Upstreams: []UpstreamRunConfig{okta},
				UpstreamFilter: &upstreamfilter.GroupBasedFilterConfig{
					Rules: []upstreamfilter.GroupRule{validRule},
				},
			},
			wantErr: true,
			errMsg:  "at least two configured upstreams",
		},
		{
			name: "unknown upstream reference is rejected",
			cfg: RunConfig{
				Upstreams: []UpstreamRunConfig{okta, jira, slack},
				UpstreamFilter: &upstreamfilter.GroupBasedFilterConfig{
					Rules: []upstreamfilter.GroupRule{{
						Groups:            []string{"engineering"},
						UpstreamProviders: []string{"salesforce"},
					}},
				},
			},
			wantErr: true,
			errMsg:  `"salesforce" is not a configured upstream`,
		},
		{
			name: "reference to mandatory first upstream is rejected",
			cfg: RunConfig{
				Upstreams: []UpstreamRunConfig{okta, jira, slack},
				UpstreamFilter: &upstreamfilter.GroupBasedFilterConfig{
					Rules: []upstreamfilter.GroupRule{{
						Groups:            []string{"engineering"},
						UpstreamProviders: []string{"okta"},
					}},
				},
			},
			wantErr: true,
			errMsg:  `must not reference the mandatory first upstream "okta"`,
		},
		{
			name: "no rules is rejected",
			cfg: RunConfig{
				Upstreams: []UpstreamRunConfig{okta, jira, slack},
				UpstreamFilter: &upstreamfilter.GroupBasedFilterConfig{
					Rules: nil,
				},
			},
			wantErr: true,
			errMsg:  "at least one rule",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.cfg.Validate()
			assertError(t, err, tt.wantErr, tt.errMsg)
		})
	}
}

// TestRunConfigValidate_CallbackRoutes pins the redirect URIs and OAuth 2.0
// issuers the run config accepts before DCR runs. Shared routes and routes
// under /oauth/callback pass whatever the upstreams' types (the auth server
// warns about them at startup); a per-upstream route followed by a slash and
// an issuer that is not a valid URL fail.
func TestRunConfigValidate_CallbackRoutes(t *testing.T) {
	t.Parallel()

	const issuer = "https://thv.example.com"
	dcr := func(name, redirectURI string) UpstreamRunConfig {
		return UpstreamRunConfig{Name: name, Type: UpstreamProviderTypeOAuth2, OAuth2Config: &OAuth2UpstreamRunConfig{
			AuthorizationEndpoint: "https://idp.example.com/authorize",
			TokenEndpoint:         "https://idp.example.com/token",
			RedirectURI:           redirectURI,
			DCRConfig:             &DCRUpstreamConfig{RegistrationEndpoint: "https://idp.example.com/register"},
		}}
	}
	oauth2Upstream := func(name, redirectURI, upstreamIssuer string) UpstreamRunConfig {
		return UpstreamRunConfig{Name: name, Type: UpstreamProviderTypeOAuth2, OAuth2Config: &OAuth2UpstreamRunConfig{
			AuthorizationEndpoint: "https://github.com/login/oauth/authorize",
			TokenEndpoint:         "https://github.com/login/oauth/access_token",
			Issuer:                upstreamIssuer,
			ClientID:              "c",
			RedirectURI:           redirectURI,
		}}
	}
	oidc := func(name, redirectURI string) UpstreamRunConfig {
		return UpstreamRunConfig{Name: name, Type: UpstreamProviderTypeOIDC, OIDCConfig: &OIDCUpstreamRunConfig{
			IssuerURL: "https://corp.example.com", ClientID: "c", RedirectURI: redirectURI,
		}}
	}

	tests := []struct {
		name         string
		upstreams    []UpstreamRunConfig
		insecureHTTP bool
		errMsg       string
	}{
		{
			name:      "DCR upstreams with empty redirect URIs share the default route",
			upstreams: []UpstreamRunConfig{oidc("corp", ""), dcr("saas", ""), dcr("wiki", "")},
		},
		{
			name:      "explicit per-upstream routes pass",
			upstreams: []UpstreamRunConfig{oidc("corp", issuer+"/oauth/callback"), oidc("saas", issuer+"/oauth/callback/saas")},
		},
		{
			name:      "shared redirect URI with an OAuth2 upstream without issuer passes",
			upstreams: []UpstreamRunConfig{oidc("corp", issuer+"/oauth/callback"), oauth2Upstream("github", issuer+"/oauth/callback", "")},
		},
		{
			name:      "route under the route of an OAuth2 upstream without issuer passes",
			upstreams: []UpstreamRunConfig{oauth2Upstream("github", issuer+"/oauth/callback", ""), oidc("saas", issuer+"/oauth/callback/saas")},
		},
		{
			name:      "trailing slash after a per-upstream route is rejected without the query",
			upstreams: []UpstreamRunConfig{oidc("corp", issuer+"/oauth/callback"), oidc("saas", issuer+"/oauth/callback/saas/?tenant=a")},
			errMsg:    `upstream "saas": the redirect URI (redirect_uri / redirectUri) https://thv.example.com/oauth/callback/saas/ ends in a slash`,
		},
		{
			// It resolves to /oauth/callback, which a proxy that strips the
			// slash reaches.
			name:      "trailing slash after /oauth/callback passes",
			upstreams: []UpstreamRunConfig{oidc("corp", issuer+"/oauth/callback/"), oidc("saas", issuer+"/oauth/callback/saas")},
		},
		{
			name:      "a single upstream with a trailing slash is never rejected",
			upstreams: []UpstreamRunConfig{oidc("corp", issuer+"/oauth/callback/corp/")},
		},
		{
			name:      "an OAuth2 issuer over plain HTTP is rejected",
			upstreams: []UpstreamRunConfig{oauth2Upstream("drive", issuer+"/oauth/callback", "http://accounts.example.com")},
			errMsg:    `upstream "drive": invalid issuer`,
		},
		{
			name:         "an OAuth2 issuer over plain HTTP passes with InsecureAllowHTTP",
			upstreams:    []UpstreamRunConfig{oauth2Upstream("drive", issuer+"/oauth/callback", "http://accounts.example.com")},
			insecureHTTP: true,
		},
		{
			name:      "an OAuth2 issuer with a query is rejected",
			upstreams: []UpstreamRunConfig{oauth2Upstream("drive", issuer+"/oauth/callback", "https://accounts.example.com?tenant=a")},
			errMsg:    `upstream "drive": invalid issuer: it must not have a query or fragment`,
		},
		{
			name:      "an OAuth2 issuer with a fragment is rejected",
			upstreams: []UpstreamRunConfig{oauth2Upstream("drive", issuer+"/oauth/callback", "https://accounts.example.com#a")},
			errMsg:    `upstream "drive": invalid issuer: it must not have a query or fragment`,
		},
		{
			name:         "an OAuth2 issuer with a query is rejected with InsecureAllowHTTP",
			upstreams:    []UpstreamRunConfig{oauth2Upstream("drive", issuer+"/oauth/callback", "http://accounts.example.com?")},
			insecureHTTP: true,
			errMsg:       `upstream "drive": invalid issuer: it must not have a query or fragment`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := RunConfig{Issuer: issuer, InsecureAllowHTTP: tt.insecureHTTP, Upstreams: tt.upstreams}
			err := cfg.validateUpstreams()
			assertError(t, err, tt.errMsg != "", tt.errMsg)
			if err != nil {
				var callbackErr *CallbackConfigError
				require.ErrorAs(t, err, &callbackErr, "callers such as the operator match the error type")
				assert.NotEmpty(t, callbackErr.Upstream)
			}
		})
	}
}

func TestRedirectURIForLog(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "https://thv.example.com/oauth/callback/saas",
		redirectURIForLog("https://user:pw@thv.example.com/oauth/callback/saas?tenant=a#frag"))
	assert.Equal(t, "", redirectURIForLog(""))
	assert.Equal(t, "<invalid URI>", redirectURIForLog("http://[::1"))
}

// TestRunConfig_UpstreamFilterRoundTrip verifies that UpstreamFilter survives
// JSON encode/decode without data loss — this is the path by which the
// operator ConfigMap delivers the field to the vMCP pod.
func TestRunConfig_UpstreamFilterRoundTrip(t *testing.T) {
	t.Parallel()

	original := RunConfig{
		SchemaVersion: CurrentSchemaVersion,
		Issuer:        "https://example.com",
		Upstreams: []UpstreamRunConfig{
			{Name: "okta"},
			{Name: "jira"},
			{Name: "slack"},
		},
		UpstreamFilter: &upstreamfilter.GroupBasedFilterConfig{
			Claim: "groups",
			Rules: []upstreamfilter.GroupRule{
				{Groups: []string{"engineering"}, UpstreamProviders: []string{"jira", "slack"}},
				{Groups: []string{"sales"}, UpstreamProviders: []string{"slack"}},
			},
			DefaultUpstreams: []string{"jira"},
		},
	}

	encoded, err := json.Marshal(&original)
	require.NoError(t, err)

	var decoded RunConfig
	require.NoError(t, json.Unmarshal(encoded, &decoded))

	assert.Equal(t, original.UpstreamFilter, decoded.UpstreamFilter)
	// Also confirm omitempty behavior: a nil filter must not appear in the
	// encoded payload at all.
	noFilter := RunConfig{SchemaVersion: CurrentSchemaVersion, Issuer: "https://example.com"}
	noFilterJSON, err := json.Marshal(&noFilter)
	require.NoError(t, err)
	assert.NotContains(t, string(noFilterJSON), "upstream_filter")
}

// TestRunConfig_UpstreamFilterYAMLRoundTrip verifies YAML decoding and
// re-encoding of upstream filter configuration using the vMCP loader's
// YAML package. A literal document pins the expected configuration keys.
func TestRunConfig_UpstreamFilterYAMLRoundTrip(t *testing.T) {
	t.Parallel()

	t.Run("configured_filter", func(t *testing.T) {
		t.Parallel()

		const doc = `
schema_version: v0.1.0
issuer: https://example.com
upstreams:
  - name: okta
  - name: jira
  - name: slack
upstream_filter:
  claim: custom_groups
  rules:
    - groups:
        - engineering
      upstreamProviders:
        - jira
        - slack
    - groups:
        - sales
      upstreamProviders:
        - slack
  defaultUpstreams:
    - jira
`

		want := &upstreamfilter.GroupBasedFilterConfig{
			Claim: "custom_groups",
			Rules: []upstreamfilter.GroupRule{
				{Groups: []string{"engineering"}, UpstreamProviders: []string{"jira", "slack"}},
				{Groups: []string{"sales"}, UpstreamProviders: []string{"slack"}},
			},
			DefaultUpstreams: []string{"jira"},
		}

		var decoded RunConfig
		require.NoError(t, yaml.Unmarshal([]byte(doc), &decoded))
		require.NotNil(t, decoded.UpstreamFilter)
		assert.Equal(t, want, decoded.UpstreamFilter)

		// Re-encoding must produce a document the same decoder reads back
		// unchanged: the operator rewrites the ConfigMap on every reconcile.
		encoded, err := yaml.Marshal(&decoded)
		require.NoError(t, err)
		var reDecoded RunConfig
		require.NoError(t, yaml.Unmarshal(encoded, &reDecoded))
		assert.Equal(t, decoded.UpstreamFilter, reDecoded.UpstreamFilter)
	})

	t.Run("nil_filter", func(t *testing.T) {
		t.Parallel()

		// An unset filter must be omitted from YAML and decode back to nil.
		noFilter := RunConfig{SchemaVersion: CurrentSchemaVersion, Issuer: "https://example.com"}
		encoded, err := yaml.Marshal(&noFilter)
		require.NoError(t, err)
		assert.NotContains(t, string(encoded), "upstream_filter")

		var decoded RunConfig
		require.NoError(t, yaml.Unmarshal(encoded, &decoded))
		assert.Nil(t, decoded.UpstreamFilter)
	})
}

func TestDelegateClientRunConfigValidate(t *testing.T) {
	t.Parallel()

	validClient := DelegateClientRunConfig{
		ClientID:           "delegate",
		ClientSecretEnvVar: "DELEGATE_CLIENT_SECRET",
		Scopes:             []string{"openid"},
		Audiences:          []string{"https://mcp.example.com"},
	}
	withLifespan := func(c DelegateClientRunConfig, lifespan string) DelegateClientRunConfig {
		c.AccessTokenLifespan = lifespan
		return c
	}
	tests := []struct {
		name    string
		clients []DelegateClientRunConfig
		wantErr string
	}{
		{name: "secret client without grant types or block keeps legacy trust", clients: []DelegateClientRunConfig{validClient}},
		{name: "valid access token lifespan", clients: []DelegateClientRunConfig{withLifespan(validClient, "30s")}},
		{name: "access token lifespan at the maximum", clients: []DelegateClientRunConfig{withLifespan(validClient, "24h")}},
		{name: "zero access token lifespan", clients: []DelegateClientRunConfig{withLifespan(validClient, "0s")}, wantErr: "access_token_lifespan must be at least 2s"},
		{name: "negative access token lifespan", clients: []DelegateClientRunConfig{withLifespan(validClient, "-5s")}, wantErr: "access_token_lifespan must be at least 2s"},
		{name: "sub-second access token lifespan", clients: []DelegateClientRunConfig{withLifespan(validClient, "100ms")}, wantErr: "access_token_lifespan must be at least 2s"},
		{name: "access token lifespan just under the floor", clients: []DelegateClientRunConfig{withLifespan(validClient, "1999ms")}, wantErr: "access_token_lifespan must be at least 2s"},
		{name: "access token lifespan at the floor", clients: []DelegateClientRunConfig{withLifespan(validClient, "2s")}},
		{name: "access token lifespan one second above the maximum", clients: []DelegateClientRunConfig{withLifespan(validClient, "24h1s")}, wantErr: "at most 24h0m0s"},
		{name: "unparsable access token lifespan", clients: []DelegateClientRunConfig{withLifespan(validClient, "soon")}, wantErr: `access_token_lifespan "soon"`},
		{name: "empty ID", clients: []DelegateClientRunConfig{{ClientSecretEnvVar: "SECRET", Scopes: validClient.Scopes, Audiences: validClient.Audiences}}, wantErr: "client_id is required"},
		{name: "duplicate ID", clients: []DelegateClientRunConfig{validClient, validClient}, wantErr: "duplicate client_id"},
		{name: "missing secret reference", clients: []DelegateClientRunConfig{{ClientID: "delegate", Scopes: validClient.Scopes, Audiences: validClient.Audiences}}, wantErr: "secret is required"},
		{name: "missing scopes", clients: []DelegateClientRunConfig{{ClientID: "delegate", ClientSecretEnvVar: "SECRET", Audiences: validClient.Audiences}}, wantErr: "scopes is required"},
		{name: "scope outside supported", clients: []DelegateClientRunConfig{{ClientID: "delegate", ClientSecretEnvVar: "SECRET", Scopes: []string{"admin"}, Audiences: validClient.Audiences}}, wantErr: `"admin" which is not in scopes_supported`},
		{name: "missing audiences", clients: []DelegateClientRunConfig{{ClientID: "delegate", ClientSecretEnvVar: "SECRET", Scopes: validClient.Scopes}}, wantErr: "audiences is required"},
		{name: "audience outside allowed", clients: []DelegateClientRunConfig{{ClientID: "delegate", ClientSecretEnvVar: "SECRET", Scopes: validClient.Scopes, Audiences: []string{"https://other.example.com"}}}, wantErr: "is not in allowed_audiences"},
		{name: "private_key_jwt without token exchange block", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", TokenEndpointAuthMethod: "private_key_jwt", JWKSFile: "/keys/jwks.json",
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "private_key_jwt clients must declare a token_exchange block"},
		{name: "private_key_jwt with jwks file", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", TokenEndpointAuthMethod: "private_key_jwt", JWKSFile: "/keys/jwks.json",
			TokenExchange: &DelegateClientTokenExchange{SelfIssuedSubjectTokens: SelfIssuedSubjectTokensAny},
			Scopes:        validClient.Scopes, Audiences: validClient.Audiences,
		}}},
		{name: "private_key_jwt without jwks file", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", TokenEndpointAuthMethod: "private_key_jwt",
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "jwks_file"},
		{name: "private_key_jwt with a secret", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", TokenEndpointAuthMethod: "private_key_jwt", JWKSFile: "/keys/jwks.json",
			ClientSecretEnvVar: "SECRET", Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "not allowed with private_key_jwt"},
		{name: "jwks file with a secret method", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", ClientSecretEnvVar: "SECRET", JWKSFile: "/keys/jwks.json",
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "only allowed with"},
		{name: "pinned secret method", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", TokenEndpointAuthMethod: "client_secret_post", ClientSecretEnvVar: "SECRET",
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}},
		{name: "grant types without token exchange", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", ClientSecretEnvVar: "SECRET", GrantTypes: []string{"refresh_token"},
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "must include"},
		{name: "authorization_code with redirect", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", ClientSecretEnvVar: "SECRET",
			GrantTypes:    []string{"urn:ietf:params:oauth:grant-type:token-exchange", "authorization_code"},
			RedirectURIs:  []string{"https://broker.example.com/callback"},
			TokenExchange: &DelegateClientTokenExchange{SelfIssuedSubjectTokens: SelfIssuedSubjectTokensAny},
			Scopes:        validClient.Scopes, Audiences: validClient.Audiences,
		}}},
		{name: "authorization_code without redirect", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", ClientSecretEnvVar: "SECRET",
			GrantTypes: []string{"urn:ietf:params:oauth:grant-type:token-exchange", "authorization_code"},
			Scopes:     validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "redirect_uris is required"},
		{name: "redirect without authorization_code", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", ClientSecretEnvVar: "SECRET", RedirectURIs: []string{"https://broker.example.com/callback"},
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "only allowed with the authorization_code grant"},
		{name: "token_exchange with source client and subject token audiences", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", ClientSecretEnvVar: "SECRET",
			TokenExchange: &DelegateClientTokenExchange{
				SelfIssuedSubjectTokens: SelfIssuedSubjectTokensRestricted,
				AllowedSourceClients:    []string{"tui"}, SubjectTokenAudiences: []string{"https://mcp.example.com"},
			},
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}},
		{name: "token_exchange source client is another delegate client", clients: []DelegateClientRunConfig{
			validClient,
			{
				ClientID: "broker", ClientSecretEnvVar: "SECRET",
				TokenExchange: &DelegateClientTokenExchange{
					SelfIssuedSubjectTokens: SelfIssuedSubjectTokensRestricted,
					AllowedSourceClients:    []string{"delegate"},
				},
				Scopes: validClient.Scopes, Audiences: validClient.Audiences,
			},
		}, wantErr: "configured delegate client"},
		{name: "empty token_exchange block", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", ClientSecretEnvVar: "SECRET", TokenExchange: &DelegateClientTokenExchange{},
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "self_issued_subject_tokens is required"},
		{name: "unsupported self_issued_subject_tokens", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", ClientSecretEnvVar: "SECRET",
			TokenExchange: &DelegateClientTokenExchange{SelfIssuedSubjectTokens: "blanket"},
			Scopes:        validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: `self_issued_subject_tokens "blanket" is not supported`},
		{name: "grant_types without token_exchange block", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", ClientSecretEnvVar: "SECRET",
			GrantTypes: []string{"urn:ietf:params:oauth:grant-type:token-exchange"},
			Scopes:     validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "grant_types is set, so a token_exchange block"},
		{name: "grant_types with explicit any", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", ClientSecretEnvVar: "SECRET",
			GrantTypes:    []string{"urn:ietf:params:oauth:grant-type:token-exchange"},
			TokenExchange: &DelegateClientTokenExchange{SelfIssuedSubjectTokens: SelfIssuedSubjectTokensAny},
			Scopes:        validClient.Scopes, Audiences: validClient.Audiences,
		}}},
		{name: "empty grant_types without token_exchange block", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", ClientSecretEnvVar: "SECRET", GrantTypes: []string{},
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}},
		{name: "restricted with no source clients", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", ClientSecretEnvVar: "SECRET",
			GrantTypes: []string{"urn:ietf:params:oauth:grant-type:token-exchange"},
			TokenExchange: &DelegateClientTokenExchange{
				SelfIssuedSubjectTokens: SelfIssuedSubjectTokensRestricted, AllowedSourceClients: []string{},
			},
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}},
		{name: "any with source clients", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", ClientSecretEnvVar: "SECRET",
			TokenExchange: &DelegateClientTokenExchange{
				SelfIssuedSubjectTokens: SelfIssuedSubjectTokensAny, AllowedSourceClients: []string{"tui"},
			},
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "allowed_source_clients is valid only with"},
		{name: "any with subject token audiences", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", ClientSecretEnvVar: "SECRET",
			TokenExchange: &DelegateClientTokenExchange{
				SelfIssuedSubjectTokens: SelfIssuedSubjectTokensAny, SubjectTokenAudiences: []string{"https://mcp.example.com"},
			},
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "subject_token_audiences is valid only with"},
		{name: "empty subject token audiences list is unset", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", ClientSecretEnvVar: "SECRET",
			TokenExchange: &DelegateClientTokenExchange{
				SelfIssuedSubjectTokens: SelfIssuedSubjectTokensRestricted, SubjectTokenAudiences: []string{},
			},
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}},
		{name: "subject token audience not in allowed_audiences", clients: []DelegateClientRunConfig{{
			ClientID: "delegate", ClientSecretEnvVar: "SECRET",
			TokenExchange: &DelegateClientTokenExchange{
				SelfIssuedSubjectTokens: SelfIssuedSubjectTokensRestricted,
				SubjectTokenAudiences:   []string{"https://other.example.com"},
			},
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: `token_exchange.subject_token_audiences "https://other.example.com" is not in allowed_audiences`},
		// P4 (PR #6284 review): a URL-shaped client_id collides with CIMD
		// client resolution (oauthproto.IsClientIDMetadataDocumentURL) — the
		// CIMD decorator would shadow this pre-provisioned client on reads,
		// and with write-through persistence (CIMDStorageDecorator.fetch) an
		// unauthenticated request resolving that same URL would overwrite
		// this confidential delegate client in place.
		{
			name: "https client_id collides with CIMD and is rejected",
			clients: []DelegateClientRunConfig{{
				ClientID: "https://example.com/client-metadata.json", ClientSecretEnvVar: "SECRET",
				Scopes: validClient.Scopes, Audiences: validClient.Audiences,
			}},
			wantErr: "looks like a CIMD client metadata URL",
		},
		{
			name: "client_id in the SPIFFE ID namespace is rejected",
			clients: []DelegateClientRunConfig{{
				ClientID: "spiffe://example.org/ns/default/agent", ClientSecretEnvVar: "SECRET",
				Scopes: validClient.Scopes, Audiences: validClient.Audiences,
			}},
			wantErr: `must not start with "spiffe:"`,
		},
		{
			name: "client_id with an upper-case SPIFFE prefix is rejected",
			clients: []DelegateClientRunConfig{{
				ClientID: "SPIFFE:agent", ClientSecretEnvVar: "SECRET",
				Scopes: validClient.Scopes, Audiences: validClient.Audiences,
			}},
			wantErr: `must not start with "spiffe:"`,
		},
		{
			name: "loopback http client_id also collides with CIMD and is rejected",
			clients: []DelegateClientRunConfig{{
				ClientID: "http://localhost:8080/client-metadata.json", ClientSecretEnvVar: "SECRET",
				Scopes: validClient.Scopes, Audiences: validClient.Audiences,
			}},
			wantErr: "looks like a CIMD client metadata URL",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := RunConfig{
				Issuer:           "https://auth.example.com",
				ScopesSupported:  []string{"openid"},
				AllowedAudiences: []string{"https://mcp.example.com"},
				DelegateClients:  tt.clients,
			}
			assertError(t, cfg.Validate(), tt.wantErr != "", tt.wantErr)
		})
	}
}

// TestDelegateClientExchangeRefreshTokensValidate runs each exchange_refresh_tokens
// rule through both the RunConfig path and the resolved Config path.
func TestDelegateClientExchangeRefreshTokensValidate(t *testing.T) {
	t.Parallel()

	const (
		audience = "https://mcp.example.com"
		input    = "https://input.example.com"
		secret   = "0123456789abcdef0123456789abcdef"
	)
	inputs := []string{input}
	block := func(idJAG, refresh string) *DelegateClientExchangeRefreshTokens {
		return &DelegateClientExchangeRefreshTokens{IDJAGMaxLifetime: idJAG, RefreshTokenMaxLifetime: refresh}
	}

	tests := []struct {
		name             string
		block            *DelegateClientExchangeRefreshTokens
		subjectAudiences []string
		noSources        bool
		mode             SelfIssuedSubjectTokens
		noAudiences      bool
		clientAudiences  []string
		grantTypes       []string
		scopesSupported  []string
		wantErr          string
	}{
		{name: "id-jag cap only", block: block("12h", ""), subjectAudiences: inputs},
		{name: "scopes_supported with offline", block: block("12h", ""), subjectAudiences: inputs,
			scopesSupported: []string{"openid", "offline"}},
		{name: "scopes_supported without a refresh-token scope", block: block("12h", ""), subjectAudiences: inputs,
			scopesSupported: []string{"openid", "profile"},
			wantErr: "token_exchange.exchange_refresh_tokens requires one of the refresh-token scopes " +
				"(offline, offline_access) in scopes_supported"},
		{name: "scopes_supported empty uses the default scopes", block: block("12h", ""), subjectAudiences: inputs,
			scopesSupported: []string{}},
		{name: "scopes_supported without a refresh-token scope and no block", block: nil, subjectAudiences: inputs,
			scopesSupported: []string{"openid"}},
		{name: "refresh cap only", block: block("", "720h"), subjectAudiences: inputs,
			wantErr: "refresh_token_max_lifetime requires id_jag_max_lifetime"},
		{name: "both caps", block: block("1h", "24h"), subjectAudiences: inputs},
		{name: "absent block", block: nil, subjectAudiences: inputs},
		{name: "no caps", block: block("", ""), subjectAudiences: inputs,
			wantErr: "needs id_jag_max_lifetime or refresh_token_max_lifetime"},
		{name: "zero id-jag cap", block: block("0s", ""), subjectAudiences: inputs,
			wantErr: "id_jag_max_lifetime must be positive"},
		{name: "zero refresh cap without unit", block: block("", "0"), subjectAudiences: inputs,
			wantErr: "refresh_token_max_lifetime must be positive"},
		{name: "negative id-jag cap", block: block("-1h", ""), subjectAudiences: inputs,
			wantErr: "id_jag_max_lifetime must be positive"},
		{name: "negative refresh cap", block: block("", "-1s"), subjectAudiences: inputs,
			wantErr: "refresh_token_max_lifetime must be positive"},
		{name: "id-jag cap above 720h", block: block("721h", ""), subjectAudiences: inputs,
			wantErr: "id_jag_max_lifetime must not exceed 720h"},
		{name: "refresh cap above 720h", block: block("", "1000h"), subjectAudiences: inputs,
			wantErr: "refresh_token_max_lifetime must not exceed 720h"},
		{name: "both caps exactly 720h", block: block("720h", "720h"), subjectAudiences: inputs},
		{name: "id-jag cap one nanosecond over 720h", block: block("720h0m0.000000001s", ""), subjectAudiences: inputs,
			wantErr: "id_jag_max_lifetime must not exceed 720h"},
		{name: "refresh cap one nanosecond over 720h", block: block("", "720h0m0.000000001s"), subjectAudiences: inputs,
			wantErr: "refresh_token_max_lifetime must not exceed 720h"},
		{name: "id-jag cap with leading space", block: block(" 12h", ""), subjectAudiences: inputs,
			wantErr: "invalid duration"},
		{name: "refresh cap with trailing space", block: block("", "12h "), subjectAudiences: inputs,
			wantErr: "unknown unit"},
		{name: "id-jag cap without unit", block: block("12", ""), subjectAudiences: inputs,
			wantErr: "missing unit"},
		{name: "unparsable cap", block: block("soon", ""), subjectAudiences: inputs,
			wantErr: "token_exchange.exchange_refresh_tokens.id_jag_max_lifetime"},
		{name: "subject token audiences missing", block: block("12h", ""),
			wantErr: "subject_token_audiences is required with token_exchange.exchange_refresh_tokens"},
		{name: "allowed source clients missing", block: block("12h", ""), subjectAudiences: inputs, noSources: true,
			wantErr: "allowed_source_clients is required with token_exchange.exchange_refresh_tokens"},
		{name: "any mode", block: block("12h", ""), mode: SelfIssuedSubjectTokensAny,
			wantErr: `token_exchange.exchange_refresh_tokens requires self_issued_subject_tokens "restricted"`},
		{name: "any mode with subject token audiences", block: block("12h", ""), subjectAudiences: inputs,
			mode: SelfIssuedSubjectTokensAny, wantErr: "token_exchange.subject_token_audiences is valid only with"},
		{name: "any mode without block", block: nil, mode: SelfIssuedSubjectTokensAny},
		{name: "empty audiences with grant_types omitted", block: block("12h", ""), subjectAudiences: inputs,
			noAudiences: true},
		{name: "empty audiences with only the token-exchange grant", block: block("12h", ""),
			subjectAudiences: inputs, noAudiences: true,
			grantTypes: []string{oauthproto.GrantTypeTokenExchange}},
		{name: "empty audiences with jwt-bearer", block: block("12h", ""), subjectAudiences: inputs,
			noAudiences: true, grantTypes: []string{oauthproto.GrantTypeTokenExchange, oauthproto.GrantTypeJWTBearer},
			wantErr: "audiences must not be empty when grant_types includes grants other than " +
				oauthproto.GrantTypeTokenExchange},
		{name: "empty audiences with authorization_code", block: block("12h", ""), subjectAudiences: inputs,
			noAudiences: true, grantTypes: []string{oauthproto.GrantTypeTokenExchange, oauthproto.GrantTypeAuthorizationCode},
			wantErr: "audiences must not be empty when grant_types includes grants other than"},
		{name: "empty audiences without a block", block: nil, noAudiences: true,
			wantErr: "audiences is required unless token_exchange.exchange_refresh_tokens is set"},
		{name: "input audience equal to a client audience", block: block("12h", ""),
			subjectAudiences: []string{audience},
			wantErr: `subject_token_audiences "https://mcp.example.com" is covered by the client's audience ` +
				`"https://mcp.example.com": while exchange_refresh_tokens is set, an input audience must not be one the client can obtain`},
		{name: "input audience under a client audience path", block: block("12h", ""),
			subjectAudiences: []string{audience + "/v1"}, wantErr: "is covered by the client's audience"},
		{name: "input audience outside allowed_audiences", block: block("12h", ""),
			subjectAudiences: []string{"https://elsewhere.example.com"}, wantErr: "is not in allowed_audiences"},
		{name: "equal non-URL audiences", block: block("12h", ""), clientAudiences: []string{"not-a-url"},
			subjectAudiences: []string{"not-a-url"}, wantErr: "is covered by the client's audience"},
		{name: "different non-URL audiences", block: block("12h", ""), clientAudiences: []string{"not-a-url"},
			subjectAudiences: []string{"other-not-a-url"}},
		{name: "overlap is allowed without the block", block: nil, subjectAudiences: []string{audience}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			mode := tt.mode
			if mode == "" {
				mode = SelfIssuedSubjectTokensRestricted
			}
			tokenExchange := &DelegateClientTokenExchange{
				SelfIssuedSubjectTokens: mode,
				SubjectTokenAudiences:   tt.subjectAudiences,
				ExchangeRefreshTokens:   tt.block,
			}
			if tt.block != nil && !tt.noSources && mode == SelfIssuedSubjectTokensRestricted {
				tokenExchange.AllowedSourceClients = []string{"tui"}
			}
			audiences := []string{audience}
			switch {
			case tt.noAudiences:
				audiences = nil
			case tt.clientAudiences != nil:
				audiences = tt.clientAudiences
			}
			allowed := []string{audience, audience + "/v1", input, "not-a-url", "other-not-a-url"}
			supported := tt.scopesSupported
			if supported == nil {
				supported = []string{"openid", "offline_access"}
			}
			runConfigClients := []DelegateClientRunConfig{{
				ClientID: "delegate", ClientSecretEnvVar: "SECRET", TokenExchange: tokenExchange,
				GrantTypes: tt.grantTypes, RedirectURIs: redirectURIsFor(tt.grantTypes),
				Scopes: []string{"openid"}, Audiences: audiences,
			}}
			assertError(t, validateDelegateClients(runConfigClients, supported, allowed, "https://auth.example.com", true),
				tt.wantErr != "", tt.wantErr)

			resolvedClients := []DelegateClient{{
				ClientID: "delegate", ClientSecret: secret, TokenExchange: tokenExchange,
				GrantTypes: tt.grantTypes, RedirectURIs: redirectURIsFor(tt.grantTypes),
				Scopes: []string{"openid"}, Audiences: audiences,
			}}
			assertError(t, validateResolvedDelegateClients(resolvedClients, supported, allowed, "https://auth.example.com", true),
				tt.wantErr != "", tt.wantErr)
		})
	}
}

// TestValidateResolvedDelegateClients_AccessTokenLifespan pins the bounds on
// a resolved client's lifespan, for a Config built without a RunConfig.
func TestValidateResolvedDelegateClients_AccessTokenLifespan(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		lifespan time.Duration
		wantErr  string
	}{
		{name: "unset", lifespan: 0},
		{name: "within bounds", lifespan: 30 * time.Second},
		{name: "exactly the maximum", lifespan: 24 * time.Hour},
		{name: "negative", lifespan: -time.Second, wantErr: "access_token_lifespan must be at least 2s"},
		{name: "one second above the maximum", lifespan: 24*time.Hour + time.Second, wantErr: "at most 24h0m0s"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			clients := []DelegateClient{{
				ClientID: "delegate", ClientSecret: strings.Repeat("s", minDelegateClientSecretLength),
				Scopes: []string{"openid"}, Audiences: []string{"https://mcp.example.com"},
				AccessTokenLifespan: tt.lifespan,
			}}
			err := validateResolvedDelegateClients(clients, []string{"openid"}, []string{"https://mcp.example.com"},
				"https://auth.example.com", true)
			assertError(t, err, tt.wantErr != "", tt.wantErr)
		})
	}
}

func TestValidateDelegateAccessTokenLifespanGrant(t *testing.T) {
	t.Parallel()

	bothGrants := []string{oauthproto.GrantTypeTokenExchange, oauthproto.GrantTypeJWTBearer}
	tests := []struct {
		name            string
		lifespan        time.Duration
		grantTypes      []string
		idJAGRedeemable bool
		wantErr         error
	}{
		{name: "no lifespan needs nothing", grantTypes: []string{oauthproto.GrantTypeTokenExchange}},
		{name: "lifespan with the grant enabled and listed", lifespan: time.Minute, grantTypes: bothGrants, idJAGRedeemable: true},
		{name: "lifespan on a client without grant_types", lifespan: time.Minute, idJAGRedeemable: true},
		{name: "lifespan with no issuer accepting ID-JAGs", lifespan: time.Minute, grantTypes: bothGrants,
			wantErr: errAccessTokenLifespanNeedsIDJAGIssuer},
		{name: "lifespan on a client whose grant_types omit the grant", lifespan: time.Minute,
			grantTypes: []string{oauthproto.GrantTypeTokenExchange}, idJAGRedeemable: true,
			wantErr: errAccessTokenLifespanNeedsClientGrant},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validateDelegateAccessTokenLifespanGrant([]DelegateClient{{
				ClientID: "delegate", GrantTypes: tt.grantTypes, AccessTokenLifespan: tt.lifespan,
			}}, tt.idJAGRedeemable)
			if tt.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tt.wantErr)
			assert.Contains(t, err.Error(), `client_id "delegate"`)
		})
	}
}

// redirectURIsFor returns a redirect URI for a grant set that includes
// authorization_code, which requires one.
func redirectURIsFor(grantTypes []string) []string {
	if slices.Contains(grantTypes, oauthproto.GrantTypeAuthorizationCode) {
		return []string{"https://broker.example.com/callback"}
	}
	return nil
}

func TestDelegateClientExchangeRefreshTokensRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		json     string
		yaml     string
		wantNil  bool
		wantIDJA string
		wantRefr string
	}{
		{
			name:    "absent",
			json:    `{"client_id":"c","token_exchange":{"self_issued_subject_tokens":"restricted","subject_token_audiences":["a"]}}`,
			yaml:    "client_id: c\ntoken_exchange:\n  self_issued_subject_tokens: restricted\n  subject_token_audiences: [a]\n",
			wantNil: true,
		},
		{
			name:     "populated",
			json:     `{"client_id":"c","token_exchange":{"self_issued_subject_tokens":"restricted","subject_token_audiences":["a"],"exchange_refresh_tokens":{"id_jag_max_lifetime":"12h","refresh_token_max_lifetime":"720h"}}}`,
			yaml:     "client_id: c\ntoken_exchange:\n  self_issued_subject_tokens: restricted\n  subject_token_audiences: [a]\n  exchange_refresh_tokens:\n    id_jag_max_lifetime: 12h\n    refresh_token_max_lifetime: 720h\n",
			wantIDJA: "12h",
			wantRefr: "720h",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			check := func(t *testing.T, got DelegateClientRunConfig) {
				t.Helper()
				require.NotNil(t, got.TokenExchange)
				if tt.wantNil {
					assert.Nil(t, got.TokenExchange.ExchangeRefreshTokens)
					return
				}
				require.NotNil(t, got.TokenExchange.ExchangeRefreshTokens)
				assert.Equal(t, tt.wantIDJA, got.TokenExchange.ExchangeRefreshTokens.IDJAGMaxLifetime)
				assert.Equal(t, tt.wantRefr, got.TokenExchange.ExchangeRefreshTokens.RefreshTokenMaxLifetime)
			}

			var fromJSON DelegateClientRunConfig
			require.NoError(t, json.Unmarshal([]byte(tt.json), &fromJSON))
			check(t, fromJSON)
			encoded, err := json.Marshal(fromJSON)
			require.NoError(t, err)
			if tt.wantNil {
				assert.NotContains(t, string(encoded), "exchange_refresh_tokens")
			}
			var reJSON DelegateClientRunConfig
			require.NoError(t, json.Unmarshal(encoded, &reJSON))
			check(t, reJSON)

			var fromYAML DelegateClientRunConfig
			require.NoError(t, yaml.Unmarshal([]byte(tt.yaml), &fromYAML))
			check(t, fromYAML)
			encoded, err = yaml.Marshal(fromYAML)
			require.NoError(t, err)
			if tt.wantNil {
				assert.NotContains(t, string(encoded), "exchange_refresh_tokens")
			}
			var reYAML DelegateClientRunConfig
			require.NoError(t, yaml.Unmarshal(encoded, &reYAML))
			check(t, reYAML)
		})
	}
}

func TestRunConfigValidateAllowedAudiences(t *testing.T) {
	t.Parallel()

	cfg := RunConfig{
		Issuer:           "https://auth.example.com",
		AllowedAudiences: []string{"ftp://mcp.example.com"},
	}

	require.ErrorContains(t, cfg.Validate(), "allowed_audiences contains invalid audience")
}

func TestRunConfigValidate_DelegateClientTransport(t *testing.T) {
	t.Parallel()

	secretClient := DelegateClientRunConfig{
		ClientID: "secret-client", ClientSecretEnvVar: "SECRET",
		Scopes: []string{"openid"}, Audiences: []string{"https://mcp.example.com"},
	}
	keyClient := DelegateClientRunConfig{
		ClientID: "key-client", TokenEndpointAuthMethod: "private_key_jwt", JWKSFile: "/keys/jwks.json",
		TokenExchange: &DelegateClientTokenExchange{SelfIssuedSubjectTokens: SelfIssuedSubjectTokensAny},
		Scopes:        []string{"openid"}, Audiences: []string{"https://mcp.example.com"},
	}
	tests := []struct {
		name              string
		clients           []DelegateClientRunConfig
		issuer            string
		insecureAllowHTTP bool
		loopbackOptIn     bool
		wantErr           string
	}{
		{name: "private_key_jwt only rejects non-loopback http issuer", clients: []DelegateClientRunConfig{keyClient},
			issuer: "http://auth.example.com", insecureAllowHTTP: true, wantErr: "combined with insecure_allow_http:"},
		{name: "private_key_jwt only rejects loopback http issuer without opt-in", clients: []DelegateClientRunConfig{keyClient},
			issuer: "http://localhost:8080", wantErr: "insecure_allow_confidential_over_loopback_http"},
		{name: "private_key_jwt only passes with loopback http issuer and opt-in", clients: []DelegateClientRunConfig{keyClient},
			issuer: "http://localhost:8080", loopbackOptIn: true},
		{name: "mixed secret and private_key_jwt rejects non-loopback http issuer",
			clients: []DelegateClientRunConfig{keyClient, secretClient},
			issuer:  "http://auth.example.com", insecureAllowHTTP: true, wantErr: "combined with insecure_allow_http:"},
		{name: "mixed secret and private_key_jwt rejects loopback http issuer without opt-in",
			clients: []DelegateClientRunConfig{keyClient, secretClient},
			issuer:  "http://localhost:8080", wantErr: "insecure_allow_confidential_over_loopback_http"},
		{name: "secret only rejects non-loopback http issuer", clients: []DelegateClientRunConfig{secretClient},
			issuer: "http://auth.example.com", insecureAllowHTTP: true, wantErr: "combined with insecure_allow_http:"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := RunConfig{
				Issuer:            tt.issuer,
				InsecureAllowHTTP: tt.insecureAllowHTTP,
				ScopesSupported:   []string{"openid"},
				AllowedAudiences:  []string{"https://mcp.example.com"},
				DelegateClients:   tt.clients,

				InsecureAllowConfidentialOverLoopbackHTTP: tt.loopbackOptIn,
			}
			assertError(t, cfg.Validate(), tt.wantErr != "", tt.wantErr)
		})
	}
}

func TestConfigValidateDelegateClients(t *testing.T) {
	t.Parallel()

	base := func() Config {
		return Config{
			Issuer:      "https://auth.example.com",
			KeyProvider: keys.NewGeneratingProvider(keys.DefaultAlgorithm),
			HMACSecrets: &servercrypto.HMACSecrets{Current: make([]byte, 32)},
			Upstreams: []UpstreamConfig{{
				Type: UpstreamProviderTypeOAuth2,
				OAuth2Config: &upstream.OAuth2Config{
					CommonOAuthConfig:     upstream.CommonOAuthConfig{ClientID: "upstream", RedirectURI: "https://auth.example.com/callback"},
					AuthorizationEndpoint: "https://idp.example.com/authorize",
					TokenEndpoint:         "https://idp.example.com/token",
				},
			}},
			ScopesSupported:  []string{"openid"},
			AllowedAudiences: []string{"https://mcp.example.com"},
		}
	}
	validClient := DelegateClient{
		ClientID:     "delegate",
		ClientSecret: strings.Repeat("a", minDelegateClientSecretLength),
		Scopes:       []string{"openid"},
		Audiences:    []string{"https://mcp.example.com"},
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	publicKeySet := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: &rsaKey.PublicKey, KeyID: "k", Use: "sig", Algorithm: "RS256",
	}}}
	tests := []struct {
		name          string
		clients       []DelegateClient
		issuer        string
		loopbackOptIn bool
		wantErr       string
	}{
		{name: "valid resolved client", clients: []DelegateClient{validClient}},
		{name: "resolved private_key_jwt client without token exchange block", clients: []DelegateClient{{
			ClientID: "delegate", TokenEndpointAuthMethod: "private_key_jwt", JSONWebKeys: publicKeySet,
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "private_key_jwt clients must declare a token_exchange block"},
		{name: "resolved private_key_jwt client", clients: []DelegateClient{{
			ClientID: "delegate", TokenEndpointAuthMethod: "private_key_jwt", JSONWebKeys: publicKeySet,
			TokenExchange: &DelegateClientTokenExchange{SelfIssuedSubjectTokens: SelfIssuedSubjectTokensAny},
			Scopes:        validClient.Scopes, Audiences: validClient.Audiences,
		}}},
		{name: "private_key_jwt with nil keys", clients: []DelegateClient{{
			ClientID: "delegate", TokenEndpointAuthMethod: "private_key_jwt",
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "requires jwks_file with at least one key"},
		{name: "private_key_jwt with empty keys", clients: []DelegateClient{{
			ClientID: "delegate", TokenEndpointAuthMethod: "private_key_jwt", JSONWebKeys: &jose.JSONWebKeySet{},
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "requires jwks_file with at least one key"},
		{name: "private_key_jwt with a secret", clients: []DelegateClient{{
			ClientID: "delegate", TokenEndpointAuthMethod: "private_key_jwt", JSONWebKeys: publicKeySet,
			ClientSecret: validClient.ClientSecret, Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "not allowed with private_key_jwt"},
		{name: "grant types without token exchange", clients: []DelegateClient{{
			ClientID: "delegate", ClientSecret: validClient.ClientSecret, GrantTypes: []string{"refresh_token"},
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "must include"},
		{name: "authorization_code without redirect URIs", clients: []DelegateClient{{
			ClientID: "delegate", ClientSecret: validClient.ClientSecret,
			GrantTypes: []string{"urn:ietf:params:oauth:grant-type:token-exchange", "authorization_code"},
			Scopes:     validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "redirect_uris is required"},
		{name: "redirect URIs without authorization_code", clients: []DelegateClient{{
			ClientID: "delegate", ClientSecret: validClient.ClientSecret, RedirectURIs: []string{"https://broker.example.com/callback"},
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "only allowed with the authorization_code grant"},
		{name: "resolved grant_types without token_exchange block", clients: []DelegateClient{{
			ClientID: "delegate", ClientSecret: validClient.ClientSecret,
			GrantTypes: []string{"urn:ietf:params:oauth:grant-type:token-exchange"},
			Scopes:     validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "grant_types is set, so a token_exchange block"},
		{name: "resolved empty token_exchange block", clients: []DelegateClient{{
			ClientID: "delegate", ClientSecret: validClient.ClientSecret, TokenExchange: &DelegateClientTokenExchange{},
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "self_issued_subject_tokens is required"},
		{name: "resolved any with source clients", clients: []DelegateClient{{
			ClientID: "delegate", ClientSecret: validClient.ClientSecret,
			TokenExchange: &DelegateClientTokenExchange{
				SelfIssuedSubjectTokens: SelfIssuedSubjectTokensAny, AllowedSourceClients: []string{"tui"},
			},
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "allowed_source_clients is valid only with"},
		{name: "unsupported auth method", clients: []DelegateClient{{
			ClientID: "delegate", ClientSecret: validClient.ClientSecret, TokenEndpointAuthMethod: "none",
			Scopes: validClient.Scopes, Audiences: validClient.Audiences,
		}}, wantErr: "unsupported token_endpoint_auth_method"},
		{name: "missing resolved secret", clients: []DelegateClient{{ClientID: "delegate", Scopes: validClient.Scopes, Audiences: validClient.Audiences}}, wantErr: "resolved client secret is required"},
		{name: "resolved secret too short", clients: []DelegateClient{{ClientID: "delegate", ClientSecret: "short-secret", Scopes: validClient.Scopes, Audiences: validClient.Audiences}}, wantErr: "resolved client secret must be at least"},
		{name: "static client rejects insecure HTTP", clients: []DelegateClient{validClient}, issuer: "http://auth.example.com", wantErr: "combined with insecure_allow_http:"},
		{name: "static client rejects loopback HTTP without opt-in", clients: []DelegateClient{validClient}, issuer: "http://localhost:8080", wantErr: "insecure_allow_confidential_over_loopback_http"},
		{name: "private_key_jwt only rejects insecure HTTP", clients: []DelegateClient{{
			ClientID: "delegate", TokenEndpointAuthMethod: "private_key_jwt", JSONWebKeys: publicKeySet,
			TokenExchange: &DelegateClientTokenExchange{SelfIssuedSubjectTokens: SelfIssuedSubjectTokensAny},
			Scopes:        validClient.Scopes, Audiences: validClient.Audiences,
		}}, issuer: "http://auth.example.com", wantErr: "combined with insecure_allow_http:"},
		{name: "private_key_jwt only rejects loopback HTTP without opt-in", clients: []DelegateClient{{
			ClientID: "delegate", TokenEndpointAuthMethod: "private_key_jwt", JSONWebKeys: publicKeySet,
			TokenExchange: &DelegateClientTokenExchange{SelfIssuedSubjectTokens: SelfIssuedSubjectTokensAny},
			Scopes:        validClient.Scopes, Audiences: validClient.Audiences,
		}}, issuer: "http://localhost:8080", wantErr: "insecure_allow_confidential_over_loopback_http"},
		{name: "private_key_jwt only passes with loopback HTTP and opt-in", clients: []DelegateClient{{
			ClientID: "delegate", TokenEndpointAuthMethod: "private_key_jwt", JSONWebKeys: publicKeySet,
			TokenExchange: &DelegateClientTokenExchange{SelfIssuedSubjectTokens: SelfIssuedSubjectTokensAny},
			Scopes:        validClient.Scopes, Audiences: validClient.Audiences,
		}}, issuer: "http://localhost:8080", loopbackOptIn: true},
		{name: "mixed secret and private_key_jwt rejects insecure HTTP", clients: []DelegateClient{validClient, {
			ClientID: "key-delegate", TokenEndpointAuthMethod: "private_key_jwt", JSONWebKeys: publicKeySet,
			TokenExchange: &DelegateClientTokenExchange{SelfIssuedSubjectTokens: SelfIssuedSubjectTokensAny},
			Scopes:        validClient.Scopes, Audiences: validClient.Audiences,
		}}, issuer: "http://auth.example.com", wantErr: "combined with insecure_allow_http:"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := base()
			cfg.DelegateClients = tt.clients
			if tt.issuer != "" {
				cfg.Issuer = tt.issuer
				cfg.InsecureAllowHTTP = tt.issuer == "http://auth.example.com"
			}
			cfg.InsecureAllowConfidentialOverLoopbackHTTP = tt.loopbackOptIn
			err := cfg.Validate()
			assertError(t, err, tt.wantErr != "", tt.wantErr)
			if err != nil && tt.name == "resolved secret too short" {
				assert.NotContains(t, err.Error(), "short-secret")
			}
		})
	}
}

// TestValidateConfidentialClientTransport pins the shared predicate that both
// RunConfig.Validate and Config.Validate call, and that the operator's
// validateEmbeddedAuthServer reuses: confidential clients are rejected when
// combined with insecureAllowHTTP (unconditionally), or with a plain-HTTP
// loopback issuer unless insecureAllowConfidentialOverLoopbackHTTP opts in.
// private_key_jwt registration has no equivalent transport gate: it never
// returns a secret in the DCR response, so it is unaffected by any of this
// (see TestConfigValidate's "private-key JWT registration ... passes" cases).
func TestValidateConfidentialClientTransport(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                  string
		allowConfidential     bool
		insecureAllowHTTP     bool
		issuer                string
		allowLoopbackOverride bool
		wantErr               bool
		errContains           string
		redacted              []string
	}{
		{name: "both false passes"},
		{name: "confidential only, https issuer passes", allowConfidential: true, issuer: "https://auth.example.com"},
		{name: "insecure HTTP only passes", insecureAllowHTTP: true},
		{
			name: "insecure HTTP combined with confidential rejects", allowConfidential: true, insecureAllowHTTP: true,
			wantErr: true, errContains: "insecure_allow_http",
		},
		{
			name:              "confidential with malformed issuer rejects without exposing credentials",
			allowConfidential: true, issuer: "http://user:supersecret@[::1",
			wantErr: true, errContains: "confidential clients require a valid issuer URL",
			redacted: []string{"user", "supersecret", "http://user:supersecret@[::1"},
		},
		{
			name:              "loopback confidential opt-in rejects structurally invalid issuer",
			allowConfidential: true, issuer: "http://user@localhost", allowLoopbackOverride: true,
			wantErr: true, errContains: "confidential clients require a valid issuer URL",
		},
		{
			name:              "confidential with plain-HTTP loopback issuer rejects without the opt-in",
			allowConfidential: true, issuer: "http://localhost:8080",
			wantErr: true, errContains: "insecure_allow_confidential_over_loopback_http",
		},
		{
			name:              "confidential with plain-HTTP loopback issuer passes with the opt-in",
			allowConfidential: true, issuer: "http://localhost:8080", allowLoopbackOverride: true,
		},
		{
			name:              "confidential with https loopback issuer passes without the opt-in",
			allowConfidential: true, issuer: "https://localhost:8080",
		},
		{
			name:   "confidential disabled with plain-HTTP loopback issuer passes",
			issuer: "http://localhost:8080",
		},
		{
			name:              "confidential with plain-HTTP non-loopback issuer rejects without opt-in",
			allowConfidential: true, issuer: "http://auth.example.com",
			wantErr: true, errContains: "plain-HTTP non-loopback",
		},
		{
			name:                  "confidential credential-bearing non-loopback HTTP issuer rejects with loopback opt-in without leaking credentials",
			allowConfidential:     true,
			issuer:                "http://sentinel-user:sentinel-password@auth.example.com",
			allowLoopbackOverride: true,
			wantErr:               true,
			errContains:           "require a valid issuer URL",
			redacted:              []string{"sentinel-user", "sentinel-password", "http://sentinel-user:sentinel-password@auth.example.com"},
		},
		{
			name:              "confidential with plain-HTTP non-loopback issuer rejects with loopback opt-in",
			allowConfidential: true, issuer: "http://auth.example.com", allowLoopbackOverride: true,
			wantErr: true, errContains: "loopback HTTP opt-in",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateConfidentialClientTransport(tt.allowConfidential, tt.insecureAllowHTTP, tt.issuer, tt.allowLoopbackOverride)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "confidential clients")
				assert.Contains(t, err.Error(), tt.errContains)
				for _, value := range tt.redacted {
					assert.NotContains(t, err.Error(), value)
				}
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// TestValidateForceConfidentialRedirectURIs pins the validation rules for the
// force-confidential-redirect-uris override: it requires
// allow_confidential_client_registration, and every entry must be an https
// non-loopback redirect URI.
func TestValidateForceConfidentialRedirectURIs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		uris              []string
		allowConfidential bool
		wantErr           bool
		errMsg            string
	}{
		{name: "empty list passes regardless of allowConfidential"},
		{
			name:    "empty list passes even with allowConfidential false",
			uris:    nil,
			wantErr: false,
		},
		{
			name:              "valid https non-loopback entry passes",
			uris:              []string{"https://client.example.com/callback"},
			allowConfidential: true,
		},
		{
			name:              "multiple valid entries pass",
			uris:              []string{"https://a.example.com/cb", "https://b.example.com/cb"},
			allowConfidential: true,
		},
		{
			name:    "non-empty list without allowConfidential rejects",
			uris:    []string{"https://client.example.com/callback"},
			wantErr: true,
			errMsg:  "requires allow_confidential_client_registration",
		},
		{
			name:              "loopback IP entry rejects",
			uris:              []string{"https://127.0.0.1/callback"},
			allowConfidential: true,
			wantErr:           true,
			errMsg:            "must not be a loopback redirect URI",
		},
		{
			name:              "loopback localhost entry rejects",
			uris:              []string{"https://localhost/callback"},
			allowConfidential: true,
			wantErr:           true,
			errMsg:            "must not be a loopback redirect URI",
		},
		{
			name:              "http loopback entry rejects (must be https)",
			uris:              []string{"http://localhost/callback"},
			allowConfidential: true,
			wantErr:           true,
			errMsg:            "must not be a loopback redirect URI",
		},
		{
			name:              "http non-loopback entry rejects",
			uris:              []string{"http://client.example.com/callback"},
			allowConfidential: true,
			wantErr:           true,
			errMsg:            "must use http (for loopback) or https scheme",
		},
		{
			name:              "one bad entry among good ones rejects",
			uris:              []string{"https://good.example.com/cb", "https://localhost/callback"},
			allowConfidential: true,
			wantErr:           true,
			errMsg:            "must not be a loopback redirect URI",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateForceConfidentialRedirectURIs(tt.uris, tt.allowConfidential)
			assertError(t, err, tt.wantErr, tt.errMsg)
		})
	}
}

func TestDCRUpstreamConfigValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		config  DCRUpstreamConfig
		wantErr bool
		errMsg  string
	}{
		{
			name:    "neither discovery_url nor registration_endpoint rejects",
			config:  DCRUpstreamConfig{},
			wantErr: true,
			errMsg:  "either discovery_url or registration_endpoint is required",
		},
		{
			name: "both discovery_url and registration_endpoint rejects",
			config: DCRUpstreamConfig{
				DiscoveryURL:         "https://idp.example.com/.well-known/oauth-authorization-server",
				RegistrationEndpoint: "https://idp.example.com/register",
			},
			wantErr: true,
			errMsg:  "discovery_url and registration_endpoint are mutually exclusive",
		},
		{
			name: "only discovery_url is valid",
			config: DCRUpstreamConfig{
				DiscoveryURL: "https://idp.example.com/.well-known/oauth-authorization-server",
			},
		},
		{
			name: "only registration_endpoint is valid",
			config: DCRUpstreamConfig{
				RegistrationEndpoint: "https://idp.example.com/register",
			},
		},
		{
			name: "software metadata and a single token source pass validation",
			config: DCRUpstreamConfig{
				RegistrationEndpoint:   "https://idp.example.com/register",
				InitialAccessTokenFile: "/var/run/secrets/dcr-token",
				SoftwareID:             "toolhive",
				SoftwareStatement:      "eyJhbGciOi...",
			},
		},
		{
			name: "rotation_key within the allowed alphabet passes validation",
			config: DCRUpstreamConfig{
				RegistrationEndpoint: "https://idp.example.com/register",
				RotationKey:          "2026-10.ion_v2-A",
			},
		},
		{
			name: "rotation_key with characters outside the allowed alphabet rejects",
			config: DCRUpstreamConfig{
				RegistrationEndpoint: "https://idp.example.com/register",
				RotationKey:          "rotate me",
			},
			wantErr: true,
			errMsg:  "rotation_key must be 1-64 characters",
		},
		{
			name: "rotation_key longer than 64 characters rejects",
			config: DCRUpstreamConfig{
				RegistrationEndpoint: "https://idp.example.com/register",
				RotationKey:          strings.Repeat("a", 65),
			},
			wantErr: true,
			errMsg:  "rotation_key must be 1-64 characters",
		},
		{
			name: "client_name at the 256-character cap passes validation",
			config: DCRUpstreamConfig{
				RegistrationEndpoint: "https://idp.example.com/register",
				ClientName:           strings.Repeat("a", registration.MaxClientNameLength),
			},
		},
		{
			name: "client_name longer than 256 characters rejects",
			config: DCRUpstreamConfig{
				RegistrationEndpoint: "https://idp.example.com/register",
				ClientName:           strings.Repeat("a", registration.MaxClientNameLength+1),
			},
			wantErr: true,
			errMsg:  "client_name: must be at most 256 characters",
		},
		{
			name: "client_name with only whitespace rejects",
			config: DCRUpstreamConfig{
				RegistrationEndpoint: "https://idp.example.com/register",
				ClientName:           "   ",
			},
			wantErr: true,
			errMsg:  "client_name: must not have leading or trailing whitespace",
		},
		{
			name: "client_name with a control character rejects",
			config: DCRUpstreamConfig{
				RegistrationEndpoint: "https://idp.example.com/register",
				ClientName:           "name\nwith-newline",
			},
			wantErr: true,
			errMsg:  "client_name: must not contain control or format characters",
		},
		{
			name: "registration_probe authorizationEndpoint accepts",
			config: DCRUpstreamConfig{
				RegistrationEndpoint: "https://idp.example.com/register",
				RegistrationProbe:    "authorizationEndpoint",
			},
		},
		{
			name: "registration_probe none accepts",
			config: DCRUpstreamConfig{
				RegistrationEndpoint: "https://idp.example.com/register",
				RegistrationProbe:    "none",
			},
		},
		{
			name: "unknown registration_probe rejects",
			config: DCRUpstreamConfig{
				RegistrationEndpoint: "https://idp.example.com/register",
				RegistrationProbe:    "userinfo",
			},
			wantErr: true,
			errMsg:  "registration_probe must be one of",
		},
		{
			name: "registration_probe_interval of 5m accepts",
			config: DCRUpstreamConfig{
				RegistrationEndpoint:      "https://idp.example.com/register",
				RegistrationProbeInterval: "5m",
			},
		},
		{
			name: "registration_probe_interval under 1m rejects",
			config: DCRUpstreamConfig{
				RegistrationEndpoint:      "https://idp.example.com/register",
				RegistrationProbeInterval: "59s",
			},
			wantErr: true,
			errMsg:  "registration_probe_interval must be at least 1m0s",
		},
		{
			name: "unparsable registration_probe_interval rejects",
			config: DCRUpstreamConfig{
				RegistrationEndpoint:      "https://idp.example.com/register",
				RegistrationProbeInterval: "five minutes",
			},
			wantErr: true,
			errMsg:  "invalid registration_probe_interval",
		},
		{
			name: "both initial_access_token_file and initial_access_token_env_var rejects",
			config: DCRUpstreamConfig{
				RegistrationEndpoint:     "https://idp.example.com/register",
				InitialAccessTokenFile:   "/var/run/secrets/dcr-token",
				InitialAccessTokenEnvVar: "DCR_TOKEN",
			},
			wantErr: true,
			errMsg:  "initial_access_token_file and initial_access_token_env_var are mutually exclusive",
		},
		{
			name:    "malformed discovery_url rejects",
			config:  DCRUpstreamConfig{DiscoveryURL: "://broken"},
			wantErr: true,
			errMsg:  "invalid discovery_url",
		},
		{
			name:    "non-loopback http discovery_url rejects",
			config:  DCRUpstreamConfig{DiscoveryURL: "http://idp.example.com/.well-known/oauth-authorization-server"},
			wantErr: true,
			errMsg:  "invalid discovery_url",
		},
		{
			name:    "non-loopback http registration_endpoint rejects",
			config:  DCRUpstreamConfig{RegistrationEndpoint: "http://idp.example.com/register"},
			wantErr: true,
			errMsg:  "invalid registration_endpoint",
		},
		{
			name: "loopback http discovery_url is valid",
			config: DCRUpstreamConfig{
				DiscoveryURL: "http://localhost:8080/.well-known/oauth-authorization-server",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.config.Validate()
			assertError(t, err, tt.wantErr, tt.errMsg)
		})
	}
}

func TestConfigApplyDefaults_BaselineClientScopes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                 string
		scopesSupported      []string
		baselineClientScopes []string
		wantErr              bool
		errMsg               string
		wantDefaultScopes    bool
	}{
		{
			name:              "empty scopes_supported and empty baseline — defaults substituted",
			wantDefaultScopes: true,
		},
		{
			name:            "scopes_supported set and empty baseline — no substitution",
			scopesSupported: []string{"openid", "profile"},
		},
		{
			name:                 "scopes_supported set and baseline non-empty — no substitution no error",
			scopesSupported:      []string{"openid", "profile"},
			baselineClientScopes: []string{"openid"},
		},
		{
			name:                 "empty scopes_supported with non-empty baseline applies DefaultScopes",
			baselineClientScopes: []string{"openid"},
			wantDefaultScopes:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := &Config{
				ScopesSupported:      tt.scopesSupported,
				BaselineClientScopes: tt.baselineClientScopes,
			}

			err := cfg.applyDefaults()

			if tt.wantErr {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.errMsg)
				return
			}

			require.NoError(t, err)
			if tt.wantDefaultScopes {
				require.Equal(t, registration.DefaultScopes, cfg.ScopesSupported)
			} else {
				require.Equal(t, tt.scopesSupported, cfg.ScopesSupported)
			}
		})
	}
}

func TestConfigApplyDefaults_CIMD(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		cfg             Config
		wantMaxSize     int
		wantFallbackTTL time.Duration
	}{
		{
			name:            "CIMD enabled with zero fields applies defaults",
			cfg:             Config{Issuer: "https://example.com", CIMDEnabled: true},
			wantMaxSize:     256,
			wantFallbackTTL: 5 * time.Minute,
		},
		{
			name: "CIMD enabled preserves non-zero values",
			cfg: Config{
				Issuer:               "https://example.com",
				CIMDEnabled:          true,
				CIMDCacheMaxSize:     128,
				CIMDCacheFallbackTTL: 10 * time.Minute,
			},
			wantMaxSize:     128,
			wantFallbackTTL: 10 * time.Minute,
		},
		{
			name:            "CIMD disabled leaves zero fields unchanged",
			cfg:             Config{Issuer: "https://example.com", CIMDEnabled: false},
			wantMaxSize:     0,
			wantFallbackTTL: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := tt.cfg
			err := cfg.applyDefaults()
			require.NoError(t, err)
			require.Equal(t, tt.wantMaxSize, cfg.CIMDCacheMaxSize)
			require.Equal(t, tt.wantFallbackTTL, cfg.CIMDCacheFallbackTTL)
		})
	}
}

// TestConfigValidate_DelegationTokenLifespan covers the RFC 8693 delegation
// token lifespan bounds added to Config.Validate: zero is accepted (it is
// defaulted later by applyDefaults), values in (0, 24h] are accepted, and
// negative or over-24h values are rejected.
func TestConfigValidate_DelegationTokenLifespan(t *testing.T) {
	t.Parallel()

	// base returns a minimally-valid Config so each case isolates the
	// DelegationTokenLifespan check from unrelated validation failures.
	base := func() Config {
		return Config{
			Issuer:      "https://example.com",
			KeyProvider: keys.NewGeneratingProvider(keys.DefaultAlgorithm),
			HMACSecrets: &servercrypto.HMACSecrets{Current: make([]byte, 32)},
			Upstreams: []UpstreamConfig{{
				Name: "default",
				Type: UpstreamProviderTypeOAuth2,
				OAuth2Config: &upstream.OAuth2Config{
					CommonOAuthConfig:     upstream.CommonOAuthConfig{ClientID: "c", RedirectURI: "https://example.com/cb"},
					AuthorizationEndpoint: "https://idp.example.com/authorize",
					TokenEndpoint:         "https://idp.example.com/token",
				},
			}},
			AllowedAudiences: []string{"https://mcp.example.com"},
		}
	}

	tests := []struct {
		name     string
		lifespan time.Duration
		wantErr  bool
		errMsg   string
	}{
		{name: "zero accepted (defaulted later)", lifespan: 0},
		{name: "valid 15m", lifespan: 15 * time.Minute},
		{name: "valid 1h", lifespan: time.Hour},
		{name: "valid 24h boundary", lifespan: 24 * time.Hour},
		{name: "negative rejected", lifespan: -time.Second, wantErr: true, errMsg: "delegation token lifespan must not be negative"},
		{name: "over 24h rejected", lifespan: 24*time.Hour + time.Second, wantErr: true, errMsg: "delegation token lifespan must not exceed 24h"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := base()
			cfg.DelegationTokenLifespan = tt.lifespan
			assertError(t, cfg.Validate(), tt.wantErr, tt.errMsg)
		})
	}
}

// TestConfigApplyDefaults_DelegationTokenLifespan verifies that applyDefaults
// fills a zero DelegationTokenLifespan with the 15-minute default and preserves
// a caller-supplied value.
func TestConfigApplyDefaults_DelegationTokenLifespan(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input time.Duration
		want  time.Duration
	}{
		{name: "zero gets 15m default", input: 0, want: 15 * time.Minute},
		{name: "custom value preserved", input: 5 * time.Minute, want: 5 * time.Minute},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := Config{Issuer: "https://example.com", DelegationTokenLifespan: tt.input}
			require.NoError(t, cfg.applyDefaults())
			require.Equal(t, tt.want, cfg.DelegationTokenLifespan)
		})
	}
}

// TestConfigValidate_TrustedIssuers covers validateTrustedIssuers as reached
// from Config.Validate: the URL-shape checks (tokenexchange.ValidateTrustedIssuerURL
// on issuer_url, tokenexchange.ValidateJWKSURL on jwks_url) and the structural
// checks, all delegated to tokenexchange.ValidateTrustedIssuers.
func TestConfigValidate_TrustedIssuers(t *testing.T) {
	t.Parallel()

	// base returns a minimally-valid Config (Issuer "https://example.com",
	// AllowedAudiences ["https://mcp.example.com"]) so each case isolates the
	// TrustedIssuers check from unrelated validation failures.
	base := func() Config {
		return Config{
			Issuer:      "https://example.com",
			KeyProvider: keys.NewGeneratingProvider(keys.DefaultAlgorithm),
			HMACSecrets: &servercrypto.HMACSecrets{Current: make([]byte, 32)},
			Upstreams: []UpstreamConfig{{
				Name: "default",
				Type: UpstreamProviderTypeOAuth2,
				OAuth2Config: &upstream.OAuth2Config{
					CommonOAuthConfig:     upstream.CommonOAuthConfig{ClientID: "c", RedirectURI: "https://example.com/cb"},
					AuthorizationEndpoint: "https://idp.example.com/authorize",
					TokenEndpoint:         "https://idp.example.com/token",
				},
			}},
			AllowedAudiences: []string{"https://mcp.example.com"},
		}
	}

	tests := []struct {
		name    string
		issuers []tokenexchange.TrustedIssuer
		wantErr bool
		errMsg  string
	}{
		{
			name:    "no trusted issuers is byte-identical to before",
			issuers: nil,
		},
		{
			name: "issuer_url bad scheme rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "htps://idp.example.com", ExpectedAudience: "https://mcp.example.com", AllowedDelegateClients: []string{"*"}},
			},
			wantErr: true,
			errMsg:  "scheme must be https",
		},
		{
			name: "issuer_url empty rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "", ExpectedAudience: "https://mcp.example.com", AllowedDelegateClients: []string{"*"}},
			},
			wantErr: true,
			errMsg:  "issuer_url is required",
		},
		{
			name: "issuer_url empty hostname with port rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "https://:443", ExpectedAudience: "https://mcp.example.com", AllowedDelegateClients: []string{"*"}},
			},
			wantErr: true,
			errMsg:  "host is required",
		},
		{
			name: "issuer_url http without per-issuer insecure_allow_http rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "http://idp.example.com", ExpectedAudience: "https://mcp.example.com", AllowedDelegateClients: []string{"*"}},
			},
			wantErr: true,
			errMsg:  "scheme must be https",
		},
		{
			name: "issuer_url http with per-issuer insecure_allow_http accepted",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "http://idp.example.com", ExpectedAudience: "https://mcp.example.com", InsecureAllowHTTP: true, AllowedDelegateClients: []string{"*"}},
			},
		},
		{
			// Unlike Config.Issuer, a trusted issuer gets no localhost
			// exemption: it isn't this server's own issuer, so the same
			// same-host development convenience doesn't apply — see
			// tokenexchange.ValidateTrustedIssuerURL's doc comment. Without
			// insecure_allow_http, http://localhost must be rejected here
			// the same as any other http issuer_url.
			name: "issuer_url http localhost rejected without per-issuer insecure_allow_http",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "http://localhost:8080", ExpectedAudience: "https://mcp.example.com", AllowedDelegateClients: []string{"*"}},
			},
			wantErr: true,
			errMsg:  "scheme must be https",
		},
		{
			name: "issuer_url http localhost accepted with per-issuer insecure_allow_http",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "http://localhost:8080", ExpectedAudience: "https://mcp.example.com", InsecureAllowHTTP: true, AllowedDelegateClients: []string{"*"}},
			},
		},
		{
			// Azure AD B2C's real jwks_uri carries a query string
			// (?p=B2C_1_...); jwks_url must be validated as an ordinary
			// endpoint URL, not an OIDC issuer identifier, or a legitimate
			// production IdP would be rejected.
			name: "jwks_url with query string accepted",
			issuers: []tokenexchange.TrustedIssuer{
				{
					IssuerURL:              "https://idp.example.com",
					ExpectedAudience:       "https://mcp.example.com",
					JWKSURL:                "https://idp.example.com/keys?p=B2C_1_signin",
					AllowedDelegateClients: []string{"*"},
				},
			},
		},
		{
			name: "jwks_url with trailing slash accepted",
			issuers: []tokenexchange.TrustedIssuer{
				{
					IssuerURL:              "https://idp.example.com",
					ExpectedAudience:       "https://mcp.example.com",
					JWKSURL:                "https://idp.example.com/keys/",
					AllowedDelegateClients: []string{"*"},
				},
			},
		},
		{
			name: "jwks_url bad scheme rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{
					IssuerURL:              "https://idp.example.com",
					ExpectedAudience:       "https://mcp.example.com",
					JWKSURL:                "ftp://idp.example.com/keys",
					AllowedDelegateClients: []string{"*"},
				},
			},
			wantErr: true,
			errMsg:  "jwks_url",
		},
		{
			name: "jwks_url http rejected without per-issuer insecure_allow_http",
			issuers: []tokenexchange.TrustedIssuer{
				{
					IssuerURL:              "https://idp.example.com",
					ExpectedAudience:       "https://mcp.example.com",
					JWKSURL:                "http://idp.example.com/keys",
					AllowedDelegateClients: []string{"*"},
				},
			},
			wantErr: true,
			errMsg:  "jwks_url",
		},
		{
			name: "jwks_url http accepted with per-issuer insecure_allow_http",
			issuers: []tokenexchange.TrustedIssuer{
				{
					IssuerURL:              "https://idp.example.com",
					ExpectedAudience:       "https://mcp.example.com",
					JWKSURL:                "http://idp.example.com/keys",
					InsecureAllowHTTP:      true,
					AllowedDelegateClients: []string{"*"},
				},
			},
		},
		{
			name: "jwks_url private IP literal rejected without allow_private_ips",
			issuers: []tokenexchange.TrustedIssuer{
				{
					IssuerURL:              "https://idp.example.com",
					ExpectedAudience:       "https://mcp.example.com",
					JWKSURL:                "https://10.0.0.5/keys",
					AllowedDelegateClients: []string{"*"},
				},
			},
			wantErr: true,
			errMsg:  "private or loopback",
		},
		{
			name: "jwks_url private IP literal accepted with allow_private_ips",
			issuers: []tokenexchange.TrustedIssuer{
				{
					IssuerURL:              "https://idp.example.com",
					ExpectedAudience:       "https://mcp.example.com",
					JWKSURL:                "https://10.0.0.5/keys",
					AllowPrivateIPs:        true,
					AllowedDelegateClients: []string{"*"},
				},
			},
		},
		{
			// Mirrors the CRD's Kubebuilder CEL rule requiring jwksUrl
			// whenever allowPrivateIPs is set (mcpexternalauthconfig_types.go):
			// without a hand-configured jwks_url, OIDC discovery — a document
			// fetched from, and thus influenceable by, the external issuer
			// itself — would choose the private JWKS dial target. A
			// hand-written RunConfig must not be able to bypass what the CRD
			// path already guarantees.
			name: "allow_private_ips without jwks_url rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{
					IssuerURL:              "https://idp.example.com",
					ExpectedAudience:       "https://mcp.example.com",
					AllowPrivateIPs:        true,
					AllowedDelegateClients: []string{"*"},
				},
			},
			wantErr: true,
			errMsg:  "allow_private_ips requires jwks_url",
		},
		{
			name: "missing expected_audience rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "https://idp.example.com", AllowedDelegateClients: []string{"*"}},
			},
			wantErr: true,
			errMsg:  "expected_audience is required",
		},
		{
			name: "issuer_url equal to Config.Issuer rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "https://example.com", ExpectedAudience: "https://mcp.example.com", AllowedDelegateClients: []string{"*"}},
			},
			wantErr: true,
			errMsg:  "must not equal the authorization server's own issuer",
		},
		{
			name: "duplicate issuer_url rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "https://idp.example.com", ExpectedAudience: "https://mcp.example.com", AllowedDelegateClients: []string{"*"}},
				{IssuerURL: "https://idp.example.com", ExpectedAudience: "https://mcp.example.com", AllowedDelegateClients: []string{"*"}},
			},
			wantErr: true,
			errMsg:  "configured more than once",
		},
		{
			name: "actor_claim sub rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "https://idp.example.com", ExpectedAudience: "https://mcp.example.com", ActorClaim: "sub", AllowedDelegateClients: []string{"*"}},
			},
			wantErr: true,
			errMsg:  "actor_claim",
		},
		{
			name: "actor_matcher malformed rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "https://idp.example.com", ExpectedAudience: "https://mcp.example.com", ActorMatcher: "claims.", AllowedDelegateClients: []string{"*"}},
			},
			wantErr: true,
			errMsg:  "actor_matcher",
		},
		{
			// Unlike Config.Issuer, a trusted issuer_url permits a trailing
			// slash: Microsoft Entra ID v1 (the default for a newly
			// registered API) issues "iss": "https://sts.windows.net/{tenant}/"
			// with one, and OIDC Discovery has no rule against it — see
			// validateTrustedIssuerURL's doc comment.
			name: "issuer_url with trailing slash accepted",
			issuers: []tokenexchange.TrustedIssuer{
				{
					IssuerURL:              "https://sts.windows.net/11111111-2222-3333-4444-555555555555/",
					ExpectedAudience:       "https://mcp.example.com",
					AllowedDelegateClients: []string{"*"},
				},
			},
		},
		{
			// A may_act-only issuer is legitimate: an empty AllowedActors
			// means every non-may_act token from it is rejected at
			// validation time, not that the config itself is invalid.
			name: "empty allowed_actors accepted",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "https://idp.example.com", ExpectedAudience: "https://mcp.example.com", AllowedActors: nil, AllowedDelegateClients: []string{"*"}},
			},
		},
		{
			// #5989 hardening reaches Config.Validate through the same
			// shared validateTrustedIssuers -> tokenexchange.ValidateTrustedIssuers
			// path as the constructor-level check.
			name: "absent allowed_delegate_clients rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "https://idp.example.com", ExpectedAudience: "https://mcp.example.com"},
			},
			wantErr: true,
			errMsg:  "allowed_delegate_clients is required",
		},
		{
			name: "allow_may_act with wildcard allowed_delegate_clients rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "https://idp.example.com", ExpectedAudience: "https://mcp.example.com", AllowedDelegateClients: []string{"*"}, AllowMayAct: true},
			},
			wantErr: true,
			errMsg:  "allow_may_act",
		},
		{
			// This is a server runtime configuration invariant, not CRD
			// admission: the configured allowed audience is supplied by the
			// individual MCP server using the shared auth configuration.
			name: "JWT-bearer accepted audience overlapping allowed resource rejected",
			issuers: []tokenexchange.TrustedIssuer{{
				IssuerURL: "https://idp.example.com",
				JWTBearerGrant: &tokenexchange.JWTBearerGrantPolicy{
					MaxAssertionAge: "1m",
					SubjectBindings: []tokenexchange.JWTBearerSubjectBinding{{
						Subject:          "workload",
						AllowedResources: []string{"https://mcp.example.com"},
					}},
					AcceptedAudiences: []string{"https://mcp.example.com"},
				},
			}},
			wantErr: true,
			errMsg:  "must not also be a configured resource audience",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := base()
			cfg.TrustedIssuers = tt.issuers
			assertError(t, cfg.Validate(), tt.wantErr, tt.errMsg)
		})
	}
}

func TestConfigValidate_ResolveIssuerUpstream(t *testing.T) {
	t.Parallel()

	oauth2Upstream := UpstreamConfig{
		Name: "oauth", Type: UpstreamProviderTypeOAuth2,
		OAuth2Config: &upstream.OAuth2Config{
			CommonOAuthConfig:     upstream.CommonOAuthConfig{ClientID: "c", RedirectURI: "https://example.com/cb"},
			AuthorizationEndpoint: "https://idp.example.com/authorize",
			TokenEndpoint:         "https://idp.example.com/token",
		},
	}
	oidcUpstream := UpstreamConfig{
		Name: "oidc", Type: UpstreamProviderTypeOIDC,
		OIDCConfig: &upstream.OIDCConfig{
			CommonOAuthConfig: upstream.CommonOAuthConfig{ClientID: "c", RedirectURI: "https://example.com/cb"},
			Issuer:            "https://accounts.google.com",
		},
	}
	issuer := func(mode tokenexchange.SubjectMode, bindings []tokenexchange.JWTBearerSubjectBinding) tokenexchange.TrustedIssuer {
		return tokenexchange.TrustedIssuer{
			IssuerURL: "https://idp.example.com",
			JWTBearerGrant: &tokenexchange.JWTBearerGrantPolicy{
				MaxAssertionAge:        "1h",
				SubjectBindings:        bindings,
				AcceptedAssertionTypes: []tokenexchange.JWTBearerAssertionType{tokenexchange.JWTBearerAssertionTypeIDJAG},
				SubjectMode:            mode,
			},
		}
	}
	oidcWithClaim := func(claim string) UpstreamConfig {
		u := oidcUpstream
		cfg := *oidcUpstream.OIDCConfig
		cfg.SubjectClaim = claim
		u.OIDCConfig = &cfg
		return u
	}
	bindings := []tokenexchange.JWTBearerSubjectBinding{{Subject: "user", AllowedResources: []string{"https://mcp.example.com"}}}
	const needsOIDC = `trusted_issuers: issuer_url "https://idp.example.com": ` +
		`jwt_bearer_grant.subject_mode resolve needs an OIDC identity provider as the first upstream`

	tests := []struct {
		name      string
		upstreams []UpstreamConfig
		issuer    tokenexchange.TrustedIssuer
		wantErr   string // an exact message, or a substring when wantErrIs is set
		wantErrIs error
	}{
		{name: "resolve with no upstreams", issuer: issuer(tokenexchange.SubjectModeResolve, nil), wantErr: needsOIDC},
		{
			name: "resolve with an oauth2 first upstream", upstreams: []UpstreamConfig{oauth2Upstream},
			issuer: issuer(tokenexchange.SubjectModeResolve, nil), wantErr: needsOIDC,
		},
		{
			name: "resolve with a later oidc upstream only", upstreams: []UpstreamConfig{oauth2Upstream, oidcUpstream},
			issuer: issuer(tokenexchange.SubjectModeResolve, nil), wantErr: needsOIDC,
		},
		{
			name: "resolve with an oidc first upstream", upstreams: []UpstreamConfig{oidcUpstream},
			issuer: issuer(tokenexchange.SubjectModeResolve, nil),
		},
		{
			name: "resolve with a mutable subject claim", upstreams: []UpstreamConfig{oidcWithClaim("email")},
			issuer:    issuer(tokenexchange.SubjectModeResolve, nil),
			wantErr:   "needs a stable subject_claim on the first upstream",
			wantErrIs: subject.ErrInvalidBindingClaim,
		},
		{
			name: "resolve with a stable subject claim", upstreams: []UpstreamConfig{oidcWithClaim("oid")},
			issuer: issuer(tokenexchange.SubjectModeResolve, nil),
		},
		{
			name: "namespaced issuer ignores a mutable subject claim", upstreams: []UpstreamConfig{oidcWithClaim("email")},
			issuer: issuer("", bindings),
		},
		{name: "namespaced issuer with no upstreams", issuer: issuer("", bindings)},
		{
			name: "resolve with bindings keeps the trusted_issuers prefix", upstreams: []UpstreamConfig{oidcUpstream},
			issuer: issuer(tokenexchange.SubjectModeResolve, bindings),
			wantErr: `trusted_issuers: issuer_url "https://idp.example.com": ` +
				`jwt_bearer_grant.subject_bindings must be empty when subject_mode is resolve`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := Config{
				Issuer:           "https://example.com",
				KeyProvider:      keys.NewGeneratingProvider(keys.DefaultAlgorithm),
				HMACSecrets:      &servercrypto.HMACSecrets{Current: make([]byte, 32)},
				Upstreams:        tt.upstreams,
				AllowedAudiences: []string{"https://mcp.example.com"},
				TrustedIssuers:   []tokenexchange.TrustedIssuer{tt.issuer},
			}
			err := cfg.Validate()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			if tt.wantErrIs != nil {
				require.ErrorIs(t, err, tt.wantErrIs)
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.EqualError(t, err, tt.wantErr)
		})
	}
}

// TestRunConfigValidate_TrustedIssuers asserts that RunConfig.Validate
// itself catches every TrustedIssuers failure mode reachable through
// validateTrustedIssuers — the four structural checks, the issuer_url shape
// check, and (mirroring TestConfigValidate_TrustedIssuers) the jwks_url
// private-IP guard — not only Config.Validate, because it's the same
// shared function both call. This matters because buildUpstreamConfigs
// performs live RFC 7591 registration against upstream IdPs before
// Config.Validate is ever reached (see the comment on RunConfig.Validate).
// A bad trusted issuer caught only at the Config layer would orphan an
// upstream client registration on every restart of the resulting crash loop.
func TestRunConfigValidate_TrustedIssuers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		issuers []tokenexchange.TrustedIssuer
		wantErr bool
		errMsg  string
	}{
		{
			name:    "no trusted issuers passes",
			issuers: nil,
		},
		{
			name: "malformed issuer_url rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "htps://idp.example.com", ExpectedAudience: "https://mcp.example.com", AllowedDelegateClients: []string{"*"}},
			},
			wantErr: true,
			errMsg:  "scheme must be https",
		},
		{
			name: "issuer_url empty hostname with port rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "https://:443", ExpectedAudience: "https://mcp.example.com", AllowedDelegateClients: []string{"*"}},
			},
			wantErr: true,
			errMsg:  "host is required",
		},
		{
			name: "missing expected_audience rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "https://idp.example.com", AllowedDelegateClients: []string{"*"}},
			},
			wantErr: true,
			errMsg:  "expected_audience is required",
		},
		{
			name: "issuer_url equal to RunConfig.Issuer rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "https://example.com", ExpectedAudience: "https://mcp.example.com", AllowedDelegateClients: []string{"*"}},
			},
			wantErr: true,
			errMsg:  "must not equal the authorization server's own issuer",
		},
		{
			name: "duplicate issuer_url rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "https://idp.example.com", ExpectedAudience: "https://mcp.example.com", AllowedDelegateClients: []string{"*"}},
				{IssuerURL: "https://idp.example.com", ExpectedAudience: "https://mcp.example.com", AllowedDelegateClients: []string{"*"}},
			},
			wantErr: true,
			errMsg:  "configured more than once",
		},
		{
			name: "actor_claim sub rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "https://idp.example.com", ExpectedAudience: "https://mcp.example.com", ActorClaim: "sub", AllowedDelegateClients: []string{"*"}},
			},
			wantErr: true,
			errMsg:  "actor_claim",
		},
		{
			name: "actor_matcher malformed rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "https://idp.example.com", ExpectedAudience: "https://mcp.example.com", ActorMatcher: "claims.", AllowedDelegateClients: []string{"*"}},
			},
			wantErr: true,
			errMsg:  "actor_matcher",
		},
		{
			name: "jwks_url private IP literal rejected without allow_private_ips",
			issuers: []tokenexchange.TrustedIssuer{
				{
					IssuerURL:              "https://idp.example.com",
					ExpectedAudience:       "https://mcp.example.com",
					JWKSURL:                "https://10.0.0.5/keys",
					AllowedDelegateClients: []string{"*"},
				},
			},
			wantErr: true,
			errMsg:  "private or loopback",
		},
		{
			name: "allow_may_act with wildcard allowed_delegate_clients rejected",
			issuers: []tokenexchange.TrustedIssuer{
				{IssuerURL: "https://idp.example.com", ExpectedAudience: "https://mcp.example.com", AllowedDelegateClients: []string{"*"}, AllowMayAct: true},
			},
			wantErr: true,
			errMsg:  "allow_may_act",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := RunConfig{Issuer: "https://example.com", TrustedIssuers: tt.issuers}
			assertError(t, cfg.Validate(), tt.wantErr, tt.errMsg)
		})
	}
}

// TestRunConfigValidate_ClaimBindingNeedsWAG asserts that RunConfig.Validate
// refuses a claim binding unless accepted_assertion_types is exactly [wag], in
// both the canonical and the legacy layout.
func TestRunConfigValidate_ClaimBindingNeedsWAG(t *testing.T) {
	t.Parallel()

	const resource = "https://mcp.example.com"
	bindings := []tokenexchange.JWTBearerSubjectBinding{{
		Claim: &tokenexchange.JWTBearerClaimMatch{Name: "roles", Value: "db"}, AllowedResources: []string{resource},
	}}
	// Every row declares a valid tenancy for its types, so only the
	// claim-binding rule under test can refuse it: a tenant claim for exactly
	// [wag], the single-tenant acknowledgement for a mixed list with wag.
	wagOnly := func(types []tokenexchange.JWTBearerAssertionType) bool {
		return slices.Equal(types, []tokenexchange.JWTBearerAssertionType{tokenexchange.JWTBearerAssertionTypeWAG})
	}
	tenantClaim := func(types []tokenexchange.JWTBearerAssertionType) *tokenexchange.JWTBearerClaimMatch {
		if wagOnly(types) {
			return &tokenexchange.JWTBearerClaimMatch{Name: "tenant", Value: "acme"}
		}
		return nil
	}
	singleTenant := func(types []tokenexchange.JWTBearerAssertionType) bool {
		return !wagOnly(types) && slices.Contains(types, tokenexchange.JWTBearerAssertionTypeWAG)
	}
	canonical := func(types []tokenexchange.JWTBearerAssertionType) RunConfig {
		return RunConfig{
			Issuer:           "https://example.com",
			AllowedAudiences: []string{resource},
			TrustedIssuers:   []tokenexchange.TrustedIssuer{{Name: "platform", IssuerURL: "https://platform.example.com"}},
			InboundGrants: &InboundGrantsRunConfig{JWTBearer: &JWTBearerInboundGrantRunConfig{
				IssuerPolicies: []JWTBearerIssuerPolicyRunConfig{{
					IssuerRef: "platform", MaxAssertionAge: "5m", SubjectBindings: bindings, AcceptedAssertionTypes: types,
					TenantClaim: tenantClaim(types), SingleTenantIssuer: singleTenant(types),
				}},
			}},
		}
	}
	legacy := func(types []tokenexchange.JWTBearerAssertionType) RunConfig {
		return RunConfig{
			Issuer:           "https://example.com",
			AllowedAudiences: []string{resource},
			TrustedIssuers: []tokenexchange.TrustedIssuer{{
				IssuerURL: "https://platform.example.com",
				JWTBearerGrant: &tokenexchange.JWTBearerGrantPolicy{
					MaxAssertionAge: "5m", SubjectBindings: bindings, AcceptedAssertionTypes: types,
					TenantClaim: tenantClaim(types), SingleTenantIssuer: singleTenant(types),
				},
			}},
		}
	}
	const wantErr = `trusted_issuers: issuer_url "https://platform.example.com": ` +
		`jwt_bearer_grant.subject_bindings with a claim require accepted_assertion_types [wag]`
	jwtBearer := []tokenexchange.JWTBearerAssertionType{tokenexchange.JWTBearerAssertionTypeJWTBearer}
	wag := []tokenexchange.JWTBearerAssertionType{tokenexchange.JWTBearerAssertionTypeWAG}
	tests := []struct {
		name    string
		cfg     RunConfig
		wantErr string
	}{
		{name: "canonical layout with unset types", cfg: canonical(nil), wantErr: wantErr},
		{name: "canonical layout with jwt_bearer", cfg: canonical(jwtBearer), wantErr: wantErr},
		{name: "canonical layout with wag", cfg: canonical(wag)},
		{name: "legacy layout with unset types", cfg: legacy(nil), wantErr: wantErr},
		{name: "legacy layout with jwt_bearer", cfg: legacy(jwtBearer), wantErr: wantErr},
		{name: "legacy layout with wag", cfg: legacy(wag)},
		{
			name: "claim binding resource outside allowed_audiences is named by its claim",
			cfg: func() RunConfig {
				cfg := legacy(wag)
				cfg.AllowedAudiences = []string{"https://other.example.com"}
				return cfg
			}(),
			wantErr: `trusted_issuers: issuer_url "https://platform.example.com": ` +
				`jwt_bearer_grant claim "roles"="db" resource "` + resource + `" is not in allowed_audiences`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.cfg.Validate()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tt.wantErr)
		})
	}
}

// TestRunConfig_WAGTenancyReachesPolicy pins that the canonical and the legacy
// layout carry tenant_claim and single_tenant_issuer into the policy, with a
// copy of the claim, and that a policy without either is refused.
func TestRunConfig_WAGTenancyReachesPolicy(t *testing.T) {
	t.Parallel()

	const resource = "https://mcp.example.com"
	wag := []tokenexchange.JWTBearerAssertionType{tokenexchange.JWTBearerAssertionTypeWAG}
	bindings := []tokenexchange.JWTBearerSubjectBinding{{Subject: "agent", AllowedResources: []string{resource}}}
	canonical := func(tenant *tokenexchange.JWTBearerClaimMatch, single bool) RunConfig {
		return RunConfig{
			Issuer:           "https://example.com",
			AllowedAudiences: []string{resource},
			TrustedIssuers:   []tokenexchange.TrustedIssuer{{Name: "platform", IssuerURL: "https://platform.example.com"}},
			InboundGrants: &InboundGrantsRunConfig{JWTBearer: &JWTBearerInboundGrantRunConfig{
				IssuerPolicies: []JWTBearerIssuerPolicyRunConfig{{
					IssuerRef: "platform", MaxAssertionAge: "5m", SubjectBindings: bindings, AcceptedAssertionTypes: wag,
					TenantClaim: tenant, SingleTenantIssuer: single,
				}},
			}},
		}
	}
	legacy := func(tenant *tokenexchange.JWTBearerClaimMatch, single bool) RunConfig {
		return RunConfig{
			Issuer:           "https://example.com",
			AllowedAudiences: []string{resource},
			TrustedIssuers: []tokenexchange.TrustedIssuer{{
				IssuerURL: "https://platform.example.com",
				JWTBearerGrant: &tokenexchange.JWTBearerGrantPolicy{
					MaxAssertionAge: "5m", SubjectBindings: bindings, AcceptedAssertionTypes: wag,
					TenantClaim: tenant, SingleTenantIssuer: single,
				},
			}},
		}
	}
	const wantErr = `trusted_issuers: issuer_url "https://platform.example.com": jwt_bearer_grant accepts wag, ` +
		"so it must set tenant_claim (the claim that names this server's tenant at a shared agent platform) " +
		"or single_tenant_issuer: true (the issuer signs for this server's tenant only)"
	layouts := map[string]func(*tokenexchange.JWTBearerClaimMatch, bool) RunConfig{"canonical": canonical, "legacy": legacy}
	for name, build := range layouts {
		t.Run(name+" tenant claim", func(t *testing.T) {
			t.Parallel()
			tenant := &tokenexchange.JWTBearerClaimMatch{Name: "tenant", Value: "acme"}
			cfg := build(tenant, false)
			require.NoError(t, cfg.Validate())

			normalized, err := NormalizeInboundGrants(&cfg)
			require.NoError(t, err)
			got := normalized.TrustedIssuers[0].JWTBearerGrant.TenantClaim
			require.NotNil(t, got)
			assert.Equal(t, *tenant, *got)
			assert.NotSame(t, tenant, got, "the policy holds a copy")
		})
		t.Run(name+" single tenant issuer", func(t *testing.T) {
			t.Parallel()
			cfg := build(nil, true)
			require.NoError(t, cfg.Validate())

			normalized, err := NormalizeInboundGrants(&cfg)
			require.NoError(t, err)
			assert.True(t, normalized.TrustedIssuers[0].JWTBearerGrant.SingleTenantIssuer)
			assert.Nil(t, normalized.TrustedIssuers[0].JWTBearerGrant.TenantClaim)
		})
		t.Run(name+" neither", func(t *testing.T) {
			t.Parallel()
			cfg := build(nil, false)
			require.EqualError(t, cfg.Validate(), wantErr)
		})
	}
}

// TestRunConfigValidate_BindingScopes asserts that RunConfig.Validate checks
// binding scopes against scopes_supported, falling back to DefaultScopes when
// it is empty, and refuses them outside a [wag] policy.
func TestRunConfigValidate_BindingScopes(t *testing.T) {
	t.Parallel()

	const resource = "https://mcp.example.com"
	wag := []tokenexchange.JWTBearerAssertionType{tokenexchange.JWTBearerAssertionTypeWAG}
	build := func(types []tokenexchange.JWTBearerAssertionType, supported, scopes []string, canonical bool) RunConfig {
		bindings := []tokenexchange.JWTBearerSubjectBinding{{
			Subject: "agent", AllowedResources: []string{resource}, Scopes: scopes,
		}}
		// A [wag] policy must declare its tenancy; the scope rules under test
		// are what refuse a row.
		var tenantClaim *tokenexchange.JWTBearerClaimMatch
		if slices.Equal(types, wag) {
			tenantClaim = &tokenexchange.JWTBearerClaimMatch{Name: "tenant", Value: "acme"}
		}
		cfg := RunConfig{
			Issuer:           "https://example.com",
			AllowedAudiences: []string{resource},
			ScopesSupported:  supported,
		}
		if canonical {
			cfg.TrustedIssuers = []tokenexchange.TrustedIssuer{{Name: "platform", IssuerURL: "https://platform.example.com"}}
			cfg.InboundGrants = &InboundGrantsRunConfig{JWTBearer: &JWTBearerInboundGrantRunConfig{
				IssuerPolicies: []JWTBearerIssuerPolicyRunConfig{{
					IssuerRef: "platform", MaxAssertionAge: "5m", SubjectBindings: bindings, AcceptedAssertionTypes: types,
					TenantClaim: tenantClaim,
				}},
			}}
			return cfg
		}
		cfg.TrustedIssuers = []tokenexchange.TrustedIssuer{{
			IssuerURL: "https://platform.example.com",
			JWTBearerGrant: &tokenexchange.JWTBearerGrantPolicy{
				MaxAssertionAge: "5m", SubjectBindings: bindings, AcceptedAssertionTypes: types,
				TenantClaim: tenantClaim,
			},
		}}
		return cfg
	}
	supported := []string{"openid", "tickets:read", "comments:write"}
	const label = `trusted_issuers: issuer_url "https://platform.example.com": ` +
		`jwt_bearer_grant subject "agent" scopes contains `
	tests := []struct {
		name      string
		types     []tokenexchange.JWTBearerAssertionType
		supported []string
		scopes    []string
		wantErr   string
	}{
		{name: "scopes within scopes_supported", types: wag, supported: supported, scopes: []string{"tickets:read", "comments:write"}},
		{
			name: "scope outside scopes_supported", types: wag, supported: supported, scopes: []string{"tickets:read", "tickets:close"},
			wantErr: label + `"tickets:close" which is not in scopes_supported`,
		},
		{name: "empty scopes_supported accepts a default scope", types: wag, scopes: []string{"profile"}},
		{
			name: "empty scopes_supported refuses a custom scope", types: wag, scopes: []string{"tickets:read"},
			wantErr: label + `"tickets:read" which is not in scopes_supported`,
		},
		{name: "no scopes", types: wag, supported: supported},
		{
			name: "scopes with unset types", supported: supported, scopes: []string{"tickets:read"},
			wantErr: `trusted_issuers: issuer_url "https://platform.example.com": ` +
				`jwt_bearer_grant.subject_bindings with scopes require accepted_assertion_types [wag]`,
		},
	}
	for _, tt := range tests {
		for _, layout := range []struct {
			name      string
			canonical bool
		}{{"canonical", true}, {"legacy", false}} {
			t.Run(layout.name+" "+tt.name, func(t *testing.T) {
				t.Parallel()
				cfg := build(tt.types, tt.supported, tt.scopes, layout.canonical)
				err := cfg.Validate()
				if tt.wantErr == "" {
					require.NoError(t, err)
					return
				}
				require.EqualError(t, err, tt.wantErr)
			})
		}
	}
}

// TestConfig_WarnTrustedIssuerAudiences pins the invalid_target footgun
// warning: it must fire at startup for an ExpectedAudience absent from
// AllowedAudiences, and stay silent when the audience is present.
//
// See TestNewEmbeddedAuthServer_TrustedIssuers in
// runner/embeddedauthserver_test.go for the same pattern with the rationale
// spelled out.
//
//nolint:paralleltest // captures the package-global slog.Default()
func TestConfig_WarnTrustedIssuerAudiences(t *testing.T) {
	wagIssuer := tokenexchange.TrustedIssuer{
		IssuerURL: "https://wag-idp.example.com",
		JWTBearerGrant: &tokenexchange.JWTBearerGrantPolicy{
			MaxAssertionAge:        "5m",
			AcceptedAssertionTypes: []tokenexchange.JWTBearerAssertionType{tokenexchange.JWTBearerAssertionTypeWAG},
			SingleTenantIssuer:     true,
			SubjectBindings: []tokenexchange.JWTBearerSubjectBinding{
				{Subject: "agent", AllowedResources: []string{"https://other.example.com"}},
			},
		},
	}
	rfc8693Issuer := tokenexchange.TrustedIssuer{
		IssuerURL:              "https://idp.example.com",
		ExpectedAudience:       "https://mcp.example.com",
		AllowedDelegateClients: []string{"*"},
	}

	tests := []struct {
		name                 string
		disableTokenExchange bool
		audiences            []string
		issuers              []tokenexchange.TrustedIssuer
		wantWarnIssuers      []string
		wantSilentIssuers    []string
	}{
		{
			name:            "expected_audience absent from allowed_audiences warns",
			audiences:       []string{"https://other.example.com"},
			issuers:         []tokenexchange.TrustedIssuer{rfc8693Issuer},
			wantWarnIssuers: []string{rfc8693Issuer.IssuerURL},
		},
		{
			name:      "expected_audience present in allowed_audiences is silent",
			audiences: []string{"https://mcp.example.com"},
			issuers:   []tokenexchange.TrustedIssuer{rfc8693Issuer},
		},
		{
			name:                 "WAG-only issuer is silent when DisableTokenExchange is true",
			disableTokenExchange: true,
			audiences:            []string{"https://other.example.com"},
			issuers:              []tokenexchange.TrustedIssuer{wagIssuer},
		},
		{
			name:                 "WAG-only issuer is silent when DisableTokenExchange is false",
			disableTokenExchange: false,
			audiences:            []string{"https://other.example.com"},
			issuers:              []tokenexchange.TrustedIssuer{wagIssuer},
		},
		{
			name:                 "DisableTokenExchange suppresses warning even with mismatched expected_audience",
			disableTokenExchange: true,
			audiences:            []string{"https://other.example.com"},
			issuers:              []tokenexchange.TrustedIssuer{rfc8693Issuer},
		},
		{
			name:              "mixed config warns only for RFC 8693 issuer",
			audiences:         []string{"https://other.example.com"},
			issuers:           []tokenexchange.TrustedIssuer{wagIssuer, rfc8693Issuer},
			wantWarnIssuers:   []string{rfc8693Issuer.IssuerURL},
			wantSilentIssuers: []string{wagIssuer.IssuerURL},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() { slog.SetDefault(prev) })

			cfg := Config{
				DisableTokenExchange: tt.disableTokenExchange,
				AllowedAudiences:     tt.audiences,
				TrustedIssuers:       tt.issuers,
			}
			cfg.warnTrustedIssuerAudiences()

			logged := buf.String()
			if len(tt.wantWarnIssuers) == 0 {
				require.Empty(t, logged)
				return
			}
			require.Contains(t, logged, "trusted issuer's expected_audience is not in allowed_audiences")
			for _, iss := range tt.wantWarnIssuers {
				require.Contains(t, logged, iss)
			}
			for _, iss := range tt.wantSilentIssuers {
				require.NotContains(t, logged, iss)
			}
		})
	}
}

// TestRunConfigValidate_ResolveIssuerUpstream asserts that RunConfig.Validate
// refuses a resolve issuer without an OIDC first upstream, so the refusal comes
// before buildUpstreamConfigs registers at the upstreams.
func TestRunConfigValidate_ResolveIssuerUpstream(t *testing.T) {
	t.Parallel()

	resolveIssuer := tokenexchange.TrustedIssuer{
		IssuerURL: "https://idp.example.com",
		JWTBearerGrant: &tokenexchange.JWTBearerGrantPolicy{
			MaxAssertionAge:        "1h",
			AcceptedAssertionTypes: []tokenexchange.JWTBearerAssertionType{tokenexchange.JWTBearerAssertionTypeIDJAG},
			SubjectMode:            tokenexchange.SubjectModeResolve,
		},
	}
	oidcRunUpstream := func(claim string) UpstreamRunConfig {
		return UpstreamRunConfig{
			Name: "oidc", Type: UpstreamProviderTypeOIDC,
			OIDCConfig: &OIDCUpstreamRunConfig{IssuerURL: "https://accounts.google.com", SubjectClaim: claim},
		}
	}
	tests := []struct {
		name      string
		upstreams []UpstreamRunConfig
		wantErr   string // an exact message, or a substring when wantErrIs is set
		wantErrIs error
	}{
		{
			name:      "oauth2 first upstream is refused",
			upstreams: []UpstreamRunConfig{{Name: "oauth", Type: UpstreamProviderTypeOAuth2}},
			wantErr: `trusted_issuers: issuer_url "https://idp.example.com": ` +
				`jwt_bearer_grant.subject_mode resolve needs an OIDC identity provider as the first upstream`,
		},
		{
			name:      "oidc first upstream without oidc_config is refused",
			upstreams: []UpstreamRunConfig{{Name: "oidc", Type: UpstreamProviderTypeOIDC}},
			wantErr: `trusted_issuers: issuer_url "https://idp.example.com": ` +
				`jwt_bearer_grant.subject_mode resolve needs an OIDC identity provider as the first upstream`,
		},
		{
			name:      "oidc first upstream with the default claim passes",
			upstreams: []UpstreamRunConfig{oidcRunUpstream("")},
		},
		{
			name:      "mutable subject claim is refused",
			upstreams: []UpstreamRunConfig{oidcRunUpstream("email")},
			wantErr:   "needs a stable subject_claim on the first upstream",
			wantErrIs: subject.ErrInvalidBindingClaim,
		},
		{
			name:      "stable subject claim passes",
			upstreams: []UpstreamRunConfig{oidcRunUpstream("oid")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := RunConfig{
				Issuer:         "https://example.com",
				Upstreams:      tt.upstreams,
				TrustedIssuers: []tokenexchange.TrustedIssuer{resolveIssuer},
			}
			err := cfg.Validate()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			if tt.wantErrIs != nil {
				require.ErrorIs(t, err, tt.wantErrIs)
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.EqualError(t, err, tt.wantErr)
		})
	}
}

func TestRunConfigValidateTLSListener(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		config     *TLSListenerRunConfig
		wantErrMsg string
	}{
		{name: "nil listener"},
		{
			name:   "complete listener config",
			config: &TLSListenerRunConfig{CertFile: "cert", KeyFile: "key"},
		},
		{
			name:       "missing certificate",
			config:     &TLSListenerRunConfig{KeyFile: "key"},
			wantErrMsg: "tls_listener.cert_file",
		},
		{
			name:       "missing key",
			config:     &TLSListenerRunConfig{CertFile: "cert"},
			wantErrMsg: "tls_listener.key_file",
		},
		{
			name:       "missing both",
			config:     &TLSListenerRunConfig{},
			wantErrMsg: "tls_listener.cert_file and tls_listener.key_file",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := RunConfig{TLSListener: tt.config}
			err := cfg.Validate()
			if tt.wantErrMsg == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErrMsg)
		})
	}
}

func TestRunConfigValidateX509RequiresTLSListener(t *testing.T) {
	t.Parallel()

	association := func(method SPIFFEAuthenticationMethod) *InboundGrantsRunConfig {
		return &InboundGrantsRunConfig{SPIFFEClientAuth: []SPIFFEClientAuthRunConfig{{
			Methods: []SPIFFEAuthenticationMethod{method},
		}}}
	}
	const listenerRule = "tls_listener is required"

	tests := []struct {
		name string
		cfg  RunConfig
		// wantListenerRule is whether Validate must fail on the listener rule.
		// When false, Validate may still fail on an unrelated check.
		wantListenerRule bool
	}{
		{
			name:             "x509 association without listener",
			cfg:              RunConfig{InboundGrants: association(SPIFFEAuthenticationMethodX509)},
			wantListenerRule: true,
		},
		{
			name: "x509 association with listener",
			cfg: RunConfig{
				InboundGrants: association(SPIFFEAuthenticationMethodX509),
				TLSListener:   &TLSListenerRunConfig{CertFile: "cert", KeyFile: "key"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.cfg.Validate()
			if tt.wantListenerRule {
				require.EqualError(t, err, "tls_listener is required when a SPIFFE client association enables spiffe_x509")
				return
			}
			if err != nil {
				assert.NotContains(t, err.Error(), listenerRule)
			}
		})
	}
}

func TestHasSPIFFEX509ClientAuth(t *testing.T) {
	t.Parallel()

	x509Association := SPIFFEClientAuthRunConfig{Methods: []SPIFFEAuthenticationMethod{SPIFFEAuthenticationMethodX509}}
	jwtAssociation := SPIFFEClientAuthRunConfig{Methods: []SPIFFEAuthenticationMethod{SPIFFEAuthenticationMethodJWT}}
	tests := []struct {
		name string
		cfg  *RunConfig
		want bool
	}{
		{name: "nil receiver", cfg: nil},
		{name: "nil grants", cfg: &RunConfig{}},
		{name: "JWT only", cfg: &RunConfig{InboundGrants: &InboundGrantsRunConfig{SPIFFEClientAuth: []SPIFFEClientAuthRunConfig{jwtAssociation}}}},
		{name: "X.509 present", cfg: &RunConfig{InboundGrants: &InboundGrantsRunConfig{SPIFFEClientAuth: []SPIFFEClientAuthRunConfig{x509Association}}}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.cfg.HasSPIFFEX509ClientAuth())
		})
	}
}

// TestConfig_WarnAuthorizeCallbackHostMismatch pins the startup signal for a
// deployment whose upstream redirect_uri lives on a different host than the
// browser-facing authorize URL: /oauth/callback binds each login to the
// starting browser with a host-only cookie, so such a deployment rejects every
// browser login. Validation must warn, not fail, and must stay silent when only
// the port differs (cookies ignore ports).
//
//nolint:paralleltest // captures the package-global slog.Default()
func TestConfig_WarnAuthorizeCallbackHostMismatch(t *testing.T) {
	const (
		hostWarn   = "redirect_uri host differs from the browser-facing authorize host"
		schemeWarn = "redirect_uri is plain http while the browser-facing authorize URL is https"
	)
	tests := []struct {
		name          string
		issuer        string
		authorizeBase string
		redirectURI   string
		wantWarn      string // substring of the expected WARN; empty means silent
	}{
		{name: "callback on the issuer host is silent", issuer: "https://auth.example.com", redirectURI: "https://auth.example.com/oauth/callback"},
		{name: "port-only difference is silent", issuer: "http://localhost:18080", redirectURI: "http://localhost:8080/oauth/callback"},
		{name: "hostname case difference is silent", issuer: "https://Auth.Example.com", redirectURI: "https://auth.example.com/oauth/callback"},
		{name: "callback on another host warns", issuer: "https://auth.example.com", redirectURI: "https://mcp.example.com/oauth/callback", wantWarn: hostWarn},
		{name: "authorize base override on the callback host is silent", issuer: "http://vmcp.ns.svc.cluster.local:4483", authorizeBase: "https://mcp.example.com", redirectURI: "https://mcp.example.com/oauth/callback"},
		{name: "authorize base override on another host warns", issuer: "https://auth.example.com", authorizeBase: "https://login.example.com", redirectURI: "https://auth.example.com/oauth/callback", wantWarn: hostWarn},
		{name: "https authorize with plain-http callback on the same non-loopback host warns", issuer: "https://gateway.corp.example", redirectURI: "http://gateway.corp.example:4483/oauth/callback", wantWarn: schemeWarn},
		{name: "https authorize with plain-http loopback callback is silent", issuer: "https://localhost:8443", redirectURI: "http://localhost:8080/oauth/callback"},
		{name: "http authorize with https callback is silent", issuer: "http://localhost:8080", redirectURI: "https://localhost:8443/oauth/callback"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
			t.Cleanup(func() { slog.SetDefault(prev) })

			cfg := Config{
				Issuer:                       tt.issuer,
				AuthorizationEndpointBaseURL: tt.authorizeBase,
				Upstreams: []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOIDC, OIDCConfig: &upstream.OIDCConfig{
					CommonOAuthConfig: upstream.CommonOAuthConfig{ClientID: "c", RedirectURI: tt.redirectURI},
					Issuer:            "https://accounts.google.com",
				}}},
			}
			cfg.warnOnAuthorizeCallbackHostMismatch()

			if tt.wantWarn != "" {
				require.Contains(t, buf.String(), tt.wantWarn)
				require.Contains(t, buf.String(), "upstream=default")
			} else {
				require.Empty(t, buf.String())
			}
		})
	}
}

func TestRunConfigValidateDCRRegistrationLimits(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		config     RunConfig
		wantErrMsg string
	}{
		{name: "unset keeps the defaults"},
		{
			name:   "positive rate and burst",
			config: RunConfig{RegistrationRateLimit: &RegistrationRateLimitRunConfig{RequestsPerSecond: 0.5, Burst: 2}},
		},
		{
			name:       "zero rate rejected",
			config:     RunConfig{RegistrationRateLimit: &RegistrationRateLimitRunConfig{Burst: 2}},
			wantErrMsg: "requests_per_second must be a positive number",
		},
		{
			name:       "infinite rate rejected",
			config:     RunConfig{RegistrationRateLimit: &RegistrationRateLimitRunConfig{RequestsPerSecond: math.Inf(1), Burst: 2}},
			wantErrMsg: "requests_per_second must be a positive number",
		},
		{
			name:       "NaN rate rejected",
			config:     RunConfig{RegistrationRateLimit: &RegistrationRateLimitRunConfig{RequestsPerSecond: math.NaN(), Burst: 2}},
			wantErrMsg: "requests_per_second must be a positive number",
		},
		{
			name:       "zero burst rejected",
			config:     RunConfig{RegistrationRateLimit: &RegistrationRateLimitRunConfig{RequestsPerSecond: 1}},
			wantErrMsg: "burst must be positive",
		},
		{
			name:   "zero max DCR clients means unlimited",
			config: RunConfig{Storage: &storage.RunConfig{MaxDCRClients: new(0)}},
		},
		{
			name:       "negative max DCR clients rejected",
			config:     RunConfig{Storage: &storage.RunConfig{MaxDCRClients: new(-1)}},
			wantErrMsg: "max_dcr_clients must not be negative",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.config.Validate()
			if tt.wantErrMsg == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErrMsg)
		})
	}
}

func TestDelegateClientRunConfigTokenExchangeRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		json       string
		yaml       string
		wantNil    bool
		wantMode   SelfIssuedSubjectTokens
		wantSource []string
		wantAud    []string
	}{
		{name: "absent", json: `{"client_id":"c"}`, yaml: "client_id: c\n", wantNil: true},
		{name: "null", json: `{"client_id":"c","token_exchange":null}`, yaml: "client_id: c\ntoken_exchange:\n", wantNil: true},
		{name: "empty block", json: `{"client_id":"c","token_exchange":{}}`, yaml: "client_id: c\ntoken_exchange: {}\n"},
		{
			name: "populated",
			json: `{"client_id":"c","token_exchange":{"self_issued_subject_tokens":"restricted",` +
				`"allowed_source_clients":["tui"],"subject_token_audiences":["a"]}}`,
			yaml: "client_id: c\ntoken_exchange:\n  self_issued_subject_tokens: restricted\n" +
				"  allowed_source_clients: [tui]\n  subject_token_audiences: [a]\n",
			wantMode:   SelfIssuedSubjectTokensRestricted,
			wantSource: []string{"tui"},
			wantAud:    []string{"a"},
		},
		{
			name:     "subject token audiences omitted",
			json:     `{"client_id":"c","token_exchange":{"self_issued_subject_tokens":"restricted"}}`,
			yaml:     "client_id: c\ntoken_exchange:\n  self_issued_subject_tokens: restricted\n",
			wantMode: SelfIssuedSubjectTokensRestricted,
		},
		{
			name: "multiple subject token audiences",
			json: `{"client_id":"c","token_exchange":{"self_issued_subject_tokens":"restricted",` +
				`"subject_token_audiences":["a","b"]}}`,
			yaml: "client_id: c\ntoken_exchange:\n  self_issued_subject_tokens: restricted\n" +
				"  subject_token_audiences: [a, b]\n",
			wantMode: SelfIssuedSubjectTokensRestricted,
			wantAud:  []string{"a", "b"},
		},
		{
			name: "explicit empty subject token audiences",
			json: `{"client_id":"c","token_exchange":{"self_issued_subject_tokens":"restricted",` +
				`"subject_token_audiences":[]}}`,
			yaml: "client_id: c\ntoken_exchange:\n  self_issued_subject_tokens: restricted\n" +
				"  subject_token_audiences: []\n",
			wantMode: SelfIssuedSubjectTokensRestricted,
		},
		{
			name:     "explicit any",
			json:     `{"client_id":"c","token_exchange":{"self_issued_subject_tokens":"any"}}`,
			yaml:     "client_id: c\ntoken_exchange:\n  self_issued_subject_tokens: any\n",
			wantMode: SelfIssuedSubjectTokensAny,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			check := func(t *testing.T, got DelegateClientRunConfig) {
				t.Helper()
				if tt.wantNil {
					assert.Nil(t, got.TokenExchange)
					return
				}
				require.NotNil(t, got.TokenExchange)
				assert.Equal(t, tt.wantMode, got.TokenExchange.SelfIssuedSubjectTokens)
				assert.Equal(t, tt.wantSource, got.TokenExchange.AllowedSourceClients)
				if len(tt.wantAud) == 0 {
					assert.Empty(t, got.TokenExchange.SubjectTokenAudiences)
				} else {
					assert.Equal(t, tt.wantAud, got.TokenExchange.SubjectTokenAudiences)
				}
			}

			var fromJSON DelegateClientRunConfig
			require.NoError(t, json.Unmarshal([]byte(tt.json), &fromJSON))
			check(t, fromJSON)
			encoded, err := json.Marshal(fromJSON)
			require.NoError(t, err)
			var reJSON DelegateClientRunConfig
			require.NoError(t, json.Unmarshal(encoded, &reJSON))
			check(t, reJSON)

			var fromYAML DelegateClientRunConfig
			require.NoError(t, yaml.Unmarshal([]byte(tt.yaml), &fromYAML))
			check(t, fromYAML)
			encoded, err = yaml.Marshal(fromYAML)
			require.NoError(t, err)
			var reYAML DelegateClientRunConfig
			require.NoError(t, yaml.Unmarshal(encoded, &reYAML))
			check(t, reYAML)
		})
	}
}

func TestDelegateClientTokenExchangeClone(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		policy *DelegateClientTokenExchange
	}{
		{name: "nil policy clones to nil"},
		{
			name: "nil refresh block stays nil",
			policy: &DelegateClientTokenExchange{
				SelfIssuedSubjectTokens: SelfIssuedSubjectTokensRestricted,
				AllowedSourceClients:    []string{"source-a"},
			},
		},
		{
			name: "refresh block, source clients and subject token audiences are not shared",
			policy: &DelegateClientTokenExchange{
				SelfIssuedSubjectTokens: SelfIssuedSubjectTokensRestricted,
				AllowedSourceClients:    []string{"source-a", "source-b"},
				SubjectTokenAudiences:   []string{"api-a", "api-b"},
				ExchangeRefreshTokens: &DelegateClientExchangeRefreshTokens{
					IDJAGMaxLifetime:        "1h",
					RefreshTokenMaxLifetime: "12h",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if tt.policy == nil {
				assert.Nil(t, tt.policy.Clone())
				return
			}

			clone := tt.policy.Clone()
			require.NotNil(t, clone)
			assert.Equal(t, tt.policy, clone)

			wantSources := slices.Clone(tt.policy.AllowedSourceClients)
			wantAudiences := slices.Clone(tt.policy.SubjectTokenAudiences)
			var wantRefresh DelegateClientExchangeRefreshTokens
			if tt.policy.ExchangeRefreshTokens == nil {
				assert.Nil(t, clone.ExchangeRefreshTokens)
			} else {
				require.NotNil(t, clone.ExchangeRefreshTokens)
				assert.NotSame(t, tt.policy.ExchangeRefreshTokens, clone.ExchangeRefreshTokens)
				wantRefresh = *tt.policy.ExchangeRefreshTokens
				clone.ExchangeRefreshTokens.IDJAGMaxLifetime = "2h"
				clone.ExchangeRefreshTokens.RefreshTokenMaxLifetime = ""
			}
			if len(clone.AllowedSourceClients) > 0 {
				clone.AllowedSourceClients[0] = "changed"
				clone.AllowedSourceClients = append(clone.AllowedSourceClients, "added")
			}
			if len(clone.SubjectTokenAudiences) > 0 {
				clone.SubjectTokenAudiences[0] = "changed"
			}

			if tt.policy.ExchangeRefreshTokens != nil {
				assert.Equal(t, wantRefresh, *tt.policy.ExchangeRefreshTokens)
			}
			assert.Equal(t, wantSources, tt.policy.AllowedSourceClients)
			assert.Equal(t, wantAudiences, tt.policy.SubjectTokenAudiences)
		})
	}
}

// spiffeBundleSourceTestTrust returns one trust domain using source and an
// association that satisfies the grant requirement for it.
func spiffeBundleSourceTestTrust(source SPIFFEBundleSourceRunConfig) ([]SPIFFETrustDomainRunConfig, *InboundGrantsRunConfig) {
	domains := []SPIFFETrustDomainRunConfig{{
		Name:         "production",
		TrustDomain:  "example.org",
		Methods:      []SPIFFEAuthenticationMethod{SPIFFEAuthenticationMethodX509},
		BundleSource: source,
	}}
	grants := &InboundGrantsRunConfig{SPIFFEClientAuth: []SPIFFEClientAuthRunConfig{testSPIFFEWildcardAssociation("https://mcp.example.com")}}
	return domains, grants
}

func TestSPIFFEBundleSourceRuntimeSupport(t *testing.T) {
	t.Parallel()

	const fileBundlePath = "/etc/spiffe/bundle.json"
	httpsWebEndpoint := &SPIFFEBundleEndpointSourceRunConfig{
		URL:     "https://spire.example.org/bundle",
		Profile: SPIFFEBundleEndpointProfileHTTPSWeb,
	}
	httpsSPIFFEEndpoint := &SPIFFEBundleEndpointSourceRunConfig{
		URL:     "https://spire.example.org/bundle",
		Profile: SPIFFEBundleEndpointProfileHTTPSSPIFFE,
	}

	tests := []struct {
		name    string
		source  SPIFFEBundleSourceRunConfig
		wantErr string
	}{
		{
			name:   "file source accepted",
			source: SPIFFEBundleSourceRunConfig{Type: SPIFFEBundleSourceTypeFile, File: &SPIFFEFileBundleSourceRunConfig{Path: fileBundlePath}},
		},
		{
			name:    "bundle_endpoint with https_web rejected",
			source:  SPIFFEBundleSourceRunConfig{Type: SPIFFEBundleSourceTypeEndpoint, Endpoint: httpsWebEndpoint},
			wantErr: `type "bundle_endpoint" is not supported by this build; only "file" is supported`,
		},
		{
			name:    "bundle_endpoint with https_spiffe rejected",
			source:  SPIFFEBundleSourceRunConfig{Type: SPIFFEBundleSourceTypeEndpoint, Endpoint: httpsSPIFFEEndpoint},
			wantErr: `type "bundle_endpoint" is not supported by this build; only "file" is supported`,
		},
		{
			name:    "workload_api rejected",
			source:  SPIFFEBundleSourceRunConfig{Type: SPIFFEBundleSourceTypeWorkloadAPI, WorkloadAPI: &SPIFFEWorkloadAPIBundleSourceRunConfig{}},
			wantErr: `type "workload_api" is not supported by this build; only "file" is supported`,
		},
	}

	for _, tt := range tests {
		t.Run("RunConfig/"+tt.name, func(t *testing.T) {
			t.Parallel()
			domains, grants := spiffeBundleSourceTestTrust(tt.source)
			cfg := RunConfig{
				Issuer:             "https://auth.example.org",
				AllowedAudiences:   []string{"https://mcp.example.com"},
				TLSListener:        &TLSListenerRunConfig{CertFile: "cert", KeyFile: "key"},
				SPIFFETrustDomains: domains,
				InboundGrants:      grants,
			}
			err := cfg.Validate()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, `spiffe_trust_domains[0] "production" bundle_source: `+tt.wantErr)
		})

		t.Run("Config/"+tt.name, func(t *testing.T) {
			t.Parallel()
			domains, grants := spiffeBundleSourceTestTrust(tt.source)
			trust, err := NewSPIFFETrustConfig(
				domains, grants, []string{"openid"}, []string{"https://mcp.example.com"},
			)
			require.NoError(t, err)
			cfg := &Config{SPIFFETrust: trust}
			err = cfg.validateRuntimeSPIFFEBundleSources()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, `spiffe_trust: trust domain "example.org" bundle_source: `+tt.wantErr)
		})
	}
}

func TestRunConfigValidateUpstreams_OptionalUpstreams(t *testing.T) {
	t.Parallel()

	optional := false
	oidcUpstream := func(name string, required *bool, dcr *DCRUpstreamConfig) UpstreamRunConfig {
		cfg := &OIDCUpstreamRunConfig{IssuerURL: "https://idp.example.com", DCRConfig: dcr}
		if dcr == nil {
			cfg.ClientID = "client"
		}
		return UpstreamRunConfig{Name: name, Type: UpstreamProviderTypeOIDC, Required: required, OIDCConfig: cfg}
	}
	oauth2Upstream := func(name string, required *bool) UpstreamRunConfig {
		return UpstreamRunConfig{Name: name, Type: UpstreamProviderTypeOAuth2, Required: required,
			OAuth2Config: &OAuth2UpstreamRunConfig{ClientID: "client"}}
	}

	tests := []struct {
		name      string
		upstreams []UpstreamRunConfig
		wantErr   string
	}{
		{
			name:      "required upstreams pass",
			upstreams: []UpstreamRunConfig{oidcUpstream("first", nil, nil), oauth2Upstream("second", nil)},
		},
		{
			name:      "optional oidc upstream after the first passes",
			upstreams: []UpstreamRunConfig{oauth2Upstream("first", nil), oidcUpstream("second", &optional, nil)},
		},
		{
			name:      "optional first upstream is rejected",
			upstreams: []UpstreamRunConfig{oidcUpstream("first", &optional, nil), oidcUpstream("second", nil, nil)},
			wantErr:   `upstream "first": required=false is not allowed on the first upstream`,
		},
		{
			name:      "optional oauth2 upstream is rejected",
			upstreams: []UpstreamRunConfig{oidcUpstream("first", nil, nil), oauth2Upstream("second", &optional)},
			wantErr:   `upstream "second": required=false is only supported for type "oidc"`,
		},
		{
			name: "optional upstream with dcr_config is rejected",
			upstreams: []UpstreamRunConfig{
				oidcUpstream("first", nil, nil),
				oidcUpstream("second", &optional, &DCRUpstreamConfig{}),
			},
			wantErr: `upstream "second": required=false is not supported with dcr_config`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := (&RunConfig{Upstreams: tt.upstreams}).validateUpstreams()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestUpstreamIsRequired(t *testing.T) {
	t.Parallel()

	yes, no := true, false
	for _, tc := range []struct {
		required *bool
		want     bool
	}{{nil, true}, {&yes, true}, {&no, false}} {
		assert.Equal(t, tc.want, (&UpstreamConfig{Required: tc.required}).IsRequired())
		assert.Equal(t, tc.want, (&UpstreamRunConfig{Required: tc.required}).IsRequired())
	}
}
