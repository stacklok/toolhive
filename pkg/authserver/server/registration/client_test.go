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

package registration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"math/big"
	"testing"

	"authelia.com/provider/oauth2"
	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver/internal/oauth2jose"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// TestRegisteredLoopbackRedirectURI covers RegisteredLoopbackRedirectURI, the
// sole production-reachable matcher for loopback clients.
func TestRegisteredLoopbackRedirectURI(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		registeredURIs []string
		requestedURI   string
		expectedURI    string
		expectedOK     bool
	}{
		{
			name:           "exact match - https",
			registeredURIs: []string{"https://example.com/callback"},
			requestedURI:   "https://example.com/callback",
			expectedURI:    "https://example.com/callback",
			expectedOK:     true,
		},
		{
			name:           "exact match - http loopback with port",
			registeredURIs: []string{"http://127.0.0.1:8080/callback"},
			requestedURI:   "http://127.0.0.1:8080/callback",
			expectedURI:    "http://127.0.0.1:8080/callback",
			expectedOK:     true,
		},

		// RFC 8252 Section 7.3 - IPv4 loopback (127.0.0.1)
		{
			name:           "loopback IPv4 - dynamic port matches, returns registered portless URI",
			registeredURIs: []string{"http://127.0.0.1/callback"},
			requestedURI:   "http://127.0.0.1:54321/callback",
			expectedURI:    "http://127.0.0.1/callback",
			expectedOK:     true,
		},
		{
			name:           "loopback IPv4 - no port in request matches registered without port",
			registeredURIs: []string{"http://127.0.0.1/callback"},
			requestedURI:   "http://127.0.0.1/callback",
			expectedURI:    "http://127.0.0.1/callback",
			expectedOK:     true,
		},
		{
			name:           "loopback IPv4 - path must match",
			registeredURIs: []string{"http://127.0.0.1/callback"},
			requestedURI:   "http://127.0.0.1:57403/other",
			expectedURI:    "",
			expectedOK:     false,
		},
		{
			name:           "loopback IPv4 - query must match",
			registeredURIs: []string{"http://127.0.0.1/callback?foo=bar"},
			requestedURI:   "http://127.0.0.1:57403/callback?foo=bar",
			expectedURI:    "http://127.0.0.1/callback?foo=bar",
			expectedOK:     true,
		},
		{
			name:           "loopback IPv4 - query mismatch fails",
			registeredURIs: []string{"http://127.0.0.1/callback"},
			requestedURI:   "http://127.0.0.1:57403/callback?extra=param",
			expectedURI:    "",
			expectedOK:     false,
		},
		{
			name:           "loopback IPv4 - fragment on requested URI rejected",
			registeredURIs: []string{"http://127.0.0.1/callback"},
			requestedURI:   "http://127.0.0.1:57403/callback#frag",
			expectedURI:    "",
			expectedOK:     false,
		},

		// RFC 8252 Section 7.3 - localhost
		{
			name:           "localhost loopback - returns registered portless URI",
			registeredURIs: []string{"http://localhost/callback"},
			requestedURI:   "http://localhost:54321/callback",
			expectedURI:    "http://localhost/callback",
			expectedOK:     true,
		},
		{
			name:           "loopback localhost - path must match",
			registeredURIs: []string{"http://localhost/callback"},
			requestedURI:   "http://localhost:57403/other",
			expectedURI:    "",
			expectedOK:     false,
		},
		// A percent-encoded separator in the registered path must NOT match an
		// unencoded literal that merely decodes to the same string: Path is
		// decoded, so comparing it (instead of EscapedPath) would treat
		// "/callback%2Fchild" (registered) and "/callback/child" (requested,
		// never actually registered) as equal.
		{
			name:           "encoded path separator does not match unencoded literal",
			registeredURIs: []string{"http://localhost/callback%2Fchild"},
			requestedURI:   "http://localhost:57403/callback/child",
			expectedURI:    "",
			expectedOK:     false,
		},
		// A bare trailing "?" (ForceQuery) must not be treated as equivalent
		// to no query string at all: both parse to an empty RawQuery, so
		// comparing RawQuery alone can't tell "/callback" from "/callback?".
		{
			name:           "bare trailing question mark does not match no query string",
			registeredURIs: []string{"http://localhost/callback"},
			requestedURI:   "http://localhost:57403/callback?",
			expectedURI:    "",
			expectedOK:     false,
		},

		// RFC 6749 §3.1.2: the redirection endpoint URI MUST NOT include a
		// fragment component or userinfo; a dynamic-port match must not let
		// either through unvalidated.
		{
			name:           "loopback localhost - fragment on requested URI rejected",
			registeredURIs: []string{"http://localhost/callback"},
			requestedURI:   "http://localhost:57403/callback#frag",
			expectedURI:    "",
			expectedOK:     false,
		},
		{
			name:           "loopback localhost - userinfo on requested URI rejected",
			registeredURIs: []string{"http://localhost/callback"},
			requestedURI:   "http://user:pass@localhost:57403/callback",
			expectedURI:    "",
			expectedOK:     false,
		},
		{
			name:           "loopback localhost - userinfo on registered URI rejected",
			registeredURIs: []string{"http://user:pass@localhost/callback"},
			requestedURI:   "http://localhost:57403/callback",
			expectedURI:    "",
			expectedOK:     false,
		},

		// isLoopbackHostname is self-contained (not networking.IsLocalhost, which
		// has a separate, wider-blast-radius bug: a case-sensitive prefix check
		// requiring the bracketed "[::1]" form that url.Hostname() never
		// produces -- gating ~15 unrelated HTTPS-exemption/DCR/discovery call
		// sites, tracked separately, out of scope for #6189). So both [::1] and
		// mixed-case "localhost" work correctly here.
		{
			name:           "IPv6 loopback [::1] - dynamic port matches",
			registeredURIs: []string{"http://[::1]/callback"},
			requestedURI:   "http://[::1]:54321/callback",
			expectedURI:    "http://[::1]/callback",
			expectedOK:     true,
		},
		{
			name:           "case-insensitive localhost - dynamic port matches",
			registeredURIs: []string{"http://localhost/callback"},
			requestedURI:   "http://LOCALHOST:54321/callback",
			expectedURI:    "http://localhost/callback",
			expectedOK:     true,
		},

		// Cross-hostname matching should NOT work (security requirement)
		{
			name:           "localhost and 127.0.0.1 are different (registered 127.0.0.1)",
			registeredURIs: []string{"http://127.0.0.1/callback"},
			requestedURI:   "http://localhost:57403/callback",
			expectedURI:    "",
			expectedOK:     false,
		},
		{
			name:           "wrong loopback host - localhost does not match 127.0.0.1 (registered localhost)",
			registeredURIs: []string{"http://localhost/callback"},
			requestedURI:   "http://127.0.0.1:54321/callback",
			expectedURI:    "",
			expectedOK:     false,
		},

		// Non-loopback should use exact matching only
		{
			name:           "non-loopback - exact match required",
			registeredURIs: []string{"https://example.com/callback"},
			requestedURI:   "https://example.com:8080/callback",
			expectedURI:    "",
			expectedOK:     false,
		},
		{
			name:           "non-loopback - different host fails",
			registeredURIs: []string{"https://example.com/callback"},
			requestedURI:   "https://other.com/callback",
			expectedURI:    "",
			expectedOK:     false,
		},

		// HTTPS loopback should NOT get dynamic port matching (RFC 8252 says http)
		{
			name:           "https loopback - no dynamic port matching",
			registeredURIs: []string{"https://127.0.0.1/callback"},
			requestedURI:   "https://127.0.0.1:57403/callback",
			expectedURI:    "",
			expectedOK:     false,
		},

		// Multiple registered URIs
		{
			name:           "multiple URIs - matches first",
			registeredURIs: []string{"http://127.0.0.1/callback", "https://example.com/callback"},
			requestedURI:   "http://127.0.0.1:8080/callback",
			expectedURI:    "http://127.0.0.1/callback",
			expectedOK:     true,
		},
		{
			name:           "multiple URIs - matches second",
			registeredURIs: []string{"http://127.0.0.1/callback", "https://example.com/callback"},
			requestedURI:   "https://example.com/callback",
			expectedURI:    "https://example.com/callback",
			expectedOK:     true,
		},

		// A registered port is not pinned: matchesAsLoopback only checks
		// scheme/hostname/path/query, so a registered port is ignored on both
		// sides, not just the requested one. Defensible under RFC 8252 (native
		// apps don't have a fixed listening port to pin to), but this is the
		// security-relevant edge of the loopback carve-out, so it must be
		// explicitly pinned by a test rather than left implicit.
		{
			name:           "registered port is not pinned - any requested port still matches",
			registeredURIs: []string{"http://localhost:8080/callback"},
			requestedURI:   "http://localhost:54321/callback",
			expectedURI:    "http://localhost:8080/callback",
			expectedOK:     true,
		},

		// Edge cases
		{
			name:           "empty registered URIs",
			registeredURIs: []string{},
			requestedURI:   "http://127.0.0.1:8080/callback",
			expectedURI:    "",
			expectedOK:     false,
		},
		{
			name:           "invalid requested URI",
			registeredURIs: []string{"http://127.0.0.1/callback"},
			requestedURI:   "://invalid",
			expectedURI:    "",
			expectedOK:     false,
		},
		{
			name:           "no match - returns empty string and false",
			registeredURIs: []string{"https://example.com/callback"},
			requestedURI:   "https://other.com/callback",
			expectedURI:    "",
			expectedOK:     false,
		},
		{
			name:           "empty path matches empty path",
			registeredURIs: []string{"http://127.0.0.1"},
			requestedURI:   "http://127.0.0.1:8080",
			expectedURI:    "http://127.0.0.1",
			expectedOK:     true,
		},
		{
			name:           "root path matches root path",
			registeredURIs: []string{"http://127.0.0.1/"},
			requestedURI:   "http://127.0.0.1:8080/",
			expectedURI:    "http://127.0.0.1/",
			expectedOK:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client := &oauth2.DefaultJARClient{
				DefaultClient: &oauth2.DefaultClient{
					ID:           "test-client",
					RedirectURIs: tt.registeredURIs,
					Public:       true,
				},
			}

			uri, ok := RegisteredLoopbackRedirectURI(client, tt.requestedURI)
			assert.Equal(t, tt.expectedURI, uri)
			assert.Equal(t, tt.expectedOK, ok)
		})
	}
}

// TestRegisteredLoopbackRedirectURI_ConfidentialClientNeverMatches pins the
// IsPublic() guard: RegisteredLoopbackRedirectURI must never grant loopback
// dynamic-port matching to a confidential client, even if constructed
// directly with loopback-shaped redirect URIs (bypassing New's own
// public-only wrapping).
func TestRegisteredLoopbackRedirectURI_ConfidentialClientNeverMatches(t *testing.T) {
	t.Parallel()

	client := &oauth2.DefaultJARClient{
		DefaultClient: &oauth2.DefaultClient{
			ID:           "test-client",
			RedirectURIs: []string{"http://localhost/callback"},
			Public:       false,
		},
	}

	uri, ok := RegisteredLoopbackRedirectURI(client, "http://localhost:54321/callback")
	assert.Equal(t, "", uri)
	assert.False(t, ok, "a confidential client must not get loopback dynamic-port matching")
}

// TestRegisteredLoopbackRedirectURI_ExactMatchPrecedesLoopbackMatch pins that
// exact registered matches take precedence over loopback dynamic-port
// matches: when a public client is registered with both a portless loopback
// URI and an exact-port loopback URI, a request for the exact-port URI must
// return that exact entry, not the portless entry that would also
// loopback-match. Order of registration must not affect the outcome.
func TestRegisteredLoopbackRedirectURI_ExactMatchPrecedesLoopbackMatch(t *testing.T) {
	t.Parallel()

	portless := "http://localhost/callback"
	exact := "http://localhost:54321/callback"

	tests := []struct {
		name           string
		registeredURIs []string
	}{
		{name: "portless registered first", registeredURIs: []string{portless, exact}},
		{name: "exact registered first", registeredURIs: []string{exact, portless}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client := &oauth2.DefaultJARClient{
				DefaultClient: &oauth2.DefaultClient{
					ID:           "test-client",
					RedirectURIs: tt.registeredURIs,
					Public:       true,
				},
			}

			uri, ok := RegisteredLoopbackRedirectURI(client, exact)
			require.True(t, ok)
			assert.Equal(t, exact, uri, "exact match must win over the portless loopback match")
		})
	}
}

func TestNewClient_PublicClient(t *testing.T) {
	t.Parallel()

	cfg := Config{
		ID:                      "test-public-client",
		RedirectURIs:            []string{"http://127.0.0.1:8080/callback"},
		TokenEndpointAuthMethod: "none",
	}

	client, err := New(cfg)
	require.NoError(t, err)

	// Public clients are the DCR-issued publicClient shape (an OIDC client so
	// TokenEndpointAuthMethod is set).
	_, isPublic := client.(*publicClient)
	assert.True(t, isPublic, "public client should be the DCR-issued publicClient shape")

	// Check basic properties
	assert.Equal(t, "test-public-client", client.GetID())
	assert.True(t, client.IsPublic())
	assert.Equal(t, []string{"http://127.0.0.1:8080/callback"}, client.GetRedirectURIs())

	// The JAR shape is what activates the provider's method enforcement.
	authClient, ok := client.(oauth2.AuthenticationMethodClient)
	require.True(t, ok, "public client must satisfy oauth2.AuthenticationMethodClient")
	assert.Equal(t, "none", authClient.GetTokenEndpointAuthMethod())

	// Check defaults are applied (use ElementsMatch since fosite returns fosite.Arguments type)
	assert.ElementsMatch(t, defaultGrantTypes, client.GetGrantTypes())
	assert.ElementsMatch(t, defaultResponseTypes, client.GetResponseTypes())
	assert.ElementsMatch(t, DefaultScopes, client.GetScopes())
}

func TestNewClient_PrivateKeyJWT(t *testing.T) {
	t.Parallel()

	jwks := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key:       &rsa.PublicKey{N: big.NewInt(65537), E: 3},
		KeyID:     "test-key",
		Use:       "sig",
		Algorithm: string(jose.RS256),
	}}}
	client, err := New(Config{
		ID:                                "test-private-key-jwt-client",
		RedirectURIs:                      []string{"https://example.com/callback"},
		TokenEndpointAuthMethod:           oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
		JSONWebKeys:                       jwks,
		TokenEndpointAuthSigningAlgorithm: string(jose.RS256),
	})
	require.NoError(t, err)

	assert.False(t, client.IsPublic())
	assert.True(t, DCRIssued(client))
	assert.Nil(t, client.GetClientSecret())
	assert.Empty(t, client.GetResponseTypes())
	authClient, ok := client.(oauth2.AuthenticationMethodClient)
	require.True(t, ok)
	assert.Equal(t, oauthproto.TokenEndpointAuthMethodPrivateKeyJWT, authClient.GetTokenEndpointAuthMethod())
	assert.Equal(t, string(jose.RS256), authClient.GetTokenEndpointAuthSigningAlg())
	assert.Equal(t, jwks, oauth2jose.FromProviderKeySet(authClient.GetJSONWebKeys()))
}

func TestNewClient_ConfidentialClient(t *testing.T) {
	t.Parallel()

	cfg := Config{
		ID:                      "test-confidential-client",
		Secret:                  "my-secret",
		RedirectURIs:            []string{"https://example.com/callback"},
		TokenEndpointAuthMethod: "client_secret_basic",
	}

	client, err := New(cfg)
	require.NoError(t, err)

	// Confidential clients are OIDC clients (method pinning) and are NOT
	// loopback-wrapped — no dynamic-port matching for a secret holder.
	conf, isConfidential := client.(*confidentialClient)
	require.True(t, isConfidential, "confidential client should be the DCR-issued OIDC shape")
	defaultClient := conf.DefaultClient

	// Check basic properties
	assert.Equal(t, "test-confidential-client", client.GetID())
	assert.False(t, client.IsPublic())
	assert.Equal(t, []string{"https://example.com/callback"}, client.GetRedirectURIs())

	authClient, ok := client.(oauth2.AuthenticationMethodClient)
	require.True(t, ok, "confidential client must satisfy oauth2.AuthenticationMethodClient")
	assert.Equal(t, "client_secret_basic", authClient.GetTokenEndpointAuthMethod())

	// Verify the secret is hashed with SHA256ClientSecret, not stored as plaintext
	require.NotNil(t, defaultClient.ClientSecret)
	err = defaultClient.ClientSecret.Compare(context.Background(), []byte("my-secret"))
	assert.NoError(t, err, "stored secret should be a SHA-256 hash of the plaintext")
	assert.NotContains(t, string(ClientSecretHash(defaultClient.ClientSecret)), "my-secret")

	// Check defaults are applied (use ElementsMatch since fosite returns fosite.Arguments type)
	assert.ElementsMatch(t, defaultGrantTypes, client.GetGrantTypes())
	assert.ElementsMatch(t, defaultResponseTypes, client.GetResponseTypes())
	assert.ElementsMatch(t, DefaultScopes, client.GetScopes())
}

func TestNewClient_ConfidentialClientWithoutSecret(t *testing.T) {
	t.Parallel()

	cfg := Config{
		ID:                      "test-client",
		Secret:                  "", // Empty secret
		RedirectURIs:            []string{"https://example.com/callback"},
		TokenEndpointAuthMethod: "client_secret_post",
	}

	client, err := New(cfg)
	assert.Nil(t, client, "client should be nil on error")
	assert.Error(t, err, "confidential client without secret should fail")
	assert.Contains(t, err.Error(), "confidential client requires a secret")
}

// TestNewConfidentialPlain pins the shape NewConfidentialPlain produces: a
// DCR-issued, non-public *fosite.DefaultClient with a hashed secret and no
// fosite.OpenIDConnectClient implementation — the shape whose auth method
// fosite does not enforce, so a client can present credentials via either
// HTTP Basic or the form body.
func TestNewConfidentialPlain(t *testing.T) {
	t.Parallel()

	t.Run("builds a plain non-OIDC confidential DCR-issued client", func(t *testing.T) {
		t.Parallel()
		cfg := Config{
			ID:           "forced-client",
			Secret:       "my-secret",
			RedirectURIs: []string{"https://example.com/callback"},
		}

		client, err := NewConfidentialPlain(cfg)
		require.NoError(t, err)

		assert.Equal(t, "forced-client", client.GetID())
		assert.False(t, client.IsPublic())
		assert.Equal(t, []string{"https://example.com/callback"}, client.GetRedirectURIs())
		assert.True(t, DCRIssued(client), "must carry the DCRIssued marker so storage retention applies")

		_, isAuthMethod := client.(oauth2.AuthenticationMethodClient)
		assert.False(t, isAuthMethod,
			"must NOT implement oauth2.AuthenticationMethodClient: the provider only enforces "+
				"token_endpoint_auth_method on that interface, and this shape must accept "+
				"either Basic or form-body credential presentation")

		require.NotNil(t, client.GetClientSecret())
		err = client.GetClientSecret().Compare(context.Background(), []byte("my-secret"))
		assert.NoError(t, err, "stored secret must be a SHA-256 hash of the plaintext")

		assert.ElementsMatch(t, defaultGrantTypes, client.GetGrantTypes())
		assert.ElementsMatch(t, defaultResponseTypes, client.GetResponseTypes())
		assert.ElementsMatch(t, DefaultScopes, client.GetScopes())
	})

	t.Run("requires a secret", func(t *testing.T) {
		t.Parallel()
		client, err := NewConfidentialPlain(Config{ID: "forced-client"})
		assert.Nil(t, client)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "confidential client requires a secret")
	})
}

// TestNewClient_AuthMethodValidation pins the fail-closed constructor: an
// empty or unrecognized token_endpoint_auth_method is rejected outright —
// silently defaulting would reclassify the client one layer up.
func TestNewClient_AuthMethodValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		method  string
		wantErr bool
	}{
		{"empty method rejected", "", true},
		{"unknown method rejected", "client_secret_jwt", true},
		{"garbage rejected", "garbage", true},
		{"none accepted", "none", false},
		{"client_secret_basic accepted", "client_secret_basic", false},
		{"client_secret_post accepted", "client_secret_post", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := Config{
				ID:                      "test-client",
				Secret:                  "my-secret",
				RedirectURIs:            []string{"https://example.com/callback"},
				TokenEndpointAuthMethod: tt.method,
			}
			client, err := New(cfg)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "unsupported token_endpoint_auth_method")
				assert.Nil(t, client)
			} else {
				require.NoError(t, err)
				assert.NotNil(t, client)
			}
		})
	}
}

func TestNewClient_CustomOverrides(t *testing.T) {
	t.Parallel()

	customGrantTypes := []string{"authorization_code", "client_credentials"}
	customResponseTypes := []string{"code", "token"}
	customScopes := []string{"openid", "custom-scope"}

	cfg := Config{
		ID:                      "test-custom-client",
		RedirectURIs:            []string{"http://localhost:3000/callback"},
		TokenEndpointAuthMethod: "none",
		GrantTypes:              customGrantTypes,
		ResponseTypes:           customResponseTypes,
		Scopes:                  customScopes,
	}

	client, err := New(cfg)
	require.NoError(t, err)

	// Custom values should be used instead of defaults (use ElementsMatch since fosite returns fosite.Arguments type)
	assert.ElementsMatch(t, customGrantTypes, client.GetGrantTypes())
	assert.ElementsMatch(t, customResponseTypes, client.GetResponseTypes())
	assert.ElementsMatch(t, customScopes, client.GetScopes())
}

func TestNewClient_EmptySlicesUseDefaults(t *testing.T) {
	t.Parallel()

	cfg := Config{
		ID:                      "test-client",
		RedirectURIs:            []string{"http://localhost:8080/callback"},
		TokenEndpointAuthMethod: "none",
		GrantTypes:              nil,        // nil should use defaults
		ResponseTypes:           []string{}, // empty should use defaults
		Scopes:                  nil,
	}

	client, err := New(cfg)
	require.NoError(t, err)

	// Use ElementsMatch since fosite returns fosite.Arguments type
	assert.ElementsMatch(t, defaultGrantTypes, client.GetGrantTypes())
	assert.ElementsMatch(t, defaultResponseTypes, client.GetResponseTypes())
	assert.ElementsMatch(t, DefaultScopes, client.GetScopes())
}

func TestNewStaticDelegateClient_DefaultInputsKeepTodaysClient(t *testing.T) {
	t.Parallel()

	client, err := NewStaticDelegateClient(Config{
		ID:       "delegate",
		Secret:   "test-secret",
		Scopes:   []string{"openid"},
		Audience: []string{"https://mcp.example"},
	})
	require.NoError(t, err)

	assert.Equal(t, &oauth2.DefaultClient{
		ID:           "delegate",
		ClientSecret: NewSHA256ClientSecretFromPlaintext([]byte("test-secret")),
		GrantTypes:   []string{oauthproto.GrantTypeTokenExchange},
		Scopes:       []string{"openid"},
		Audience:     []string{"https://mcp.example"},
	}, client)
	assert.False(t, DCRIssued(client))
	assert.False(t, client.IsPublic())
	_, isAuthMethod := client.(oauth2.AuthenticationMethodClient)
	assert.False(t, isAuthMethod, "an unpinned client must not enforce a token endpoint auth method")
}

func TestNewStaticDelegateClient_Shape(t *testing.T) {
	t.Parallel()

	jwks := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: testRSAPublicKey(t), KeyID: "k1", Use: "sig", Algorithm: string(jose.RS256),
	}}}
	tests := []struct {
		name       string
		config     Config
		wantMethod string
		wantGrants []string
		wantSecret bool
	}{
		{
			name:       "client_secret_post is pinned",
			config:     Config{Secret: "s", TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretPost},
			wantMethod: oauthproto.TokenEndpointAuthMethodClientSecretPost,
			wantGrants: []string{oauthproto.GrantTypeTokenExchange},
			wantSecret: true,
		},
		{
			name:       "client_secret_basic is pinned",
			config:     Config{Secret: "s", TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretBasic},
			wantMethod: oauthproto.TokenEndpointAuthMethodClientSecretBasic,
			wantGrants: []string{oauthproto.GrantTypeTokenExchange},
			wantSecret: true,
		},
		{
			name: "private_key_jwt carries keys and no secret",
			config: Config{
				TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
				JSONWebKeys:             jwks,
			},
			wantMethod: oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
			wantGrants: []string{oauthproto.GrantTypeTokenExchange},
		},
		{
			name: "authorization_code with redirect and refresh",
			config: Config{
				Secret:       "s",
				GrantTypes:   []string{oauthproto.GrantTypeTokenExchange, oauthproto.GrantTypeAuthorizationCode, oauthproto.GrantTypeRefreshToken},
				RedirectURIs: []string{"https://broker.example/callback"},
			},
			wantGrants: []string{oauthproto.GrantTypeTokenExchange, oauthproto.GrantTypeAuthorizationCode, oauthproto.GrantTypeRefreshToken},
			wantSecret: true,
		},
		{
			name: "jwt-bearer",
			config: Config{
				Secret:     "s",
				GrantTypes: []string{oauthproto.GrantTypeTokenExchange, oauthproto.GrantTypeJWTBearer},
			},
			wantGrants: []string{oauthproto.GrantTypeTokenExchange, oauthproto.GrantTypeJWTBearer},
			wantSecret: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := tt.config
			cfg.ID = "configured"
			cfg.Scopes = []string{"openid"}
			cfg.Audience = []string{"https://mcp.example"}
			client, err := NewStaticDelegateClient(cfg)
			require.NoError(t, err)

			assert.False(t, DCRIssued(client))
			assert.False(t, client.IsPublic())
			assert.Equal(t, tt.wantGrants, []string(client.GetGrantTypes()))
			assert.Equal(t, tt.wantSecret, client.GetClientSecret() != nil && client.GetClientSecret().Valid())
			assert.Equal(t, cfg.RedirectURIs, client.GetRedirectURIs())
			if tt.wantMethod == "" {
				return
			}
			authClient, ok := client.(oauth2.AuthenticationMethodClient)
			require.True(t, ok)
			assert.Equal(t, tt.wantMethod, authClient.GetTokenEndpointAuthMethod())
			if tt.wantMethod == oauthproto.TokenEndpointAuthMethodPrivateKeyJWT {
				assert.Equal(t, defaultConfiguredSigningAlgorithm, authClient.GetTokenEndpointAuthSigningAlg())
				assert.Equal(t, jwks, oauth2jose.FromProviderKeySet(authClient.GetJSONWebKeys()))
				return
			}
			assert.Nil(t, authClient.GetJSONWebKeys())
			assert.Empty(t, authClient.(*oauth2.DefaultJARClient).TokenEndpointAuthSigningAlg)
		})
	}
}

func TestValidateConfiguredClient(t *testing.T) {
	t.Parallel()

	pub := testRSAPublicKey(t)
	validKey := jose.JSONWebKey{Key: pub, KeyID: "k1", Use: "sig", Algorithm: string(jose.RS256)}
	keySet := func(keys ...jose.JSONWebKey) *jose.JSONWebKeySet { return &jose.JSONWebKeySet{Keys: keys} }
	pkjwt := oauthproto.TokenEndpointAuthMethodPrivateKeyJWT
	exchange := oauthproto.GrantTypeTokenExchange
	authCode := oauthproto.GrantTypeAuthorizationCode
	redirect := []string{"https://broker.example/callback"}
	restricted := selfIssuedSubjectTokensRestricted

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	secondKey := jose.JSONWebKey{Key: testRSAPublicKey(t), KeyID: "k2", Use: "sig", Algorithm: string(jose.RS256)}
	keyWithoutKID := jose.JSONWebKey{Key: testRSAPublicKey(t), Use: "sig", Algorithm: string(jose.RS256)}
	duplicateKID := secondKey
	duplicateKID.KeyID = validKey.KeyID

	noSecret := false
	tests := []struct {
		name string
		spec ConfiguredClientSpec
		// hasSecret overrides the default of a secret for every method but private_key_jwt.
		hasSecret *bool
		wantErr   string
	}{
		{name: "defaults", spec: ConfiguredClientSpec{}},
		{name: "explicit token exchange", spec: ConfiguredClientSpec{GrantTypes: []string{exchange}}},
		{name: "every grant", spec: ConfiguredClientSpec{
			GrantTypes:   []string{exchange, authCode, oauthproto.GrantTypeRefreshToken, oauthproto.GrantTypeJWTBearer},
			RedirectURIs: redirect,
		}},
		{name: "grants without token exchange", spec: ConfiguredClientSpec{
			GrantTypes: []string{oauthproto.GrantTypeJWTBearer},
		}, wantErr: "must include"},
		{name: "unsupported grant", spec: ConfiguredClientSpec{
			GrantTypes: []string{exchange, oauthproto.GrantTypeDeviceCode},
		}, wantErr: "unsupported grant type"},
		{name: "duplicate grant", spec: ConfiguredClientSpec{
			GrantTypes: []string{exchange, exchange},
		}, wantErr: "duplicate grant type"},
		{name: "refresh_token without authorization_code", spec: ConfiguredClientSpec{
			GrantTypes: []string{exchange, oauthproto.GrantTypeRefreshToken},
		}, wantErr: "with \"refresh_token\""},
		{name: "authorization_code needs redirect", spec: ConfiguredClientSpec{
			GrantTypes: []string{exchange, authCode},
		}, wantErr: "redirect_uris is required"},
		{name: "redirect without authorization_code", spec: ConfiguredClientSpec{
			RedirectURIs: redirect,
		}, wantErr: "only allowed with the authorization_code grant"},
		{name: "invalid redirect", spec: ConfiguredClientSpec{
			GrantTypes: []string{exchange, authCode}, RedirectURIs: []string{"/relative"},
		}, wantErr: "redirect_uris"},
		{name: "loopback redirect rejected", spec: ConfiguredClientSpec{
			GrantTypes: []string{exchange, authCode}, RedirectURIs: []string{"http://localhost:8080/callback"},
		}, wantErr: "redirect_uris"},
		{name: "custom scheme redirect rejected", spec: ConfiguredClientSpec{
			GrantTypes: []string{exchange, authCode}, RedirectURIs: []string{"cursor://callback"},
		}, wantErr: "redirect_uris"},
		{name: "https redirect accepted", spec: ConfiguredClientSpec{
			GrantTypes: []string{exchange, authCode}, RedirectURIs: redirect,
		}},
		{name: "secret required", spec: ConfiguredClientSpec{}, hasSecret: &noSecret, wantErr: "secret is required"},
		{name: "secret with private_key_jwt", spec: ConfiguredClientSpec{
			TokenEndpointAuthMethod: pkjwt, JWKS: keySet(validKey),
		}, hasSecret: func() *bool { b := true; return &b }(), wantErr: "not allowed with private_key_jwt"},
		{name: "unknown auth method", spec: ConfiguredClientSpec{
			TokenEndpointAuthMethod: "none",
		}, wantErr: "unsupported token_endpoint_auth_method"},
		{name: "private_key_jwt with public key", spec: ConfiguredClientSpec{
			TokenEndpointAuthMethod: pkjwt, JWKS: keySet(validKey),
		}},
		{name: "rotation with unique kids", spec: ConfiguredClientSpec{
			TokenEndpointAuthMethod: pkjwt, JWKS: keySet(validKey, secondKey),
		}},
		{name: "single key without kid", spec: ConfiguredClientSpec{
			TokenEndpointAuthMethod: pkjwt, JWKS: keySet(keyWithoutKID),
		}},
		{name: "rotation with a key lacking kid", spec: ConfiguredClientSpec{
			TokenEndpointAuthMethod: pkjwt, JWKS: keySet(validKey, keyWithoutKID),
		}, wantErr: "has no kid"},
		{name: "rotation with duplicate kids", spec: ConfiguredClientSpec{
			TokenEndpointAuthMethod: pkjwt, JWKS: keySet(validKey, duplicateKID),
		}, wantErr: "used by more than one key"},
		{name: "private_key_jwt keys pending", spec: ConfiguredClientSpec{
			TokenEndpointAuthMethod: pkjwt, JWKSPending: true,
		}},
		{name: "private_key_jwt without keys", spec: ConfiguredClientSpec{
			TokenEndpointAuthMethod: pkjwt,
		}, wantErr: "jwks_file"},
		{name: "unsupported signing algorithm with keys pending", spec: ConfiguredClientSpec{
			TokenEndpointAuthMethod: pkjwt, SigningAlgorithm: "HS256", JWKSPending: true,
		}, wantErr: "unsupported"},
		{name: "key type does not match configured algorithm", spec: ConfiguredClientSpec{
			TokenEndpointAuthMethod: pkjwt,
			SigningAlgorithm:        string(jose.RS256),
			JWKS: keySet(jose.JSONWebKey{
				Key: &ecKey.PublicKey, KeyID: "ec", Use: "sig", Algorithm: string(jose.ES256),
			}),
		}, wantErr: "jwks_file"},
		{name: "EC key derives its algorithm", spec: ConfiguredClientSpec{
			TokenEndpointAuthMethod: pkjwt,
			JWKS: keySet(jose.JSONWebKey{
				Key: &ecKey.PublicKey, KeyID: "ec", Use: "sig",
			}),
		}},
		{name: "private key rejected", spec: ConfiguredClientSpec{
			TokenEndpointAuthMethod: pkjwt,
			JWKS:                    keySet(jose.JSONWebKey{Key: &rsa.PrivateKey{PublicKey: *pub, D: big.NewInt(1)}, Use: "sig"}),
		}, wantErr: "public signing keys"},
		{name: "symmetric key rejected", spec: ConfiguredClientSpec{
			TokenEndpointAuthMethod: pkjwt,
			JWKS:                    keySet(jose.JSONWebKey{Key: []byte("0123456789abcdef0123456789abcdef"), Use: "sig"}),
		}, wantErr: "public signing keys"},
		{name: "keys with a secret method", spec: ConfiguredClientSpec{
			TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretBasic, JWKS: keySet(validKey),
		}, wantErr: "only allowed with"},
		{name: "signing algorithm with a secret method", spec: ConfiguredClientSpec{
			SigningAlgorithm: string(jose.RS256),
		}, wantErr: "only allowed with"},
		{name: "token_exchange block without a mode", spec: ConfiguredClientSpec{TokenExchange: true},
			wantErr: "self_issued_subject_tokens is required"},
		{name: "unsupported self_issued_subject_tokens", spec: ConfiguredClientSpec{
			TokenExchange: true, SelfIssuedSubjectTokens: "Restricted",
		}, wantErr: "is not supported"},
		{name: "restricted with no source clients", spec: ConfiguredClientSpec{
			TokenExchange: true, SelfIssuedSubjectTokens: restricted,
		}},
		{name: "any with no other fields", spec: ConfiguredClientSpec{
			TokenExchange: true, SelfIssuedSubjectTokens: selfIssuedSubjectTokensAny,
		}},
		{name: "any with source clients", spec: ConfiguredClientSpec{
			TokenExchange: true, SelfIssuedSubjectTokens: selfIssuedSubjectTokensAny,
			AllowedSourceClients: []string{"tui"},
		}, wantErr: "allowed_source_clients is valid only with"},
		{name: "any with subject token audiences", spec: ConfiguredClientSpec{
			TokenExchange: true, SelfIssuedSubjectTokens: selfIssuedSubjectTokensAny,
			SubjectTokenAudiences: []string{"https://a.example"},
		}, wantErr: `token_exchange.subject_token_audiences is valid only with self_issued_subject_tokens "restricted"`},
		{name: "any with an empty subject token audiences list", spec: ConfiguredClientSpec{
			TokenExchange: true, SelfIssuedSubjectTokens: selfIssuedSubjectTokensAny,
			SubjectTokenAudiences: []string{},
		}},
		{name: "token_exchange with sources and subject token audiences", spec: ConfiguredClientSpec{
			TokenExchange: true, SelfIssuedSubjectTokens: restricted,
			AllowedSourceClients:  []string{"tui", "web"},
			SubjectTokenAudiences: []string{"https://api.example", "https://other.example"},
		}},
		{name: "empty subject token audiences list is unset", spec: ConfiguredClientSpec{
			TokenExchange: true, SelfIssuedSubjectTokens: restricted,
			SubjectTokenAudiences: []string{},
		}},
		{name: "empty subject token audience entry", spec: ConfiguredClientSpec{
			TokenExchange: true, SelfIssuedSubjectTokens: restricted,
			SubjectTokenAudiences: []string{"https://a.example", ""},
		}, wantErr: "subject_token_audiences must not contain an empty audience"},
		{name: "duplicate subject token audience", spec: ConfiguredClientSpec{
			TokenExchange: true, SelfIssuedSubjectTokens: restricted,
			SubjectTokenAudiences: []string{"https://a.example", "https://a.example"},
		}, wantErr: `subject_token_audiences lists "https://a.example" more than once`},
		{name: "too many subject token audiences", spec: ConfiguredClientSpec{
			TokenExchange: true, SelfIssuedSubjectTokens: restricted,
			SubjectTokenAudiences: func() []string {
				audiences := make([]string, maxSubjectTokenAudiences+1)
				for i := range audiences {
					audiences[i] = fmt.Sprintf("https://api-%d.example", i)
				}
				return audiences
			}(),
		}, wantErr: "subject_token_audiences has 21 entries, at most 20 are allowed"},
		{name: "duplicate source client", spec: ConfiguredClientSpec{
			TokenExchange: true, SelfIssuedSubjectTokens: restricted,
			AllowedSourceClients: []string{"tui", "tui"},
		}, wantErr: "more than once"},
		{name: "wildcard source client", spec: ConfiguredClientSpec{
			TokenExchange: true, SelfIssuedSubjectTokens: restricted,
			AllowedSourceClients: []string{"*"},
		}, wantErr: "wildcard"},
		{name: "empty source client", spec: ConfiguredClientSpec{
			TokenExchange: true, SelfIssuedSubjectTokens: restricted,
			AllowedSourceClients: []string{"tui", ""},
		}, wantErr: "empty client_id"},
		{name: "too many source clients", spec: ConfiguredClientSpec{
			TokenExchange: true, SelfIssuedSubjectTokens: restricted,
			AllowedSourceClients: func() []string {
				ids := make([]string, maxAllowedSourceClients+1)
				for i := range ids {
					ids[i] = fmt.Sprintf("client-%d", i)
				}
				return ids
			}(),
		}, wantErr: "at most"},
		{name: "source client that is a delegate client", spec: ConfiguredClientSpec{
			TokenExchange: true, SelfIssuedSubjectTokens: restricted,
			AllowedSourceClients: []string{"tui", "other-broker"},
			DelegateClientIDs:    []string{"broker", "other-broker"},
		}, wantErr: "configured delegate client"},
		{name: "source client that is the client itself", spec: ConfiguredClientSpec{
			ClientID: "broker", TokenExchange: true, SelfIssuedSubjectTokens: restricted,
			AllowedSourceClients: []string{"broker"},
			DelegateClientIDs:    []string{"broker"},
		}, wantErr: "its own tokens are accepted on plain token exchange without being listed"},
		{name: "source client that is not a delegate client", spec: ConfiguredClientSpec{
			TokenExchange: true, SelfIssuedSubjectTokens: restricted,
			AllowedSourceClients: []string{"tui"}, DelegateClientIDs: []string{"broker"},
		}},
		{name: "exchange refresh tokens with id-jag cap", spec: exchangeRefreshSpec("12h", "")},
		{name: "exchange refresh tokens with refresh cap only", spec: exchangeRefreshSpec("", "720h"),
			wantErr: "refresh_token_max_lifetime requires id_jag_max_lifetime"},
		{name: "exchange refresh tokens with both caps", spec: exchangeRefreshSpec("1h", "24h")},
		{name: "exchange refresh tokens with private_key_jwt", spec: func() ConfiguredClientSpec {
			s := exchangeRefreshSpec("12h", "")
			s.TokenEndpointAuthMethod = pkjwt
			s.JWKS = keySet(validKey)
			return s
		}()},
		{name: "exchange refresh tokens without caps", spec: exchangeRefreshSpec("", ""),
			wantErr: "needs id_jag_max_lifetime or refresh_token_max_lifetime"},
		{name: "exchange refresh tokens zero id-jag cap", spec: exchangeRefreshSpec("0s", ""),
			wantErr: "id_jag_max_lifetime must be positive"},
		{name: "exchange refresh tokens zero refresh cap without unit", spec: exchangeRefreshSpec("", "0"),
			wantErr: "refresh_token_max_lifetime must be positive"},
		{name: "exchange refresh tokens negative refresh cap", spec: exchangeRefreshSpec("", "-1h"),
			wantErr: "refresh_token_max_lifetime must be positive"},
		{name: "exchange refresh tokens id-jag cap above 720h", spec: exchangeRefreshSpec("721h", ""),
			wantErr: "id_jag_max_lifetime must not exceed 720h"},
		{name: "exchange refresh tokens refresh cap above 720h", spec: exchangeRefreshSpec("", "1000h"),
			wantErr: "refresh_token_max_lifetime must not exceed 720h"},
		{name: "exchange refresh tokens both caps exactly 720h", spec: exchangeRefreshSpec("720h", "720h")},
		{name: "exchange refresh tokens id-jag cap one nanosecond over 720h",
			spec:    exchangeRefreshSpec("720h0m0.000000001s", ""),
			wantErr: "id_jag_max_lifetime must not exceed 720h"},
		{name: "exchange refresh tokens refresh cap one nanosecond over 720h",
			spec:    exchangeRefreshSpec("", "720h0m0.000000001s"),
			wantErr: "refresh_token_max_lifetime must not exceed 720h"},
		{name: "exchange refresh tokens id-jag cap with leading space", spec: exchangeRefreshSpec(" 12h", ""),
			wantErr: "invalid duration"},
		{name: "exchange refresh tokens refresh cap with trailing space", spec: exchangeRefreshSpec("", "12h "),
			wantErr: "unknown unit"},
		{name: "exchange refresh tokens id-jag cap without unit", spec: exchangeRefreshSpec("12", ""),
			wantErr: "missing unit"},
		{name: "exchange refresh tokens unparsable cap", spec: exchangeRefreshSpec("twelve", ""),
			wantErr: "token_exchange.exchange_refresh_tokens.id_jag_max_lifetime"},
		{name: "exchange refresh tokens without subject token audiences", spec: func() ConfiguredClientSpec {
			s := exchangeRefreshSpec("12h", "")
			s.SubjectTokenAudiences = nil
			return s
		}(), wantErr: "token_exchange.subject_token_audiences is required with token_exchange.exchange_refresh_tokens"},
		{name: "exchange refresh tokens with an empty subject token audiences list",
			spec: func() ConfiguredClientSpec {
				s := exchangeRefreshSpec("12h", "")
				s.SubjectTokenAudiences = []string{}
				return s
			}(), wantErr: "token_exchange.subject_token_audiences is required with token_exchange.exchange_refresh_tokens"},
		{name: "exchange refresh tokens with empty allowed source clients", spec: func() ConfiguredClientSpec {
			s := exchangeRefreshSpec("12h", "")
			s.AllowedSourceClients = nil
			return s
		}(), wantErr: "token_exchange.allowed_source_clients is required with token_exchange.exchange_refresh_tokens"},
		{name: "exchange refresh tokens with any", spec: func() ConfiguredClientSpec {
			s := exchangeRefreshSpec("12h", "")
			s.SelfIssuedSubjectTokens = selfIssuedSubjectTokensAny
			s.AllowedSourceClients = nil
			s.SubjectTokenAudiences = nil
			return s
		}(), wantErr: `token_exchange.exchange_refresh_tokens requires self_issued_subject_tokens "restricted"`},
		{name: "exchange refresh tokens with any and subject token audiences", spec: func() ConfiguredClientSpec {
			s := exchangeRefreshSpec("12h", "")
			s.SelfIssuedSubjectTokens = selfIssuedSubjectTokensAny
			s.AllowedSourceClients = nil
			return s
		}(), wantErr: "token_exchange.subject_token_audiences is valid only with"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			spec := tt.spec
			spec.HasSecret = spec.TokenEndpointAuthMethod != pkjwt
			if tt.hasSecret != nil {
				spec.HasSecret = *tt.hasSecret
			}
			err := ValidateConfiguredClient(spec)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

// exchangeRefreshSpec is a valid confidential token-exchange client with an
// exchange_refresh_tokens block carrying the given caps.
func exchangeRefreshSpec(idJAG, refresh string) ConfiguredClientSpec {
	return ConfiguredClientSpec{
		TokenExchange:           true,
		SelfIssuedSubjectTokens: selfIssuedSubjectTokensRestricted,
		SubjectTokenAudiences:   []string{"https://api.example"},
		AllowedSourceClients:    []string{"tui"},
		ExchangeRefreshTokens:   true,
		IDJAGMaxLifetime:        idJAG,
		RefreshTokenMaxLifetime: refresh,
		HasSecret:               true,
	}
}

// The confidential and token-exchange-grant rules are already enforced earlier
// in ValidateConfiguredClient, so these cases call the block check directly.
func TestValidateConfiguredExchangeRefreshTokensGuards(t *testing.T) {
	t.Parallel()

	noSecret := exchangeRefreshSpec("12h", "")
	noSecret.HasSecret = false
	noExchangeGrant := exchangeRefreshSpec("12h", "")
	noExchangeGrant.GrantTypes = []string{oauthproto.GrantTypeJWTBearer}
	anyMode := exchangeRefreshSpec("12h", "")
	anyMode.SelfIssuedSubjectTokens = selfIssuedSubjectTokensAny

	tests := []struct {
		name    string
		spec    ConfiguredClientSpec
		wantErr string
	}{
		{name: "confidential secret client", spec: exchangeRefreshSpec("12h", "")},
		{name: "no secret and not private_key_jwt", spec: noSecret, wantErr: "requires a confidential client"},
		{name: "token exchange grant missing", spec: noExchangeGrant, wantErr: "exchange_refresh_tokens requires the"},
		{name: "any mode", spec: anyMode, wantErr: `requires self_issued_subject_tokens "restricted"`},
		{name: "block absent is not checked", spec: ConfiguredClientSpec{HasSecret: false}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validateConfiguredExchangeRefreshTokens(tt.spec)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestNewStaticDelegateClient_Validation(t *testing.T) {
	t.Parallel()

	validGrantTypes := []string{oauthproto.GrantTypeTokenExchange}
	validScopes := []string{"openid"}
	validAudience := []string{"https://mcp.example"}
	tests := []struct {
		name    string
		config  Config
		wantErr string
	}{
		{
			name: "missing ID",
			config: Config{
				Secret:     "test-secret",
				GrantTypes: validGrantTypes,
				Scopes:     validScopes,
				Audience:   validAudience,
			},
			wantErr: "delegate client requires an ID",
		},
		{
			name: "missing secret",
			config: Config{
				ID:         "delegate",
				GrantTypes: validGrantTypes,
				Scopes:     validScopes,
				Audience:   validAudience,
			},
			wantErr: "secret is required",
		},
		{
			name: "grant types without token exchange",
			config: Config{
				ID:         "delegate",
				Secret:     "test-secret",
				GrantTypes: []string{"authorization_code"},
				Scopes:     validScopes,
				Audience:   validAudience,
			},
			wantErr: "must include",
		},
		{
			name: "secret with private_key_jwt",
			config: Config{
				ID:                      "delegate",
				Secret:                  "test-secret",
				TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
				Scopes:                  validScopes,
				Audience:                validAudience,
			},
			wantErr: "not allowed with private_key_jwt",
		},
		{
			name: "missing scopes",
			config: Config{
				ID:         "delegate",
				Secret:     "test-secret",
				GrantTypes: validGrantTypes,
				Audience:   validAudience,
			},
			wantErr: "delegate client requires at least one scope",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client, err := NewStaticDelegateClient(tt.config)
			assert.Nil(t, client)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
			assert.NotContains(t, err.Error(), "test-secret")
		})
	}
}

// Config validation owns the audiences rule: a refresh-token-only delegate
// client may have no audiences at all.
func TestNewStaticDelegateClient_AcceptsEmptyAudience(t *testing.T) {
	t.Parallel()

	client, err := NewStaticDelegateClient(Config{
		ID:         "delegate",
		Secret:     "test-secret",
		GrantTypes: []string{oauthproto.GrantTypeTokenExchange},
		Scopes:     []string{"openid"},
	})
	require.NoError(t, err)
	assert.Empty(t, client.GetAudience())
}

func TestOnlyTokenExchangeGrant(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		grantTypes []string
		want       bool
	}{
		{name: "nil defaults to token exchange", grantTypes: nil, want: true},
		{name: "empty defaults to token exchange", grantTypes: []string{}, want: true},
		{name: "explicit token exchange", grantTypes: []string{oauthproto.GrantTypeTokenExchange}, want: true},
		{name: "with jwt-bearer", grantTypes: []string{oauthproto.GrantTypeTokenExchange, oauthproto.GrantTypeJWTBearer}},
		{name: "with authorization_code", grantTypes: []string{oauthproto.GrantTypeTokenExchange, oauthproto.GrantTypeAuthorizationCode}},
		{name: "without token exchange", grantTypes: []string{oauthproto.GrantTypeJWTBearer}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, OnlyTokenExchangeGrant(tt.grantTypes))
		})
	}
}
