// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/audit"
	oauthserver "github.com/stacklok/toolhive/pkg/authserver/server"
	servercrypto "github.com/stacklok/toolhive/pkg/authserver/server/crypto"
	"github.com/stacklok/toolhive/pkg/authserver/server/keys"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authserver/server/tokenexchange"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	storagemocks "github.com/stacklok/toolhive/pkg/authserver/storage/mocks"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
	upstreammocks "github.com/stacklok/toolhive/pkg/authserver/upstream/mocks"
)

// validUpstreamConfig returns a valid upstream config for tests.
func validUpstreamConfig() *upstream.OAuth2Config {
	return &upstream.OAuth2Config{
		CommonOAuthConfig: upstream.CommonOAuthConfig{
			ClientID:    "test-client",
			RedirectURI: "https://example.com/callback",
		},
		AuthorizationEndpoint: "https://idp.example.com/auth",
		TokenEndpoint:         "https://idp.example.com/token",
	}
}

// validHMACSecret returns a valid HMAC secret for tests.
func validHMACSecret() []byte {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	return secret
}

func TestNew(t *testing.T) {
	t.Parallel()

	validKeyProvider := keys.NewGeneratingProvider(keys.DefaultAlgorithm)
	validHMAC := &servercrypto.HMACSecrets{Current: validHMACSecret()}
	validUpstreams := []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}}

	tests := []struct {
		name        string
		cfg         Config
		storageNil  bool
		wantErr     bool
		errContains string
	}{
		{
			name:        "nil storage returns error",
			cfg:         Config{},
			storageNil:  true,
			wantErr:     true,
			errContains: "invalid config",
		},
		{
			name:        "empty issuer returns error",
			cfg:         Config{},
			storageNil:  false,
			wantErr:     true,
			errContains: "issuer is required",
		},
		// Note: "missing HMAC secrets" no longer returns an error because
		// applyDefaults() auto-generates them when nil
		{
			name: "HMAC secret too short returns error",
			cfg: Config{
				Issuer:           "https://example.com",
				KeyProvider:      validKeyProvider,
				HMACSecrets:      &servercrypto.HMACSecrets{Current: []byte("short")},
				Upstreams:        validUpstreams,
				AllowedAudiences: []string{"https://mcp.example.com"},
			},
			storageNil:  false,
			wantErr:     true,
			errContains: "HMAC secret must be at least 32 bytes",
		},
		{
			name: "missing upstreams returns error",
			cfg: Config{
				Issuer:           "https://example.com",
				KeyProvider:      validKeyProvider,
				HMACSecrets:      validHMAC,
				AllowedAudiences: []string{"https://mcp.example.com"},
			},
			storageNil:  false,
			wantErr:     true,
			errContains: "at least one upstream is required",
		},
		{
			name: "missing allowed audiences returns error",
			cfg: Config{
				Issuer:      "https://example.com",
				KeyProvider: validKeyProvider,
				HMACSecrets: validHMAC,
				Upstreams:   validUpstreams,
			},
			storageNil:  false,
			wantErr:     true,
			errContains: "at least one allowed audience is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			var stor *storagemocks.MockStorage
			if !tt.storageNil {
				stor = storagemocks.NewMockStorage(ctrl)
			}

			ctx := context.Background()
			_, err := New(ctx, tt.cfg, stor)

			if tt.wantErr {
				if err == nil {
					t.Errorf("New() error = nil, wantErr %v", tt.wantErr)
					return
				}
				if tt.errContains != "" && !strings.Contains(err.Error(), tt.errContains) {
					t.Errorf("New() error = %q, want error containing %q", err.Error(), tt.errContains)
				}
			} else {
				if err != nil {
					t.Errorf("New() unexpected error = %v", err)
				}
			}
		})
	}
}

func TestNew_ServerWideInsecureAllowHTTP(t *testing.T) {
	t.Parallel()

	t.Run("oauth2 default factory inherits server-wide InsecureAllowHTTP", func(t *testing.T) {
		t.Parallel()

		stor := storage.NewMemoryStorage()
		t.Cleanup(func() { _ = stor.Close() })

		oauth2Cfg := &upstream.OAuth2Config{
			CommonOAuthConfig: upstream.CommonOAuthConfig{
				ClientID:    "test-client",
				RedirectURI: "http://localhost:8080/oauth/callback",
			},
			AuthorizationEndpoint: "http://idp.default.svc.cluster.local/auth",
			TokenEndpoint:         "http://idp.default.svc.cluster.local/token",
		}
		cfg := Config{
			Issuer:            "http://localhost:8080",
			KeyProvider:       keys.NewGeneratingProvider(keys.DefaultAlgorithm),
			HMACSecrets:       &servercrypto.HMACSecrets{Current: validHMACSecret()},
			Upstreams:         []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: oauth2Cfg}},
			AllowedAudiences:  []string{"http://mcp.default.svc.cluster.local"},
			InsecureAllowHTTP: true,
		}

		srv, err := New(context.Background(), cfg, stor)
		if err != nil {
			t.Fatalf("New() unexpected error = %v", err)
		}
		t.Cleanup(func() { _ = srv.Close() })

		if cfg.Upstreams[0].OAuth2Config.InsecureAllowHTTP {
			t.Error("New() mutated caller's OAuth2Config.InsecureAllowHTTP to true")
		}

		// The caller's own config does not allow HTTP, so the default factory
		// rejects it. New() can only have succeeded because the provider was
		// built from a config that inherited the server-wide setting.
		_, err = DefaultUpstreamFactory(context.Background(), &cfg.Upstreams[0])
		require.Error(t, err, "caller's config must not accept http:// endpoints on its own")

		effective := effectiveUpstreamConfig(&cfg.Upstreams[0], cfg.InsecureAllowHTTP)
		require.True(t, effective.OAuth2Config.InsecureAllowHTTP)
		_, err = DefaultUpstreamFactory(context.Background(), effective)
		require.NoError(t, err, "provider must accept the http:// endpoints")
	})

	t.Run("oidc factory receives server-wide InsecureAllowHTTP without mutating caller", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		stor := storage.NewMemoryStorage()
		t.Cleanup(func() { _ = stor.Close() })

		oidcCfg := &upstream.OIDCConfig{
			CommonOAuthConfig: upstream.CommonOAuthConfig{
				ClientID:    "test-client",
				RedirectURI: "http://localhost:8080/oauth/callback",
			},
			Issuer: "http://idp.default.svc.cluster.local",
		}
		var seenInsecure bool
		cfg := Config{
			Issuer:            "http://localhost:8080",
			KeyProvider:       keys.NewGeneratingProvider(keys.DefaultAlgorithm),
			HMACSecrets:       &servercrypto.HMACSecrets{Current: validHMACSecret()},
			Upstreams:         []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOIDC, OIDCConfig: oidcCfg}},
			AllowedAudiences:  []string{"http://mcp.default.svc.cluster.local"},
			InsecureAllowHTTP: true,
			UpstreamFactory: func(_ context.Context, up *UpstreamConfig) (upstream.OAuth2Provider, error) {
				seenInsecure = up.OIDCConfig != nil && up.OIDCConfig.InsecureAllowHTTP
				return upstreammocks.NewMockOAuth2Provider(ctrl), nil
			},
		}

		srv, err := New(context.Background(), cfg, stor)
		if err != nil {
			t.Fatalf("New() unexpected error = %v", err)
		}
		t.Cleanup(func() { _ = srv.Close() })

		if !seenInsecure {
			t.Error("factory did not receive OIDCConfig.InsecureAllowHTTP = true")
		}
		if cfg.Upstreams[0].OIDCConfig.InsecureAllowHTTP {
			t.Error("New() mutated caller's OIDCConfig.InsecureAllowHTTP to true")
		}
	})
}

// TestNewServer_Success tests the success path with mocked dependencies.
func TestNewServer_Success(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockUpstream := upstreammocks.NewMockOAuth2Provider(ctrl)

	// Use a real MemoryStorage rather than storagemocks.MockStorage: the
	// constructor type-asserts the storage to storage.DCRCredentialStore (per
	// the F6 design — Storage no longer embeds DCRCredentialStore), and
	// generated MockStorage does not implement DCRCredentialStore. This test
	// exercises the constructor flow, not specific storage method calls, so
	// a real MemoryStorage is sufficient and keeps the assertion path real.
	stor := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = stor.Close() })

	// Create valid config
	cfg := Config{
		Issuer:           "https://example.com",
		KeyProvider:      keys.NewGeneratingProvider(keys.DefaultAlgorithm),
		HMACSecrets:      &servercrypto.HMACSecrets{Current: validHMACSecret()},
		Upstreams:        []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
		AllowedAudiences: []string{"https://mcp.example.com"},
	}

	// Create factory that returns our mock
	mockFactory := func(_ context.Context, _ *UpstreamConfig) (upstream.OAuth2Provider, error) {
		return mockUpstream, nil
	}

	// Call newServer with the mock factory
	cfg.UpstreamFactory = mockFactory
	ctx := context.Background()
	srv, err := newServer(ctx, cfg, stor)

	if err != nil {
		t.Fatalf("newServer() unexpected error: %v", err)
	}
	if srv == nil {
		t.Fatal("newServer() returned nil server")
	}
	if srv.Handler() == nil {
		t.Error("server.Handler() returned nil")
	}
	// CIMDEnabled defaults to false in cfg, so newServer wraps stor with the
	// CIMD shape-guard (decorateStorageForCIMD) rather than passing it through
	// unchanged. The caller's store must stay reachable below client admission.
	admission := requireSingleClientAdmission(t, srv.IDPTokenStorage())
	if admission.Unwrap() != stor {
		t.Error("client admission did not wrap the caller's storage")
	}
}

// requireSingleClientAdmission walks the Unwrap chain of s and requires exactly
// one *storage.ClientAdmissionStorage in it, returning that layer.
func requireSingleClientAdmission(t *testing.T, s any) *storage.ClientAdmissionStorage {
	t.Helper()
	var found *storage.ClientAdmissionStorage
	for {
		if a, ok := s.(*storage.ClientAdmissionStorage); ok {
			require.Nil(t, found, "more than one client admission layer in the chain")
			found = a
		}
		unwrapper, ok := s.(interface{ Unwrap() storage.Storage })
		if !ok {
			break
		}
		s = unwrapper.Unwrap()
	}
	require.NotNil(t, found, "no client admission layer in the chain")
	return found
}

// TestNewServer_ClientAdmissionWiring pins that the server's storage, which
// newServer hands to the fosite provider and the handlers, reaches a single
// client admission layer, so no consumer resolves clients around it. Admission
// sits directly on the caller's store, below the CIMD layer, with the SPIFFE
// overlay above both.
func TestNewServer_ClientAdmissionWiring(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		cimdEnabled bool
	}{
		{name: "CIMD disabled"},
		{name: "CIMD enabled", cimdEnabled: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockUpstream := upstreammocks.NewMockOAuth2Provider(ctrl)
			stor := storage.NewMemoryStorage()
			t.Cleanup(func() { _ = stor.Close() })

			cfg := Config{
				Issuer:           "https://example.com",
				KeyProvider:      keys.NewGeneratingProvider(keys.DefaultAlgorithm),
				HMACSecrets:      &servercrypto.HMACSecrets{Current: validHMACSecret()},
				Upstreams:        []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
				AllowedAudiences: []string{"https://mcp.example.com"},
				UpstreamFactory: func(_ context.Context, _ *UpstreamConfig) (upstream.OAuth2Provider, error) {
					return mockUpstream, nil
				},
			}
			if tt.cimdEnabled {
				cfg.CIMDEnabled = true
				cfg.CIMDCacheMaxSize = 16
				cfg.CIMDCacheFallbackTTL = 5 * time.Minute
			}

			srv, err := newServer(context.Background(), cfg, stor)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, srv.Close()) })

			admission := requireSingleClientAdmission(t, srv.storage)
			assert.Same(t, stor, admission.Unwrap(), "chain must end at the caller's store")
		})
	}
}

// fakeRotatingKeyProvider is a minimal keys.KeyProvider that reports a
// signing key plus additional fallback public keys, mimicking a
// keys.FileProvider configured with FallbackKeyFiles for key rotation.
type fakeRotatingKeyProvider struct {
	signing *keys.SigningKeyData
	public  []*keys.PublicKeyData
}

func (p *fakeRotatingKeyProvider) SigningKey(_ context.Context) (*keys.SigningKeyData, error) {
	return p.signing, nil
}

func (p *fakeRotatingKeyProvider) PublicKeys(_ context.Context) ([]*keys.PublicKeyData, error) {
	return p.public, nil
}

// TestNewServer_JWKSEndpointPublishesFallbackKeys pins that the JWKS endpoint
// serves every key the configured KeyProvider reports (signing key plus
// fallbacks), not just the primary signing key. Without this, promoting a
// fallback key to primary during key rotation invalidates every outstanding
// token instead of opening the documented overlap window (#6451).
func TestNewServer_JWKSEndpointPublishesFallbackKeys(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockUpstream := upstreammocks.NewMockOAuth2Provider(ctrl)

	stor := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = stor.Close() })

	signingRSAKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	fallbackRSAKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	signing := &keys.SigningKeyData{KeyID: "key-new", Algorithm: "RS256", Key: signingRSAKey}
	primaryPublic := &keys.PublicKeyData{KeyID: signing.KeyID, Algorithm: signing.Algorithm, PublicKey: signingRSAKey.Public()}
	fallback := &keys.PublicKeyData{KeyID: "key-old", Algorithm: "RS256", PublicKey: fallbackRSAKey.Public()}

	cfg := Config{
		Issuer:           "https://example.com",
		KeyProvider:      &fakeRotatingKeyProvider{signing: signing, public: []*keys.PublicKeyData{primaryPublic, fallback}},
		HMACSecrets:      &servercrypto.HMACSecrets{Current: validHMACSecret()},
		Upstreams:        []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
		AllowedAudiences: []string{"https://mcp.example.com"},
		UpstreamFactory: func(_ context.Context, _ *UpstreamConfig) (upstream.OAuth2Provider, error) {
			return mockUpstream, nil
		},
	}

	srv, err := newServer(context.Background(), cfg, stor)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &jwks))

	require.Len(t, jwks.Keys, 2)
	assert.Equal(t, "key-new", jwks.Keys[0].Kid, "primary signing key must be published first")
	assert.Equal(t, "key-old", jwks.Keys[1].Kid)
}

// TestNewServer_TrustedIssuerWithBothGrantsDisabled pins that buildProvider
// does not start a MultiIssuerTokenValidator's per-issuer JWKS refresh
// workers when a trusted issuer is configured but neither token exchange nor
// JWT-bearer would ever consume it -- a reachable, if pointless,
// configuration (nothing rejects a trusted issuer that no enabled grant
// references). Building the validator anyway would run those goroutines for
// the life of the server with no consumer.
func TestNewServer_TrustedIssuerWithBothGrantsDisabled(t *testing.T) {
	t.Parallel()

	jwksServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(jwksServer.Close)

	baseCfg := func(disableTokenExchange bool) Config {
		return Config{
			Issuer:               "https://example.com",
			KeyProvider:          keys.NewGeneratingProvider(keys.DefaultAlgorithm),
			HMACSecrets:          &servercrypto.HMACSecrets{Current: validHMACSecret()},
			Upstreams:            []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
			AllowedAudiences:     []string{"https://mcp.example.com"},
			DisableTokenExchange: disableTokenExchange,
			TrustedIssuers: []tokenexchange.TrustedIssuer{{
				IssuerURL:              "https://issuer.example.com",
				ExpectedAudience:       "https://mcp.example.com",
				JWKSURL:                jwksServer.URL,
				InsecureAllowHTTP:      true,
				AllowPrivateIPs:        true,
				AllowedDelegateClients: []string{"*"},
			}},
		}
	}

	t.Run("token exchange disabled and no JWT-bearer grant leaves the validator nil", func(t *testing.T) {
		t.Parallel()
		stor := storage.NewMemoryStorage()
		t.Cleanup(func() { _ = stor.Close() })
		cfg := baseCfg(true)

		srv, err := newServer(context.Background(), cfg, stor)
		require.NoError(t, err)
		t.Cleanup(func() { _ = srv.Close() })

		assert.Nil(t, srv.trustedIssuerValidator,
			"a trusted issuer that neither enabled grant consumes must not start a live JWKS validator")
	})

	t.Run("token exchange enabled builds the validator", func(t *testing.T) {
		t.Parallel()
		stor := storage.NewMemoryStorage()
		t.Cleanup(func() { _ = stor.Close() })
		cfg := baseCfg(false)

		srv, err := newServer(context.Background(), cfg, stor)
		require.NoError(t, err)
		t.Cleanup(func() { _ = srv.Close() })

		assert.NotNil(t, srv.trustedIssuerValidator,
			"a trusted issuer consumed by an enabled grant must build the shared validator")
	})
}

// TestNewServer_JWTBearerGrantAssertionTypeGating pins that AS startup
// succeeds for every accepted-assertion-types shape except an explicit id_jag
// without this AS's issuer audience. Both factories are always registered when
// the grant is enabled.
func TestNewServer_JWTBearerGrantAssertionTypeGating(t *testing.T) {
	t.Parallel()

	jwksServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(jwksServer.Close)

	newTrustedIssuer := func(acceptedAssertionTypes []tokenexchange.JWTBearerAssertionType) tokenexchange.TrustedIssuer {
		return tokenexchange.TrustedIssuer{
			IssuerURL:         "https://issuer.example.com",
			JWKSURL:           jwksServer.URL,
			InsecureAllowHTTP: true,
			AllowPrivateIPs:   true,
			JWTBearerGrant: &tokenexchange.JWTBearerGrantPolicy{
				MaxAssertionAge: "10m",
				SubjectBindings: []tokenexchange.JWTBearerSubjectBinding{{
					Subject:          "external-subject",
					AllowedResources: []string{"https://mcp.example.com"},
				}},
				AcceptedAssertionTypes: acceptedAssertionTypes,
				AcceptedAudiences:      []string{"https://example.com"},
			},
		}
	}
	newConfig := func(issuer tokenexchange.TrustedIssuer) Config {
		return Config{
			Issuer:           "https://example.com",
			KeyProvider:      keys.NewGeneratingProvider(keys.DefaultAlgorithm),
			HMACSecrets:      &servercrypto.HMACSecrets{Current: validHMACSecret()},
			Upstreams:        []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
			AllowedAudiences: []string{"https://mcp.example.com"},
			TrustedIssuers:   []tokenexchange.TrustedIssuer{issuer},
		}
	}

	withAudiences := func(issuer tokenexchange.TrustedIssuer, audiences ...string) tokenexchange.TrustedIssuer {
		issuer.JWTBearerGrant.AcceptedAudiences = audiences
		return issuer
	}
	idJAG := []tokenexchange.JWTBearerAssertionType{tokenexchange.JWTBearerAssertionTypeIDJAG}
	plain := []tokenexchange.JWTBearerAssertionType{tokenexchange.JWTBearerAssertionTypeJWTBearer}
	const tokenEndpointOnly = "https://example.com/oauth/token"

	tests := []struct {
		name    string
		issuer  tokenexchange.TrustedIssuer
		wantErr string
	}{
		{name: "nil AcceptedAssertionTypes starts", issuer: newTrustedIssuer(nil)},
		{
			name:   "nil AcceptedAssertionTypes with only the token endpoint audience starts",
			issuer: withAudiences(newTrustedIssuer(nil), tokenEndpointOnly),
		},
		{name: "id_jag-only AcceptedAssertionTypes starts", issuer: newTrustedIssuer(idJAG)},
		{name: "jwt_bearer-only AcceptedAssertionTypes starts", issuer: newTrustedIssuer(plain)},
		{
			name:   "explicit id_jag with no accepted audiences starts, the issuer is the default",
			issuer: withAudiences(newTrustedIssuer(idJAG)),
		},
		{
			name:    "explicit id_jag without this AS's issuer audience fails",
			issuer:  withAudiences(newTrustedIssuer(idJAG), tokenEndpointOnly),
			wantErr: "accepted_audiences must include the authorization server issuer",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, err := newServer(context.Background(), newConfig(tt.issuer), storage.NewMemoryStorage())
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			t.Cleanup(func() { _ = srv.Close() })
			assert.NotNil(t, srv.trustedIssuerValidator,
				"the JWT-bearer grant consumes the shared trusted-issuer validator")
		})
	}
}

// TestBuildJWTBearerFactories_RegistersBothHandlers pins that the plain and
// ID-JAG factories are both registered however acceptedAssertionTypes
// restricts the issuers, so an excluded form is rejected precisely rather than
// falling through to fosite's generic invalid_request.
func TestBuildJWTBearerFactories_RegistersBothHandlers(t *testing.T) {
	t.Parallel()

	jwksURL := testJWKSURL(t)
	tests := []struct {
		name     string
		accepted []tokenexchange.JWTBearerAssertionType
	}{
		{name: "unset accepted types", accepted: nil},
		{name: "id_jag-only", accepted: []tokenexchange.JWTBearerAssertionType{tokenexchange.JWTBearerAssertionTypeIDJAG}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			issuers := []tokenexchange.TrustedIssuer{{
				IssuerURL:         "https://issuer.example.com",
				JWKSURL:           jwksURL,
				InsecureAllowHTTP: true,
				AllowPrivateIPs:   true,
				JWTBearerGrant: &tokenexchange.JWTBearerGrantPolicy{
					MaxAssertionAge: "10m",
					SubjectBindings: []tokenexchange.JWTBearerSubjectBinding{
						{Subject: "s", AllowedResources: []string{"https://mcp.example.com"}},
					},
					AcceptedAssertionTypes: tt.accepted,
					AcceptedAudiences:      []string{"https://example.com"},
				},
			}}
			shared := newTestSharedValidator(t, issuers)

			factories, err := buildJWTBearerFactories(issuers, shared, nil, nil)
			require.NoError(t, err)
			assert.Len(t, factories, 2)
		})
	}
}

// testJWKSURL starts a JWKS endpoint with no keys and returns its URL, for
// trusted issuers whose assertions the test never validates.
func testJWKSURL(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// newTestSharedValidator builds the shared trusted-issuer validator for issuers
// against a throwaway authorization server config.
func newTestSharedValidator(t *testing.T, issuers []tokenexchange.TrustedIssuer) *tokenexchange.MultiIssuerTokenValidator {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	asConfig, err := oauthserver.NewAuthorizationServerConfig(&oauthserver.AuthorizationServerParams{
		Issuer:               "https://example.com",
		AccessTokenLifespan:  time.Hour,
		RefreshTokenLifespan: 24 * time.Hour,
		AuthCodeLifespan:     10 * time.Minute,
		HMACSecrets:          servercrypto.NewHMACSecrets([]byte("test-secret-with-32-bytes-long!!")),
		SigningKeyID:         "key-1",
		SigningKeyAlgorithm:  "RS256",
		SigningKey:           rsaKey,
		AllowedAudiences:     []string{"https://mcp.example.com"},
	})
	require.NoError(t, err)
	shared, err := tokenexchange.NewSharedTrustedIssuerValidator(asConfig, issuers)
	require.NoError(t, err)
	t.Cleanup(func() { _ = shared.Close() })
	return shared
}

// capturingSlogHandler records log records for assertions. slog's default
// handler is process-global, so tests using it must not run in parallel with
// other slog-capturing tests.
type capturingSlogHandler struct {
	sink *capturingSlogSink
	// attrs carries the slog.With(...) attributes in effect for this handler,
	// flattened into every rendered record by recordsContaining. Without this,
	// a secret leaked via slog.With("client_secret", s).Info(...) — the most
	// likely way one escapes during a refactor — would be invisible to the
	// leak-detection tests.
	attrs []slog.Attr
}

// capturingSlogSink is the shared record store behind a capturingSlogHandler
// and every handler derived from it via WithAttrs.
type capturingSlogSink struct {
	mu      sync.Mutex
	records []slog.Record
}

func newCapturingSlogHandler() *capturingSlogHandler {
	return &capturingSlogHandler{sink: &capturingSlogSink{}}
}

func (*capturingSlogHandler) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (h *capturingSlogHandler) Handle(_ context.Context, r slog.Record) error {
	h.sink.mu.Lock()
	defer h.sink.mu.Unlock()
	// Flatten the With(...) attributes into the record so recordsContaining
	// sees them alongside per-call attrs.
	r.AddAttrs(h.attrs...)
	h.sink.records = append(h.sink.records, r)
	return nil
}

func (h *capturingSlogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &capturingSlogHandler{sink: h.sink, attrs: append(h.attrs, attrs...)}
}
func (h *capturingSlogHandler) WithGroup(_ string) slog.Handler { return h }

func (h *capturingSlogHandler) messages(level slog.Level, containing string) []string {
	h.sink.mu.Lock()
	defer h.sink.mu.Unlock()
	var out []string
	for _, r := range h.sink.records {
		if r.Level == level && strings.Contains(r.Message, containing) {
			out = append(out, r.Message)
		}
	}
	return out
}

// recordsContaining returns every captured record — message plus all
// attribute values, at any level — that contains needle. Used by leak-detection
// tests that must prove a secret appears in ZERO log records, not just in
// zero messages.
func (h *capturingSlogHandler) recordsContaining(needle string) []string {
	h.sink.mu.Lock()
	defer h.sink.mu.Unlock()
	var out []string
	for _, r := range h.sink.records {
		var b strings.Builder
		b.WriteString(r.Message)
		r.Attrs(func(a slog.Attr) bool {
			b.WriteString(" ")
			b.WriteString(a.Value.String())
			return true
		})
		if strings.Contains(b.String(), needle) {
			out = append(out, b.String())
		}
	}
	return out
}

// TestNewServer_AllowConfidentialClientRegistration_Logs pins the startup logging
// contract: enabling the flag logs an Info naming the consequence when
// startup succeeds. Combining it with insecure_allow_http is rejected by
// Config.Validate (see ValidateConfidentialClientTransport) before this log
// line is ever reached, so that combination is covered by
// TestConfig_Validate_RejectsConfidentialClientOverInsecureHTTP instead.
//
//nolint:paralleltest // swaps the process-global slog default handler
func TestNewServer_AllowConfidentialClientRegistration_Logs(t *testing.T) {
	// Not parallel: swaps the process-global slog default handler.

	newCfg := func(allowConfidential bool) Config {
		return Config{
			Issuer:                              "https://example.com",
			KeyProvider:                         keys.NewGeneratingProvider(keys.DefaultAlgorithm),
			HMACSecrets:                         &servercrypto.HMACSecrets{Current: validHMACSecret()},
			Upstreams:                           []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
			AllowedAudiences:                    []string{"https://mcp.example.com"},
			AllowConfidentialClientRegistration: allowConfidential,
		}
	}

	tests := []struct {
		name              string
		allowConfidential bool
		wantInfo          bool
	}{
		{"flag off: no logs", false, false},
		{"flag on: Info naming the consequence", true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			capture := newCapturingSlogHandler()
			prev := slog.Default()
			slog.SetDefault(slog.New(capture))
			t.Cleanup(func() { slog.SetDefault(prev) })

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()
			mockUpstream := upstreammocks.NewMockOAuth2Provider(ctrl)
			mockFactory := func(_ context.Context, _ *UpstreamConfig) (upstream.OAuth2Provider, error) {
				return mockUpstream, nil
			}
			stor := storage.NewMemoryStorage()
			t.Cleanup(func() { _ = stor.Close() })

			cfg := newCfg(tt.allowConfidential)
			cfg.UpstreamFactory = mockFactory
			srv, err := newServer(context.Background(), cfg, stor)
			require.NoError(t, err, "startup must succeed for every flag combination")
			require.NotNil(t, srv)

			// Filter to the flag's own log lines: other components (key
			// generation, baseline scopes) also log at Info during startup.
			infos := capture.messages(slog.LevelInfo, "client secrets")

			if tt.wantInfo {
				require.Len(t, infos, 1)
				assert.Contains(t, infos[0], "unauthenticated dynamic registration")
			} else {
				assert.Empty(t, infos)
			}
		})
	}
}

// TestNewServer_LogsCallbackRoutes pins that newServer logs, once at startup,
// the redirect URI of every upstream (INFO redirect_uris) and a WARN for each
// upstream whose responses the callback cannot tell apart from another's.
// corp and github share /oauth/callback; corp promises iss and is not listed,
// github sends none, so exactly one WARN names github.
//
//nolint:paralleltest // swaps the process-global slog default handler
func TestNewServer_LogsCallbackRoutes(t *testing.T) {
	// Not parallel: swaps the process-global slog default handler.
	capture := newCapturingSlogHandler()
	prev := slog.Default()
	slog.SetDefault(slog.New(capture))
	t.Cleanup(func() { slog.SetDefault(prev) })

	const (
		corpIssuer  = "https://corp.example.com"
		redirectURI = "https://example.com/oauth/callback"
	)
	ctrl := gomock.NewController(t)
	factory := func(_ context.Context, cfg *UpstreamConfig) (upstream.OAuth2Provider, error) {
		p := upstreammocks.NewMockOAuth2Provider(ctrl)
		if cfg.Name == "corp" {
			return issuerProvider{OAuth2Provider: p, issuer: corpIssuer, promised: true}, nil
		}
		return p, nil
	}
	oauth2Config := func(issuer string) *upstream.OAuth2Config {
		c := validUpstreamConfig()
		c.RedirectURI = redirectURI
		c.Issuer = issuer
		return c
	}
	stor := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = stor.Close() })

	srv, err := newServer(context.Background(), Config{
		Issuer:      "https://example.com",
		KeyProvider: keys.NewGeneratingProvider(keys.DefaultAlgorithm),
		HMACSecrets: &servercrypto.HMACSecrets{Current: validHMACSecret()},
		Upstreams: []UpstreamConfig{
			{Name: "corp", Type: UpstreamProviderTypeOAuth2, OAuth2Config: oauth2Config(corpIssuer)},
			{Name: "github", Type: UpstreamProviderTypeOAuth2, OAuth2Config: oauth2Config("")},
		},
		AllowedAudiences: []string{"https://mcp.example.com"},
		UpstreamFactory:  factory,
	}, stor)
	require.NoError(t, err)
	require.NotNil(t, srv)

	attrsOf := func(r slog.Record) map[string]any {
		attrs := map[string]any{}
		r.Attrs(func(a slog.Attr) bool {
			attrs[a.Key] = a.Value.Any()
			return true
		})
		return attrs
	}
	var warns, redirectURIs []map[string]any
	capture.sink.mu.Lock()
	for _, r := range capture.sink.records {
		attrs := attrsOf(r)
		if r.Level == slog.LevelWarn && strings.Contains(r.Message, "sign-in responses apart") {
			warns = append(warns, attrs)
		}
		if _, ok := attrs["redirect_uris"]; ok && r.Level == slog.LevelInfo {
			redirectURIs = append(redirectURIs, attrs)
		}
	}
	capture.sink.mu.Unlock()

	require.Len(t, warns, 1, "only github is exposed")
	assert.Equal(t, "github", warns[0]["upstream"])
	assert.Equal(t, []string{"corp"}, warns[0]["shares_route_with"])
	require.Len(t, redirectURIs, 1)
	assert.Equal(t, []string{"corp=" + redirectURI, "github=" + redirectURI}, redirectURIs[0]["redirect_uris"])
}

// TestConfig_Validate_RejectsConfidentialClientOverInsecureHTTP pins the
// rejection of allow_confidential_client_registration combined with insecure_allow_http:
// issuing client secrets over cleartext HTTP on an unauthenticated
// registration endpoint must fail loudly at config validation, not just log
// a warning.
func TestConfig_Validate_RejectsConfidentialClientOverInsecureHTTP(t *testing.T) {
	t.Parallel()

	cfg := Config{
		Issuer:                              "http://example.com",
		KeyProvider:                         keys.NewGeneratingProvider(keys.DefaultAlgorithm),
		HMACSecrets:                         &servercrypto.HMACSecrets{Current: validHMACSecret()},
		Upstreams:                           []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
		AllowedAudiences:                    []string{"https://mcp.example.com"},
		AllowConfidentialClientRegistration: true,
		InsecureAllowHTTP:                   true,
	}

	err := cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "allow_confidential_client_registration")
	assert.Contains(t, err.Error(), "insecure_allow_http")
}

func TestNewServer_CIMDEnabled_WrapsStorage(t *testing.T) {
	t.Parallel()

	mockUpstream := upstreammocks.NewMockOAuth2Provider(gomock.NewController(t))

	stor := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = stor.Close() })

	cfg := Config{
		Issuer:               "https://example.com",
		KeyProvider:          keys.NewGeneratingProvider(keys.DefaultAlgorithm),
		HMACSecrets:          &servercrypto.HMACSecrets{Current: validHMACSecret()},
		Upstreams:            []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
		AllowedAudiences:     []string{"https://mcp.example.com"},
		CIMDEnabled:          true,
		CIMDCacheMaxSize:     16,
		CIMDCacheFallbackTTL: 5 * time.Minute,
	}

	mockFactory := func(_ context.Context, _ *UpstreamConfig) (upstream.OAuth2Provider, error) {
		return mockUpstream, nil
	}

	cfg.UpstreamFactory = mockFactory
	srv, err := newServer(context.Background(), cfg, stor)
	if err != nil {
		t.Fatalf("newServer() unexpected error: %v", err)
	}

	_, ok := srv.storage.(*storage.CIMDStorageDecorator)
	if !ok {
		t.Errorf("expected storage to be *storage.CIMDStorageDecorator when CIMDEnabled=true, got %T", srv.storage)
	}
}

// TestServer_CIMDPlainHTTPLoopbackClientIDFollowsIssuer pins that a
// plain-http loopback client_id is fetched only by a server whose own issuer
// is a plain-http loopback URL. On any other server neither /oauth/token nor
// /oauth/authorize may connect to the loopback host the client_id names.
func TestServer_CIMDPlainHTTPLoopbackClientIDFollowsIssuer(t *testing.T) {
	t.Parallel()

	endpoints := []struct {
		name    string
		request func(clientID string) *http.Request
	}{
		{
			name: "token",
			request: func(clientID string) *http.Request {
				form := url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "client_id": {clientID}}
				req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				return req
			},
		},
		{
			name: "authorize",
			request: func(clientID string) *http.Request {
				q := url.Values{"client_id": {clientID}, "response_type": {"code"}}
				return httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
			},
		},
	}
	issuers := []struct {
		name         string
		issuer       string
		insecureHTTP bool
		wantFetch    bool
	}{
		{name: "https issuer", issuer: "https://example.com"},
		{name: "http issuer on a non-loopback host", issuer: "http://auth.example.com", insecureHTTP: true},
		{name: "http loopback issuer", issuer: "http://localhost:8080", wantFetch: true},
	}

	for _, iss := range issuers {
		for _, ep := range endpoints {
			t.Run(iss.name+"/"+ep.name, func(t *testing.T) {
				t.Parallel()

				var requests atomic.Int32
				loopback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					http.NotFound(w, r)
				}))
				t.Cleanup(loopback.Close)

				stor := storage.NewMemoryStorage()
				t.Cleanup(func() { _ = stor.Close() })
				cfg := Config{
					Issuer:               iss.issuer,
					InsecureAllowHTTP:    iss.insecureHTTP,
					KeyProvider:          keys.NewGeneratingProvider(keys.DefaultAlgorithm),
					HMACSecrets:          &servercrypto.HMACSecrets{Current: validHMACSecret()},
					Upstreams:            []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
					AllowedAudiences:     []string{"https://mcp.example.com"},
					CIMDEnabled:          true,
					CIMDCacheMaxSize:     16,
					CIMDCacheFallbackTTL: 5 * time.Minute,
					UpstreamFactory: func(_ context.Context, _ *UpstreamConfig) (upstream.OAuth2Provider, error) {
						return upstreammocks.NewMockOAuth2Provider(gomock.NewController(t)), nil
					},
				}
				srv, err := newServer(context.Background(), cfg, stor)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, srv.Close()) })

				rec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rec, ep.request(loopback.URL+"/admin?action=probe"))
				assert.NotEqual(t, http.StatusOK, rec.Code, "an unresolvable client must not be accepted")

				if iss.wantFetch {
					assert.Greater(t, requests.Load(), int32(0), "the client_id must be fetched")
				} else {
					assert.Zero(t, requests.Load(), "the loopback host must not be contacted")
				}
			})
		}
	}
}

// TestServer_TokenEndpoint_CIMDFetchesAreRateLimited is the regression test for
// GHSA-cmf3-r76g-m472: POST /oauth/token resolves the client_id before it
// picks a grant handler, so every distinct CIMD URL it carries (form body or
// an unsigned client_assertion's sub) must be charged against the same
// outbound-fetch budget as /oauth/authorize.
func TestServer_TokenEndpoint_CIMDFetchesAreRateLimited(t *testing.T) {
	t.Parallel()

	const requests = 20
	// A plain-http loopback issuer lets CIMD fetch the httptest host's
	// http://127.0.0.1 client_ids, so the limiter is exercised against real
	// fetches.
	const issuer = "http://localhost:8080"

	unsignedAssertion := func(sub string) string {
		enc := base64.RawURLEncoding
		header := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
		claims, err := json.Marshal(map[string]any{"iss": sub, "sub": sub, "aud": issuer, "jti": "j", "exp": time.Now().Add(time.Hour).Unix()})
		require.NoError(t, err)
		return header + "." + enc.EncodeToString(claims) + "." + enc.EncodeToString([]byte("sig"))
	}

	tests := []struct {
		name string
		form func(clientID string) url.Values
	}{
		{
			name: "client_id in form body",
			form: func(clientID string) url.Values {
				return url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "client_id": {clientID}}
			},
		},
		{
			name: "unsigned client_assertion",
			form: func(clientID string) url.Values {
				return url.Values{
					"grant_type":            {"authorization_code"},
					"code":                  {"x"},
					"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
					"client_assertion":      {unsignedAssertion(clientID)},
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var fetches atomic.Int32
			cimdHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fetches.Add(1)
				http.NotFound(w, r)
			}))
			t.Cleanup(cimdHost.Close)

			stor := storage.NewMemoryStorage()
			t.Cleanup(func() { _ = stor.Close() })
			cfg := Config{
				Issuer:               issuer,
				KeyProvider:          keys.NewGeneratingProvider(keys.DefaultAlgorithm),
				HMACSecrets:          &servercrypto.HMACSecrets{Current: validHMACSecret()},
				Upstreams:            []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
				AllowedAudiences:     []string{"https://mcp.example.com"},
				CIMDEnabled:          true,
				CIMDCacheMaxSize:     16,
				CIMDCacheFallbackTTL: 5 * time.Minute,
				UpstreamFactory: func(_ context.Context, _ *UpstreamConfig) (upstream.OAuth2Provider, error) {
					return upstreammocks.NewMockOAuth2Provider(gomock.NewController(t)), nil
				},
			}
			srv, err := newServer(context.Background(), cfg, stor)
			require.NoError(t, err)

			var unauthorized, limited int
			for i := 0; i < requests; i++ {
				form := tt.form(fmt.Sprintf("%s/c%d", cimdHost.URL, i))
				req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rec, req)

				switch rec.Code {
				case http.StatusUnauthorized:
					unauthorized++
				case http.StatusTooManyRequests:
					limited++
					assert.Equal(t, "1", rec.Header().Get("Retry-After"))
				default:
					t.Fatalf("request %d: unexpected status %d: %s", i, rec.Code, rec.Body.String())
				}
			}

			assert.Greater(t, int(fetches.Load()), 0, "requests within the burst must reach the document host")
			assert.LessOrEqual(t, int(fetches.Load()), 6, "outbound CIMD fetches must be bounded by the limiter")
			assert.Equal(t, requests, unauthorized+limited)
			assert.Greater(t, limited, 0, "requests past the burst must be answered 429")
			assert.Greater(t, unauthorized, 0, "requests within the burst must reach the client lookup and fail with 401")
		})
	}
}

// TestNewServer_UpstreamRefresherSharedInstance verifies the wiring this PR
// fixes: UpstreamTokenRefresher() must return the single refresher constructed
// in newServer rather than reallocating one per call. The pre-fix accessor
// rebuilt the refresher (and its singleflight.Group) on every call, so the
// handler chain-walk path and the runtime token-swap path ended up with
// independent groups and cross-path refresh deduplication was impossible.
// A regression that reintroduced per-call allocation would leave the
// refresher's own singleflight test green, so this asserts instance identity
// at the server boundary instead.
func TestNewServer_SPIFFEAndCIMD_WrapStorageInOrder(t *testing.T) {
	t.Parallel()

	spiffeClient := testSPIFFEAssociation("spiffe-client", "openid")
	spiffeClient.Audiences = []string{"https://mcp.example.com"}
	spiffeClient.Resources = []string{"https://mcp.example.com"}
	trust, err := NewSPIFFETrustConfig(
		[]SPIFFETrustDomainRunConfig{{
			Name:        "production",
			TrustDomain: "example.org",
			Methods:     []SPIFFEAuthenticationMethod{SPIFFEAuthenticationMethodX509},
			BundleSource: SPIFFEBundleSourceRunConfig{
				Type:        SPIFFEBundleSourceTypeWorkloadAPI,
				WorkloadAPI: &SPIFFEWorkloadAPIBundleSourceRunConfig{},
			},
		}},
		&InboundGrantsRunConfig{SPIFFEClientAuth: []SPIFFEClientAuthRunConfig{spiffeClient}},
		[]string{"openid", "profile"},
		[]string{"https://mcp.example.com"},
	)
	require.NoError(t, err)

	stor := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = stor.Close() })
	cfg := Config{
		CIMDEnabled:          true,
		CIMDCacheMaxSize:     16,
		CIMDCacheFallbackTTL: 5 * time.Minute,
		SPIFFETrust:          trust,
	}

	// decorateStorageForSPIFFE is exercised directly, not through newServer:
	// this test's subject is the storage-decoration order alone.
	decorated, _, err := decorateStorageForSPIFFE(context.Background(), cfg, stor)
	require.NoError(t, err)

	spiffeStorage, ok := decorated.(*storage.SPIFFEStorageDecorator)
	require.True(t, ok, "SPIFFE static clients must wrap the CIMD storage layer")
	_, ok = spiffeStorage.Unwrap().(*storage.CIMDStorageDecorator)
	assert.True(t, ok, "CIMD must remain below the SPIFFE static client overlay")

	client, err := decorated.GetClient(context.Background(), "spiffe-client")
	require.NoError(t, err)
	assert.Equal(t, "spiffe-client", client.GetID())
}

func TestNewServer_UpstreamRefresherSharedInstance(t *testing.T) {
	t.Parallel()

	mockUpstream := upstreammocks.NewMockOAuth2Provider(gomock.NewController(t))
	stor := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = stor.Close() })

	cfg := Config{
		Issuer:           "https://example.com",
		KeyProvider:      keys.NewGeneratingProvider(keys.DefaultAlgorithm),
		HMACSecrets:      &servercrypto.HMACSecrets{Current: validHMACSecret()},
		Upstreams:        []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
		AllowedAudiences: []string{"https://mcp.example.com"},
	}
	mockFactory := func(_ context.Context, _ *UpstreamConfig) (upstream.OAuth2Provider, error) {
		return mockUpstream, nil
	}

	cfg.UpstreamFactory = mockFactory
	srv, err := newServer(context.Background(), cfg, stor)
	require.NoError(t, err)

	first := srv.UpstreamTokenRefresher()
	require.NotNil(t, first, "refresher must be non-nil when upstreams are configured")
	// Repeated calls must return the identical instance — i.e. the same
	// singleflight.Group — not a freshly allocated one.
	assert.Same(t, first, srv.UpstreamTokenRefresher(),
		"UpstreamTokenRefresher() must return the shared instance, not reallocate per call")
	// That instance must be the field stored on the server, which is the same
	// value wired into the handler via WithUpstreamRefresher in newServer.
	assert.Same(t, srv.upstreamRefresher, first,
		"accessor must return the stored instance shared with the handler")
}

// TestNewServer_UpstreamRefreshFailuresAreBounded pins that newServer gives
// the shared refresher the failure bound: through the server's refresher, a
// failure that repeats inside the window writes one event.
func TestNewServer_UpstreamRefreshFailuresAreBounded(t *testing.T) {
	t.Parallel()

	mockUpstream := upstreammocks.NewMockOAuth2Provider(gomock.NewController(t))
	stor := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = stor.Close() })
	auditor, log := newBufferedAuditAuditor(t)

	cfg := Config{
		Issuer:           "https://example.com",
		KeyProvider:      keys.NewGeneratingProvider(keys.DefaultAlgorithm),
		HMACSecrets:      &servercrypto.HMACSecrets{Current: validHMACSecret()},
		Upstreams:        []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
		AllowedAudiences: []string{"https://mcp.example.com"},
		Auditor:          auditor,
		UpstreamFactory: func(_ context.Context, _ *UpstreamConfig) (upstream.OAuth2Provider, error) {
			return mockUpstream, nil
		},
	}
	srv, err := newServer(context.Background(), cfg, stor)
	require.NoError(t, err)
	require.NotNil(t, srv.upstreamRefresher)

	row := &storage.UpstreamTokens{
		ProviderID:       "default",
		AccessToken:      "old-access-token-value",
		RefreshToken:     "old-refresh-token-value",
		ExpiresAt:        time.Now().Add(-time.Minute),
		SessionExpiresAt: time.Now().Add(time.Hour),
		UserID:           "user-1",
		UpstreamSubject:  "upstream-subject",
	}
	require.NoError(t, stor.StoreUpstreamTokens(context.Background(), "session-1", "default", row))
	mockUpstream.EXPECT().RefreshTokens(gomock.Any(), row.RefreshToken, row.UpstreamSubject).
		Return(nil, fmt.Errorf("upstream %q: %w", "default", upstream.ErrUpstreamUnavailable)).Times(3)

	ctx := coreaudit.ContextWithRequestID(context.Background(), "refresh-request")
	for range 3 {
		_, err := srv.upstreamRefresher.RefreshAndStore(ctx, "session-1", row)
		require.Error(t, err)
	}
	events := log.events(t)
	require.Len(t, events, 1, "the server's refresher writes a repeated failure once per window")
	assert.Equal(t, audit.EventTypeAuthServerUpstreamTokenRefresh, events[0]["type"])
	assert.Equal(t, audit.OutcomeFailure, events[0]["outcome"])
}

// TestNewUpstreamTokenRefresher_NilWhenNoUpstreams verifies that with no
// upstreams the constructor returns a nil pointer and refresherInterface turns
// it into a nil interface, not a typed nil (*upstreamTokenRefresher)(nil)
// wrapped in an interface, so that callers' `== nil` checks (runner, service,
// handler) work.
func TestNewUpstreamTokenRefresher_NilWhenNoUpstreams(t *testing.T) {
	t.Parallel()

	stor := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = stor.Close() })

	refresher := newUpstreamTokenRefresher(nil, stor, 24*time.Hour)
	require.Nil(t, refresher)
	// Direct == nil comparison, not assert.Nil: testify's Nil also passes for a
	// typed nil pointer, which would hide exactly the bug this guards against.
	if iface := refresherInterface(refresher); iface != nil {
		t.Fatalf("expected a true nil interface, got non-nil %T", iface)
	}
}

// TestNewServer_UpdateUpstreamClientCredentialsBumpsRefresher builds a server
// through newServer and checks that replacing an upstream's client
// registration reaches the refresher the server shares with its consumers.
func TestNewServer_UpdateUpstreamClientCredentialsBumpsRefresher(t *testing.T) {
	t.Parallel()

	provider := &credentialsUpdatingProvider{OAuth2Provider: upstreammocks.NewMockOAuth2Provider(gomock.NewController(t))}
	stor := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = stor.Close() })
	cfg := Config{
		Issuer:           "https://example.com",
		KeyProvider:      keys.NewGeneratingProvider(keys.DefaultAlgorithm),
		HMACSecrets:      &servercrypto.HMACSecrets{Current: validHMACSecret()},
		Upstreams:        []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
		AllowedAudiences: []string{"https://mcp.example.com"},
		UpstreamFactory: func(_ context.Context, _ *UpstreamConfig) (upstream.OAuth2Provider, error) {
			return provider, nil
		},
	}
	srv, err := newServer(context.Background(), cfg, stor)
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })

	refresher, ok := srv.UpstreamTokenRefresher().(*upstreamTokenRefresher)
	require.True(t, ok, "the accessor must return the server's concrete refresher")
	require.Zero(t, refresher.clientGeneration.Load())

	require.NoError(t, srv.UpdateUpstreamClientCredentials("default", upstream.ClientCredentials{ClientID: "replacement"}))
	assert.Equal(t, uint64(1), refresher.clientGeneration.Load())
}

// credentialsUpdatingProvider adds the client registration swap the server
// requires to a mock provider.
type credentialsUpdatingProvider struct {
	upstream.OAuth2Provider
}

func (*credentialsUpdatingProvider) UpdateClientCredentials(upstream.ClientCredentials) error {
	return nil
}

// TestNewServer_DelegateClientReconciliation covers registerDelegateClients'
// use of ReconcileConfiguredClient: registering a delegate client is
// create-only against a DCR-issued collision (the security fix -- an
// operator-declared client must never silently overwrite a DCR
// registration), and idempotent across a restart with unchanged config. The
// policy-change case is in TestConfiguredDelegateClientPolicyChangeAcrossRestarts.
func TestNewServer_DelegateClientReconciliation(t *testing.T) {
	t.Parallel()

	cfg := Config{
		Issuer:           "https://example.com",
		KeyProvider:      keys.NewGeneratingProvider(keys.DefaultAlgorithm),
		HMACSecrets:      &servercrypto.HMACSecrets{Current: validHMACSecret()},
		Upstreams:        []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
		AllowedAudiences: []string{"https://mcp.example.com"},
		DelegateClients: []DelegateClient{{
			ClientID:     "delegate",
			ClientSecret: "delegate-secret-well-above-the-minimum-length",
			Scopes:       []string{"openid"}, Audiences: []string{"https://mcp.example.com"},
		}},
	}

	t.Run("refuses to overwrite a DCR-issued collision, before upstream construction", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		stor := storage.NewMemoryStorage()
		t.Cleanup(func() { _ = stor.Close() })

		dcrClient, err := registration.NewConfidentialPlain(registration.Config{ID: "delegate", Secret: "old-secret"})
		require.NoError(t, err)
		require.NoError(t, stor.RegisterClient(ctx, dcrClient))

		factoryCalled := false
		factory := func(context.Context, *UpstreamConfig) (upstream.OAuth2Provider, error) {
			factoryCalled = true
			return nil, assert.AnError
		}
		subCfg := cfg
		subCfg.UpstreamFactory = factory

		_, err = newServer(ctx, subCfg, stor)
		require.ErrorIs(t, err, storage.ErrAlreadyExists)
		assert.False(t, factoryCalled, "delegate client registration must run before upstream construction")

		client, err := stor.GetClient(ctx, "delegate")
		require.NoError(t, err, "the original DCR-issued registration must be untouched")
		assert.True(t, registration.DCRIssued(client))
	})

	t.Run("restart with unchanged config is idempotent", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		stor := storage.NewMemoryStorage()
		t.Cleanup(func() { _ = stor.Close() })

		factory := func(context.Context, *UpstreamConfig) (upstream.OAuth2Provider, error) {
			return nil, assert.AnError
		}
		subCfg := cfg
		subCfg.UpstreamFactory = factory

		// registerDelegateClients runs on every startup; re-registering the
		// same static client across a simulated restart must not fail.
		_, err := newServer(ctx, subCfg, stor)
		require.ErrorIs(t, err, assert.AnError)
		_, err = newServer(ctx, subCfg, stor)
		require.ErrorIs(t, err, assert.AnError)

		client, err := stor.GetClient(ctx, "delegate")
		require.NoError(t, err)
		assert.False(t, registration.DCRIssued(client))
	})
}

// closeCountingProvider is an OAuth2Provider that implements the optional
// upstream.IdleConnectionCloser capability and records invocations.
type closeCountingProvider struct {
	upstream.OAuth2Provider
	closes  atomic.Int32
	onClose func()
}

func (p *closeCountingProvider) CloseIdleConnections() {
	p.closes.Add(1)
	if p.onClose != nil {
		p.onClose()
	}
}

// plainProvider is an OAuth2Provider that does NOT implement
// upstream.IdleConnectionCloser, standing in for an external implementation of
// the open interface.
type plainProvider struct {
	upstream.OAuth2Provider
}

// capabilityFreeServer is a Server implementation that does NOT implement the
// idleConnectionCloser capability, standing in for an out-of-tree implementation
// or test double — the reason CloseIdleConnections is a function rather than a
// Server method.
type capabilityFreeServer struct{}

func (capabilityFreeServer) Handler() http.Handler                                  { return nil }
func (capabilityFreeServer) IDPTokenStorage() storage.UpstreamTokenStorage          { return nil }
func (capabilityFreeServer) UpstreamTokenRefresher() storage.UpstreamTokenRefresher { return nil }
func (capabilityFreeServer) DCRStore() storage.DCRCredentialStore                   { return nil }
func (capabilityFreeServer) Close() error                                           { return nil }

func TestSPIFFEX509AuthoritiesUnsupported(t *testing.T) {
	t.Parallel()

	authorities, supported := SPIFFEX509Authorities(capabilityFreeServer{})
	assert.False(t, supported)
	assert.Nil(t, authorities)
}

// eventRecordingStorage records unexpected attempts to close borrowed storage.
// The test owner closes the underlying store separately.
type eventRecordingStorage struct {
	*storage.MemoryStorage
	record func(string)
}

func (s *eventRecordingStorage) Unwrap() storage.Storage { return s.MemoryStorage }

func (s *eventRecordingStorage) Close() error {
	s.record("storage")
	return nil
}

// TestServer_CloseIdleConnections verifies live-safe pool draining and that
// full shutdown releases instance resources without closing borrowed storage.
func TestServer_CloseIdleConnections(t *testing.T) {
	t.Parallel()

	newTestServer := func(t *testing.T, record func(string), providers ...upstream.OAuth2Provider) *server {
		t.Helper()

		base := storage.NewMemoryStorage()
		t.Cleanup(func() { _ = base.Close() })
		stor := &eventRecordingStorage{MemoryStorage: base, record: record}

		upstreams := make([]UpstreamConfig, 0, len(providers))
		for i := range providers {
			upstreams = append(upstreams, UpstreamConfig{
				Name:         fmt.Sprintf("upstream-%d", i),
				Type:         UpstreamProviderTypeOAuth2,
				OAuth2Config: validUpstreamConfig(),
			})
		}

		next := 0
		factory := func(_ context.Context, _ *UpstreamConfig) (upstream.OAuth2Provider, error) {
			p := providers[next]
			next++
			return p, nil
		}

		srv, err := newServer(t.Context(), Config{
			Issuer:           "https://example.com",
			KeyProvider:      keys.NewGeneratingProvider(keys.DefaultAlgorithm),
			HMACSecrets:      &servercrypto.HMACSecrets{Current: validHMACSecret()},
			Upstreams:        upstreams,
			AllowedAudiences: []string{"https://mcp.example.com"},
			UpstreamFactory:  factory,
		}, stor)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, srv.Close()) })
		return srv
	}

	t.Run("drains every capable upstream without closing storage", func(t *testing.T) {
		t.Parallel()

		var events []string
		first, second := &closeCountingProvider{}, &closeCountingProvider{}
		srv := newTestServer(t, func(e string) { events = append(events, e) }, first, second)

		srv.CloseIdleConnections()

		assert.Equal(t, int32(1), first.closes.Load())
		assert.Equal(t, int32(1), second.closes.Load())
		// Live-safe draining does not release the borrowed backend.
		assert.Empty(t, events, "CloseIdleConnections must not touch storage")
	})

	t.Run("skips upstreams without the capability", func(t *testing.T) {
		t.Parallel()

		capable := &closeCountingProvider{}
		srv := newTestServer(t, func(string) {}, &plainProvider{}, capable)

		assert.NotPanics(t, srv.CloseIdleConnections)
		assert.Equal(t, int32(1), capable.closes.Load())
	})
}

func TestNew_BorrowsSharedStorage(t *testing.T) {
	t.Parallel()
	base := storage.NewMemoryStorage()
	t.Cleanup(func() { require.NoError(t, base.Close()) })
	var closes atomic.Int32
	stor := &eventRecordingStorage{MemoryStorage: base, record: func(string) { closes.Add(1) }}
	cfg := Config{
		Issuer:           "https://example.com",
		KeyProvider:      keys.NewGeneratingProvider(keys.DefaultAlgorithm),
		HMACSecrets:      &servercrypto.HMACSecrets{Current: validHMACSecret()},
		AllowedAudiences: []string{"https://mcp.example.com"},
		Upstreams:        []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
	}
	first, err := New(t.Context(), cfg, stor)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, first.Close()) })
	second, err := New(t.Context(), cfg, stor)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, second.Close()) })
	require.NoError(t, first.Close())
	require.NoError(t, stor.RegisterClient(t.Context(), &oauth2.DefaultClient{ID: "shared-client"}))
	_, err = second.(*server).storage.GetClient(t.Context(), "shared-client")
	require.NoError(t, err)

	cfg.UpstreamFactory = func(context.Context, *UpstreamConfig) (upstream.OAuth2Provider, error) {
		return nil, errors.New("factory failure")
	}
	failed, err := New(t.Context(), cfg, stor)
	require.ErrorContains(t, err, "factory failure")
	require.True(t, failed == nil, "constructor failure must return a nil interface")
	_, err = stor.GetClient(t.Context(), "shared-client")
	require.NoError(t, err)
	require.NoError(t, second.Close())
	assert.Zero(t, closes.Load(), "success, failure and shutdown must all preserve borrowed storage")
}

// TestServer_TrustedIssuerValidatorLifecycle pins that a server configured with
// TrustedIssuers holds the shared MultiIssuerTokenValidator so Close can shut
// down its per-issuer JWKS refresh worker pools (issue #6482), and that a server
// with none holds no validator and still closes cleanly.
//
// This covers only the success path. The deferred validator-shutdown paths — the
// one in buildProvider and the `if trustedIssuerValidator != nil` branch in
// newServer's defer — are not exercised here: failing a post-buildProvider step
// deterministically would require a test-only hook the testing rules discourage.
// The equivalent drain-on-construction-failure guarantee is covered directly at
// the validator level by
// TestNewMultiIssuerTokenValidator_PartialConstructionDrainsStartedPools; the
// server-level defers are thin delegations to that same Close.
func TestServer_TrustedIssuerValidatorLifecycle(t *testing.T) {
	t.Parallel()

	newServerWithIssuers := func(t *testing.T, issuers []tokenexchange.TrustedIssuer) *server {
		t.Helper()
		stor := storage.NewMemoryStorage()
		t.Cleanup(func() { _ = stor.Close() })
		srv, err := newServer(t.Context(), Config{
			Issuer:           "https://example.com",
			KeyProvider:      keys.NewGeneratingProvider(keys.DefaultAlgorithm),
			HMACSecrets:      &servercrypto.HMACSecrets{Current: validHMACSecret()},
			AllowedAudiences: []string{"https://mcp.example.com"},
			TrustedIssuers:   issuers,
			// An upstream is required unless delegate clients, SPIFFE associations
			// or a JWT-bearer issuer is configured; a plain trusted issuer alone does not satisfy
			// that, so give the config one placeholder upstream.
			Upstreams: []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
			UpstreamFactory: func(_ context.Context, _ *UpstreamConfig) (upstream.OAuth2Provider, error) {
				return &plainProvider{}, nil
			},
		}, stor)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, srv.Close()) })
		return srv
	}

	t.Run("Close shuts down the validator when issuers are configured", func(t *testing.T) {
		t.Parallel()

		srv := newServerWithIssuers(t, []tokenexchange.TrustedIssuer{{
			IssuerURL:              "https://external-idp.example.com",
			ExpectedAudience:       "https://mcp.example.com",
			JWKSURL:                "https://external-idp.example.com/jwks",
			AllowedActors:          []string{"ext-agent"},
			AllowedDelegateClients: []string{"*"},
		}})

		require.NotNil(t, srv.trustedIssuerValidator,
			"a server with TrustedIssuers must hold the validator so Close can release its JWKS workers")

		// A nil return proves Close reached the validator and its per-issuer
		// worker pools drained; MultiIssuerTokenValidator.Close's own test pins
		// that the goroutines actually exit.
		require.NoError(t, srv.Close())
	})

	t.Run("no validator and clean Close without issuers", func(t *testing.T) {
		t.Parallel()

		srv := newServerWithIssuers(t, nil)

		assert.Nil(t, srv.trustedIssuerValidator)
		require.NoError(t, srv.Close())
	})
}

// TestNewServer_UpstreamFactory pins that a caller can own upstream
// construction through Config.UpstreamFactory, and that DefaultUpstreamFactory
// is used when the field is nil.
func TestNewServer_UpstreamFactory(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		setFactory bool
		// wantCustom is true when the caller's factory should have run; false
		// means DefaultUpstreamFactory built a real BaseOAuth2Provider from
		// validUpstreamConfig.
		wantCustom bool
	}{
		{name: "config factory is used", setFactory: true, wantCustom: true},
		{name: "default factory is used when the field is nil"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			stor := storage.NewMemoryStorage()
			t.Cleanup(func() { _ = stor.Close() })

			var called bool
			cfg := Config{
				Issuer:           "https://example.com",
				KeyProvider:      keys.NewGeneratingProvider(keys.DefaultAlgorithm),
				HMACSecrets:      &servercrypto.HMACSecrets{Current: validHMACSecret()},
				Upstreams:        []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
				AllowedAudiences: []string{"https://mcp.example.com"},
			}
			if tt.setFactory {
				cfg.UpstreamFactory = func(_ context.Context, _ *UpstreamConfig) (upstream.OAuth2Provider, error) {
					called = true
					return &plainProvider{}, nil
				}
			}

			srv, err := newServer(t.Context(), cfg, stor)
			require.NoError(t, err)
			// The default factory builds a provider with a live pool; drain it
			// so the suite does not leak the resource this change fixes.
			t.Cleanup(srv.CloseIdleConnections)

			require.Len(t, srv.upstreams, 1)
			assert.Equal(t, tt.wantCustom, called)
			if !tt.wantCustom {
				assert.IsType(t, &upstream.BaseOAuth2Provider{}, srv.upstreams[0].Provider)
			}
		})
	}
}

// TestBuildUpstreams_DrainsAlreadyBuiltProvidersOnFailure pins the pathological
// case from #6479: a caller retrying a reconstruction against an unreachable
// issuer must not accumulate a live connection pool per attempt for the
// upstreams that did construct before the failure.
func TestBuildUpstreams_DrainsAlreadyBuiltProvidersOnFailure(t *testing.T) {
	t.Parallel()

	built := &closeCountingProvider{}
	cfg := Config{
		Upstreams: []UpstreamConfig{
			{Name: "first", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()},
			{Name: "second", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()},
		},
		UpstreamFactory: func(_ context.Context, upCfg *UpstreamConfig) (upstream.OAuth2Provider, error) {
			if upCfg.Name == "second" {
				return nil, assert.AnError
			}
			return built, nil
		},
	}

	upstreams, err := buildUpstreams(t.Context(), cfg)
	require.ErrorIs(t, err, assert.AnError)
	assert.Contains(t, err.Error(), `"second"`, "the error must name the failing upstream")
	assert.Nil(t, upstreams)
	assert.Equal(t, int32(1), built.closes.Load(),
		"the provider built before the failure must be drained")
}

// TestBuildUpstreams_CopiesDisplayName pins that the display-only label reaches
// the handler's NamedUpstream alongside the name it never replaces.
func TestBuildUpstreams_CopiesDisplayName(t *testing.T) {
	t.Parallel()
	githubRoute := validUpstreamConfig()
	githubRoute.RedirectURI = "https://example.com/oauth/callback/github"

	cfg := Config{
		Upstreams: []UpstreamConfig{
			{Name: "okta", DisplayName: "Acme Okta", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()},
			{Name: "github", Type: UpstreamProviderTypeOAuth2, OAuth2Config: githubRoute},
		},
		UpstreamFactory: func(context.Context, *UpstreamConfig) (upstream.OAuth2Provider, error) {
			return &closeCountingProvider{}, nil
		},
	}

	upstreams, err := buildUpstreams(t.Context(), cfg)
	require.NoError(t, err)
	require.Len(t, upstreams, 2)
	assert.Equal(t, "okta", upstreams[0].Name)
	assert.Equal(t, "Acme Okta", upstreams[0].DisplayName)
	assert.Equal(t, "github", upstreams[1].Name)
	assert.Empty(t, upstreams[1].DisplayName)
	// Each entry carries the callback route its redirect_uri points at.
	assert.Equal(t, "/oauth/callback", upstreams[0].CallbackRoute)
	assert.Equal(t, "/oauth/callback/github", upstreams[1].CallbackRoute)
}

// TestBuildUpstreams_RejectsNilProvider pins that a custom
// Config.UpstreamFactory cannot drop an upstream by returning (nil, nil). Such a
// NamedUpstream would be wired into the authorization chain and panic on the
// first /oauth/authorize request, after any startup health check had passed.
func TestBuildUpstreams_RejectsNilProvider(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		provider upstream.OAuth2Provider
	}{
		// A nil interface value.
		{name: "nil interface"},
		// An interface holding a nil pointer — non-nil as an interface, so it
		// passes a bare `== nil` check, satisfies the IdleConnectionCloser
		// assertion, and then nil-derefs on the embedded *BaseOAuth2Provider
		// during the drain. An easy mistake in the "substitute a provider"
		// pattern Config.UpstreamFactory documents.
		{name: "typed nil pointer", provider: (*upstream.OIDCProviderImpl)(nil)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			built := &closeCountingProvider{}
			cfg := Config{
				Upstreams: []UpstreamConfig{
					{Name: "first", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()},
					{Name: "second", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()},
				},
				UpstreamFactory: func(_ context.Context, upCfg *UpstreamConfig) (upstream.OAuth2Provider, error) {
					if upCfg.Name == "second" {
						return tt.provider, nil
					}
					return built, nil
				},
			}

			upstreams, err := buildUpstreams(t.Context(), cfg)
			require.Error(t, err)
			assert.Contains(t, err.Error(), `nil provider for upstream "second"`)
			assert.Nil(t, upstreams)
			assert.Equal(t, int32(1), built.closes.Load(),
				"the provider built before the rejection must be drained")
		})
	}
}

// TestServer_Close_DrainsRealOIDCUpstream exercises the production wiring that
// the other tests stub out: a server built through DefaultUpstreamFactory holds
// an *upstream.OIDCProviderImpl, which satisfies upstream.IdleConnectionCloser
// only by promotion from its embedded *BaseOAuth2Provider. The pool is observed
// from the issuer's side, so this fails if the type assertion in
// closeUpstreamIdleConnections ever silently stops matching.
func TestServer_Close_DrainsRealOIDCUpstream(t *testing.T) {
	t.Parallel()

	var openConns atomic.Int32
	issuer := httptest.NewUnstartedServer(nil)
	issuer.Config.Handler = oidcDiscoveryHandler(func() string { return issuer.URL })
	issuer.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			openConns.Add(1)
		case http.StateClosed, http.StateHijacked:
			openConns.Add(-1)
		case http.StateActive, http.StateIdle:
		}
	}
	issuer.Start()
	t.Cleanup(issuer.Close)

	stor := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = stor.Close() })

	srv, err := newServer(t.Context(), Config{
		Issuer:      "https://example.com",
		KeyProvider: keys.NewGeneratingProvider(keys.DefaultAlgorithm),
		HMACSecrets: &servercrypto.HMACSecrets{Current: validHMACSecret()},
		Upstreams: []UpstreamConfig{{
			Name: "oidc",
			Type: UpstreamProviderTypeOIDC,
			OIDCConfig: &upstream.OIDCConfig{
				CommonOAuthConfig: upstream.CommonOAuthConfig{
					ClientID:    "test-client",
					RedirectURI: "https://example.com/callback",
					Scopes:      []string{"openid"},
				},
				Issuer:            issuer.URL,
				InsecureAllowHTTP: true,
				AllowPrivateIPs:   true,
			},
		}},
		AllowedAudiences: []string{"https://mcp.example.com"},
	}, stor)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Close()) })
	require.IsType(t, &upstream.OIDCProviderImpl{}, srv.upstreams[0].Provider)

	// Discovery leaves at least one idle keep-alive connection behind; before
	// this change it was retained for the lifetime of the process. Not an exact
	// count — go-oidc is free to add a fetch or a retry, and ConnState fires on
	// the httptest server's own goroutines.
	require.GreaterOrEqual(t, openConns.Load(), int32(1), "discovery must leave a pooled connection")

	require.NoError(t, srv.Close())

	// The issuer observes the close asynchronously.
	assert.Eventually(t, func() bool { return openConns.Load() == 0 }, 5*time.Second, 10*time.Millisecond,
		"Close must drain the OIDC upstream's pooled connection")
}

// oidcDiscoveryHandler serves the minimum OIDC discovery document
// upstream.NewOIDCProvider accepts. issuerURL is a func because httptest only
// knows the bound URL after Start.
func oidcDiscoveryHandler(issuerURL func() string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		base := issuerURL()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                base,
			"authorization_endpoint":                base + "/auth",
			"token_endpoint":                        base + "/token",
			"jwks_uri":                              base + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	return mux
}

// TestCloseIdleConnectionsFunction pins the capability-detection contract that
// keeps CloseIdleConnections off the Server interface: it drains a server built
// by New and reports true, and it reports false — without panicking — for an
// implementation that predates the capability, which is what an out-of-tree
// Server or test double looks like.
func TestCloseIdleConnectionsFunction(t *testing.T) {
	t.Parallel()

	t.Run("drains a server from New and reports true", func(t *testing.T) {
		t.Parallel()

		stor := storage.NewMemoryStorage()
		t.Cleanup(func() { _ = stor.Close() })

		provider := &closeCountingProvider{}
		srv, err := newServer(t.Context(), Config{
			Issuer:           "https://example.com",
			KeyProvider:      keys.NewGeneratingProvider(keys.DefaultAlgorithm),
			HMACSecrets:      &servercrypto.HMACSecrets{Current: validHMACSecret()},
			Upstreams:        []UpstreamConfig{{Name: "only", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
			AllowedAudiences: []string{"https://mcp.example.com"},
			UpstreamFactory: func(_ context.Context, _ *UpstreamConfig) (upstream.OAuth2Provider, error) {
				return provider, nil
			},
		}, stor)
		require.NoError(t, err)

		// Called through the Server interface, exactly as an embedder would.
		var asInterface Server = srv
		assert.True(t, CloseIdleConnections(asInterface))
		assert.Equal(t, int32(1), provider.closes.Load())
	})

	t.Run("reports false for an implementation without the capability", func(t *testing.T) {
		t.Parallel()

		assert.False(t, CloseIdleConnections(capabilityFreeServer{}))
	})
}

func TestStaticSPIFFEClientServedByRegistryIsSecretlessAndNonPublic(t *testing.T) {
	t.Parallel()

	registry := newTestSPIFFEAssociationRegistry(t, []SPIFFEClientAuthRunConfig{
		testSPIFFEAssociation("client", "openid"),
	})
	clients := registry.staticClients()
	served := clients["client"]
	require.NotNil(t, served)
	_, isOIDC := served.(oauth2.AuthenticationMethodClient)
	assert.False(t, isOIDC)
	assert.False(t, served.IsPublic())
	assert.Nil(t, registration.ClientSecretHash(served.GetClientSecret()))
}

func TestUpstreamIdentityBinding(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		cfg        UpstreamConfig
		wantIssuer string
		wantClaim  string
	}{
		{
			name: "OIDC with default subject claim",
			cfg: UpstreamConfig{
				Name:       "oidc-default",
				Type:       UpstreamProviderTypeOIDC,
				OIDCConfig: &upstream.OIDCConfig{Issuer: "https://idp.example.com"},
			},
			wantIssuer: "https://idp.example.com",
			wantClaim:  "sub",
		},
		{
			name: "OIDC with custom subject claim",
			cfg: UpstreamConfig{
				Name:       "entra",
				Type:       UpstreamProviderTypeOIDC,
				OIDCConfig: &upstream.OIDCConfig{Issuer: "https://login.microsoftonline.com/tid/v2.0", SubjectClaim: "oid"},
			},
			wantIssuer: "https://login.microsoftonline.com/tid/v2.0",
			wantClaim:  "oid",
		},
		{
			name: "OAuth2 with IdentityFromToken",
			cfg: UpstreamConfig{
				Name: "snowflake",
				Type: UpstreamProviderTypeOAuth2,
				OAuth2Config: &upstream.OAuth2Config{
					TokenEndpoint:     "https://acct.snowflakecomputing.com/oauth/token-request",
					IdentityFromToken: &upstream.IdentityFromTokenConfig{SubjectPath: "username"},
				},
			},
			wantIssuer: oauth2Issuer("token", "acct.snowflakecomputing.com"),
			wantClaim:  "token:username",
		},
		{
			name: "OAuth2 with UserInfo default subject fields",
			cfg: UpstreamConfig{
				Name: "generic",
				Type: UpstreamProviderTypeOAuth2,
				OAuth2Config: &upstream.OAuth2Config{
					TokenEndpoint: "https://oauth.example.com/token",
					UserInfo:      &upstream.UserInfoConfig{EndpointURL: "https://oauth.example.com/userinfo"},
				},
			},
			wantIssuer: oauth2Issuer("userinfo", "oauth.example.com"),
			wantClaim:  `userinfo:["sub"]`,
		},
		{
			name: "OAuth2 with UserInfo custom subject fields",
			cfg: UpstreamConfig{
				Name: "github",
				Type: UpstreamProviderTypeOAuth2,
				OAuth2Config: &upstream.OAuth2Config{
					TokenEndpoint: "https://github.com/login/oauth/access_token",
					UserInfo: &upstream.UserInfoConfig{
						EndpointURL:  "https://api.github.com/user",
						FieldMapping: &upstream.UserInfoFieldMapping{SubjectFields: []string{"id", "login"}},
					},
				},
			},
			wantIssuer: oauth2Issuer("userinfo", "api.github.com"),
			wantClaim:  `userinfo:["id","login"]`,
		},
		{
			name: "OAuth2 synthesis mode",
			cfg: UpstreamConfig{
				Name: "opaque",
				Type: UpstreamProviderTypeOAuth2,
				OAuth2Config: &upstream.OAuth2Config{
					TokenEndpoint: "https://opaque.example.com/token",
				},
			},
			wantIssuer: oauth2Issuer("synthetic", "opaque.example.com"),
			wantClaim:  "synthetic",
		},
		{
			name: "unpopulated test stub config",
			cfg:  UpstreamConfig{Name: "stub"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			gotIssuer, gotClaim := upstreamIdentityBinding(&tt.cfg)
			assert.Equal(t, tt.wantIssuer, gotIssuer)
			assert.Equal(t, tt.wantClaim, gotClaim)
		})
	}
}

func oauth2Issuer(mode, host string) string {
	sum := sha256.Sum256([]byte(host))
	return "oauth2:" + mode + ":sha256:" + hex.EncodeToString(sum[:])
}

func TestUpstreamIdentityBinding_OAuth2HostOnly(t *testing.T) {
	t.Parallel()

	userinfo := func(token, endpoint string) UpstreamConfig {
		return UpstreamConfig{
			Name: "generic",
			Type: UpstreamProviderTypeOAuth2,
			OAuth2Config: &upstream.OAuth2Config{
				TokenEndpoint: token,
				UserInfo:      &upstream.UserInfoConfig{EndpointURL: endpoint},
			},
		}
	}
	base, _ := upstreamIdentityBinding(ptr(userinfo("https://idp.example.com/token", "https://api.example.com/userinfo")))
	require.True(t, strings.HasPrefix(base, "oauth2:userinfo:sha256:"))
	assert.Len(t, base, len("oauth2:userinfo:sha256:")+64)

	sameBinding := []struct {
		name     string
		endpoint string
	}{
		{"different path", "https://api.example.com/v2/me"},
		{"query and trailing slash", "https://api.example.com/userinfo/?x=1"},
		{"different scheme, same host", "http://api.example.com/userinfo"},
	}
	for _, tt := range sameBinding {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, _ := upstreamIdentityBinding(ptr(userinfo("https://idp.example.com/token", tt.endpoint)))
			assert.Equal(t, base, got)
		})
	}

	t.Run("userinfo mode ignores the token endpoint", func(t *testing.T) {
		t.Parallel()
		got, _ := upstreamIdentityBinding(ptr(userinfo("https://other-idp.example.net/token", "https://api.example.com/userinfo")))
		assert.Equal(t, base, got)
	})

	t.Run("unparsable endpoint", func(t *testing.T) {
		t.Parallel()
		issuer, claim := upstreamIdentityBinding(ptr(userinfo("https://idp.example.com/token", "://bad")))
		assert.Empty(t, issuer)
		assert.Empty(t, claim)
	})
}

func TestOAuth2BindingIssuer(t *testing.T) {
	t.Parallel()

	const mode = "userinfo"
	tests := []struct {
		name     string
		endpoint string
		sameAs   string
		differs  string
		empty    bool
	}{
		{name: "https default port", endpoint: "https://api.example.com:443/user", sameAs: "https://api.example.com/user"},
		{name: "http default port", endpoint: "http://api.example.com:80/user", sameAs: "http://api.example.com/user"},
		{name: "non-default port", endpoint: "https://api.example.com:8443/user", differs: "https://api.example.com/user"},
		{name: "http default port on https", endpoint: "https://api.example.com:80/user", differs: "https://api.example.com/user"},
		{name: "host case", endpoint: "https://API.Example.COM/user", sameAs: "https://api.example.com/user"},
		{name: "ipv6 default port", endpoint: "https://[2001:db8::1]:443/user", sameAs: "https://[2001:db8::1]/user"},
		{name: "ipv6 non-default port", endpoint: "https://[2001:db8::1]:8443/user", differs: "https://[2001:db8::1]/user"},
		{name: "different host", endpoint: "https://api.other.example.com/user", differs: "https://api.example.com/user"},
		{name: "unparsable", endpoint: "://bad", empty: true},
		{name: "no host", endpoint: "/user", empty: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := oauth2BindingIssuer(mode, tt.endpoint)
			switch {
			case tt.empty:
				assert.Empty(t, got)
			case tt.sameAs != "":
				assert.NotEmpty(t, got)
				assert.Equal(t, oauth2BindingIssuer(mode, tt.sameAs), got)
			default:
				assert.NotEmpty(t, got)
				assert.NotEqual(t, oauth2BindingIssuer(mode, tt.differs), got)
			}
		})
	}
}
