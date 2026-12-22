// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth/dcr"
	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
	"github.com/stacklok/toolhive/pkg/oauthproto"
	"github.com/stacklok/toolhive/pkg/oauthproto/dcrkey"
)

// Paths methodEnforcingOIDCUpstream serves. Its discovery document names
// oidcDocRegisterPath; oidcConfiguredRegisterPath is a second registration
// endpoint the document never names, for upstreams configured with an
// explicit registration_endpoint.
const (
	oidcDiscoveryPath          = "/.well-known/openid-configuration"
	oidcDocRegisterPath        = "/register"
	oidcConfiguredRegisterPath = "/dcr"
	oidcTokenPath              = "/token"
	// oidcTestCode is the only authorization code the upstream redeems; any
	// other code, such as a registration probe's random one, is invalid_grant.
	oidcTestCode = "code"
	// oidcLocalIssuer is this authorization server's own issuer in the
	// registration-endpoint tests, and so the Issuer component of their keys.
	oidcLocalIssuer = "http://localhost:8080"
)

// methodEnforcingOIDCUpstream is an OIDC provider with an RFC 7591
// registration endpoint that remembers the token_endpoint_auth_method each
// client registered with and rejects, with invalid_client, any token request
// that presents the client's credentials another way. It counts the requests
// on each path.
type methodEnforcingOIDCUpstream struct {
	*httptest.Server
	key *rsa.PrivateKey

	mu            sync.Mutex
	methods       []string                    // advertised token_endpoint_auth_methods_supported
	registered    map[string]registeredClient // client_id -> registration
	issued        int                         // registrations so far, for unique client_ids
	presented     []string                    // how each accepted token request authenticated
	hits          map[string]int              // requests per path
	invalidGrants int                         // authenticated code redemptions refused with invalid_grant
	discoveryDown bool                        // answer discovery with 503
}

type registeredClient struct {
	secret, method string
}

func newMethodEnforcingOIDCUpstream(t *testing.T, methods []string) *methodEnforcingOIDCUpstream {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	u := &methodEnforcingOIDCUpstream{
		key: key, methods: methods, registered: map[string]registeredClient{}, hits: map[string]int{},
	}

	mux := http.NewServeMux()
	mux.HandleFunc(oidcDiscoveryPath, func(w http.ResponseWriter, _ *http.Request) {
		u.mu.Lock()
		methods, down := u.methods, u.discoveryDown
		u.mu.Unlock()
		if down {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                u.URL,
			"authorization_endpoint":                u.URL + "/authorize",
			"token_endpoint":                        u.URL + oidcTokenPath,
			"jwks_uri":                              u.URL + "/jwks",
			"registration_endpoint":                 u.URL + oidcDocRegisterPath,
			"token_endpoint_auth_methods_supported": methods,
			"code_challenge_methods_supported":      []string{oauthproto.PKCEMethodS256},
			"response_types_supported":              []string{oauthproto.ResponseTypeCode},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"scopes_supported":                      []string{"openid"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: &u.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig",
		}}})
	})
	register := func(w http.ResponseWriter, r *http.Request) {
		var req oauthproto.DynamicClientRegistrationRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		u.mu.Lock()
		u.issued++
		id := fmt.Sprintf("client-%d", u.issued)
		u.registered[id] = registeredClient{secret: "secret-" + id, method: req.TokenEndpointAuthMethod}
		u.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(oauthproto.DynamicClientRegistrationResponse{
			ClientID: id, ClientSecret: "secret-" + id, TokenEndpointAuthMethod: req.TokenEndpointAuthMethod,
		})
	}
	mux.HandleFunc(oidcDocRegisterPath, register)
	mux.HandleFunc(oidcConfiguredRegisterPath, register)
	mux.HandleFunc(oidcTokenPath, u.handleToken)
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.hits[r.URL.Path]++
		u.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(u.Close)
	return u
}

// forgetClients drops every registration and advertises methods from now on,
// as an upstream that was reset and reconfigured would.
func (u *methodEnforcingOIDCUpstream) forgetClients(methods []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.registered = map[string]registeredClient{}
	u.methods = methods
}

func (u *methodEnforcingOIDCUpstream) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	basicID, basicSecret, hasBasic := r.BasicAuth()
	formSecret := r.PostForm.Get("client_secret")
	presented, id, secret := oauthproto.TokenEndpointAuthMethodClientSecretPost, r.PostForm.Get("client_id"), formSecret
	if hasBasic {
		presented, id, secret = oauthproto.TokenEndpointAuthMethodClientSecretBasic, basicID, basicSecret
	}

	u.mu.Lock()
	client, known := u.registered[id]
	ok := known && client.secret == secret && client.method == presented && (!hasBasic || formSecret == "")
	// The client is authenticated before the grant is validated, as a
	// fosite-based server does, so a probe's random code reads as a live client.
	badGrant := ok && r.PostForm.Get("grant_type") == "authorization_code" && r.PostForm.Get("code") != oidcTestCode
	switch {
	case badGrant:
		u.invalidGrants++
	case ok:
		u.presented = append(u.presented, presented)
	}
	u.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
		return
	}
	if badGrant {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":  "at",
		"token_type":    "Bearer",
		"expires_in":    3600,
		"refresh_token": "rt",
		"id_token":      u.signIDToken(id),
	})
}

func (u *methodEnforcingOIDCUpstream) signIDToken(audience string) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: u.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		panic(err)
	}
	token, err := jwt.Signed(signer).Claims(map[string]any{
		"iss": u.URL, "sub": "user-1", "aud": audience,
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	}).Serialize()
	if err != nil {
		panic(err)
	}
	return token
}

func (u *methodEnforcingOIDCUpstream) presentedMethods() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.presented...)
}

// count returns the number of requests path has received.
func (u *methodEnforcingOIDCUpstream) count(path string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hits[path]
}

// invalidGrantCount returns how many authenticated code redemptions, such as
// registration probes, were refused with invalid_grant.
func (u *methodEnforcingOIDCUpstream) invalidGrantCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.invalidGrants
}

// setDiscoveryDown makes the discovery document answer 503 when down is true.
func (u *methodEnforcingOIDCUpstream) setDiscoveryDown(down bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.discoveryDown = down
}

// oidcDCRRunConfig is an OIDC upstream on up that registers through DCR. A
// non-empty registrationPath configures that path on up as the explicit
// registration endpoint.
func oidcDCRRunConfig(up *methodEnforcingOIDCUpstream, registrationPath string) authserver.UpstreamRunConfig {
	dcrConfig := &authserver.DCRUpstreamConfig{}
	if registrationPath != "" {
		dcrConfig.RegistrationEndpoint = up.URL + registrationPath
	}
	return authserver.UpstreamRunConfig{
		Name: "oidc-dcr",
		Type: authserver.UpstreamProviderTypeOIDC,
		OIDCConfig: &authserver.OIDCUpstreamRunConfig{
			IssuerURL:       up.URL,
			RedirectURI:     "http://localhost:8080/oauth/callback",
			Scopes:          []string{"openid"},
			AllowPrivateIPs: true,
			DCRConfig:       dcrConfig,
		},
	}
}

// TestOIDCUpstreamDCR_PresentsRegisteredAuthMethod registers an OIDC upstream
// through DCR, builds the provider the embedded authserver would build, and
// redeems a code and a refresh token against an upstream that enforces the
// method the client registered with (issue #7420).
func TestOIDCUpstreamDCR_PresentsRegisteredAuthMethod(t *testing.T) {
	t.Parallel()

	basicAndPost := []string{oauthproto.TokenEndpointAuthMethodClientSecretBasic, oauthproto.TokenEndpointAuthMethodClientSecretPost}
	postOnly := []string{oauthproto.TokenEndpointAuthMethodClientSecretPost}
	tests := []struct {
		name       string
		advertised []string
		// registrationPath, when set, is configured as the explicit
		// registration endpoint; otherwise the document's is used.
		registrationPath string
		want             string
	}{
		{
			name:       "upstream advertising basic and post registers and authenticates with basic",
			advertised: basicAndPost,
			want:       oauthproto.TokenEndpointAuthMethodClientSecretBasic,
		},
		{
			name:       "upstream advertising only post registers and authenticates with post",
			advertised: postOnly,
			want:       oauthproto.TokenEndpointAuthMethodClientSecretPost,
		},
		{
			name:             "registration endpoint with basic and post advertised authenticates with basic",
			advertised:       basicAndPost,
			registrationPath: oidcConfiguredRegisterPath,
			want:             oauthproto.TokenEndpointAuthMethodClientSecretBasic,
		},
		{
			name:             "registration endpoint with only post advertised authenticates with post",
			advertised:       postOnly,
			registrationPath: oidcConfiguredRegisterPath,
			want:             oauthproto.TokenEndpointAuthMethodClientSecretPost,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			up := newMethodEnforcingOIDCUpstream(t, tc.advertised)
			rc := oidcDCRRunConfig(up, tc.registrationPath)

			// The registration request leaves the method to the resolver, which
			// picks from what the upstream advertises.
			req, err := newDCRRequest(&rc, "http://localhost:8080")
			require.NoError(t, err)
			require.NotNil(t, req)
			assert.Empty(t, req.TokenEndpointAuthMethod)

			cfg, _, err := buildOneUpstreamConfig(ctx, rc, "http://localhost:8080", newMemoryDCRStore(t), true)
			require.NoError(t, err)
			require.NotNil(t, cfg.OIDCConfig)
			assert.Equal(t, tc.want, cfg.OIDCConfig.TokenEndpointAuthMethod)

			// One discovery fetch, then one registration: at the configured
			// endpoint when there is one, otherwise at the document's.
			registeredAt, unused := oidcDocRegisterPath, oidcConfiguredRegisterPath
			if tc.registrationPath != "" {
				registeredAt, unused = tc.registrationPath, oidcDocRegisterPath
			}
			assert.Equal(t, 1, up.count(oidcDiscoveryPath))
			assert.Equal(t, 1, up.count(registeredAt))
			assert.Zero(t, up.count(unused))

			provider, err := upstream.NewOIDCProvider(ctx, cfg.OIDCConfig)
			require.NoError(t, err)
			t.Cleanup(provider.CloseIdleConnections)

			identity, err := provider.ExchangeCodeForIdentity(ctx, oidcTestCode, "", "")
			require.NoError(t, err, "the code exchange must authenticate the way the client registered")
			_, err = provider.RefreshTokens(ctx, identity.Tokens.RefreshToken, identity.Subject)
			require.NoError(t, err, "the refresh must authenticate the way the client registered")

			assert.Equal(t, []string{tc.want, tc.want}, up.presentedMethods())
		})
	}
}

// providerServer hands credential updates for any upstream to one provider,
// standing in for the authserver.Server a dcrRecheck switches.
type providerServer struct {
	authserver.Server
	provider upstream.ClientCredentialsUpdater
}

func (s providerServer) UpdateUpstreamClientCredentials(_ string, creds upstream.ClientCredentials) error {
	return s.provider.UpdateClientCredentials(creds)
}

// TestOIDCUpstreamDCR_RecheckSwitchesAuthMethod has an upstream that accepted
// only client_secret_post forget its clients and start offering
// client_secret_basic. The re-check registers a new client with
// client_secret_basic and switches the OIDC provider to it, so the next code
// exchange and refresh present the Authorization header.
func TestOIDCUpstreamDCR_RecheckSwitchesAuthMethod(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	basic, post := oauthproto.TokenEndpointAuthMethodClientSecretBasic, oauthproto.TokenEndpointAuthMethodClientSecretPost
	up := newMethodEnforcingOIDCUpstream(t, []string{post})

	rc := oidcDCRRunConfig(up, "")
	rc.OIDCConfig.DCRConfig.RegistrationProbeInterval = "1m"
	cfg, recheck, err := buildOneUpstreamConfig(ctx, rc, "http://localhost:8080", newMemoryDCRStore(t), true)
	require.NoError(t, err)
	require.NotNil(t, recheck)
	provider, err := upstream.NewOIDCProvider(ctx, cfg.OIDCConfig)
	require.NoError(t, err)
	t.Cleanup(provider.CloseIdleConnections)

	_, err = provider.ExchangeCodeForIdentity(ctx, oidcTestCode, "", "")
	require.NoError(t, err)

	up.forgetClients([]string{basic, post})
	recheck.tick(ctx, providerServer{provider: provider})

	identity, err := provider.ExchangeCodeForIdentity(ctx, oidcTestCode, "", "")
	require.NoError(t, err, "the code exchange after the re-check must present the new registration's method")
	_, err = provider.RefreshTokens(ctx, identity.Tokens.RefreshToken, identity.Subject)
	require.NoError(t, err, "the refresh after the re-check must present the new registration's method")
	assert.Equal(t, []string{post, basic, basic}, up.presentedMethods())
}

// countingServer counts credential updates, standing in for the
// authserver.Server a dcrRecheck would switch.
type countingServer struct {
	authserver.Server
	mu      sync.Mutex
	updates int
}

func (s *countingServer) UpdateUpstreamClientCredentials(string, upstream.ClientCredentials) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.updates++
	return nil
}

// TestOIDCUpstreamDCR_RegistrationEndpoint builds an OIDC upstream whose
// dcr_config sets registration_endpoint (issue #7467). The client registers
// at the configured endpoint, never the one the discovery document names, and
// the stored resolution carries the document's authorization and token
// endpoints, which the cache-hit probe, the replacement of a rejected client
// and the periodic re-check rely on.
func TestOIDCUpstreamDCR_RegistrationEndpoint(t *testing.T) {
	t.Parallel()

	basic := oauthproto.TokenEndpointAuthMethodClientSecretBasic
	advertised := []string{basic, oauthproto.TokenEndpointAuthMethodClientSecretPost}

	// firstBuild builds the upstream once over a fresh store.
	firstBuild := func(t *testing.T, probeInterval string) (
		*methodEnforcingOIDCUpstream, authserver.UpstreamRunConfig, dcr.CredentialStore, *upstream.OIDCConfig, *dcrRecheck,
	) {
		t.Helper()
		up := newMethodEnforcingOIDCUpstream(t, advertised)
		rc := oidcDCRRunConfig(up, oidcConfiguredRegisterPath)
		rc.OIDCConfig.DCRConfig.RegistrationProbeInterval = probeInterval
		store := newMemoryDCRStore(t)

		cfg, recheck, err := buildOneUpstreamConfig(t.Context(), rc, oidcLocalIssuer, store, true)
		require.NoError(t, err)
		require.NotNil(t, cfg.OIDCConfig)
		return up, rc, store, cfg.OIDCConfig, recheck
	}

	// setup is firstBuild for subtests that start from a registered client,
	// so it fails fast when the first registration did not happen.
	setup := func(t *testing.T, probeInterval string) (
		*methodEnforcingOIDCUpstream, authserver.UpstreamRunConfig, dcr.CredentialStore, *dcrRecheck,
	) {
		t.Helper()
		up, rc, store, cfg, recheck := firstBuild(t, probeInterval)
		require.Equal(t, "client-1", cfg.ClientID)
		require.Equal(t, 1, up.count(oidcConfiguredRegisterPath))
		return up, rc, store, recheck
	}

	t.Run("first build registers once at the configured endpoint", func(t *testing.T) {
		t.Parallel()
		up, rc, store, cfg, _ := firstBuild(t, "")

		assert.Equal(t, "client-1", cfg.ClientID)
		assert.Equal(t, "secret-client-1", cfg.ClientSecret)
		assert.Equal(t, basic, cfg.TokenEndpointAuthMethod)
		assert.Equal(t, 1, up.count(oidcConfiguredRegisterPath), "registers exactly once, at the configured endpoint")
		assert.Zero(t, up.count(oidcDocRegisterPath), "the document's registration endpoint receives no request")
		assertStoredClient(t, up, rc, store, "client-1")
	})

	t.Run("second build reuses the stored client after the probe", func(t *testing.T) {
		t.Parallel()
		up, rc, store, _ := setup(t, "")

		cfg, _, err := buildOneUpstreamConfig(t.Context(), rc, oidcLocalIssuer, store, true)
		require.NoError(t, err)
		assert.Equal(t, "client-1", cfg.OIDCConfig.ClientID)
		assert.Equal(t, 1, up.count(oidcConfiguredRegisterPath), "a cache hit sends no registration")
		assert.Equal(t, 1, up.count(oidcDiscoveryPath), "a cache hit does not re-fetch the discovery document")
		assert.Equal(t, 1, up.count(oidcTokenPath), "the probe calls the stored token endpoint")
		assert.Equal(t, 1, up.invalidGrantCount(), "the upstream answers the probe with invalid_grant")
	})

	t.Run("client the upstream rejects is replaced at the configured endpoint", func(t *testing.T) {
		t.Parallel()
		up, rc, store, _ := setup(t, "")
		up.forgetClients(advertised)

		cfg, _, err := buildOneUpstreamConfig(t.Context(), rc, oidcLocalIssuer, store, true)
		require.NoError(t, err)
		assert.Equal(t, "client-2", cfg.OIDCConfig.ClientID)
		assert.Equal(t, 2, up.count(oidcConfiguredRegisterPath))
		assert.Zero(t, up.count(oidcDocRegisterPath))
		assertStoredClient(t, up, rc, store, "client-2")
	})

	t.Run("recheck keeps the current client while discovery is unreachable", func(t *testing.T) {
		t.Parallel()
		up, _, _, recheck := setup(t, "1m")
		require.NotNil(t, recheck)

		// The probe now rejects the client, so the re-check needs the
		// discovery document to register a replacement, and cannot read it.
		up.forgetClients(advertised)
		up.setDiscoveryDown(true)
		server := &countingServer{}
		recheck.tick(t.Context(), server)

		assert.Zero(t, server.updates, "the provider stays on its current client")
		assert.Equal(t, 1, up.count(oidcConfiguredRegisterPath), "no registration without the discovery document")
		assert.Equal(t, 2, up.count(oidcDiscoveryPath), "the re-check tried the discovery document")
	})
}

// assertStoredClient checks that store holds clientID for rc under the
// registration endpoint's key, with the discovery document's endpoints.
func assertStoredClient(
	t *testing.T, up *methodEnforcingOIDCUpstream, rc authserver.UpstreamRunConfig, store dcr.CredentialStore, clientID string,
) {
	t.Helper()
	stored, ok, err := store.Get(t.Context(), dcr.Key{
		Issuer:      oidcLocalIssuer,
		UpstreamID:  rc.OIDCConfig.DCRConfig.RegistrationEndpoint,
		RedirectURI: rc.OIDCConfig.RedirectURI,
		ScopesHash:  dcrkey.ScopesHash(rc.OIDCConfig.Scopes),
	})
	require.NoError(t, err)
	require.True(t, ok, "the resolution is stored under the registration endpoint's key")
	assert.Equal(t, clientID, stored.ClientID)
	assert.Equal(t, up.URL+"/authorize", stored.AuthorizationEndpoint)
	assert.Equal(t, up.URL+oidcTokenPath, stored.TokenEndpoint)
}
