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

	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// methodEnforcingOIDCUpstream is an OIDC provider with an RFC 7591
// registration endpoint that remembers the token_endpoint_auth_method each
// client registered with and rejects, with invalid_client, any token request
// that presents the client's credentials another way.
type methodEnforcingOIDCUpstream struct {
	*httptest.Server
	key *rsa.PrivateKey

	mu         sync.Mutex
	methods    []string                    // advertised token_endpoint_auth_methods_supported
	registered map[string]registeredClient // client_id -> registration
	issued     int                         // registrations so far, for unique client_ids
	presented  []string                    // how each accepted token request authenticated
}

type registeredClient struct {
	secret, method string
}

func newMethodEnforcingOIDCUpstream(t *testing.T, methods []string) *methodEnforcingOIDCUpstream {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	u := &methodEnforcingOIDCUpstream{key: key, methods: methods, registered: map[string]registeredClient{}}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		u.mu.Lock()
		methods := u.methods
		u.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                u.URL,
			"authorization_endpoint":                u.URL + "/authorize",
			"token_endpoint":                        u.URL + "/token",
			"jwks_uri":                              u.URL + "/jwks",
			"registration_endpoint":                 u.URL + "/register",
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
	mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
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
	})
	mux.HandleFunc("/token", u.handleToken)
	u.Server = httptest.NewServer(mux)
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
	if ok {
		u.presented = append(u.presented, presented)
	}
	u.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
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

// TestOIDCUpstreamDCR_PresentsRegisteredAuthMethod registers an OIDC upstream
// through DCR, builds the provider the embedded authserver would build, and
// redeems a code and a refresh token against an upstream that enforces the
// method the client registered with (issue #7420).
func TestOIDCUpstreamDCR_PresentsRegisteredAuthMethod(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		advertised []string
		want       string
	}{
		{
			name:       "upstream advertising basic and post registers and authenticates with basic",
			advertised: []string{oauthproto.TokenEndpointAuthMethodClientSecretBasic, oauthproto.TokenEndpointAuthMethodClientSecretPost},
			want:       oauthproto.TokenEndpointAuthMethodClientSecretBasic,
		},
		{
			name:       "upstream advertising only post registers and authenticates with post",
			advertised: []string{oauthproto.TokenEndpointAuthMethodClientSecretPost},
			want:       oauthproto.TokenEndpointAuthMethodClientSecretPost,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			up := newMethodEnforcingOIDCUpstream(t, tc.advertised)

			rc := authserver.UpstreamRunConfig{
				Name: "oidc-dcr",
				Type: authserver.UpstreamProviderTypeOIDC,
				OIDCConfig: &authserver.OIDCUpstreamRunConfig{
					IssuerURL:       up.URL,
					RedirectURI:     "http://localhost:8080/oauth/callback",
					Scopes:          []string{"openid"},
					AllowPrivateIPs: true,
					DCRConfig:       &authserver.DCRUpstreamConfig{},
				},
			}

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

			provider, err := upstream.NewOIDCProvider(ctx, cfg.OIDCConfig)
			require.NoError(t, err)
			t.Cleanup(provider.CloseIdleConnections)

			identity, err := provider.ExchangeCodeForIdentity(ctx, "code", "", "")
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

	cfg, recheck, err := buildOneUpstreamConfig(ctx, authserver.UpstreamRunConfig{
		Name: "oidc-dcr",
		Type: authserver.UpstreamProviderTypeOIDC,
		OIDCConfig: &authserver.OIDCUpstreamRunConfig{
			IssuerURL:       up.URL,
			RedirectURI:     "http://localhost:8080/oauth/callback",
			Scopes:          []string{"openid"},
			AllowPrivateIPs: true,
			DCRConfig:       &authserver.DCRUpstreamConfig{RegistrationProbeInterval: "1m"},
		},
	}, "http://localhost:8080", newMemoryDCRStore(t), true)
	require.NoError(t, err)
	require.NotNil(t, recheck)
	provider, err := upstream.NewOIDCProvider(ctx, cfg.OIDCConfig)
	require.NoError(t, err)
	t.Cleanup(provider.CloseIdleConnections)

	_, err = provider.ExchangeCodeForIdentity(ctx, "code", "", "")
	require.NoError(t, err)

	up.forgetClients([]string{basic, post})
	recheck.tick(ctx, providerServer{provider: provider})

	identity, err := provider.ExchangeCodeForIdentity(ctx, "code", "", "")
	require.NoError(t, err, "the code exchange after the re-check must present the new registration's method")
	_, err = provider.RefreshTokens(ctx, identity.Tokens.RefreshToken, identity.Subject)
	require.NoError(t, err, "the refresh after the re-check must present the new registration's method")
	assert.Equal(t, []string{post, basic, basic}, up.presentedMethods())
}
