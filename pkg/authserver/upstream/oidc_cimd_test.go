// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package upstream

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/oauthproto"
)

func TestOIDCProviderResolvedCIMDMetadata(t *testing.T) {
	t.Parallel()
	for _, algorithm := range []jose.SignatureAlgorithm{jose.ES256, jose.HS256, "none"} {
		t.Run(string(algorithm), func(t *testing.T) {
			t.Parallel()
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			var signingKey any = key
			if algorithm == jose.HS256 {
				signingKey = []byte("a-symmetric-signing-key-is-not-a-public-client-key-0123456789")
			}
			signingAlgorithm := algorithm
			if algorithm == "none" {
				signingAlgorithm = jose.ES256
			}
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: signingAlgorithm, Key: signingKey}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "selected-key"))
			require.NoError(t, err)
			var discoveryCalls, tokenCalls, jwksCalls atomic.Int32
			server := httptest.NewServer(http.NotFoundHandler())
			t.Cleanup(server.Close)
			advertisedIssuer := server.URL + "/"
			const clientID = "https://toolhive.example.com/oauth/client-metadata/tools.json"
			server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/selected-token":
					tokenCalls.Add(1)
					if !assert.NoError(t, r.ParseForm()) {
						http.Error(w, "invalid request", http.StatusBadRequest)
						return
					}
					assert.Equal(t, clientID, r.Form.Get("client_id"))
					assert.Empty(t, r.Header.Get("Authorization"), "public clients must not probe Basic authentication")
					assert.NotContains(t, r.Form, "client_secret")
					nonce := "selected-nonce"
					if r.Form.Get("grant_type") == "refresh_token" {
						nonce = ""
						assert.Equal(t, "selected-refresh", r.Form.Get("refresh_token"))
					} else {
						assert.Equal(t, "authorization_code", r.Form.Get("grant_type"))
						assert.Equal(t, "selected-code", r.Form.Get("code"))
						assert.Equal(t, "selected-verifier", r.Form.Get("code_verifier"))
					}
					encoded, encodeErr := jwt.Signed(signer).Claims(jwt.Claims{
						Issuer: advertisedIssuer, Subject: "selected-subject", Audience: jwt.Audience{clientID},
						Expiry: jwt.NewNumericDate(time.Now().Add(time.Hour)), IssuedAt: jwt.NewNumericDate(time.Now()),
					}).Claims(map[string]any{"nonce": nonce}).Serialize()
					if algorithm == "none" {
						header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
						claims, marshalErr := json.Marshal(map[string]any{
							"iss": advertisedIssuer, "sub": "selected-subject", "aud": clientID,
							"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "nonce": nonce,
						})
						assert.NoError(t, marshalErr)
						encoded = header + "." + base64.RawURLEncoding.EncodeToString(claims) + "."
					}
					if !assert.NoError(t, encodeErr) {
						http.Error(w, "cannot sign", http.StatusInternalServerError)
						return
					}
					assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
						"access_token": "selected-access", "refresh_token": "selected-refresh", "token_type": "Bearer", "expires_in": 3600, "id_token": encoded,
					}))
				case "/selected-jwks":
					jwksCalls.Add(1)
					var publishedKey any = &key.PublicKey
					if algorithm == jose.HS256 {
						publishedKey = signingKey
					}
					assert.NoError(t, json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
						Key: publishedKey, KeyID: "selected-key", Algorithm: string(algorithm), Use: "sig",
					}}}))
				default:
					discoveryCalls.Add(1)
					http.Error(w, "selected metadata must avoid another discovery request", http.StatusInternalServerError)
				}
			})
			metadata := &oauthproto.AuthorizationServerMetadata{
				Issuer: advertisedIssuer, AuthorizationEndpoint: server.URL + "/selected-authorize", TokenEndpoint: server.URL + "/selected-token",
				JWKSURI: server.URL + "/selected-jwks", ResponseTypesSupported: []string{"code"},
				CodeChallengeMethodsSupported: []string{"S256"}, IDTokenSigningAlgsSupported: []string{string(algorithm)}, ClientIDMetadataDocumentSupported: true,
			}
			config := &OIDCConfig{
				CommonOAuthConfig: CommonOAuthConfig{ClientID: clientID, RedirectURI: "https://toolhive.example.com/oauth/callback", Scopes: []string{"openid"}},
				Issuer:            server.URL, DiscoveryMetadata: metadata, TokenEndpointAuthMethod: "none", AllowPrivateIPs: true,
			}
			provider, err := NewOIDCProvider(context.Background(), config)
			require.NoError(t, err)
			t.Cleanup(provider.CloseIdleConnections)
			require.Zero(t, discoveryCalls.Load(), "construction must consume selected metadata")
			authorization, err := provider.AuthorizationURL("selected-state", "selected-challenge", WithNonce("selected-nonce"))
			require.NoError(t, err)
			authorizationURL, err := url.Parse(authorization)
			require.NoError(t, err)
			require.Equal(t, "/selected-authorize", authorizationURL.Path)
			require.Equal(t, "S256", authorizationURL.Query().Get("code_challenge_method"))
			identity, err := provider.ExchangeCodeForIdentity(context.Background(), "selected-code", "selected-verifier", "selected-nonce")
			if algorithm != jose.ES256 {
				require.Error(t, err, "symmetric or unsigned algorithms must not be enabled by resolved metadata")
				require.Nil(t, identity)
				return
			}
			require.NoError(t, err, "advertised ES256 must survive resolved discovery")
			require.Equal(t, "selected-subject", identity.Subject)
			require.Equal(t, advertisedIssuer, identity.VerifiedIssuer)
			refreshed, err := provider.RefreshTokens(context.Background(), "selected-refresh", identity.Subject)
			require.NoError(t, err)
			require.Equal(t, "selected-access", refreshed.AccessToken)
			require.EqualValues(t, 2, tokenCalls.Load())
			require.Positive(t, jwksCalls.Load())
			require.Zero(t, discoveryCalls.Load())
			require.Equal(t, []string{"ES256"}, metadata.IDTokenSigningAlgsSupported, "construction must not mutate caller metadata")
		})
	}
}

func TestOIDCProviderValidatesResolvedMetadata(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		mutate func(*oauthproto.AuthorizationServerMetadata)
	}{
		{name: "wrong issuer", mutate: func(md *oauthproto.AuthorizationServerMetadata) { md.Issuer = "https://other.example.com" }},
		{name: "missing JWKS", mutate: func(md *oauthproto.AuthorizationServerMetadata) { md.JWKSURI = "" }},
		{name: "missing token endpoint", mutate: func(md *oauthproto.AuthorizationServerMetadata) { md.TokenEndpoint = "" }},
		{name: "HTTP token endpoint", mutate: func(md *oauthproto.AuthorizationServerMetadata) { md.TokenEndpoint = "http://remote.example.com/token" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			metadata := &oauthproto.AuthorizationServerMetadata{
				Issuer: "https://idp.example.com", AuthorizationEndpoint: "https://idp.example.com/authorize", TokenEndpoint: "https://idp.example.com/token",
				JWKSURI: "https://idp.example.com/jwks", ResponseTypesSupported: []string{"code"}, IDTokenSigningAlgsSupported: []string{"ES256"},
			}
			tc.mutate(metadata)
			provider, err := NewOIDCProvider(context.Background(), &OIDCConfig{
				CommonOAuthConfig: CommonOAuthConfig{ClientID: "public-client", RedirectURI: "https://toolhive.example.com/oauth/callback", Scopes: []string{"openid"}},
				Issuer:            "https://idp.example.com", DiscoveryMetadata: metadata,
			})
			require.Error(t, err)
			require.Nil(t, provider)
		})
	}
}
