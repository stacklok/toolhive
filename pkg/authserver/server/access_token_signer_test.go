// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/token/jwt"
	josev4 "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/oauthproto"
)

func decodeJOSEHeader(t *testing.T, token string) map[string]any {
	t.Helper()

	segments := strings.Split(token, ".")
	require.Len(t, segments, 3, "compact JWS must have three segments")

	raw, err := base64.RawURLEncoding.DecodeString(segments[0])
	require.NoError(t, err)

	var header map[string]any
	require.NoError(t, json.Unmarshal(raw, &header))
	return header
}

func TestATJWTAccessTokenStrategy_Headers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		header    *jwt.Headers
		wantTyp   string
		wantExtra map[string]any
	}{
		{
			name:    "empty headers",
			header:  &jwt.Headers{},
			wantTyp: AccessTokenTypeATJWT,
		},
		{
			name:      "caller header entries are kept",
			header:    &jwt.Headers{Extra: map[string]any{"x-test": "v"}},
			wantTyp:   AccessTokenTypeATJWT,
			wantExtra: map[string]any{"x-test": "v"},
		},
		{
			name:    "non-access JWT keeps its typ",
			header:  &jwt.Headers{Extra: map[string]any{"typ": oauthproto.JWTTypeIDJAG}},
			wantTyp: oauthproto.JWTTypeIDJAG,
		},
		{
			name:    "nil header",
			header:  nil,
			wantTyp: AccessTokenTypeATJWT,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var snapshot map[string]any
			if tt.header != nil {
				snapshot = maps.Clone(tt.header.Extra)
			}

			signer := NewSigner(newTestSigningKey(t))
			config := &oauth2.Config{Issuer: "https://issuer.example.com", AccessTokenLifespan: time.Hour}
			strategy, err := signer.AccessTokenStrategy(config, true)
			require.NoError(t, err)

			sess := &hoauth2.JWTSession{
				JWTClaims: &jwt.JWTClaims{Subject: "user-1"},
				JWTHeader: tt.header,
				ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.AccessToken: time.Now().Add(time.Hour)},
			}
			requester := oauth2.NewAccessRequest(sess)
			requester.Client = &oauth2.DefaultClient{ID: "client"}

			token, _, err := strategy.GenerateAccessToken(t.Context(), requester)
			require.NoError(t, err)

			decoded := decodeJOSEHeader(t, token)
			assert.Equal(t, tt.wantTyp, decoded["typ"])
			assert.Equal(t, "signer-test-key", decoded["kid"])
			for k, v := range tt.wantExtra {
				assert.Equal(t, v, decoded[k], "header entry %q", k)
			}

			if tt.header != nil {
				assert.Equal(t, snapshot, tt.header.Extra, "caller's header must not change")
			}

			assert.NoError(t, strategy.ValidateAccessToken(t.Context(), requester, token))
		})
	}
}

func newTestSigningKey(t *testing.T) *josev4.JSONWebKey {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &josev4.JSONWebKey{Key: privateKey, KeyID: "signer-test-key", Algorithm: string(josev4.ES256), Use: "sig"}
}

func newTestSignerConfig(t *testing.T) *AuthorizationServerConfig {
	t.Helper()

	jwk := newTestSigningKey(t)
	return &AuthorizationServerConfig{
		Config:      &oauth2.Config{},
		SigningKey:  jwk,
		SigningJWKS: &josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{*jwk}},
	}
}

func TestSigner_SignIDJAG(t *testing.T) {
	t.Parallel()

	cfg := newTestSignerConfig(t)
	signer := NewSigner(cfg.SigningKey)

	token, err := signer.SignIDJAG(t.Context(), map[string]any{"sub": "user"})
	require.NoError(t, err)
	header := decodeJOSEHeader(t, token)

	t.Run("typ is oauth-id-jag+jwt", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, oauthproto.JWTTypeIDJAG, header["typ"])
	})

	t.Run("kid is a key in the served JWKS and the signature verifies", func(t *testing.T) {
		t.Parallel()
		kid, ok := header["kid"].(string)
		require.True(t, ok, "header must carry a kid, got %v", header)
		keys := cfg.PublicJWKS().Key(kid)
		require.Len(t, keys, 1, "kid must be in the served JWKS")

		parsed, err := josev4.ParseSignedCompact(token, []josev4.SignatureAlgorithm{josev4.ES256})
		require.NoError(t, err)
		_, err = parsed.Verify(keys[0].Key)
		require.NoError(t, err)
	})
}

func TestSigner_signRefusesTyps(t *testing.T) {
	t.Parallel()

	signer := NewSigner(newTestSigningKey(t))
	typs := []string{
		"", AccessTokenTypeATJWT, "AT+JWT", "At+JWT", "application/at+jwt", "application/AT+JWT",
		"JWT", "jwt", "application/JWT", "application/jwt",
	}
	for _, typ := range typs {
		t.Run(fmt.Sprintf("typ %q is an error", typ), func(t *testing.T) {
			t.Parallel()
			_, err := signer.sign(t.Context(), map[string]any{"sub": "user"}, typ)
			require.Error(t, err)
		})
	}

	t.Run("a non-access-token typ is signed", func(t *testing.T) {
		t.Parallel()
		token, err := signer.sign(t.Context(), map[string]any{"sub": "user"}, "example+jwt")
		require.NoError(t, err)
		assert.Equal(t, "example+jwt", decodeJOSEHeader(t, token)["typ"])
	})
}

func TestSigner_AccessTokenStrategy(t *testing.T) {
	t.Parallel()

	signer := NewSigner(newTestSigningKey(t))

	tests := []struct {
		name    string
		atJWT   bool
		wantTyp string
	}{
		{name: "at+jwt sets typ", atJWT: true, wantTyp: AccessTokenTypeATJWT},
		{name: "default uses JWT typ", atJWT: false, wantTyp: "JWT"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			config := &oauth2.Config{Issuer: "https://issuer.example.com", AccessTokenLifespan: time.Hour}
			strategy, err := signer.AccessTokenStrategy(config, tt.atJWT)
			require.NoError(t, err)

			sess := &hoauth2.JWTSession{
				JWTClaims: &jwt.JWTClaims{Subject: "user"},
				JWTHeader: &jwt.Headers{},
				ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.AccessToken: time.Now().Add(time.Hour)},
			}
			requester := oauth2.NewAccessRequest(sess)
			requester.Client = &oauth2.DefaultClient{ID: "client"}

			token, _, err := strategy.GenerateAccessToken(t.Context(), requester)
			require.NoError(t, err)
			header := decodeJOSEHeader(t, token)
			assert.Equal(t, tt.wantTyp, header["typ"])
			assert.Equal(t, "signer-test-key", header["kid"])
		})
	}
}

func TestSigner_UnusableSigner(t *testing.T) {
	t.Parallel()

	for name, signer := range map[string]*Signer{"nil": nil, "zero value": {}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := signer.SignIDJAG(t.Context(), map[string]any{"sub": "user"})
			require.ErrorIs(t, err, errNoSigner)

			strategy, err := signer.AccessTokenStrategy(&oauth2.Config{}, true)
			require.Error(t, err)
			assert.Nil(t, strategy)
		})
	}
}

func TestInferSigningAlg(t *testing.T) {
	t.Parallel()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p521Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name string
		key  any
		want string
	}{
		{name: "RSA", key: rsaKey, want: "RS256"},
		{name: "EC P-256", key: p256Key, want: "ES256"},
		{name: "EC P-384", key: p384Key, want: "ES384"},
		{name: "EC P-521", key: p521Key, want: "ES512"},
		{name: "Ed25519", key: edKey, want: "EdDSA"},
		{name: "unknown falls back to RS256", key: "not-a-key", want: "RS256"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, inferSigningAlg(tt.key))
		})
	}
}

func TestJWTAccessTokenCoreStrategy_HelpersAndErrors(t *testing.T) {
	t.Parallel()

	key := newTestSigningKey(t)
	key.Algorithm = ""
	key.Use = ""
	signer := NewSigner(key)
	config := &oauth2.Config{Issuer: "https://issuer.example.com", AccessTokenLifespan: time.Hour}
	strategy, err := signer.AccessTokenStrategy(config, false)
	require.NoError(t, err)

	jwtStrat := strategy.(*jwtAccessTokenCoreStrategy)
	assert.False(t, jwtStrat.IsOpaqueAccessToken(t.Context(), "anything"))
	assert.Equal(t, "sig", jwtStrat.AccessTokenSignature(t.Context(), "hdr.pay.sig"))
	assert.Empty(t, jwtStrat.AccessTokenSignature(t.Context(), "not-a-jwt"))

	t.Run("non-JWTSessionContainer session fails", func(t *testing.T) {
		t.Parallel()
		req := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
		_, _, err := strategy.GenerateAccessToken(t.Context(), req)
		require.ErrorContains(t, err, "JWTSessionContainer")
	})

	t.Run("nil JWTClaims fails", func(t *testing.T) {
		t.Parallel()
		req := oauth2.NewAccessRequest(&nilClaimsJWTSession{JWTSession: &hoauth2.JWTSession{}})
		_, _, err := strategy.GenerateAccessToken(t.Context(), req)
		require.ErrorContains(t, err, "JWT claims must not be nil")
	})

	t.Run("ValidateAccessToken rejects expired and malformed tokens", func(t *testing.T) {
		t.Parallel()
		expiredSess := &hoauth2.JWTSession{
			JWTClaims: &jwt.JWTClaims{Subject: "user-1"},
			ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.AccessToken: time.Now().Add(-time.Minute)},
		}
		req := oauth2.NewAccessRequest(expiredSess)
		req.Client = &oauth2.DefaultClient{ID: "client"}
		token, sig, err := strategy.GenerateAccessToken(t.Context(), req)
		require.NoError(t, err)
		assert.Equal(t, sig, jwtStrat.AccessTokenSignature(t.Context(), token))

		err = strategy.ValidateAccessToken(t.Context(), req, token)
		require.ErrorIs(t, err, oauth2.ErrTokenExpired)

		err = strategy.ValidateAccessToken(t.Context(), req, "not.a.valid-jwt")
		var valErr *jwt.ValidationError
		require.ErrorAs(t, err, &valErr)
		assert.True(t, valErr.Has(jwt.ValidationErrorMalformed))
		assert.NotErrorIs(t, err, oauth2.ErrTokenExpired)
	})
}

type nilClaimsJWTSession struct {
	*hoauth2.JWTSession
}

func (*nilClaimsJWTSession) GetJWTClaims() jwt.JWTClaimsContainer {
	return nil
}
