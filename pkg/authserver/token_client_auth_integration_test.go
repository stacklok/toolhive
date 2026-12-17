// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

const clientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

type rawTokenResponse struct {
	status    int
	rawBody   string
	body      map[string]any
	challenge string
}

func postRawTokenRequest(
	t *testing.T,
	serverURL string,
	params url.Values,
	mutate func(*http.Request),
) rawTokenResponse {
	t.Helper()

	req, err := http.NewRequest(http.MethodPost, serverURL+"/oauth/token", strings.NewReader(params.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if mutate != nil {
		mutate(req)
	}

	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(raw, &decoded), "token response must be JSON: %s", string(raw))

	return rawTokenResponse{
		status:    resp.StatusCode,
		rawBody:   string(raw),
		body:      decoded,
		challenge: resp.Header.Get("WWW-Authenticate"),
	}
}

func assertNoTokensIssued(t *testing.T, body map[string]any) {
	t.Helper()
	assert.NotContains(t, body, "access_token")
	assert.NotContains(t, body, "refresh_token")
	assert.NotContains(t, body, "id_token")
}

// TestIntegration_TokenEndpoint_ClientAuthErrors pins token-endpoint client
// authentication error responses across both memory and Redis stores:
//   - absent credentials return 400 invalid_client with no WWW-Authenticate
//     header (RFC 6749 §5.2 / RFC 9110 §15.5.2);
//   - failed HTTP Basic returns 401 invalid_client with a Basic challenge;
//   - failed form-secret auth returns 401 invalid_client with no challenge,
//     and an unknown client produces the exact same wire body as a wrong
//     secret (anti-enumeration);
//   - failed private_key_jwt client_assertion returns 401 invalid_client with
//     no challenge.
func TestIntegration_TokenEndpoint_ClientAuthErrors(t *testing.T) {
	t.Parallel()

	registeredKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	wrongKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	wrongSigner, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: wrongKey},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "auth-test-key"),
	)
	require.NoError(t, err)

	const (
		basicClientID     = "client-auth-basic-client"
		postClientID      = "client-auth-post-client"
		sharedSecretValue = "client-auth-secret-value-well-above-minimum-length"
		jwtClientID       = "client-auth-jwt-client"
	)

	basicClient, err := registration.New(registration.Config{
		ID:                      basicClientID,
		Secret:                  sharedSecretValue,
		RedirectURIs:            []string{testConfidentialRedirectURI},
		GrantTypes:              []string{oauthproto.GrantTypeTokenExchange},
		Scopes:                  []string{"openid", "profile"},
		Audience:                []string{testAudience},
		TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretBasic,
	})
	require.NoError(t, err)

	postClient, err := registration.New(registration.Config{
		ID:                      postClientID,
		Secret:                  sharedSecretValue,
		RedirectURIs:            []string{testConfidentialRedirectURI},
		GrantTypes:              []string{oauthproto.GrantTypeTokenExchange},
		Scopes:                  []string{"openid", "profile"},
		Audience:                []string{testAudience},
		TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretPost,
	})
	require.NoError(t, err)

	jwtClient, err := registration.New(registration.Config{
		ID:                                jwtClientID,
		RedirectURIs:                      []string{testConfidentialRedirectURI},
		GrantTypes:                        []string{oauthproto.GrantTypeTokenExchange},
		Scopes:                            []string{"openid", "profile"},
		Audience:                          []string{testAudience},
		TokenEndpointAuthMethod:           oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
		TokenEndpointAuthSigningAlgorithm: string(jose.RS256),
		JSONWebKeys: &jose.JSONWebKeySet{
			Keys: []jose.JSONWebKey{{
				Key:       registeredKey.Public(),
				KeyID:     "auth-test-key",
				Algorithm: string(jose.RS256),
				Use:       "sig",
			}},
		},
	})
	require.NoError(t, err)

	for _, backend := range refreshReuseBackends() {
		t.Run(backend.name, func(t *testing.T) {
			t.Parallel()

			opts := append([]testServerOption{
				withExtraClient(basicClient),
				withExtraClient(postClient),
				withExtraClient(jwtClient),
			}, backend.opts...)
			ts := setupTestServerWithMockOIDC(t, startMockOIDC(t), opts...).testServer

			now := time.Now()
			baseForm := func() url.Values {
				return url.Values{
					"grant_type":         {oauthproto.GrantTypeTokenExchange},
					"subject_token":      {"unused-subject-token"},
					"subject_token_type": {oauthproto.TokenTypeAccessToken},
					"scope":              {"openid"},
					"audience":           {testAudience},
				}
			}

			t.Run("missing credentials returns 400 invalid_client without challenge", func(t *testing.T) {
				t.Parallel()

				res := postRawTokenRequest(t, ts.Server.URL, baseForm(), nil)
				assert.Equal(t, http.StatusBadRequest, res.status, res.rawBody)
				assert.Equal(t, "invalid_client", res.body["error"])
				assert.Empty(t, res.challenge)
				assertNoTokensIssued(t, res.body)
			})

			t.Run("failed HTTP Basic returns 401 invalid_client with Basic challenge", func(t *testing.T) {
				t.Parallel()

				res := postRawTokenRequest(t, ts.Server.URL, baseForm(), func(req *http.Request) {
					req.SetBasicAuth(basicClientID, "wrong-secret")
				})
				assert.Equal(t, http.StatusUnauthorized, res.status, res.rawBody)
				assert.Equal(t, "invalid_client", res.body["error"])
				assert.True(t, strings.HasPrefix(res.challenge, "Basic "), "WWW-Authenticate: %q", res.challenge)
				assertNoTokensIssued(t, res.body)
			})

			t.Run("failed form secret matches unknown client wire body", func(t *testing.T) {
				t.Parallel()

				wrongSecretForm := baseForm()
				wrongSecretForm.Set("client_id", postClientID)
				wrongSecretForm.Set("client_secret", "wrong-secret")
				wrongSecret := postRawTokenRequest(t, ts.Server.URL, wrongSecretForm, nil)

				unknownClientForm := baseForm()
				unknownClientForm.Set("client_id", "nonexistent-client-id")
				unknownClientForm.Set("client_secret", "wrong-secret")
				unknownClient := postRawTokenRequest(t, ts.Server.URL, unknownClientForm, nil)

				for _, res := range []rawTokenResponse{wrongSecret, unknownClient} {
					assert.Equal(t, http.StatusUnauthorized, res.status, res.rawBody)
					assert.Equal(t, "invalid_client", res.body["error"])
					assert.Empty(t, res.challenge)
					assertNoTokensIssued(t, res.body)
				}
				assert.Equal(t, wrongSecret.rawBody, unknownClient.rawBody,
					"unknown client and wrong form secret must return identical wire bodies")
			})

			t.Run("failed client_assertion returns 401 invalid_client without challenge", func(t *testing.T) {
				t.Parallel()

				badAssertion, signErr := jwt.Signed(wrongSigner).Claims(jwt.Claims{
					Issuer:   jwtClientID,
					Subject:  jwtClientID,
					Audience: jwt.Audience{testIssuer},
					Expiry:   jwt.NewNumericDate(now.Add(2 * time.Minute)),
					IssuedAt: jwt.NewNumericDate(now),
					ID:       "bad-assertion-jti-" + backend.name,
				}).Serialize()
				require.NoError(t, signErr)

				form := baseForm()
				form.Set("client_id", jwtClientID)
				form.Set("client_assertion_type", clientAssertionTypeJWTBearer)
				form.Set("client_assertion", badAssertion)

				res := postRawTokenRequest(t, ts.Server.URL, form, nil)
				assert.Equal(t, http.StatusUnauthorized, res.status, res.rawBody)
				assert.Equal(t, "invalid_client", res.body["error"])
				assert.Empty(t, res.challenge)
				assertNoTokensIssued(t, res.body)
			})
		})
	}
}
