// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testProxyTokenHeader = "Cf-Access-Jwt-Assertion"

func TestExtractTokenFromHeader(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		header    string
		set       map[string]string
		wantToken string
		wantErr   error
	}{
		{
			name:      "default reads Authorization bearer",
			header:    "",
			set:       map[string]string{"Authorization": "Bearer abc"},
			wantToken: "abc",
		},
		{
			name:      "explicit authorization is case-insensitive",
			header:    "authorization",
			set:       map[string]string{"Authorization": "Bearer abc"},
			wantToken: "abc",
		},
		{
			name:    "default rejects raw token",
			header:  "",
			set:     map[string]string{"Authorization": "abc"},
			wantErr: ErrInvalidAuthHeaderFormat,
		},
		{
			name:      "proxy header reads raw JWT",
			header:    testProxyTokenHeader,
			set:       map[string]string{testProxyTokenHeader: "eyJ.raw.jwt"},
			wantToken: "eyJ.raw.jwt",
		},
		{
			name:      "proxy header name is case-insensitive",
			header:    "cf-access-jwt-assertion",
			set:       map[string]string{testProxyTokenHeader: "eyJ.raw.jwt"},
			wantToken: "eyJ.raw.jwt",
		},
		{
			name:    "proxy header ignores Authorization",
			header:  testProxyTokenHeader,
			set:     map[string]string{"Authorization": "Bearer abc"},
			wantErr: ErrTokenHeaderMissing,
		},
		{
			name:      "proxy header value is trimmed",
			header:    testProxyTokenHeader,
			set:       map[string]string{testProxyTokenHeader: "  eyJ.raw.jwt\t"},
			wantToken: "eyJ.raw.jwt",
		},
		{
			name:      "proxy header keeps a Bearer prefix, so validation refuses it",
			header:    testProxyTokenHeader,
			set:       map[string]string{testProxyTokenHeader: "Bearer eyJ.raw.jwt"},
			wantToken: "Bearer eyJ.raw.jwt",
		},
		{
			name:    "proxy header blank value",
			header:  testProxyTokenHeader,
			set:     map[string]string{testProxyTokenHeader: "   "},
			wantErr: ErrTokenHeaderMissing,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			for k, v := range tc.set {
				req.Header.Set(k, v)
			}
			got, err := ExtractTokenFromHeader(req, tc.header)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantToken, got)
		})
	}
}

func TestExtractTokenFromHeader_RepeatedProxyHeader(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Add(testProxyTokenHeader, "eyJ.client.supplied")
	req.Header.Add(testProxyTokenHeader, "eyJ.proxy.appended")
	_, err := ExtractTokenFromHeader(req, testProxyTokenHeader)
	require.ErrorIs(t, err, ErrTokenHeaderRepeated)
}

func TestNewTokenValidator_TokenHeaderValidation(t *testing.T) {
	t.Parallel()

	base := TokenValidatorConfig{
		Issuer:   "https://issuer.example.com",
		Audience: "app-audience",
		JWKSURL:  "https://issuer.example.com/certs",
	}

	tests := []struct {
		name    string
		mutate  func(*TokenValidatorConfig)
		wantErr string
	}{
		{
			name:   "proxy header with audience is accepted",
			mutate: func(c *TokenValidatorConfig) { c.TokenHeader = testProxyTokenHeader },
		},
		{
			name: "proxy header without audience is rejected",
			mutate: func(c *TokenValidatorConfig) {
				c.TokenHeader = testProxyTokenHeader
				c.Audience = ""
			},
			wantErr: "audience is required",
		},
		{
			name:    "invalid header name is rejected",
			mutate:  func(c *TokenValidatorConfig) { c.TokenHeader = "Bad Header" },
			wantErr: "not a valid HTTP header name",
		},
		{
			name: "introspection with proxy header is rejected",
			mutate: func(c *TokenValidatorConfig) {
				c.TokenHeader = testProxyTokenHeader
				c.IntrospectionURL = "https://issuer.example.com/introspect"
			},
			wantErr: "introspection is not supported",
		},
		{
			name: "Authorization header keeps default rules",
			mutate: func(c *TokenValidatorConfig) {
				c.TokenHeader = "Authorization"
				c.Audience = ""
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := base
			tc.mutate(&cfg)
			_, err := NewTokenValidator(context.Background(), cfg)
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestGetAuthenticationMiddleware_ProxyHeaderDisablesResourceMetadata(t *testing.T) {
	t.Parallel()

	cfg := &TokenValidatorConfig{
		Issuer:      "https://issuer.example.com",
		Audience:    "app-audience",
		JWKSURL:     "https://issuer.example.com/certs",
		ResourceURL: "https://mcp.example.com/mcp",
	}

	_, infoHandler, err := GetAuthenticationMiddleware(context.Background(), cfg)
	require.NoError(t, err)
	assert.NotNil(t, infoHandler, "default config serves protected resource metadata")

	cfg.TokenHeader = testProxyTokenHeader
	_, infoHandler, err = GetAuthenticationMiddleware(context.Background(), cfg)
	require.NoError(t, err)
	assert.Nil(t, infoHandler, "proxy header config must not serve protected resource metadata")
}

func TestMiddleware_ProxyTokenHeader(t *testing.T) {
	t.Parallel()

	privateKey, jwksServer, caCertPath := newTestRSAJWKSServer(t)

	// A second key the issuer never published, standing in for a forger.
	forgerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	validator, err := NewTokenValidator(context.Background(), TokenValidatorConfig{
		Issuer:         "test-issuer",
		Audience:       "test-audience",
		JWKSURL:        jwksServer.URL,
		CACertPath:     caCertPath,
		AllowPrivateIP: true,
		ResourceURL:    "https://mcp.example.com/mcp",
		TokenHeader:    testProxyTokenHeader,
	})
	require.NoError(t, err)

	handler := validator.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, ok := IdentityFromContext(r.Context())
		if !ok || identity == nil {
			http.Error(w, "no identity", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(identity.Subject))
	}))

	valid := jwt.MapClaims{
		"iss":   "test-issuer",
		"aud":   "test-audience",
		"exp":   time.Now().Add(time.Hour).Unix(),
		"sub":   "user-123",
		"email": "user@example.com",
	}
	with := func(overrides jwt.MapClaims) jwt.MapClaims {
		c := jwt.MapClaims{}
		for k, v := range valid {
			c[k] = v
		}
		for k, v := range overrides {
			c[k] = v
		}
		return c
	}

	tests := []struct {
		name       string
		headers    func(t *testing.T) map[string]string
		wantStatus int
		wantBody   string
	}{
		{
			name: "valid assertion in proxy header",
			headers: func(t *testing.T) map[string]string {
				t.Helper()
				return map[string]string{testProxyTokenHeader: signTestRS256(t, privateKey, valid)}
			},
			wantStatus: http.StatusOK,
			wantBody:   "user-123",
		},
		{
			name: "surrounding whitespace on the assertion is trimmed",
			headers: func(t *testing.T) map[string]string {
				t.Helper()
				return map[string]string{testProxyTokenHeader: "  " + signTestRS256(t, privateKey, valid) + "\t"}
			},
			wantStatus: http.StatusOK,
			wantBody:   "user-123",
		},
		{
			name: "valid token in Authorization only is refused",
			headers: func(t *testing.T) map[string]string {
				t.Helper()
				return map[string]string{"Authorization": "Bearer " + signTestRS256(t, privateKey, valid)}
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "valid Authorization does not rescue an invalid proxy assertion",
			headers: func(t *testing.T) map[string]string {
				t.Helper()
				return map[string]string{
					"Authorization":      "Bearer " + signTestRS256(t, privateKey, valid),
					testProxyTokenHeader: signTestRS256(t, forgerKey, valid),
				}
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "Bearer prefix in the proxy header is refused",
			headers: func(t *testing.T) map[string]string {
				t.Helper()
				return map[string]string{testProxyTokenHeader: "Bearer " + signTestRS256(t, privateKey, valid)}
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "missing header",
			headers: func(*testing.T) map[string]string {
				return map[string]string{}
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "forged assertion signed with unpublished key",
			headers: func(t *testing.T) map[string]string {
				t.Helper()
				return map[string]string{testProxyTokenHeader: signTestRS256(t, forgerKey, valid)}
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "assertion for another application",
			headers: func(t *testing.T) map[string]string {
				t.Helper()
				return map[string]string{testProxyTokenHeader: signTestRS256(t, privateKey, with(jwt.MapClaims{"aud": "other-app"}))}
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "expired assertion",
			headers: func(t *testing.T) map[string]string {
				t.Helper()
				return map[string]string{testProxyTokenHeader: signTestRS256(t, privateKey,
					with(jwt.MapClaims{"exp": time.Now().Add(-time.Hour).Unix()}))}
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "wrong issuer",
			headers: func(t *testing.T) map[string]string {
				t.Helper()
				return map[string]string{testProxyTokenHeader: signTestRS256(t, privateKey, with(jwt.MapClaims{"iss": "evil"}))}
			},
			wantStatus: http.StatusUnauthorized,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			for k, v := range tc.headers(t) {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			require.Equal(t, tc.wantStatus, rec.Code, rec.Body.String())
			if tc.wantStatus == http.StatusOK {
				assert.Equal(t, tc.wantBody, rec.Body.String())
				return
			}
			challenge := rec.Header().Get("WWW-Authenticate")
			assert.NotEmpty(t, challenge)
			// The proxy owns sign-in: realm or resource_metadata would send a
			// client into a second OAuth flow against this resource.
			assert.NotContains(t, challenge, "resource_metadata")
			assert.NotContains(t, challenge, "realm=")
		})
	}
}

func TestBearerChallengeForTokenHeader(t *testing.T) {
	t.Parallel()

	c := BearerChallenge{
		Realm:       "https://issuer.example.com",
		ResourceURL: "https://mcp.example.com/mcp",
		Scopes:      []string{"openid"},
	}
	assert.Equal(t, c, c.ForTokenHeader(""), "empty header keeps the challenge")
	assert.Equal(t, c, c.ForTokenHeader("authorization"), "Authorization keeps the challenge")
	assert.Equal(t, BearerChallenge{Scopes: []string{"openid"}}, c.ForTokenHeader(testProxyTokenHeader),
		"a proxy header drops realm and resource metadata")
}
