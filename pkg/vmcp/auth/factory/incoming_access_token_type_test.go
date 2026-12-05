// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package factory

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/vmcp/config"
)

func TestNewIncomingAuthMiddleware_RequiredAccessTokenType(t *testing.T) {
	t.Parallel()

	server, privateKey := newTestOIDCServer(t)
	t.Cleanup(server.Close)

	tests := []struct {
		name     string
		require  bool
		typ      string
		wantCode int
	}{
		{name: "required, at+jwt accepted", require: true, typ: "at+jwt", wantCode: http.StatusOK},
		{name: "required, JWT refused", require: true, typ: "JWT", wantCode: http.StatusUnauthorized},
		{name: "required, missing typ refused", require: true, typ: "", wantCode: http.StatusUnauthorized},
		{name: "not required, JWT accepted", typ: "JWT", wantCode: http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.IncomingAuthConfig{
				Type: "oidc",
				OIDC: &config.OIDCConfig{
					Issuer:             server.URL,
					ClientID:           "test-client",
					Audience:           "test-audience",
					InsecureAllowHTTP:  true,
					JwksAllowPrivateIP: true,
				},
			}
			var opts []IncomingAuthOption
			if tt.require {
				opts = append(opts, WithRequiredAccessTokenType())
			}
			authMw, _, _, err := NewIncomingAuthMiddleware(t.Context(), cfg, "test-server", nil, nil, nil, "", opts...)
			require.NoError(t, err)

			handler := authMw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))

			tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
				"iss": server.URL,
				"aud": "test-audience",
				"sub": "test-user",
				"exp": time.Now().Add(time.Hour).Unix(),
			})
			tok.Header["kid"] = testKeyID
			if tt.typ == "" {
				delete(tok.Header, "typ")
			} else {
				tok.Header["typ"] = tt.typ
			}
			tokenString, err := tok.SignedString(privateKey)
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodGet, "/test", nil)
			req.Header.Set("Authorization", "Bearer "+tokenString)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			require.Equal(t, tt.wantCode, rr.Code)
			if tt.wantCode == http.StatusUnauthorized {
				assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `error="invalid_token"`)
			}
		})
	}
}
