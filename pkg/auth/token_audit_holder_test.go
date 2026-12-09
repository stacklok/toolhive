// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/auth/upstreamtoken"
	upstreamtokenmocks "github.com/stacklok/toolhive/pkg/auth/upstreamtoken/mocks"
	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
)

func TestMiddleware_PublishesIdentityToAuditHolderAfterLoad(t *testing.T) {
	t.Parallel()

	const (
		issuer   = "test-issuer"
		audience = "test-audience"
	)
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	key, err := jwk.Import[jwk.Key](&privateKey.PublicKey)
	require.NoError(t, err)
	require.NoError(t, key.Set(jwk.KeyIDKey, testKeyID))
	require.NoError(t, key.Set(jwk.AlgorithmKey, "RS256"))
	require.NoError(t, key.Set(jwk.KeyUsageKey, "sig"))
	keySet := jwk.NewSet()
	require.NoError(t, keySet.AddKey(key))
	jwksServer, caCertPath := createTestJWKSServer(t, keySet)
	t.Cleanup(jwksServer.Close)

	tests := []struct {
		name       string
		creds      map[string]upstreamtoken.UpstreamCredential
		failed     map[string]error
		readerErr  error
		wantStatus int
		wantServed bool
	}{
		{name: "storage error", readerErr: errors.New("redis down"), wantStatus: http.StatusServiceUnavailable},
		{
			name:       "failed provider",
			failed:     map[string]error{"github": upstreamtoken.ErrRefreshFailed},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "success",
			creds:      map[string]upstreamtoken.UpstreamCredential{"github": {AccessToken: "gh"}},
			wantStatus: http.StatusOK,
			wantServed: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			reader := upstreamtokenmocks.NewMockTokenReader(gomock.NewController(t))
			reader.EXPECT().GetAllUpstreamCredentials(gomock.Any(), "tsid-1").Return(tt.creds, tt.failed, tt.readerErr)
			v, vErr := NewTokenValidator(context.Background(), TokenValidatorConfig{
				Issuer: issuer, Audience: audience, JWKSURL: jwksServer.URL,
				ClientID: "c", CACertPath: caCertPath, AllowPrivateIP: true,
			}, WithUpstreamTokenReader(reader))
			require.NoError(t, vErr)
			require.NoError(t, v.ensureJWKSRegistered(context.Background()))

			tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
				"iss": issuer, "sub": "alice", "aud": audience,
				"exp": time.Now().Add(time.Hour).Unix(), claimnames.TokenSessionIDKey: "tsid-1",
			})
			tok.Header["kid"] = testKeyID
			signed, sErr := tok.SignedString(privateKey)
			require.NoError(t, sErr)

			var served *Identity
			h := v.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				served, _ = IdentityFromContext(r.Context())
			}))
			holder := &IdentityHolder{}
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Authorization", "Bearer "+signed)
			req = req.WithContext(WithIdentityHolder(req.Context(), holder))
			rr := httptest.NewRecorder()

			h.ServeHTTP(rr, req)

			require.Equal(t, tt.wantStatus, rr.Code)
			require.NotNil(t, holder.Identity)
			require.Equal(t, "alice", holder.Identity.Subject)
			if tt.wantServed {
				require.Same(t, served, holder.Identity)
			} else {
				require.Nil(t, served)
			}
		})
	}
}
