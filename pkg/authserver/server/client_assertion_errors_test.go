// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	providerjose "authelia.com/provider/jose"
	"authelia.com/provider/oauth2"
	oauth2jwt "authelia.com/provider/oauth2/token/jwt"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	assertionTestIssuer   = "https://auth.example.com"
	assertionTestTokenURL = "https://auth.example.com/oauth/token"
	assertionTestClientID = "assertion-client"
	assertionTestKeyID    = "client-key-1"
)

// assertionStore is the slice of oauth2.Storage that client authentication
// with a private_key_jwt assertion touches.
type assertionStore struct {
	oauth2.Storage // unused methods panic if reached
	client         oauth2.Client
	clients        map[string]oauth2.Client // when set, GetClient looks ids up here
	// The first GetClient call is fosite's own lookup; later calls come from the clock skew fallback.
	laterClient    oauth2.Client // returned by GetClient after its first call
	getClientErr   error         // returned by GetClient after its first call
	onValid        func()        // runs in ClientAssertionJWTValid, like a slow lookup and jti check
	getClientCalls int
	seen           map[string]struct{}
	setExp         map[string]time.Time
	setErr         error
	recordSetErr   bool  // report setErr as a storage failure, like RedisStorage
	validErr       error // returned by ClientAssertionJWTValid
	recordValidErr bool  // report validErr as a storage failure, like RedisStorage
	validCalls     int
}

func (s *assertionStore) GetClient(_ context.Context, id string) (oauth2.Client, error) {
	s.getClientCalls++
	if s.getClientCalls > 1 {
		if s.getClientErr != nil {
			return nil, s.getClientErr
		}
		if s.laterClient != nil {
			return s.laterClient, nil
		}
	}
	if s.clients != nil {
		c, ok := s.clients[id]
		if !ok {
			return nil, oauth2.ErrNotFound
		}
		return c, nil
	}
	return s.client, nil
}

func (s *assertionStore) ClientAssertionJWTValid(ctx context.Context, _, jti string) error {
	s.validCalls++
	if s.onValid != nil {
		s.onValid()
	}
	if s.validErr != nil {
		if s.recordValidErr {
			RecordClientAssertionStoreFailure(ctx, s.validErr)
		}
		return s.validErr
	}
	if _, ok := s.seen[jti]; ok {
		return oauth2.ErrJTIKnown
	}
	return nil
}

func (s *assertionStore) SetClientAssertionJWT(ctx context.Context, _, jti string, exp time.Time) error {
	if s.setErr != nil {
		if s.recordSetErr {
			RecordClientAssertionStoreFailure(ctx, s.setErr)
		}
		return s.setErr
	}
	s.seen[jti] = struct{}{}
	if s.setExp != nil {
		s.setExp[jti] = exp
	}
	return nil
}

func TestClientAssertionErrorStrategy(t *testing.T) {
	t.Parallel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	now := time.Now()
	valid := func(_ *jwt.Claims) {}
	storageDown := errors.New("redis: connection refused")

	tests := []struct {
		name         string
		mutate       func(*jwt.Claims)
		kid          string
		signingKey   *ecdsa.PrivateKey
		reuse        bool
		setErr       error
		validErr     error
		recordErr    bool
		recordSetErr bool
		noAssert     bool   // client_assertion_type set, client_assertion empty
		wantErr      string // empty means authentication succeeds
		wantStatus   int
	}{
		{name: "valid assertion authenticates", mutate: valid},
		{
			name:    "expired assertion",
			mutate:  func(c *jwt.Claims) { c.Expiry = jwt.NewNumericDate(now.Add(-time.Hour)) },
			wantErr: "invalid_client", wantStatus: http.StatusUnauthorized,
		},
		{
			name:    "assertion issued in the future",
			mutate:  func(c *jwt.Claims) { c.IssuedAt = jwt.NewNumericDate(now.Add(time.Hour)) },
			wantErr: "invalid_client", wantStatus: http.StatusUnauthorized,
		},
		{
			name:    "assertion not valid yet",
			mutate:  func(c *jwt.Claims) { c.NotBefore = jwt.NewNumericDate(now.Add(time.Hour)) },
			wantErr: "invalid_client", wantStatus: http.StatusUnauthorized,
		},
		{
			name:    "reused jti",
			mutate:  valid,
			reuse:   true,
			wantErr: "invalid_client", wantStatus: http.StatusUnauthorized,
		},
		{
			name:    "unknown key id",
			mutate:  valid,
			kid:     "no-such-key",
			wantErr: "invalid_client", wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "signed with another key",
			mutate:     valid,
			signingKey: otherKey,
			wantErr:    "invalid_client", wantStatus: http.StatusUnauthorized,
		},
		{
			name:    "wrong audience",
			mutate:  func(c *jwt.Claims) { c.Audience = jwt.Audience{"https://elsewhere.example.com"} },
			wantErr: "invalid_client", wantStatus: http.StatusUnauthorized,
		},
		{
			name:     "jti check backend failure is a server error",
			mutate:   valid,
			validErr: storageDown, recordErr: true,
			wantErr: "server_error", wantStatus: http.StatusInternalServerError,
		},
		{
			name:   "jti record backend failure is a server error",
			mutate: valid,
			setErr: storageDown, recordSetErr: true,
			wantErr: "server_error", wantStatus: http.StatusInternalServerError,
		},
		{
			name:     "jti known without a recorded failure stays invalid_client",
			mutate:   valid,
			validErr: oauth2.ErrJTIKnown,
			wantErr:  "invalid_client", wantStatus: http.StatusUnauthorized,
		},
		{
			name:     "missing client_assertion is invalid_request",
			mutate:   valid,
			noAssert: true,
			wantErr:  "invalid_request", wantStatus: http.StatusBadRequest,
		},
		{
			name:    "storage failure is not an authentication verdict",
			mutate:  valid,
			setErr:  storageDown,
			wantErr: storageDown.Error(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			store := &assertionStore{
				seen:   map[string]struct{}{},
				setErr: tt.setErr, recordSetErr: tt.recordSetErr, validErr: tt.validErr, recordValidErr: tt.recordErr,
				client: &oauth2.DefaultJARClient{
					DefaultClient: &oauth2.DefaultClient{ID: assertionTestClientID},
					JSONWebKeys: &providerjose.JSONWebKeySet{Keys: []providerjose.JSONWebKey{{
						Key: &key.PublicKey, KeyID: assertionTestKeyID, Use: "sig", Algorithm: "ES256",
					}}},
					TokenEndpointAuthMethod:     "private_key_jwt",
					TokenEndpointAuthSigningAlg: "ES256",
				},
			}
			cfg := &oauth2.Config{
				Issuer:                               assertionTestIssuer,
				EndpointURLs:                         oauth2.EndpointURLs{Token: assertionTestTokenURL},
				DisableClientAssertionIssuerAudience: true,
				JWTClockSkew:                         -1,
			}
			cfg.JWTStrategy = &oauth2jwt.DefaultStrategy{Config: cfg}
			defaultStrategy := &oauth2.DefaultClientAuthenticationStrategy{Store: store, Config: cfg}
			strategy := newClientAssertionErrorStrategy(newClientAssertionAudienceStrategy(
				newClientAssertionClockSkewStrategy(defaultStrategy, store,
					func() time.Time { return now }, true),
				cfg.Issuer))

			claims := jwt.Claims{
				Issuer:   assertionTestClientID,
				Subject:  assertionTestClientID,
				Audience: jwt.Audience{assertionTestIssuer},
				ID:       "jti-" + tt.name,
				IssuedAt: jwt.NewNumericDate(now),
				Expiry:   jwt.NewNumericDate(now.Add(time.Minute)),
			}
			tt.mutate(&claims)
			if tt.reuse {
				store.seen[claims.ID] = struct{}{}
			}
			kid := assertionTestKeyID
			if tt.kid != "" {
				kid = tt.kid
			}
			signer := key
			if tt.signingKey != nil {
				signer = tt.signingKey
			}
			assertion := signAssertion(t, signer, kid, claims)

			if tt.noAssert {
				assertion = ""
			}
			form := url.Values{
				"client_assertion_type": {privateKeyJWTAssertionType},
				"client_assertion":      {assertion},
			}
			req := httptest.NewRequest(http.MethodPost, assertionTestTokenURL, strings.NewReader(form.Encode()))

			ctx := context.Background()
			client, _, err := strategy.AuthenticateClient(ctx, req, form, cfg.GetTokenEndpointClientAuthStrategy(ctx))
			if tt.wantErr == "" {
				require.NoError(t, err)
				assert.Equal(t, assertionTestClientID, client.GetID())
				return
			}
			require.Error(t, err)
			var rfcErr *oauth2.RFC6749Error
			if tt.wantStatus == 0 {
				if errors.As(err, &rfcErr) {
					assert.Equal(t, oauth2.ErrServerError.ErrorField, rfcErr.ErrorField,
						"storage errors must not be rewritten into an authentication verdict: %v", err)
					assert.Equal(t, http.StatusInternalServerError, rfcErr.CodeField)
				}
				assert.ErrorIs(t, err, tt.setErr)
				return
			}
			require.ErrorAs(t, err, &rfcErr)
			assert.Equal(t, tt.wantErr, rfcErr.ErrorField)
			assert.Equal(t, tt.wantStatus, rfcErr.CodeField)
		})
	}
}

func TestClientAssertionErrorStrategy_IgnoresOtherAuthentication(t *testing.T) {
	t.Parallel()

	want := oauth2.ErrInvalidRequest.WithHint("untouched")
	strategy := newClientAssertionErrorStrategy(&stubClientAuthStrategy{
		authFunc: func(context.Context, *http.Request, url.Values, oauth2.EndpointClientAuthStrategy) (oauth2.Client, string, error) {
			return nil, "", want
		},
	})

	form := url.Values{"client_id": {"c"}}
	ctx := context.Background()
	_, _, err := strategy.AuthenticateClient(ctx, httptest.NewRequest(http.MethodPost, "/", nil), form, (&oauth2.Config{}).GetTokenEndpointClientAuthStrategy(ctx))
	assert.Same(t, want, err)
}

func signAssertion(t *testing.T, key *ecdsa.PrivateKey, kid string, claims jwt.Claims) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), kid))
	require.NoError(t, err)
	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)
	return token
}
