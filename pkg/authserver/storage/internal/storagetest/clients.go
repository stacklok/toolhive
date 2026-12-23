// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package storagetest holds storage test suites and fixtures shared by the
// memory and Redis backends.
package storagetest

import (
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"testing"

	"authelia.com/provider/oauth2"
	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver/internal/oauth2jose"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// StoredPrivateKeyJWTClientCases are stored clients that GetClient must
// recheck against the current private_key_jwt key limits. Shared by the
// memory and Redis backends.
func StoredPrivateKeyJWTClientCases() []struct {
	Name    string
	Keys    []jose.JSONWebKey
	WantErr bool
} {
	key := func(bits, e int) jose.JSONWebKey {
		return jose.JSONWebKey{Key: &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), uint(bits-1)), E: e}, Use: "sig"}
	}
	tooMany := make([]jose.JSONWebKey, 11)
	for i := range tooMany {
		tooMany[i] = key(2048, 65537)
	}
	return []struct {
		Name    string
		Keys    []jose.JSONWebKey
		WantErr bool
	}{
		{"valid key loads", []jose.JSONWebKey{key(2048, 65537)}, false},
		{"oversized modulus", []jose.JSONWebKey{key(8193, 65537)}, true},
		{"oversized exponent", []jose.JSONWebKey{key(2048, 65539)}, true},
		{"too many keys", tooMany, true},
	}
}

// StoredPrivateKeyJWTClient returns a private_key_jwt client with keys.
func StoredPrivateKeyJWTClient(id string, keys []jose.JSONWebKey) *oauth2.DefaultJARClient {
	return &oauth2.DefaultJARClient{
		DefaultClient:               &oauth2.DefaultClient{ID: id},
		TokenEndpointAuthMethod:     oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
		TokenEndpointAuthSigningAlg: "RS256",
		JSONWebKeys:                 oauth2jose.ToProviderKeySet(&jose.JSONWebKeySet{Keys: keys}),
	}
}

// NewConfiguredPrivateKeyJWTClient builds a pre-provisioned private_key_jwt
// client holding a fresh public key.
func NewConfiguredPrivateKeyJWTClient(t *testing.T, id string) oauth2.Client {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	client, err := registration.NewStaticDelegateClient(registration.Config{
		ID:                      id,
		TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
		JSONWebKeys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: &key.PublicKey, KeyID: "k", Use: "sig", Algorithm: string(jose.RS256),
		}}},
		Scopes:   []string{"openid"},
		Audience: []string{"https://mcp.example"},
	})
	require.NoError(t, err)
	return client
}

// RequireKeyRotationOverwrites reconciles two private_key_jwt clients with the
// same ID but different keys and checks the second replaces the first.
func RequireKeyRotationOverwrites(t *testing.T, s storage.Storage) {
	t.Helper()
	ctx := t.Context()
	first := NewConfiguredPrivateKeyJWTClient(t, "broker")
	require.NoError(t, s.ReconcileConfiguredClient(ctx, first))
	rotated := NewConfiguredPrivateKeyJWTClient(t, "broker")
	require.NoError(t, s.ReconcileConfiguredClient(ctx, rotated))

	got, err := s.GetClient(ctx, "broker")
	require.NoError(t, err)
	assert.False(t, registration.DCRIssued(got))
	authClient, ok := got.(oauth2.AuthenticationMethodClient)
	require.True(t, ok)
	assert.Equal(t, oauthproto.TokenEndpointAuthMethodPrivateKeyJWT, authClient.GetTokenEndpointAuthMethod())
	assert.Equal(t, rotated.(oauth2.AuthenticationMethodClient).GetJSONWebKeys().Keys[0].Key, authClient.GetJSONWebKeys().Keys[0].Key)
}

// RequireSecretClientShapes round-trips an unpinned and a client_secret_post
// pinned delegate client, then reconciles the same ID from unpinned to pinned
// and checks the stored row switches shape.
func RequireSecretClientShapes(t *testing.T, s storage.Storage) {
	t.Helper()
	ctx := t.Context()
	build := func(id, method string) oauth2.Client {
		client, err := registration.NewStaticDelegateClient(registration.Config{
			ID:                      id,
			Secret:                  "a-delegate-secret-of-sufficient-length",
			TokenEndpointAuthMethod: method,
			Scopes:                  []string{"openid"},
			Audience:                []string{"https://mcp.example"},
		})
		require.NoError(t, err)
		return client
	}

	require.NoError(t, s.ReconcileConfiguredClient(ctx, build("unpinned", "")))
	require.NoError(t, s.ReconcileConfiguredClient(ctx, build("pinned", oauthproto.TokenEndpointAuthMethodClientSecretPost)))

	unpinned, err := s.GetClient(ctx, "unpinned")
	require.NoError(t, err)
	assert.NotImplements(t, (*oauth2.AuthenticationMethodClient)(nil), unpinned)
	assert.NotEmpty(t, registration.ClientSecretHash(unpinned.GetClientSecret()))
	assert.False(t, registration.DCRIssued(unpinned))

	pinned, err := s.GetClient(ctx, "pinned")
	require.NoError(t, err)
	assert.Implements(t, (*oauth2.AuthenticationMethodClient)(nil), pinned)
	assert.Equal(t, oauthproto.TokenEndpointAuthMethodClientSecretPost,
		pinned.(oauth2.AuthenticationMethodClient).GetTokenEndpointAuthMethod())
	assert.NotEmpty(t, registration.ClientSecretHash(pinned.GetClientSecret()))
	assert.False(t, registration.DCRIssued(pinned))

	require.NoError(t, s.ReconcileConfiguredClient(ctx, build("unpinned", oauthproto.TokenEndpointAuthMethodClientSecretPost)))
	switched, err := s.GetClient(ctx, "unpinned")
	require.NoError(t, err)
	assert.Implements(t, (*oauth2.AuthenticationMethodClient)(nil), switched)
	assert.Equal(t, oauthproto.TokenEndpointAuthMethodClientSecretPost,
		switched.(oauth2.AuthenticationMethodClient).GetTokenEndpointAuthMethod())
	assert.NotEmpty(t, registration.ClientSecretHash(switched.GetClientSecret()))
}
