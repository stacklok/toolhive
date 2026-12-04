// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oauthproto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- x5t is a SHA-1 thumbprint by definition
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// selfSignedCertWithPaddedDER returns a certificate whose DER length is not a
// multiple of three, so its standard base64 form in x5c ends in "=".
func selfSignedCertWithPaddedDER(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	for range 10 {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "jwks-test"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}, &x509.Certificate{}, &key.PublicKey, key)
		require.NoError(t, err)
		if len(der)%3 == 0 {
			continue
		}
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert, key
	}
	t.Fatal("could not build a certificate with padded base64")
	return nil, nil
}

func TestUnmarshalJWKS(t *testing.T) {
	t.Parallel()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	n := base64.URLEncoding.EncodeToString(rsaKey.N.Bytes())
	require.True(t, strings.HasSuffix(n, "="))
	rsaJWKS := func(nValue string) string {
		return fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":"k1","n":%q,"e":"AQAB"}]}`, nValue)
	}

	cert, certKey := selfSignedCertWithPaddedDER(t)
	sum1 := sha1.Sum(cert.Raw) // #nosec G401
	sum256 := sha256.Sum256(cert.Raw)
	x5c := base64.StdEncoding.EncodeToString(cert.Raw)
	require.True(t, strings.HasSuffix(x5c, "="))
	x := base64.URLEncoding.EncodeToString(certKey.X.FillBytes(make([]byte, 32)))
	y := base64.URLEncoding.EncodeToString(certKey.Y.FillBytes(make([]byte, 32)))
	certJWKS := fmt.Sprintf(`{"keys":[{"kty":"EC","crv":"P-256","x":%q,"y":%q,"x5c":[%q],"x5t":%q,"x5t#S256":%q}]}`,
		x, y, x5c,
		base64.URLEncoding.EncodeToString(sum1[:]),
		base64.URLEncoding.EncodeToString(sum256[:]))

	rsaKeyMatches := func(t *testing.T, got *jose.JSONWebKeySet) {
		t.Helper()
		assert.True(t, rsaKey.PublicKey.Equal(got.Keys[0].Key))
	}

	tests := []struct {
		name    string
		input   string
		wantErr bool
		check   func(t *testing.T, got *jose.JSONWebKeySet)
	}{
		{name: "padded RSA modulus", input: rsaJWKS(n), check: rsaKeyMatches},
		{name: "unpadded RSA modulus", input: rsaJWKS(strings.TrimRight(n, "=")), check: rsaKeyMatches},
		{
			name:  "padded EC coordinates, thumbprints and untouched x5c",
			input: certJWKS,
			check: func(t *testing.T, got *jose.JSONWebKeySet) {
				t.Helper()
				assert.True(t, certKey.PublicKey.Equal(got.Keys[0].Key))
				require.Len(t, got.Keys[0].Certificates, 1)
				assert.True(t, cert.Equal(got.Keys[0].Certificates[0]))
				assert.Equal(t, sum1[:], got.Keys[0].CertificateThumbprintSHA1)
				assert.Equal(t, sum256[:], got.Keys[0].CertificateThumbprintSHA256)
			},
		},
		{
			name: "null private member leaves a public key public",
			input: fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":"k1","n":%q,"e":"AQAB","d":null}]}`,
				strings.TrimRight(n, "=")),
			check: func(t *testing.T, got *jose.JSONWebKeySet) {
				t.Helper()
				require.Len(t, got.Keys, 1)
				assert.True(t, got.Keys[0].IsPublic())
				rsaKeyMatches(t, got)
			},
		},
		{name: "invalid base64url is rejected", input: rsaJWKS("!!!="), wantErr: true},
		{name: "not JSON is rejected", input: "not json", wantErr: true},
		{name: "non-string member is rejected", input: `{"keys":[{"kty":"RSA","n":5,"e":"AQAB"}]}`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := UnmarshalJWKS([]byte(tt.input))
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Len(t, got.Keys, 1)
			assert.True(t, got.Keys[0].Valid())
			tt.check(t, got)
		})
	}
}

func TestIsPaddedJWKMember(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		want bool
	}{
		{"n", true},
		{"N", false},
		{"x5t#S256", true},
		{"X5t#S256", false},
		{"x5c", false},
		{"kid", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, isPaddedJWKMember(tt.name))
		})
	}
}

func TestDynamicClientRegistrationRequest_UnmarshalJSON_JWKS(t *testing.T) {
	t.Parallel()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	n := base64.URLEncoding.EncodeToString(rsaKey.N.Bytes())
	require.True(t, strings.HasSuffix(n, "="))

	tests := []struct {
		name    string
		body    string
		wantKey bool
		wantErr bool
	}{
		{
			name:    "padded jwks",
			body:    fmt.Sprintf(`{"client_name":"c","scope":"a b","jwks":{"keys":[{"kty":"RSA","n":%q,"e":"AQAB"}]}}`, n),
			wantKey: true,
		},
		{name: "no jwks", body: `{"client_name":"c"}`},
		{name: "null jwks", body: `{"client_name":"c","jwks":null}`},
		{name: "malformed jwks", body: `{"client_name":"c","jwks":{"keys":[{"kty":"RSA","n":"!!!=","e":"AQAB"}]}}`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var req DynamicClientRegistrationRequest
			err := json.Unmarshal([]byte(tt.body), &req)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "c", req.ClientName)
			if !tt.wantKey {
				assert.Nil(t, req.JWKS)
				return
			}
			assert.Equal(t, ScopeList{"a", "b"}, req.Scopes)
			require.NotNil(t, req.JWKS)
			require.Len(t, req.JWKS.Keys, 1)
			assert.True(t, rsaKey.PublicKey.Equal(req.JWKS.Keys[0].Key))
		})
	}
}

// TestUnmarshalJWKS_RejectsPrivateMembers pins that a key carrying private or
// symmetric key material is refused before go-jose parses it: go-jose
// validates and precomputes a private RSA key while decoding, which costs far
// more than the public-key checks callers run afterwards.
func TestUnmarshalJWKS_RejectsPrivateMembers(t *testing.T) {
	t.Parallel()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	privateJWK, err := json.Marshal(jose.JSONWebKey{Key: rsaKey, Use: "sig"})
	require.NoError(t, err)
	publicJWK, err := json.Marshal(jose.JSONWebKey{Key: &rsaKey.PublicKey, Use: "sig"})
	require.NoError(t, err)
	n := base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes())

	tests := []struct {
		name string
		key  string
	}{
		{name: "valid private RSA key", key: string(privateJWK)},
		// go-jose would fail on the malformed value with its own error, so
		// getting ErrPrivateJWKMember shows the check runs first.
		{name: "malformed d", key: fmt.Sprintf(`{"kty":"RSA","n":%q,"e":"AQAB","d":"!!!"}`, n)},
		{name: "p", key: fmt.Sprintf(`{"kty":"RSA","n":%q,"e":"AQAB","p":"AQAB"}`, n)},
		{name: "q", key: fmt.Sprintf(`{"kty":"RSA","n":%q,"e":"AQAB","q":"AQAB"}`, n)},
		{name: "dp", key: fmt.Sprintf(`{"kty":"RSA","n":%q,"e":"AQAB","dp":"AQAB"}`, n)},
		{name: "dq", key: fmt.Sprintf(`{"kty":"RSA","n":%q,"e":"AQAB","dq":"AQAB"}`, n)},
		{name: "qi", key: fmt.Sprintf(`{"kty":"RSA","n":%q,"e":"AQAB","qi":"AQAB"}`, n)},
		{name: "oth", key: fmt.Sprintf(`{"kty":"RSA","n":%q,"e":"AQAB","oth":[]}`, n)},
		{name: "symmetric k", key: `{"kty":"oct","k":"c2VjcmV0"}`},
		{name: "AKP priv", key: `{"kty":"AKP","alg":"ML-DSA-44","pub":"AQAB","priv":"AQAB"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			jwks, err := UnmarshalJWKS([]byte(`{"keys":[` + string(publicJWK) + `,` + tt.key + `]}`))
			require.ErrorIs(t, err, ErrPrivateJWKMember)
			assert.Nil(t, jwks)
		})
	}

	jwks, err := UnmarshalJWKS([]byte(`{"keys":[` + string(publicJWK) + `]}`))
	require.NoError(t, err)
	require.Len(t, jwks.Keys, 1)
	assert.True(t, jwks.Keys[0].IsPublic())
}

func TestDynamicClientRegistrationRequest_UnmarshalJSON_JWKSSizeLimit(t *testing.T) {
	t.Parallel()

	// jwksOfSize returns a JWKS document of exactly size bytes whose only
	// key is a syntactically valid EC public key padded with a kid.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	jwksOfSize := func(size int) string {
		key, err := json.Marshal(jose.JSONWebKey{Key: &ecKey.PublicKey, Use: "sig"})
		require.NoError(t, err)
		empty := `{"keys":[` + strings.TrimSuffix(string(key), "}") + `,"kid":""}]}`
		return `{"keys":[` + strings.TrimSuffix(string(key), "}") +
			`,"kid":"` + strings.Repeat("k", size-len(empty)) + `"}]}`
	}

	tests := []struct {
		name    string
		size    int
		wantErr bool
	}{
		{name: "at the limit", size: MaxInlineJWKSSize},
		{name: "one byte over the limit", size: MaxInlineJWKSSize + 1, wantErr: true},
	}
	// The limit must fit the largest key set a private_key_jwt registration
	// accepts: ten 8192-bit RSA public keys with kid, use and alg.
	bigKey := fmt.Sprintf(`{"kty":"RSA","kid":%q,"use":"sig","alg":"RS256","n":%q,"e":"AQAB"}`,
		strings.Repeat("k", 64), base64.RawURLEncoding.EncodeToString(make([]byte, 8192/8)))
	assert.LessOrEqual(t, len(`{"keys":[`+strings.Repeat(bigKey+",", 9)+bigKey+`]}`), MaxInlineJWKSSize)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			jwks := jwksOfSize(tt.size)
			require.Len(t, jwks, tt.size)
			var req DynamicClientRegistrationRequest
			err := json.Unmarshal([]byte(`{"client_name":"c","jwks":`+jwks+`}`), &req)
			if tt.wantErr {
				require.ErrorIs(t, err, ErrInlineJWKSTooLarge)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, req.JWKS)
			assert.Len(t, req.JWKS.Keys, 1)
		})
	}
}
