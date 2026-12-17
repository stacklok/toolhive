// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package registration

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unsafe"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/oauthproto"
)

func TestValidateDCRRequest_CopiesRedirectURIs(t *testing.T) {
	t.Parallel()

	// encoding/json decodes a repeated member into the same slice, so the
	// first, long list stays in the backing array behind the short one.
	long := make([]string, 0, MaxRedirectURICount*50)
	for i := range cap(long) {
		long = append(long, fmt.Sprintf("http://127.0.0.1/%s%d", strings.Repeat("p", 100), i))
	}
	first, err := json.Marshal(long)
	require.NoError(t, err)
	body := `{"redirect_uris":` + string(first) + `,"redirect_uris":["http://127.0.0.1/callback"]}`
	var req oauthproto.DynamicClientRegistrationRequest
	require.NoError(t, json.Unmarshal([]byte(body), &req))
	require.Len(t, req.RedirectURIs, 1)
	require.Greater(t, cap(req.RedirectURIs), 1, "the decoded slice keeps the first list's backing array")

	validated, dcrErr := ValidateDCRRequest(&req, false, false)
	require.Nil(t, dcrErr)
	assert.Equal(t, []string{"http://127.0.0.1/callback"}, validated.RedirectURIs)
	assert.Equal(t, 1, cap(validated.RedirectURIs), "the validated list must not keep the decoded backing array")
}

func TestValidateScopes_ReturnsAllowlistStrings(t *testing.T) {
	t.Parallel()

	allowed := []string{"openid", "profile"}
	// strings.Fields returns substrings of the padded scope value.
	requested := strings.Fields("openid" + strings.Repeat(" ", 64<<10) + "profile openid")

	scopes, _, dcrErr := ValidateScopes(requested, allowed)
	require.Nil(t, dcrErr)
	require.Equal(t, allowed, scopes)
	for i := range scopes {
		assert.Same(t, unsafe.StringData(allowed[i]), unsafe.StringData(scopes[i]),
			"scope %q must be the allowlist's string, not a substring of the request", scopes[i])
	}
}

func TestCloneJSONWebKeySet_KeepsOnlyKeyMembers(t *testing.T) {
	t.Parallel()

	key := testRSAPublicKey(t)
	cert := &x509.Certificate{Raw: make([]byte, 4096)}
	in := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: key, KeyID: "key-1", Algorithm: string(jose.RS256), Use: "sig",
		Certificates:                []*x509.Certificate{cert},
		CertificateThumbprintSHA1:   make([]byte, 20),
		CertificateThumbprintSHA256: make([]byte, 32),
	}}}

	out := cloneJSONWebKeySet(in)
	require.Len(t, out.Keys, 1)
	assert.Equal(t, jose.JSONWebKey{Key: key, KeyID: "key-1", Algorithm: string(jose.RS256), Use: "sig"}, out.Keys[0])
	assert.Nil(t, cloneJSONWebKeySet(nil))
}

func TestValidateDCRRequest_PrivateKeyJWTDropsCertificates(t *testing.T) {
	t.Parallel()

	validated, dcrErr := ValidateDCRRequest(&oauthproto.DynamicClientRegistrationRequest{
		TokenEndpointAuthMethod:     oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
		TokenEndpointAuthSigningAlg: string(jose.RS256),
		GrantTypes:                  []string{oauthproto.GrantTypeTokenExchange},
		JWKS: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: testRSAPublicKey(t), KeyID: "key-1", Use: "sig",
			Certificates: []*x509.Certificate{{Raw: make([]byte, 4096)}},
		}}},
	}, false, true)
	require.Nil(t, dcrErr)
	require.Len(t, validated.JWKS.Keys, 1)
	assert.Empty(t, validated.JWKS.Keys[0].Certificates)
	assert.Equal(t, "key-1", validated.JWKS.Keys[0].KeyID)
}
