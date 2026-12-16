// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// compactWithHeaderLength returns a compact JWS whose base64url protected
// header is exactly n characters. n must be a multiple of 4. The signature is
// a placeholder: parsing does not verify it.
func compactWithHeaderLength(t *testing.T, n int) string {
	t.Helper()
	const prefix, suffix = `{"alg":"ES256","typ":"JWT","kid":"`, `"}`
	header := prefix + strings.Repeat("k", n/4*3-len(prefix)-len(suffix)) + suffix
	enc := base64.RawURLEncoding
	encoded := enc.EncodeToString([]byte(header))
	require.Len(t, encoded, n)
	return encoded + "." + enc.EncodeToString([]byte(`{"iss":"https://idp.example.com"}`)) + ".c2ln"
}

func TestParseSignedJWT_HeaderLengthLimit(t *testing.T) {
	t.Parallel()

	atLimit := compactWithHeaderLength(t, oauthproto.MaxJWSHeaderLength)
	overLimit := compactWithHeaderLength(t, oauthproto.MaxJWSHeaderLength+4)

	parsed, err := server.ParseSignedJWT(atLimit)
	require.NoError(t, err)
	require.Len(t, parsed.Headers, 1)

	_, err = server.ParseSignedJWT(overLimit)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "protected header exceeds")

	// Every pre-verification reader in the package goes through the cap.
	assert.Equal(t, "JWT", server.AssertionType(atLimit))
	assert.Empty(t, server.AssertionType(overLimit))
	_, err = classifyAssertionType(overLimit)
	require.Error(t, err)
	_, err = peekIssuer(overLimit)
	require.Error(t, err)
	iss, err := peekIssuer(atLimit)
	require.NoError(t, err)
	assert.Equal(t, "https://idp.example.com", iss)
}
