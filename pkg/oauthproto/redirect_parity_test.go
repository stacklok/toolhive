// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oauthproto

import (
	"context"
	"net/url"
	"testing"

	"authelia.com/provider/oauth2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedirectPredicatesMatchProvider(t *testing.T) {
	t.Parallel()

	uris := []string{
		"https://example.com/callback",
		"https://example.com/callback?x=1",
		"https://example.com:8443/callback?state=abc",
		"https://example.com/callback#frag",
		"HTTPS://example.com/callback",
		"https://user:pass@example.com/callback",
		"http://example.com/callback",
		"http://localhost/callback",
		"http://LOCALHOST:8080/callback",
		"http://app.localhost/callback",
		"http://localhost.example.com/callback",
		"http://127.0.0.1:54321/callback",
		"http://127.8.9.10/callback",
		"http://[::1]:8080/callback",
		"http://[::ffff:127.0.0.1]/callback",
		"http://0.0.0.0/callback",
		"http://user:pass@localhost/callback",
		"cursor://callback",
		"cursor://callback#section",
		"vscode://publisher.ext/callback",
		"com.example.app:/oauth2redirect",
		"urn:ietf:wg:oauth:2.0:oob",
		"/relative/path",
		"//example.com/no-scheme",
		"example.com/callback",
		"callback",
		"ftp://example.com/file",
		"https://",
		"https:///path",
		"https://example.com/a b",
		"",
	}
	ctx := context.Background()
	for _, raw := range uris {
		u, err := url.Parse(raw)
		require.NoError(t, err, raw)
		assert.Equal(t, oauth2.IsValidRedirectURI(u), isValidRedirectURI(u), "valid %q", raw)
		assert.Equal(t, oauth2.IsRedirectURISecure(ctx, u), isRedirectURISecure(u), "secure %q", raw)
		assert.Equal(t, oauth2.IsRedirectURISecureStrict(u), isRedirectURISecureStrict(u), "strict %q", raw)
	}
}
