// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package entra_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth/obo/entra"
)

func TestTokenURL_Valid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		tenantID  string
		authority string
		want      string
	}{
		{
			name:     "domain tenant with default authority",
			tenantID: testTenant,
			want:     "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token",
		},
		{
			name:     "GUID tenant",
			tenantID: "72f988bf-86f1-41af-91ab-2d7cd011db47",
			want:     "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/oauth2/v2.0/token",
		},
		{
			name:     "tenant is trimmed",
			tenantID: "  " + testTenant + " ",
			want:     "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token",
		},
		{
			name:      "explicit https authority",
			tenantID:  testTenant,
			authority: "https://login.microsoftonline.us",
			want:      "https://login.microsoftonline.us/contoso.onmicrosoft.com/oauth2/v2.0/token",
		},
		{
			name:      "loopback http authority permitted for tests",
			tenantID:  testTenant,
			authority: "http://127.0.0.1:8080",
			want:      "http://127.0.0.1:8080/contoso.onmicrosoft.com/oauth2/v2.0/token",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := entra.TokenURL(tt.tenantID, tt.authority)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)

			// Every URL TokenURL derives must be accepted by NewFromTokenURL.
			ex, err := entra.NewFromTokenURL(got, testClientID, testClientSecret, nil)
			require.NoError(t, err)
			assert.NotNil(t, ex)
		})
	}
}

func TestTokenURL_Invalid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		tenantID  string
		authority string
		wantErr   string
	}{
		{name: "missing tenant", tenantID: "", wantErr: "TenantID is required"},
		{name: "whitespace tenant", tenantID: "   ", wantErr: "TenantID is required"},
		{name: "tenant with path separator", tenantID: "tenant/../evil", wantErr: "GUID or a domain"},
		{name: "tenant that is neither GUID nor domain", tenantID: "not a real tenant", wantErr: "GUID or a domain"},
		{name: "single-label tenant", tenantID: "contoso", wantErr: "GUID or a domain"},
		{name: "tenant longer than the DNS limit", tenantID: strings.Repeat("a", 254), wantErr: "at most 253"},
		{
			name: "non-https authority scheme", tenantID: testTenant,
			authority: "ftp://login.microsoftonline.com", wantErr: "Authority scheme must be https",
		},
		{
			name: "non-loopback http authority", tenantID: testTenant,
			authority: "http://login.microsoftonline.com", wantErr: "http allowed only for loopback",
		},
		{
			name: "authority with fragment", tenantID: testTenant,
			authority: "https://login.microsoftonline.com/#frag", wantErr: "must not contain a fragment",
		},
		{
			name: "authority with query string", tenantID: testTenant,
			authority: "https://login.microsoftonline.com/?foo=bar", wantErr: "must not contain a query string",
		},
		{
			name: "authority without host", tenantID: testTenant,
			authority: "https:///", wantErr: "Authority must include a host",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := entra.TokenURL(tt.tenantID, tt.authority)
			require.ErrorContains(t, err, tt.wantErr)
			assert.Empty(t, got)
		})
	}
}

func TestNewFromTokenURL_Valid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		tokenURL string
	}{
		{name: "https token endpoint", tokenURL: "https://login.microsoftonline.com/test-tenant/oauth2/v2.0/token"},
		{name: "sovereign cloud https", tokenURL: "https://login.microsoftonline.us/test-tenant/oauth2/v2.0/token"},
		{name: "loopback http permitted for tests", tokenURL: "http://127.0.0.1:8080/test-tenant/oauth2/v2.0/token"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ex, err := entra.NewFromTokenURL(tt.tokenURL, testClientID, testClientSecret, nil)
			require.NoError(t, err)
			assert.NotNil(t, ex)
		})
	}
}

func TestNewFromTokenURL_Invalid(t *testing.T) {
	t.Parallel()

	const validURL = "https://login.microsoftonline.com/test-tenant/oauth2/v2.0/token"

	tests := []struct {
		name         string
		tokenURL     string
		clientID     string
		clientSecret string
	}{
		{name: "empty token url", tokenURL: "", clientID: testClientID, clientSecret: testClientSecret},
		{name: "non-https scheme", tokenURL: "ftp://login.microsoftonline.com/t/token", clientID: testClientID, clientSecret: testClientSecret},
		{name: "non-loopback http", tokenURL: "http://login.microsoftonline.com/t/token", clientID: testClientID, clientSecret: testClientSecret},
		{name: "token url with query", tokenURL: validURL + "?foo=bar", clientID: testClientID, clientSecret: testClientSecret},
		{name: "token url with fragment", tokenURL: validURL + "#frag", clientID: testClientID, clientSecret: testClientSecret},
		{name: "missing host", tokenURL: "https:///t/token", clientID: testClientID, clientSecret: testClientSecret},
		{name: "missing client id", tokenURL: validURL, clientID: "", clientSecret: testClientSecret},
		{name: "missing client secret", tokenURL: validURL, clientID: testClientID, clientSecret: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ex, err := entra.NewFromTokenURL(tt.tokenURL, tt.clientID, tt.clientSecret, nil)
			require.Error(t, err)
			assert.Nil(t, ex)
			// Validation errors never echo the client secret.
			assert.NotContains(t, err.Error(), testClientSecret)
		})
	}
}

func TestIssuerFromTokenURL(t *testing.T) {
	t.Parallel()

	const tenantGUID = "0a1b2c3d-0000-4000-8000-0123456789ab"
	tests := []struct {
		name     string
		tokenURL string
		want     string
	}{
		{
			name:     "public authority and GUID tenant",
			tokenURL: "https://login.microsoftonline.com/" + tenantGUID + "/oauth2/v2.0/token",
			want:     "https://login.microsoftonline.com/" + tenantGUID + "/v2.0",
		},
		{
			name:     "sovereign cloud authority",
			tokenURL: "https://login.microsoftonline.us/tenant-id/oauth2/v2.0/token",
			want:     "https://login.microsoftonline.us/tenant-id/v2.0",
		},
		{
			name:     "authority with a path prefix",
			tokenURL: "https://gateway.example.com/entra/tenant-id/oauth2/v2.0/token",
			want:     "https://gateway.example.com/entra/tenant-id/v2.0",
		},
		{
			name:     "trailing slash",
			tokenURL: "https://login.microsoftonline.com/tenant-id/oauth2/v2.0/token/",
			want:     "https://login.microsoftonline.com/tenant-id/v2.0",
		},
		{name: "not a token endpoint", tokenURL: "https://login.microsoftonline.com/tenant-id/oauth2/token"},
		{name: "no tenant", tokenURL: "https://login.microsoftonline.com/oauth2/v2.0/token"},
		{name: "no host", tokenURL: "/tenant-id/oauth2/v2.0/token"},
		{name: "empty", tokenURL: ""},
		{name: "not a URL", tokenURL: "://"},
		{name: "no scheme", tokenURL: "//login.microsoftonline.com/tenant-id/oauth2/v2.0/token"},
		{name: "empty tenant segment", tokenURL: "https://login.microsoftonline.com//oauth2/v2.0/token"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, entra.IssuerFromTokenURL(tt.tokenURL))
		})
	}
}

func TestIssuerFromTokenURL_MatchesTokenURL(t *testing.T) {
	t.Parallel()

	tokenURL, err := entra.TokenURL(testTenant, "")
	require.NoError(t, err)

	assert.Equal(t, "https://login.microsoftonline.com/"+testTenant+"/v2.0", entra.IssuerFromTokenURL(tokenURL))
}

func TestIssuerForTenant(t *testing.T) {
	t.Parallel()

	const (
		tenantA = "0a1b2c3d-0000-4000-8000-0123456789ab"
		tenantB = "0a1b2c3d-0000-4000-8000-0123456789cd"
	)
	tests := []struct {
		name     string
		expected string
		tid      string
		want     string
	}{
		{
			name:     "v2 form of the same tenant",
			expected: "https://login.microsoftonline.com/" + tenantA + "/v2.0",
			tid:      tenantA,
			want:     "https://login.microsoftonline.com/" + tenantA + "/v2.0",
		},
		{
			name:     "a different tenant on the same authority",
			expected: "https://login.microsoftonline.com/" + tenantA + "/v2.0",
			tid:      tenantB,
			want:     "https://login.microsoftonline.com/" + tenantB + "/v2.0",
		},
		{
			name:     "upper case tid is lower-cased",
			expected: "https://login.microsoftonline.com/domain.example/v2.0",
			tid:      strings.ToUpper(tenantA),
			want:     "https://login.microsoftonline.com/" + tenantA + "/v2.0",
		},
		{
			name:     "authority with a path prefix",
			expected: "https://gateway.example.com/entra/" + tenantA + "/v2.0",
			tid:      tenantB,
			want:     "https://gateway.example.com/entra/" + tenantB + "/v2.0",
		},
		{
			name:     "sovereign cloud host",
			expected: "https://login.microsoftonline.us/" + tenantA + "/v2.0",
			tid:      tenantB,
			want:     "https://login.microsoftonline.us/" + tenantB + "/v2.0",
		},
		{
			name:     "scheme and host in lower case, no trailing slash",
			expected: "HTTPS://Login.MicrosoftOnline.com/" + tenantA + "/v2.0/",
			tid:      tenantB,
			want:     "https://login.microsoftonline.com/" + tenantB + "/v2.0",
		},
		{
			name:     "empty tid keeps the tenant, canonically spelled",
			expected: "HTTPS://Login.MicrosoftOnline.com/" + tenantA + "/v2.0/",
			want:     "https://login.microsoftonline.com/" + tenantA + "/v2.0",
		},
		{
			name:     "empty tid keeps an upper-case tenant in lower case",
			expected: "https://login.microsoftonline.com/" + strings.ToUpper(tenantA) + "/v2.0",
			want:     "https://login.microsoftonline.com/" + tenantA + "/v2.0",
		},
		{
			name:     "upper-case tenant in the expected issuer and tid give one issuer",
			expected: "https://login.microsoftonline.com/" + strings.ToUpper(tenantA) + "/v2.0",
			tid:      tenantA,
			want:     "https://login.microsoftonline.com/" + tenantA + "/v2.0",
		},
		{name: "tid that is not a GUID", expected: "https://login.microsoftonline.com/" + tenantA + "/v2.0", tid: "contoso"},
		{name: "tid without hyphens", expected: "https://login.microsoftonline.com/" + tenantA + "/v2.0", tid: strings.ReplaceAll(tenantB, "-", "")},
		{name: "tid in braces", expected: "https://login.microsoftonline.com/" + tenantA + "/v2.0", tid: "{" + tenantB + "}"},
		{name: "tid with a path in it", expected: "https://login.microsoftonline.com/" + tenantA + "/v2.0", tid: tenantB + "/x"},
		{name: "empty expected issuer", tid: tenantB},
		{name: "expected issuer without v2.0", expected: "https://login.microsoftonline.com/" + tenantA, tid: tenantB},
		{name: "expected issuer without a tenant", expected: "https://login.microsoftonline.com/v2.0", tid: tenantB},
		{name: "expected issuer without a host", expected: "/" + tenantA + "/v2.0", tid: tenantB},
		{name: "expected issuer that is not a URL", expected: "://", tid: tenantB},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, entra.IssuerForTenant(tt.expected, tt.tid))
		})
	}
}
