// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package upstream

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tokenEndpointHandler returns an HTTP handler that responds with the given JSON body.
func tokenEndpointHandler(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

func TestRewriteTokenResponse(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		body    string
		mapping *TokenResponseMapping
		strict  bool
		wantErr string
		check   func(t *testing.T, result map[string]any)
	}{
		{
			name: "govslack nested access token extracted to top level",
			body: `{
				"ok": true,
				"authed_user": {
					"id": "U1234",
					"access_token": "xoxp-secret-token",
					"token_type": "user",
					"scope": "channels:history channels:read"
				}
			}`,
			mapping: &TokenResponseMapping{
				AccessTokenPath: "authed_user.access_token",
				ScopePath:       "authed_user.scope",
			},
			check: func(t *testing.T, result map[string]any) {
				t.Helper()
				assert.Equal(t, "xoxp-secret-token", result["access_token"])
				assert.Equal(t, "Bearer", result["token_type"])
				assert.Equal(t, "channels:history channels:read", result["scope"])
				// Original fields preserved
				assert.Equal(t, true, result["ok"])
			},
		},
		{
			name: "all fields nested under custom paths",
			body: `{
				"data": {
					"token": "nested-token",
					"type": "bearer",
					"refresh": "nested-refresh",
					"ttl": 7200
				}
			}`,
			mapping: &TokenResponseMapping{
				AccessTokenPath:  "data.token",
				RefreshTokenPath: "data.refresh",
				ExpiresInPath:    "data.ttl",
			},
			check: func(t *testing.T, result map[string]any) {
				t.Helper()
				assert.Equal(t, "nested-token", result["access_token"])
				assert.Equal(t, "Bearer", result["token_type"])
				assert.Equal(t, "nested-refresh", result["refresh_token"])
				assert.Equal(t, float64(7200), result["expires_in"])
			},
		},
		{
			name: "default token type added when missing",
			body: `{"custom_token": "tok"}`,
			mapping: &TokenResponseMapping{
				AccessTokenPath: "custom_token",
			},
			check: func(t *testing.T, result map[string]any) {
				t.Helper()
				assert.Equal(t, "tok", result["access_token"])
				assert.Equal(t, "Bearer", result["token_type"])
			},
		},
		{
			name: "existing top-level fields preserved when mapping paths are empty",
			body: `{"access_token": "original", "refresh_token": "orig-refresh", "expires_in": 3600}`,
			mapping: &TokenResponseMapping{
				AccessTokenPath: "access_token",
			},
			check: func(t *testing.T, result map[string]any) {
				t.Helper()
				assert.Equal(t, "original", result["access_token"])
				assert.Equal(t, "orig-refresh", result["refresh_token"])
				assert.Equal(t, float64(3600), result["expires_in"])
			},
		},
		{
			name: "invalid JSON returns body unchanged",
			body: `not json`,
			mapping: &TokenResponseMapping{
				AccessTokenPath: "access_token",
			},
			check: func(t *testing.T, _ map[string]any) {
				t.Helper()
			},
		},
		{
			name:    "strict fails on a body that is not JSON",
			body:    `access_token=tok&token_type=bearer`,
			mapping: &TokenResponseMapping{AccessTokenPath: "access_token"},
			strict:  true,
			wantErr: "not a JSON object",
		},
		{
			name:    "error body is returned unchanged",
			body:    `{"ok":false,"error":"invalid_code"}`,
			mapping: &TokenResponseMapping{AccessTokenPath: "authed_user.access_token"},
			strict:  true,
			check: func(t *testing.T, result map[string]any) {
				t.Helper()
				assert.Equal(t, map[string]any{"ok": false, "error": "invalid_code"}, result)
			},
		},
		{
			name:    "empty error member does not skip the mapping",
			body:    `{"error":"","access_token":"xoxb-bot"}`,
			mapping: &TokenResponseMapping{AccessTokenPath: "authed_user.access_token"},
			strict:  true,
			wantErr: `no access token at the configured path "authed_user.access_token"`,
		},
		{
			name:    "missing access token path keeps top-level token when not required",
			body:    `{"access_token": "xoxb-bot", "token_type": "bot", "authed_user": {"id": "U1234"}}`,
			mapping: &TokenResponseMapping{AccessTokenPath: "authed_user.access_token"},
			check: func(t *testing.T, result map[string]any) {
				t.Helper()
				assert.Equal(t, "xoxb-bot", result["access_token"])
				assert.Equal(t, "Bearer", result["token_type"])
			},
		},
		{
			name:    "missing access token path fails when required",
			body:    `{"access_token": "xoxb-bot", "token_type": "bot", "authed_user": {"id": "U1234"}}`,
			mapping: &TokenResponseMapping{AccessTokenPath: "authed_user.access_token"},
			strict:  true,
			wantErr: `no access token at the configured path "authed_user.access_token"`,
		},
		{
			name: "present access token path is used when required",
			body: `{"access_token": "xoxb-bot", "authed_user": {"access_token": "xoxp-user"}}`,
			mapping: &TokenResponseMapping{
				AccessTokenPath: "authed_user.access_token",
			},
			strict: true,
			check: func(t *testing.T, result map[string]any) {
				t.Helper()
				assert.Equal(t, "xoxp-user", result["access_token"])
			},
		}, {
			name: "unset paths default to the fields next to a nested access token",
			body: `{"access_token": "xoxb-bot", "refresh_token": "xoxe-bot", "expires_in": 100, "scope": "bot:scope",
				"authed_user": {"access_token": "xoxp-user", "refresh_token": "xoxe-user", "expires_in": 200, "scope": "user:scope"}}`,
			mapping: &TokenResponseMapping{AccessTokenPath: "authed_user.access_token"},
			strict:  true,
			check: func(t *testing.T, result map[string]any) {
				t.Helper()
				assert.Equal(t, "xoxp-user", result["access_token"])
				assert.Equal(t, "xoxe-user", result["refresh_token"])
				assert.Equal(t, float64(200), result["expires_in"])
				assert.Equal(t, "user:scope", result["scope"])
			},
		},
		{
			name: "nested access token drops the top-level refresh token and keeps top-level expiry and scope",
			body: `{"access_token": "xoxb-bot", "refresh_token": "xoxe-bot", "expires_in": 100, "scope": "bot:scope",
				"authed_user": {"access_token": "xoxp-user"}}`,
			mapping: &TokenResponseMapping{AccessTokenPath: "authed_user.access_token"},
			strict:  true,
			check: func(t *testing.T, result map[string]any) {
				t.Helper()
				assert.Equal(t, "xoxp-user", result["access_token"])
				assert.NotContains(t, result, "refresh_token")
				assert.Equal(t, float64(100), result["expires_in"])
				assert.Equal(t, "bot:scope", result["scope"])
			},
		},
		{
			name:    "not strict with a nested access token drops the top-level refresh token",
			body:    `{"authed_user":{"access_token":"U2"},"refresh_token":"BOT_R","expires_in":43200}`,
			mapping: &TokenResponseMapping{AccessTokenPath: "authed_user.access_token"},
			check: func(t *testing.T, result map[string]any) {
				t.Helper()
				assert.Equal(t, "U2", result["access_token"])
				assert.NotContains(t, result, "refresh_token")
				assert.Equal(t, float64(43200), result["expires_in"])
			},
		},
		{
			name: "strict keeps top-level fields whose path is configured as top-level",
			body: `{"refresh_token": "top-refresh", "expires_in": 100, "authed_user": {"access_token": "xoxp-user"}}`,
			mapping: &TokenResponseMapping{
				AccessTokenPath:  "authed_user.access_token",
				RefreshTokenPath: "refresh_token",
				ExpiresInPath:    "expires_in",
			},
			strict: true,
			check: func(t *testing.T, result map[string]any) {
				t.Helper()
				assert.Equal(t, "top-refresh", result["refresh_token"])
				assert.Equal(t, float64(100), result["expires_in"])
			},
		},
		{
			name:    "not strict falls back to top-level fields the mapping does not resolve",
			body:    `{"access_token": "xoxp-refreshed", "refresh_token": "xoxe-next", "expires_in": 100}`,
			mapping: &TokenResponseMapping{AccessTokenPath: "authed_user.access_token"},
			check: func(t *testing.T, result map[string]any) {
				t.Helper()
				assert.Equal(t, "xoxp-refreshed", result["access_token"])
				assert.Equal(t, "xoxe-next", result["refresh_token"])
				assert.Equal(t, float64(100), result["expires_in"])
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result, err := rewriteTokenResponse([]byte(tt.body), tt.mapping, tt.strict)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Nil(t, result)
				return
			}
			require.NoError(t, err)

			var parsed map[string]any
			if err := json.Unmarshal(result, &parsed); err != nil {
				assert.Equal(t, tt.body, string(result))
				if tt.check != nil {
					tt.check(t, nil)
				}
				return
			}

			if tt.check != nil {
				tt.check(t, parsed)
			}
		})
	}
}

func TestTokenResponseRewriter_TokenEndpoint(t *testing.T) {
	t.Parallel()

	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		resp := map[string]any{
			"ok": true,
			"authed_user": map[string]any{
				"access_token": "xoxp-user-token",
				"token_type":   "user",
				"scope":        "channels:read",
			},
			"refresh_token": "xoxe-refresh",
			"expires_in":    43200,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer tokenServer.Close()

	mapping := &TokenResponseMapping{
		AccessTokenPath: "authed_user.access_token",
		ScopePath:       "authed_user.scope",
	}

	client, _ := wrapHTTPClientForTokenExchange(http.DefaultClient, mapping, nil, tokenServer.URL)

	req, err := http.NewRequest("POST", tokenServer.URL, strings.NewReader("grant_type=authorization_code"))
	require.NoError(t, err)

	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal(body, &parsed))

	assert.Equal(t, "xoxp-user-token", parsed["access_token"])
	assert.Equal(t, "Bearer", parsed["token_type"])
	assert.Equal(t, "channels:read", parsed["scope"])
	// The top-level refresh token is not paired with the nested access token.
	assert.NotContains(t, parsed, "refresh_token")
	assert.Equal(t, float64(43200), parsed["expires_in"])
}

func TestTokenResponseRewriter_StrictRejectsOtherSuccessStatus(t *testing.T) {
	t.Parallel()

	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"access_token":"xoxb-bot","authed_user":{"access_token":"xoxp-user"}}`))
	}))
	defer tokenServer.Close()

	mapping := &TokenResponseMapping{AccessTokenPath: "authed_user.access_token"}
	client, rewriter := wrapHTTPClientForTokenExchange(http.DefaultClient, mapping, nil, tokenServer.URL)
	rewriter.strictMapping = true

	req, err := http.NewRequest("POST", tokenServer.URL, strings.NewReader("grant_type=authorization_code"))
	require.NoError(t, err)

	resp, err := client.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.ErrorContains(t, err, "unexpected status 201")
}

func TestTokenResponseRewriter_NonTokenEndpoint(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"user_id": "U1234", "user": "testuser"}`))
	}))
	defer server.Close()

	mapping := &TokenResponseMapping{AccessTokenPath: "authed_user.access_token"}
	// Token URL points elsewhere, so this server's responses should pass through unchanged
	client, _ := wrapHTTPClientForTokenExchange(http.DefaultClient, mapping, nil, "https://other.example.com/token")

	req, err := http.NewRequest("GET", server.URL, nil)
	require.NoError(t, err)

	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal(body, &parsed))

	assert.Equal(t, "U1234", parsed["user_id"])
	_, hasAccessToken := parsed["access_token"]
	assert.False(t, hasAccessToken)
}

func TestWrapHTTPClientForTokenExchange_NilMapping(t *testing.T) {
	t.Parallel()

	original := &http.Client{}
	result, rewriter := wrapHTTPClientForTokenExchange(original, nil, nil, "https://example.com/token")
	assert.Same(t, original, result)
	assert.Nil(t, rewriter)
}

func TestTokenResponseRewriter_ErrorResponse(t *testing.T) {
	t.Parallel()

	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error": "invalid_grant"}`))
	}))
	defer tokenServer.Close()

	mapping := &TokenResponseMapping{AccessTokenPath: "authed_user.access_token"}
	client, _ := wrapHTTPClientForTokenExchange(http.DefaultClient, mapping, nil, tokenServer.URL)

	req, err := http.NewRequest("POST", tokenServer.URL, strings.NewReader("grant_type=authorization_code"))
	require.NoError(t, err)

	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	body, _ := io.ReadAll(resp.Body)
	var parsed map[string]any
	require.NoError(t, json.Unmarshal(body, &parsed))
	assert.Equal(t, "invalid_grant", parsed["error"])
}

func TestMappedFieldPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		path, accessTokenPath, want string
	}{
		{"custom.path", "authed_user.access_token", "custom.path"},
		{"", "authed_user.access_token", "authed_user.refresh_token"},
		{"", "a.b.token", "a.b.refresh_token"},
		{"", "access_token", "refresh_token"},
		{"", "custom_token", "refresh_token"},
		{"", "access_token|@upstreamjwt|sub", "refresh_token"},
		{"", `data\.v1.token`, "refresh_token"},
		{"", ".token", "refresh_token"},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, mappedFieldPath(tt.path, tt.accessTokenPath, "refresh_token"),
			"path=%q accessTokenPath=%q", tt.path, tt.accessTokenPath)
	}
}

func TestOAuth2Config_Validate_TokenResponseMapping(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		mapping *TokenResponseMapping
		wantErr bool
	}{
		{name: "nil mapping is valid", mapping: nil, wantErr: false},
		{name: "valid mapping", mapping: &TokenResponseMapping{AccessTokenPath: "authed_user.access_token"}, wantErr: false},
		{name: "missing access token path", mapping: &TokenResponseMapping{ScopePath: "scope"}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := &OAuth2Config{
				CommonOAuthConfig:     CommonOAuthConfig{ClientID: "test", RedirectURI: "http://localhost/callback"},
				AuthorizationEndpoint: "https://example.com/authorize",
				TokenEndpoint:         "https://example.com/token",
				TokenResponseMapping:  tt.mapping,
			}
			err := cfg.Validate()
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "access_token_path")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestOAuth2Config_Validate_IdentityFromToken(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		identityCfg *IdentityFromTokenConfig
		wantErr     bool
		errContains string
	}{
		{name: "nil identity config is valid", identityCfg: nil, wantErr: false},
		{
			name:        "valid identity config with subject path",
			identityCfg: &IdentityFromTokenConfig{SubjectPath: "username"},
			wantErr:     false,
		},
		{
			name:        "missing subject path",
			identityCfg: &IdentityFromTokenConfig{NamePath: "name"},
			wantErr:     true,
			errContains: "identity_from_token.subject_path",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := &OAuth2Config{
				CommonOAuthConfig:     CommonOAuthConfig{ClientID: "test", RedirectURI: "http://localhost/callback"},
				AuthorizationEndpoint: "https://example.com/authorize",
				TokenEndpoint:         "https://example.com/token",
				IdentityFromToken:     tt.identityCfg,
			}
			err := cfg.Validate()
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errContains)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// TestTokenResponseRewriter_IdentityCfgNil verifies that when identityCfg is nil,
// extractedIdentity remains nil after RoundTrip even when a mapping is configured.
func TestTokenResponseRewriter_IdentityCfgNil(t *testing.T) {
	t.Parallel()

	body := `{"access_token":"tok","token_type":"Bearer","username":"u1"}`
	server := httptest.NewServer(tokenEndpointHandler(body))
	t.Cleanup(server.Close)

	mapping := &TokenResponseMapping{AccessTokenPath: "access_token"}
	client, _ := wrapHTTPClientForTokenExchange(http.DefaultClient, mapping, nil, server.URL)

	transport, ok := client.Transport.(*tokenResponseRewriter)
	require.True(t, ok, "expected *tokenResponseRewriter transport")

	req, err := http.NewRequest("POST", server.URL, strings.NewReader("grant_type=authorization_code"))
	require.NoError(t, err)

	resp, err := client.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })

	assert.Nil(t, transport.extractedIdentity)
}

// TestTokenResponseRewriter_IdentityCfgSet verifies that when identityCfg is set
// and the body contains the subject path, extractedIdentity is populated.
func TestTokenResponseRewriter_IdentityCfgSet(t *testing.T) {
	t.Parallel()

	body := `{"access_token":"a","token_type":"Bearer","username":"u1"}`
	server := httptest.NewServer(tokenEndpointHandler(body))
	t.Cleanup(server.Close)

	identityCfg := &IdentityFromTokenConfig{SubjectPath: "username"}
	client, _ := wrapHTTPClientForTokenExchange(http.DefaultClient, nil, identityCfg, server.URL)

	transport, ok := client.Transport.(*tokenResponseRewriter)
	require.True(t, ok, "expected *tokenResponseRewriter transport")

	req, err := http.NewRequest("POST", server.URL, strings.NewReader("grant_type=authorization_code"))
	require.NoError(t, err)

	resp, err := client.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })

	require.NotNil(t, transport.extractedIdentity)
	assert.Equal(t, "u1", transport.extractedIdentity.Subject)
}

// TestTokenResponseRewriter_IdentityFromRawBody verifies the ordering invariant:
// identity extraction runs against the pre-rewrite body, not the post-rewrite body.
//
// The fixture uses token_type as the identity field. rewriteTokenResponse
// unconditionally sets token_type to "Bearer", so:
//   - extraction pre-rewrite reads "raw-marker" (the original value)
//   - extraction post-rewrite would read "Bearer" (the rewritten value)
//
// Asserting Subject == "raw-marker" can only pass if extraction ran before the rewrite.
func TestTokenResponseRewriter_IdentityFromRawBody(t *testing.T) {
	t.Parallel()

	rawBody := `{"access_token":"x","token_type":"raw-marker"}`
	server := httptest.NewServer(tokenEndpointHandler(rawBody))
	t.Cleanup(server.Close)

	mapping := &TokenResponseMapping{AccessTokenPath: "access_token"}
	identityCfg := &IdentityFromTokenConfig{SubjectPath: "token_type"}
	client, _ := wrapHTTPClientForTokenExchange(http.DefaultClient, mapping, identityCfg, server.URL)

	transport, ok := client.Transport.(*tokenResponseRewriter)
	require.True(t, ok, "expected *tokenResponseRewriter transport")

	req, err := http.NewRequest("POST", server.URL, strings.NewReader("grant_type=authorization_code"))
	require.NoError(t, err)

	resp, err := client.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })

	// Subject must be "raw-marker" — this can only be true if extraction ran
	// before rewriteTokenResponse replaced token_type with "Bearer".
	require.NotNil(t, transport.extractedIdentity)
	assert.Equal(t, "raw-marker", transport.extractedIdentity.Subject)

	// Confirm the rewrite did run (token_type in the response is now "Bearer").
	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var parsed map[string]any
	require.NoError(t, json.Unmarshal(respBody, &parsed))
	assert.Equal(t, "x", parsed["access_token"])
	assert.Equal(t, "Bearer", parsed["token_type"])
}

// TestWrapHTTPClientForTokenExchange_OnlyIdentityCfg verifies that wrapping occurs
// when only identityCfg is set (mapping is nil).
func TestWrapHTTPClientForTokenExchange_OnlyIdentityCfg(t *testing.T) {
	t.Parallel()

	original := &http.Client{}
	identityCfg := &IdentityFromTokenConfig{SubjectPath: "username"}
	result, rewriter := wrapHTTPClientForTokenExchange(original, nil, identityCfg, "https://example.com/token")

	assert.NotSame(t, original, result)
	assert.NotNil(t, rewriter)
	_, ok := result.Transport.(*tokenResponseRewriter)
	assert.True(t, ok, "expected *tokenResponseRewriter transport when only identityCfg is set")
}

// TestWrapHTTPClientForTokenExchange_OnlyMapping verifies that wrapping occurs
// when only mapping is set (identityCfg is nil), preserving existing behavior.
func TestWrapHTTPClientForTokenExchange_OnlyMapping(t *testing.T) {
	t.Parallel()

	original := &http.Client{}
	mapping := &TokenResponseMapping{AccessTokenPath: "access_token"}
	result, rewriter := wrapHTTPClientForTokenExchange(original, mapping, nil, "https://example.com/token")

	assert.NotSame(t, original, result)
	assert.NotNil(t, rewriter)
	_, ok := result.Transport.(*tokenResponseRewriter)
	assert.True(t, ok, "expected *tokenResponseRewriter transport when only mapping is set")
}

// TestWrapHTTPClientForTokenExchange_BothSet verifies that wrapping occurs
// when both mapping and identityCfg are set.
func TestWrapHTTPClientForTokenExchange_BothSet(t *testing.T) {
	t.Parallel()

	original := &http.Client{}
	mapping := &TokenResponseMapping{AccessTokenPath: "access_token"}
	identityCfg := &IdentityFromTokenConfig{SubjectPath: "username"}
	result, rewriter := wrapHTTPClientForTokenExchange(original, mapping, identityCfg, "https://example.com/token")

	assert.NotSame(t, original, result)
	assert.NotNil(t, rewriter)
	_, ok := result.Transport.(*tokenResponseRewriter)
	assert.True(t, ok, "expected *tokenResponseRewriter transport when both are set")
}

// TestWrapHTTPClientForTokenExchange_BothNil verifies that the original client
// is returned unchanged when both mapping and identityCfg are nil.
func TestWrapHTTPClientForTokenExchange_BothNil(t *testing.T) {
	t.Parallel()

	original := &http.Client{}
	result, rewriter := wrapHTTPClientForTokenExchange(original, nil, nil, "https://example.com/token")
	assert.Same(t, original, result)
	assert.Nil(t, rewriter)
}

// TestBaseOAuth2Provider_TokenResponseMapping_AccessTokenPath covers how the
// code exchange and refresh treat a response that has nothing at the
// configured access token path but carries a different access_token at the top
// level, the shape Slack returns when the app's bot token is issued instead of
// the user's token.
func TestBaseOAuth2Provider_TokenResponseMapping_AccessTokenPath(t *testing.T) {
	t.Parallel()

	const (
		userAndBotTokens = `{"ok":true,"access_token":"xoxb-bot","token_type":"bot",` +
			`"authed_user":{"id":"U1234","access_token":"xoxp-user","token_type":"user"}}`
		rotatingTokens = `{"ok":true,"access_token":"xoxb-bot","token_type":"bot","refresh_token":"xoxe-bot",` +
			`"authed_user":{"id":"U1234","access_token":"xoxp-user","token_type":"user","refresh_token":"xoxe-user"}}`
		botRefreshOnly = `{"ok":true,"access_token":"xoxb-bot","token_type":"bot","refresh_token":"xoxe-bot",` +
			`"authed_user":{"id":"U1234","access_token":"xoxp-user","token_type":"user"}}`
		botTokenOnly = `{"ok":true,"access_token":"xoxb-bot","token_type":"bot","authed_user":{"id":"U1234"}}`
		noToken      = `{"ok":true,"authed_user":{"id":"U1234"}}`
		flatRefresh  = `{"ok":true,"access_token":"xoxp-refreshed","token_type":"user","refresh_token":"xoxe-next"}`
		// User token nested, bot refresh token and expiry at the top level.
		mixedShape    = `{"authed_user":{"access_token":"U2"},"refresh_token":"BOT_R","expires_in":43200}`
		providerError = `{"ok":false,"error":"invalid_code"}`
	)

	tests := []struct {
		name             string
		refresh          bool
		body             string
		wantAccessToken  string
		wantRefreshToken string
		wantExpiresAt    bool
		wantErr          string
	}{
		{
			name:            "code exchange uses the token at the configured path",
			body:            userAndBotTokens,
			wantAccessToken: "xoxp-user",
		},
		{
			name:             "code exchange takes the refresh token next to the access token",
			body:             rotatingTokens,
			wantAccessToken:  "xoxp-user",
			wantRefreshToken: "xoxe-user",
		},
		{
			name:            "code exchange ignores a top-level refresh token",
			body:            botRefreshOnly,
			wantAccessToken: "xoxp-user",
		},
		{
			name:    "code exchange fails when only a top-level token is present",
			body:    botTokenOnly,
			wantErr: `no access token at the configured path "authed_user.access_token"`,
		},
		{
			name:    "code exchange fails when no token is present",
			body:    noToken,
			wantErr: `no access token at the configured path "authed_user.access_token"`,
		},
		{
			name:            "code exchange keeps the top-level expiry",
			body:            mixedShape,
			wantAccessToken: "U2",
			wantExpiresAt:   true,
		},
		{
			name:    "code exchange reports the provider error",
			body:    providerError,
			wantErr: "invalid_code",
		},
		{
			name:            "refresh uses the token at the configured path",
			refresh:         true,
			body:            userAndBotTokens,
			wantAccessToken: "xoxp-user",
		},
		{
			name:             "refresh accepts top-level tokens when the paths are absent",
			refresh:          true,
			body:             flatRefresh,
			wantAccessToken:  "xoxp-refreshed",
			wantRefreshToken: "xoxe-next",
		},
		{
			name:             "refresh keeps the presented refresh token over a top-level one",
			refresh:          true,
			body:             mixedShape,
			wantAccessToken:  "U2",
			wantRefreshToken: "xoxe-refresh",
			wantExpiresAt:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			mock := newMockOAuth2Server()
			t.Cleanup(mock.Close)
			mock.tokenHandler = tokenEndpointHandler(tt.body)

			provider, err := NewOAuth2Provider(&OAuth2Config{
				CommonOAuthConfig: CommonOAuthConfig{
					ClientID:     "test-client",
					ClientSecret: "test-secret",
					RedirectURI:  "http://localhost:8080/callback",
				},
				AuthorizationEndpoint: mock.URL + "/authorize",
				TokenEndpoint:         mock.URL + "/token",
				TokenResponseMapping:  &TokenResponseMapping{AccessTokenPath: "authed_user.access_token"},
			})
			require.NoError(t, err)

			tokens, err := func() (*Tokens, error) {
				if tt.refresh {
					return provider.RefreshTokens(context.Background(), "xoxe-refresh", "")
				}
				result, err := provider.exchangeCodeForTokens(context.Background(), "test-code", "test-verifier")
				if err != nil {
					return nil, err
				}
				return result.tokens, nil
			}()

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Nil(t, tokens)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantAccessToken, tokens.AccessToken)
			if !tt.refresh || tt.wantRefreshToken != "" {
				assert.Equal(t, tt.wantRefreshToken, tokens.RefreshToken)
			}
			assert.Equal(t, tt.wantExpiresAt, !tokens.ExpiresAt.IsZero())
		})
	}
}
