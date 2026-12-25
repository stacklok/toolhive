// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/config"
	secretsmocks "github.com/stacklok/toolhive/pkg/secrets/mocks"
)

// ── DeriveSecretKey ───────────────────────────────────────────────────────────

func TestDeriveSecretKey(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		registryURL string
		issuer      string
	}{
		{"typical", "https://registry.example.com", "https://auth.example.com"},
		{"empty strings", "", ""},
		{"empty issuer", "https://registry.example.com", ""},
		{"empty registry", "", "https://auth.example.com"},
		{"localhost", "http://localhost:5000", "http://localhost:8080"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			key := DeriveSecretKey(tt.registryURL, tt.issuer)

			require.True(t, len(key) > len("REGISTRY_OAUTH_"))
			require.Equal(t, "REGISTRY_OAUTH_", key[:len("REGISTRY_OAUTH_")])

			suffix := key[len("REGISTRY_OAUTH_"):]
			require.Len(t, suffix, 32)

			for _, c := range suffix {
				require.True(t,
					(c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'),
					"suffix character %q is not a lowercase hex digit", c)
			}

			h := sha256.Sum256([]byte(tt.registryURL + "\x00" + tt.issuer))
			expected := "REGISTRY_OAUTH_" + hex.EncodeToString(h[:16])
			require.Equal(t, expected, key)
		})
	}
}

func TestDeriveSecretKey_Deterministic(t *testing.T) {
	t.Parallel()

	key1 := DeriveSecretKey("https://registry.example.com", "https://auth.example.com")
	key2 := DeriveSecretKey("https://registry.example.com", "https://auth.example.com")
	require.Equal(t, key1, key2)
}

func TestDeriveSecretKey_UniquePerInputCombination(t *testing.T) {
	t.Parallel()

	combinations := []struct{ url, issuer string }{
		{"https://registry-a.example.com", "https://auth.example.com"},
		{"https://registry-b.example.com", "https://auth.example.com"},
		{"https://registry-a.example.com", "https://auth-other.example.com"},
		{"https://registry-b.example.com", "https://auth-other.example.com"},
	}

	seen := make(map[string]struct{}, len(combinations))
	for _, c := range combinations {
		key := DeriveSecretKey(c.url, c.issuer)
		_, dup := seen[key]
		require.False(t, dup, "duplicate key for url=%q issuer=%q: %q", c.url, c.issuer, key)
		seen[key] = struct{}{}
	}
}

func TestDeriveSecretKey_NullByteIsolatesSegments(t *testing.T) {
	t.Parallel()
	key1 := DeriveSecretKey("ab", "c")
	key2 := DeriveSecretKey("a", "bc")
	require.NotEqual(t, key1, key2)
}

// ── NewTokenSource ────────────────────────────────────────────────────────────

func TestNewTokenSource(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		cfg     *config.RegistryOAuthConfig
		wantNil bool
	}{
		{
			name:    "nil config returns nil source",
			cfg:     nil,
			wantNil: true,
		},
		{
			name:    "non-nil config returns non-nil source",
			cfg:     &config.RegistryOAuthConfig{Issuer: "https://auth.example.com", ClientID: "id"},
			wantNil: false,
		},
		{
			name: "config with scopes and audience returns non-nil source",
			cfg: &config.RegistryOAuthConfig{
				Issuer:   "https://auth.example.com",
				ClientID: "id",
				Scopes:   []string{"openid"},
				Audience: "api://my-api",
			},
			wantNil: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			src, err := NewTokenSource(tt.cfg, "https://registry.example.com", nil, false)
			require.NoError(t, err)
			if tt.wantNil {
				require.Nil(t, src)
			} else {
				require.NotNil(t, src)
			}
		})
	}
}

// ── Token – non-interactive, no cache ────────────────────────────────────────

// When no credentials are cached and the caller is non-interactive,
// Token() must return ErrRegistryAuthRequired.
func TestToken_NonInteractive_NoCache_ReturnsErrRegistryAuthRequired(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	mock := secretsmocks.NewMockProvider(ctrl)
	// Return a not-found-style error so both AT and RT cache lookups miss cleanly.
	mock.EXPECT().GetSecret(gomock.Any(), gomock.Any()).
		Return("", errors.New("not found")).AnyTimes()

	src, err := NewTokenSource(
		&config.RegistryOAuthConfig{Issuer: "https://auth.example.com", ClientID: "c"},
		"https://registry.example.com", mock, false,
	)
	require.NoError(t, err)

	_, tokErr := src.Token(context.Background())
	require.ErrorIs(t, tokErr, ErrRegistryAuthRequired)
}

// When the secrets backend returns a non-not-found error (e.g. keyring locked),
// Token() must surface that specific error rather than the generic ErrRegistryAuthRequired.
func TestToken_NonInteractive_BackendError_SurfacesLastErr(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	mock := secretsmocks.NewMockProvider(ctrl)
	backendErr := errors.New("keyring is locked")
	mock.EXPECT().GetSecret(gomock.Any(), gomock.Any()).
		Return("", backendErr).AnyTimes()

	src, err := NewTokenSource(
		&config.RegistryOAuthConfig{Issuer: "https://auth.example.com", ClientID: "c"},
		"https://registry.example.com", mock, false,
	)
	require.NoError(t, err)

	_, tokErr := src.Token(context.Background())
	require.Error(t, tokErr)
	assert.False(t, errors.Is(tokErr, ErrRegistryAuthRequired),
		"backend error must surface as lastErr, not the generic ErrRegistryAuthRequired")
	assert.ErrorContains(t, tokErr, "keyring is locked")
}

// Nil secrets provider returns an actionable error, not ErrRegistryAuthRequired.
func TestToken_NilSecretsProvider_ReturnsActionableError(t *testing.T) {
	t.Parallel()

	src, err := NewTokenSource(
		&config.RegistryOAuthConfig{Issuer: "https://auth.example.com", ClientID: "c"},
		"https://registry.example.com", nil, false,
	)
	require.NoError(t, err)

	_, tokErr := src.Token(context.Background())
	require.Error(t, tokErr)
	assert.False(t, errors.Is(tokErr, ErrRegistryAuthRequired))
}

// ── KeyProvider is bound to the registry URL and issuer ───────────────────────

// Token() must look up only keys derived from the configured registry URL and
// issuer, whatever CachedRefreshTokenRef says.
func TestToken_ReadsOnlyKeysOfConfiguredRegistry(t *testing.T) {
	t.Parallel()

	const registryURL = "https://registry.example.com"
	const issuer = "https://auth.example.com"
	const legacyLen = len("REGISTRY_OAUTH_") + 8
	key := DeriveSecretKey(registryURL, issuer)
	otherKey := DeriveSecretKey("https://other-registry.example.com", issuer)

	tests := []struct {
		name      string
		ref       string
		wantReads []string
	}{
		{"reference for another registry", otherKey, []string{key + "_AT", key}},
		{"reference for another registry from an earlier release", otherKey[:legacyLen], []string{key + "_AT", key}},
		// The extra reads are the attempt to move the entry to the new key.
		{"reference from an earlier release", key[:legacyLen], []string{key + "_AT", key, key[:legacyLen], key}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var reads []string
			mock := secretsmocks.NewMockProvider(gomock.NewController(t))
			mock.EXPECT().GetSecret(gomock.Any(), gomock.Any()).
				DoAndReturn(func(_ context.Context, name string) (string, error) {
					reads = append(reads, name)
					return "", errors.New("not found")
				}).AnyTimes()

			src, err := NewTokenSource(
				&config.RegistryOAuthConfig{Issuer: issuer, ClientID: "c", CachedRefreshTokenRef: tt.ref},
				registryURL, mock, false,
			)
			require.NoError(t, err)
			_, tokErr := src.Token(context.Background())
			require.ErrorIs(t, tokErr, ErrRegistryAuthRequired)
			assert.Equal(t, tt.wantReads, reads)
		})
	}
}

// When CachedRefreshTokenRef is empty, Token() derives the key from URL+issuer.
func TestToken_DerivesKeyWhenNoCachedRef(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	mock := secretsmocks.NewMockProvider(ctrl)

	const registryURL = "https://registry.example.com"
	const issuer = "https://auth.example.com"
	derivedKey := DeriveSecretKey(registryURL, issuer)

	mock.EXPECT().
		GetSecret(gomock.Any(), derivedKey+"_AT").
		Return("", errors.New("not found"))
	mock.EXPECT().
		GetSecret(gomock.Any(), derivedKey).
		Return("", errors.New("not found"))

	src, err := NewTokenSource(
		&config.RegistryOAuthConfig{Issuer: issuer, ClientID: "c"},
		registryURL, mock, false,
	)
	require.NoError(t, err)
	_, _ = src.Token(context.Background())
}

// ── Token restores from cached refresh token ──────────────────────────────────

func TestToken_RefreshTokenCache_UsesPersistedToken(t *testing.T) {
	t.Parallel()

	srv := newTokenServer(t, "fresh-access-token", "rt-rotated")

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	mock := secretsmocks.NewMockProvider(ctrl)

	// AT cache miss; refresh token present.
	mock.EXPECT().
		GetSecret(gomock.Any(), gomock.AssignableToTypeOf("")).
		DoAndReturn(func(_ context.Context, key string) (string, error) {
			if strings.HasSuffix(key, "_AT") {
				return "", errors.New("not found")
			}
			return "stored-refresh-token", nil
		}).AnyTimes()
	mock.EXPECT().SetSecret(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

	src, err := NewTokenSource(
		&config.RegistryOAuthConfig{Issuer: srv.URL, ClientID: "c"},
		"https://registry.example.com", mock, false,
	)
	require.NoError(t, err)

	tok, tokErr := src.Token(context.Background())
	require.NoError(t, tokErr)
	assert.Equal(t, "fresh-access-token", tok)
}

// ── PersistingTokenSource applied in tryRestoreFromCache ─────────────────────

// This is a regression test for the bug where registry's tryRestoreFromCache did
// not wrap the inner source with PersistingTokenSource, meaning rotated refresh
// tokens were never re-persisted after a cache restore (the fix introduced in
// the LLM implementation is now shared with the registry path).
func TestToken_RefreshTokenCache_RotatedTokenPersisted(t *testing.T) {
	t.Parallel()

	// Build a fake OIDC+token endpoint that returns a rotated refresh token.
	var setSecretCalls []string
	srv := newTokenServer(t, "new-access-token", "rotated-refresh-token")

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	mock := secretsmocks.NewMockProvider(ctrl)

	mock.EXPECT().
		GetSecret(gomock.Any(), gomock.AssignableToTypeOf("")).
		DoAndReturn(func(_ context.Context, key string) (string, error) {
			if strings.HasSuffix(key, "_AT") {
				return "", errors.New("not found")
			}
			return "old-refresh-token", nil
		}).AnyTimes()
	mock.EXPECT().
		SetSecret(gomock.Any(), gomock.AssignableToTypeOf(""), gomock.AssignableToTypeOf("")).
		DoAndReturn(func(_ context.Context, key, val string) error {
			setSecretCalls = append(setSecretCalls, key+"="+val)
			return nil
		}).AnyTimes()

	src, err := NewTokenSource(
		&config.RegistryOAuthConfig{Issuer: srv.URL, ClientID: "c"},
		"https://registry.example.com", mock, false,
	)
	require.NoError(t, err)

	tok, tokErr := src.Token(context.Background())
	require.NoError(t, tokErr)
	assert.Equal(t, "new-access-token", tok)

	// PersistingTokenSource must have written the rotated refresh token.
	var persistedRT bool
	for _, call := range setSecretCalls {
		if strings.Contains(call, "rotated-refresh-token") {
			persistedRT = true
		}
	}
	assert.True(t, persistedRT,
		"rotated refresh token must be re-persisted via PersistingTokenSource; SetSecret calls: %v", setSecretCalls)
}
