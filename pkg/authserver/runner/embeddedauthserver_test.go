// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-jose/go-jose/v4"
	"github.com/ory/fosite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/authserver/authorizationdetails"
	servercrypto "github.com/stacklok/toolhive/pkg/authserver/server/crypto"
	"github.com/stacklok/toolhive/pkg/authserver/server/keys"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authserver/server/tokenexchange"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
	"github.com/stacklok/toolhive/pkg/oauthproto"
	"github.com/stacklok/toolhive/pkg/oauthproto/dcrkey"
)

func TestCreateKeyProvider(t *testing.T) {
	t.Parallel()

	t.Run("nil config returns GeneratingProvider", func(t *testing.T) {
		t.Parallel()

		provider, err := createKeyProvider(nil)
		require.NoError(t, err)
		require.NotNil(t, provider)

		// GeneratingProvider should return a key when asked
		_, ok := provider.(*keys.GeneratingProvider)
		assert.True(t, ok, "expected GeneratingProvider")
	})

	t.Run("empty SigningKeyFile returns GeneratingProvider", func(t *testing.T) {
		t.Parallel()

		cfg := &authserver.SigningKeyRunConfig{
			KeyDir:         "/some/dir",
			SigningKeyFile: "",
		}

		provider, err := createKeyProvider(cfg)
		require.NoError(t, err)
		require.NotNil(t, provider)

		_, ok := provider.(*keys.GeneratingProvider)
		assert.True(t, ok, "expected GeneratingProvider")
	})

	t.Run("valid config creates FileProvider", func(t *testing.T) {
		t.Parallel()

		// Create a temporary directory with a test key
		tmpDir := t.TempDir()
		keyFile := "test-key.pem"

		// Generate a test EC P-256 key and encode it in SEC 1 (EC PRIVATE KEY) format
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)

		ecBytes, err := x509.MarshalECPrivateKey(ecKey)
		require.NoError(t, err)

		keyPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "EC PRIVATE KEY",
			Bytes: ecBytes,
		})

		err = os.WriteFile(filepath.Join(tmpDir, keyFile), keyPEM, 0600)
		require.NoError(t, err)

		cfg := &authserver.SigningKeyRunConfig{
			KeyDir:         tmpDir,
			SigningKeyFile: keyFile,
		}

		provider, err := createKeyProvider(cfg)
		require.NoError(t, err)
		require.NotNil(t, provider)

		_, ok := provider.(*keys.FileProvider)
		assert.True(t, ok, "expected FileProvider")
	})

	t.Run("missing key file returns error", func(t *testing.T) {
		t.Parallel()

		cfg := &authserver.SigningKeyRunConfig{
			KeyDir:         "/nonexistent",
			SigningKeyFile: "missing.pem",
		}

		_, err := createKeyProvider(cfg)
		require.Error(t, err)
	})
}

func TestLoadHMACSecrets(t *testing.T) {
	t.Parallel()

	t.Run("empty files returns nil (development mode)", func(t *testing.T) {
		t.Parallel()

		secrets, err := loadHMACSecrets(nil)
		require.NoError(t, err)
		assert.Nil(t, secrets)

		secrets, err = loadHMACSecrets([]string{})
		require.NoError(t, err)
		assert.Nil(t, secrets)
	})

	t.Run("single file loads current secret", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		secretFile := filepath.Join(tmpDir, "hmac-secret")
		secretValue := "this-is-a-secret-that-is-at-least-32-bytes-long"

		err := os.WriteFile(secretFile, []byte(secretValue), 0600)
		require.NoError(t, err)

		secrets, err := loadHMACSecrets([]string{secretFile})
		require.NoError(t, err)
		require.NotNil(t, secrets)

		assert.Equal(t, []byte(secretValue), secrets.Current)
		assert.Empty(t, secrets.Rotated)
	})

	t.Run("multiple files load current and rotated secrets", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		currentFile := filepath.Join(tmpDir, "hmac-current")
		rotatedFile := filepath.Join(tmpDir, "hmac-rotated")

		currentSecret := "current-secret-that-is-at-least-32-bytes-long"
		rotatedSecret := "rotated-secret-that-is-at-least-32-bytes-long"

		require.NoError(t, os.WriteFile(currentFile, []byte(currentSecret), 0600))
		require.NoError(t, os.WriteFile(rotatedFile, []byte(rotatedSecret), 0600))

		secrets, err := loadHMACSecrets([]string{currentFile, rotatedFile})
		require.NoError(t, err)
		require.NotNil(t, secrets)

		assert.Equal(t, []byte(currentSecret), secrets.Current)
		require.Len(t, secrets.Rotated, 1)
		assert.Equal(t, []byte(rotatedSecret), secrets.Rotated[0])
	})

	t.Run("preserves leading and trailing whitespace bytes in secrets", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		secretFile := filepath.Join(tmpDir, "hmac-secret")
		secretValue := "  secret-with-whitespace-that-is-at-least-32-bytes  \n"

		err := os.WriteFile(secretFile, []byte(secretValue), 0600)
		require.NoError(t, err)

		secrets, err := loadHMACSecrets([]string{secretFile})
		require.NoError(t, err)
		require.NotNil(t, secrets)

		assert.Equal(t, []byte(secretValue), secrets.Current)
	})

	t.Run("does not corrupt binary secrets with whitespace-valued edge bytes", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		secretFile := filepath.Join(tmpDir, "hmac-secret")

		original := make([]byte, 32)
		for i := range original {
			original[i] = 0xAB
		}
		original[0] = 0x20
		original[31] = 0x0A

		require.NoError(t, os.WriteFile(secretFile, original, 0600))

		secrets, err := loadHMACSecrets([]string{secretFile})
		require.NoError(t, err)
		require.NotNil(t, secrets)

		require.Len(t, secrets.Current, 32)
		assert.Equal(t, original, secrets.Current)
	})

	t.Run("does not corrupt rotated binary secrets with whitespace-valued edge bytes", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		currentFile := filepath.Join(tmpDir, "hmac-current")
		rotatedFile := filepath.Join(tmpDir, "hmac-rotated")

		require.NoError(t, os.WriteFile(currentFile, []byte("current-secret-32-bytes-minimum!"), 0600))

		original := make([]byte, 32)
		for i := range original {
			original[i] = 0xAB
		}
		original[0] = 0x20
		original[31] = 0x0A

		require.NoError(t, os.WriteFile(rotatedFile, original, 0600))

		secrets, err := loadHMACSecrets([]string{currentFile, rotatedFile})
		require.NoError(t, err)
		require.NotNil(t, secrets)

		require.Len(t, secrets.Rotated, 1)
		assert.Equal(t, original, secrets.Rotated[0])
	})

	t.Run("short current secret returns error naming file and byte counts", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		secretFile := filepath.Join(tmpDir, "hmac-secret")

		require.NoError(t, os.WriteFile(secretFile, make([]byte, 31), 0600))

		_, err := loadHMACSecrets([]string{secretFile})
		require.Error(t, err)
		assert.Contains(t, err.Error(), secretFile)
		assert.Contains(t, err.Error(), "31")
		assert.Contains(t, err.Error(), "32")
	})

	t.Run("short rotated secret returns error naming file and byte counts", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		currentFile := filepath.Join(tmpDir, "hmac-current")
		rotatedFile := filepath.Join(tmpDir, "hmac-rotated")

		require.NoError(t, os.WriteFile(currentFile, []byte("current-secret-32-bytes-minimum!"), 0600))
		require.NoError(t, os.WriteFile(rotatedFile, make([]byte, 31), 0600))

		_, err := loadHMACSecrets([]string{currentFile, rotatedFile})
		require.Error(t, err)
		assert.Contains(t, err.Error(), rotatedFile)
		assert.Contains(t, err.Error(), "31")
		assert.Contains(t, err.Error(), "32")
	})

	t.Run("skips empty paths in rotated files", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		currentFile := filepath.Join(tmpDir, "hmac-current")
		rotatedFile := filepath.Join(tmpDir, "hmac-rotated")

		require.NoError(t, os.WriteFile(currentFile, []byte("current-secret-32-bytes-minimum!"), 0600))
		require.NoError(t, os.WriteFile(rotatedFile, []byte("rotated-secret-32-bytes-minimum!"), 0600))

		secrets, err := loadHMACSecrets([]string{currentFile, "", rotatedFile})
		require.NoError(t, err)
		require.NotNil(t, secrets)

		require.Len(t, secrets.Rotated, 1)
	})

	t.Run("missing file returns error", func(t *testing.T) {
		t.Parallel()

		_, err := loadHMACSecrets([]string{"/nonexistent/file"})
		require.Error(t, err)
	})
}

func TestParseTokenLifespans(t *testing.T) {
	t.Parallel()

	t.Run("nil config returns zero values", func(t *testing.T) {
		t.Parallel()

		access, refresh, authCode, err := parseTokenLifespans(nil)
		require.NoError(t, err)
		assert.Equal(t, time.Duration(0), access)
		assert.Equal(t, time.Duration(0), refresh)
		assert.Equal(t, time.Duration(0), authCode)
	})

	t.Run("empty config returns zero values", func(t *testing.T) {
		t.Parallel()

		cfg := &authserver.TokenLifespanRunConfig{}
		access, refresh, authCode, err := parseTokenLifespans(cfg)
		require.NoError(t, err)
		assert.Equal(t, time.Duration(0), access)
		assert.Equal(t, time.Duration(0), refresh)
		assert.Equal(t, time.Duration(0), authCode)
	})

	t.Run("parses valid durations", func(t *testing.T) {
		t.Parallel()

		cfg := &authserver.TokenLifespanRunConfig{
			AccessTokenLifespan:  "1h",
			RefreshTokenLifespan: "168h",
			AuthCodeLifespan:     "10m",
		}

		access, refresh, authCode, err := parseTokenLifespans(cfg)
		require.NoError(t, err)
		assert.Equal(t, time.Hour, access)
		assert.Equal(t, 168*time.Hour, refresh)
		assert.Equal(t, 10*time.Minute, authCode)
	})

	t.Run("invalid access token lifespan returns error", func(t *testing.T) {
		t.Parallel()

		cfg := &authserver.TokenLifespanRunConfig{
			AccessTokenLifespan: "invalid",
		}

		_, _, _, err := parseTokenLifespans(cfg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid access token lifespan")
	})

	t.Run("invalid refresh token lifespan returns error", func(t *testing.T) {
		t.Parallel()

		cfg := &authserver.TokenLifespanRunConfig{
			RefreshTokenLifespan: "not-a-duration",
		}

		_, _, _, err := parseTokenLifespans(cfg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid refresh token lifespan")
	})

	t.Run("invalid auth code lifespan returns error", func(t *testing.T) {
		t.Parallel()

		cfg := &authserver.TokenLifespanRunConfig{
			AuthCodeLifespan: "bad",
		}

		_, _, _, err := parseTokenLifespans(cfg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid auth code lifespan")
	})
}

// TestResolveSecret pins the observable contract of the runner-package
// resolveSecret helper: file-precedence, whitespace-trimming, and the
// explicit error modes for missing-file / unset-env. resolveSecret is
// the single authoritative implementation in the codebase; the
// pkg/auth/dcr package no longer carries a parallel copy (removed in
// #5219 sub-issue 4b, when the resolver's input was neutralised and the
// embedded-authserver adapter took responsibility for resolving the
// file-or-env reference into Request.InitialAccessToken at the call
// site).
func TestResolveSecret(t *testing.T) {
	t.Parallel()

	t.Run("returns empty string and no error when neither set", func(t *testing.T) {
		t.Parallel()

		result, err := resolveSecret("", "")
		require.NoError(t, err)
		assert.Empty(t, result)
	})

	t.Run("trims whitespace from file content", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		secretFile := filepath.Join(tmpDir, "secret")

		require.NoError(t, os.WriteFile(secretFile, []byte("  secret-value  \n"), 0600))

		result, err := resolveSecret(secretFile, "")
		require.NoError(t, err)
		assert.Equal(t, "secret-value", result)
	})

	t.Run("returns error when file is set but unreadable", func(t *testing.T) {
		t.Parallel()

		result, err := resolveSecret("/nonexistent/file", "")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to read secret file")
		assert.Empty(t, result)
	})

	t.Run("returns error when env var is specified but not populated", func(t *testing.T) {
		t.Parallel()

		// Use a unique env var name that won't be set in the environment
		envVar := "TEST_SECRET_NOT_SET_12345"

		result, err := resolveSecret("", envVar)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "environment variable")
		assert.Contains(t, err.Error(), "is not set")
		assert.Empty(t, result)
	})
}

// TestResolveSecretWithEnvVar tests resolveSecret with environment variables.
// These tests cannot use t.Parallel() because they use t.Setenv().
func TestResolveSecretWithEnvVar(t *testing.T) {
	t.Run("file takes precedence over env var", func(t *testing.T) {
		tmpDir := t.TempDir()
		secretFile := filepath.Join(tmpDir, "secret")
		fileSecret := "secret-from-file"

		require.NoError(t, os.WriteFile(secretFile, []byte(fileSecret), 0600))

		// Set an env var
		envVar := "TEST_SECRET_FILE_PRECEDENCE"
		t.Setenv(envVar, "secret-from-env")

		result, err := resolveSecret(secretFile, envVar)
		require.NoError(t, err)
		assert.Equal(t, fileSecret, result)
	})

	t.Run("reads from env var when only env var is set", func(t *testing.T) {
		envVar := "TEST_SECRET_ENV_ONLY"
		envSecret := "secret-from-env"
		t.Setenv(envVar, envSecret)

		result, err := resolveSecret("", envVar)
		require.NoError(t, err)
		assert.Equal(t, envSecret, result)
	})

	t.Run("returns error when file is set but missing (does not fall back to env)", func(t *testing.T) {
		envVar := "TEST_SECRET_NO_FALLBACK"
		t.Setenv(envVar, "secret-from-env")

		result, err := resolveSecret("/nonexistent/file", envVar)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to read secret file")
		assert.Empty(t, result)
	})
}

func TestConvertUserInfoConfig(t *testing.T) {
	t.Parallel()

	t.Run("nil config returns nil", func(t *testing.T) {
		t.Parallel()

		result := convertUserInfoConfig(nil)
		assert.Nil(t, result)
	})

	t.Run("converts full config", func(t *testing.T) {
		t.Parallel()

		cfg := &authserver.UserInfoRunConfig{
			EndpointURL:       "https://example.com/userinfo",
			HTTPMethod:        "GET",
			AdditionalHeaders: map[string]string{"Accept": "application/json"},
			FieldMapping: &authserver.UserInfoFieldMappingRunConfig{
				SubjectFields: []string{"id", "sub"},
				NameFields:    []string{"name", "login"},
				EmailFields:   []string{"email"},
			},
		}

		result := convertUserInfoConfig(cfg)
		require.NotNil(t, result)

		assert.Equal(t, "https://example.com/userinfo", result.EndpointURL)
		assert.Equal(t, "GET", result.HTTPMethod)
		assert.Equal(t, map[string]string{"Accept": "application/json"}, result.AdditionalHeaders)

		require.NotNil(t, result.FieldMapping)
		assert.Equal(t, []string{"id", "sub"}, result.FieldMapping.SubjectFields)
		assert.Equal(t, []string{"name", "login"}, result.FieldMapping.NameFields)
		assert.Equal(t, []string{"email"}, result.FieldMapping.EmailFields)
	})

	t.Run("converts config without field mapping", func(t *testing.T) {
		t.Parallel()

		cfg := &authserver.UserInfoRunConfig{
			EndpointURL: "https://example.com/userinfo",
		}

		result := convertUserInfoConfig(cfg)
		require.NotNil(t, result)
		assert.Equal(t, "https://example.com/userinfo", result.EndpointURL)
		assert.Nil(t, result.FieldMapping)
	})
}

func TestConvertFieldMapping(t *testing.T) {
	t.Parallel()

	t.Run("nil config returns nil", func(t *testing.T) {
		t.Parallel()

		result := convertFieldMapping(nil)
		assert.Nil(t, result)
	})

	t.Run("converts full config", func(t *testing.T) {
		t.Parallel()

		cfg := &authserver.UserInfoFieldMappingRunConfig{
			SubjectFields: []string{"id"},
			NameFields:    []string{"name"},
			EmailFields:   []string{"email"},
		}

		result := convertFieldMapping(cfg)
		require.NotNil(t, result)

		assert.Equal(t, []string{"id"}, result.SubjectFields)
		assert.Equal(t, []string{"name"}, result.NameFields)
		assert.Equal(t, []string{"email"}, result.EmailFields)
	})
}

func TestBuildPureOAuth2Config(t *testing.T) {
	t.Parallel()

	t.Run("nil OAuth2Config returns error", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Type:         authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: nil,
		}

		_, err := buildPureOAuth2Config(rc, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "oauth2_config required")
	})

	t.Run("builds valid config", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		secretFile := filepath.Join(tmpDir, "client-secret")
		require.NoError(t, os.WriteFile(secretFile, []byte("my-client-secret"), 0600))

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://example.com/authorize",
				TokenEndpoint:         "https://example.com/token",
				ClientID:              "my-client-id",
				ClientSecretFile:      secretFile,
				RedirectURI:           "https://my-app.com/callback",
				Scopes:                []string{"read", "write"},
				UserInfo: &authserver.UserInfoRunConfig{
					EndpointURL: "https://example.com/userinfo",
				},
			},
		}

		cfg, err := buildPureOAuth2Config(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		assert.Equal(t, "https://example.com/authorize", cfg.AuthorizationEndpoint)
		assert.Equal(t, "https://example.com/token", cfg.TokenEndpoint)
		assert.Equal(t, "my-client-id", cfg.ClientID)
		assert.Equal(t, "my-client-secret", cfg.ClientSecret)
		assert.Empty(t, cfg.TokenEndpointAuthMethod)
		assert.Equal(t, "https://my-app.com/callback", cfg.RedirectURI)
		assert.Equal(t, []string{"read", "write"}, cfg.Scopes)
		require.NotNil(t, cfg.UserInfo)
		assert.Equal(t, "https://example.com/userinfo", cfg.UserInfo.EndpointURL)
	})

	t.Run("leaves TokenEndpointAuthMethod empty for public client without secret", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://example.com/authorize",
				TokenEndpoint:         "https://example.com/token",
				ClientID:              "my-client-id",
				RedirectURI:           "https://my-app.com/callback",
			},
		}

		cfg, err := buildPureOAuth2Config(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)
		assert.Empty(t, cfg.TokenEndpointAuthMethod)
	})

	t.Run("preserves explicit client_secret_post", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		secretFile := filepath.Join(tmpDir, "client-secret")
		require.NoError(t, os.WriteFile(secretFile, []byte("my-client-secret"), 0600))

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint:   "https://example.com/authorize",
				TokenEndpoint:           "https://example.com/token",
				ClientID:                "my-client-id",
				ClientSecretFile:        secretFile,
				RedirectURI:             "https://my-app.com/callback",
				TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretPost,
			},
		}

		cfg, err := buildPureOAuth2Config(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)
		assert.Equal(t, oauthproto.TokenEndpointAuthMethodClientSecretPost, cfg.TokenEndpointAuthMethod)
	})

	t.Run("preserves explicit client_secret_basic", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		secretFile := filepath.Join(tmpDir, "client-secret")
		require.NoError(t, os.WriteFile(secretFile, []byte("my-client-secret"), 0600))

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint:   "https://example.com/authorize",
				TokenEndpoint:           "https://example.com/token",
				ClientID:                "my-client-id",
				ClientSecretFile:        secretFile,
				RedirectURI:             "https://my-app.com/callback",
				TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretBasic,
			},
		}

		cfg, err := buildPureOAuth2Config(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)
		assert.Equal(t, oauthproto.TokenEndpointAuthMethodClientSecretBasic, cfg.TokenEndpointAuthMethod)
	})

	t.Run("rejects client_secret_basic when the secret file resolves to empty", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		secretFile := filepath.Join(tmpDir, "empty-secret")
		require.NoError(t, os.WriteFile(secretFile, []byte("   \n"), 0600))

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint:   "https://example.com/authorize",
				TokenEndpoint:           "https://example.com/token",
				ClientID:                "my-client-id",
				ClientSecretFile:        secretFile,
				RedirectURI:             "https://my-app.com/callback",
				TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretBasic,
			},
		}

		_, err := buildPureOAuth2Config(rc, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "requires a non-empty client secret")
	})

	t.Run("propagates AdditionalAuthorizationParams", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://example.com/authorize",
				TokenEndpoint:         "https://example.com/token",
				ClientID:              "my-client-id",
				RedirectURI:           "https://my-app.com/callback",
				AdditionalAuthorizationParams: map[string]string{
					"access_type": "offline",
				},
			},
		}

		cfg, err := buildPureOAuth2Config(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		assert.Equal(t, map[string]string{"access_type": "offline"},
			cfg.AdditionalAuthorizationParams)
	})

	t.Run("propagates OmitScopeOnRefresh", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://example.com/authorize",
				TokenEndpoint:         "https://example.com/token",
				ClientID:              "my-client-id",
				RedirectURI:           "https://my-app.com/callback",
				OmitScopeOnRefresh:    true,
			},
		}

		cfg, err := buildPureOAuth2Config(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		assert.True(t, cfg.OmitScopeOnRefresh)
	})

	t.Run("rejects config with neither ClientID nor DCRConfig", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://example.com/authorize",
				TokenEndpoint:         "https://example.com/token",
				RedirectURI:           "https://my-app.com/callback",
			},
		}

		_, err := buildPureOAuth2Config(rc, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "client_id or dcr_config is required")
	})

	t.Run("rejects config with both ClientID and DCRConfig", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://example.com/authorize",
				TokenEndpoint:         "https://example.com/token",
				ClientID:              "my-client-id",
				RedirectURI:           "https://my-app.com/callback",
				DCRConfig: &authserver.DCRUpstreamConfig{
					RegistrationEndpoint: "https://example.com/register",
				},
			},
		}

		_, err := buildPureOAuth2Config(rc, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "mutually exclusive")
	})

	t.Run("accepts DCRConfig without ClientID", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://example.com/authorize",
				TokenEndpoint:         "https://example.com/token",
				RedirectURI:           "https://my-app.com/callback",
				DCRConfig: &authserver.DCRUpstreamConfig{
					RegistrationEndpoint: "https://example.com/register",
				},
			},
		}

		cfg, err := buildPureOAuth2Config(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)
		assert.Empty(t, cfg.ClientID)
	})

	t.Run("propagates AllowPrivateIPs", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://example.com/authorize",
				TokenEndpoint:         "https://example.com/token",
				ClientID:              "my-client-id",
				RedirectURI:           "https://my-app.com/callback",
				AllowPrivateIPs:       true,
			},
		}

		cfg, err := buildPureOAuth2Config(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		assert.True(t, cfg.AllowPrivateIPs)
	})
}

// TestBuildPureOAuth2ConfigWithEnvVar tests buildPureOAuth2Config with environment variables.
// This test cannot use t.Parallel() because it uses t.Setenv().
func TestBuildPureOAuth2ConfigWithEnvVar(t *testing.T) {
	t.Run("resolves secret from env var when file missing", func(t *testing.T) {
		envVar := "TEST_CLIENT_SECRET_ENV"
		t.Setenv(envVar, "env-client-secret")

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://example.com/authorize",
				TokenEndpoint:         "https://example.com/token",
				ClientID:              "my-client-id",
				ClientSecretEnvVar:    envVar,
				RedirectURI:           "https://my-app.com/callback",
			},
		}

		cfg, err := buildPureOAuth2Config(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		assert.Equal(t, "env-client-secret", cfg.ClientSecret)
	})
}

func TestBuildPureOAuth2ConfigIdentityFromToken(t *testing.T) {
	t.Parallel()

	baseRC := func() *authserver.UpstreamRunConfig {
		return &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://example.com/authorize",
				TokenEndpoint:         "https://example.com/token",
				ClientID:              "my-client-id",
				RedirectURI:           "https://my-app.com/callback",
			},
		}
	}

	t.Run("nil IdentityFromToken produces nil in runtime config", func(t *testing.T) {
		t.Parallel()

		rc := baseRC()
		// IdentityFromToken is not set

		cfg, err := buildPureOAuth2Config(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		assert.Nil(t, cfg.IdentityFromToken, "IdentityFromToken must be nil when not configured")
	})

	t.Run("all three paths round-trip correctly", func(t *testing.T) {
		t.Parallel()

		rc := baseRC()
		rc.OAuth2Config.IdentityFromToken = &authserver.IdentityFromTokenRunConfig{
			SubjectPath: "username",
			NamePath:    "display_name",
			EmailPath:   "email",
		}

		cfg, err := buildPureOAuth2Config(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		require.NotNil(t, cfg.IdentityFromToken)
		assert.Equal(t, "username", cfg.IdentityFromToken.SubjectPath)
		assert.Equal(t, "display_name", cfg.IdentityFromToken.NamePath)
		assert.Equal(t, "email", cfg.IdentityFromToken.EmailPath)
	})

	t.Run("only SubjectPath set, name and email empty", func(t *testing.T) {
		t.Parallel()

		rc := baseRC()
		rc.OAuth2Config.IdentityFromToken = &authserver.IdentityFromTokenRunConfig{
			SubjectPath: "authed_user.id",
		}

		cfg, err := buildPureOAuth2Config(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		require.NotNil(t, cfg.IdentityFromToken)
		assert.Equal(t, "authed_user.id", cfg.IdentityFromToken.SubjectPath)
		assert.Empty(t, cfg.IdentityFromToken.NamePath)
		assert.Empty(t, cfg.IdentityFromToken.EmailPath)
	})
}

func TestNewHMACSecrets(t *testing.T) {
	t.Parallel()

	t.Run("creates secrets with current only", func(t *testing.T) {
		t.Parallel()

		current := []byte("my-current-secret-32-bytes-long!")
		secrets := servercrypto.NewHMACSecrets(current)

		require.NotNil(t, secrets)
		assert.Equal(t, current, secrets.Current)
		assert.Nil(t, secrets.Rotated)
	})
}

func TestNewEmbeddedAuthServer(t *testing.T) {
	t.Parallel()

	// createMinimalValidConfig creates a minimal valid RunConfig for testing.
	// It uses development mode defaults (no signing keys, no HMAC secrets) and
	// a pure OAuth2 upstream to avoid OIDC discovery.
	createMinimalValidConfig := func() *authserver.RunConfig {
		return &authserver.RunConfig{
			SchemaVersion: authserver.CurrentSchemaVersion,
			Issuer:        "http://localhost:8080",
			// SigningKeyConfig nil = development mode (ephemeral key)
			// HMACSecretFiles empty = development mode (ephemeral secret)
			Upstreams: []authserver.UpstreamRunConfig{
				{
					Name: "test-upstream",
					Type: authserver.UpstreamProviderTypeOAuth2,
					OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
						AuthorizationEndpoint: "https://example.com/authorize",
						TokenEndpoint:         "https://example.com/token",
						ClientID:              "test-client-id",
						RedirectURI:           "http://localhost:8080/oauth/callback",
						// ClientSecret optional for public clients with PKCE
					},
				},
			},
			AllowedAudiences: []string{"https://mcp.example.com"},
		}
	}

	t.Run("nil config returns error", func(t *testing.T) {
		t.Parallel()

		server, err := NewEmbeddedAuthServer(context.Background(), nil)
		require.Error(t, err)
		assert.Nil(t, server)
		assert.Contains(t, err.Error(), "config is required")
	})

	t.Run("valid config creates server with non-nil handler", func(t *testing.T) {
		t.Parallel()

		cfg := createMinimalValidConfig()

		server, err := NewEmbeddedAuthServer(context.Background(), cfg)
		require.NoError(t, err)
		require.NotNil(t, server)

		// Handler() should return non-nil
		handler := server.Handler()
		assert.NotNil(t, handler)

		// Clean up
		require.NoError(t, server.Close())
	})

	t.Run("registration_rate_limit reaches the register endpoint", func(t *testing.T) {
		t.Parallel()

		cfg := createMinimalValidConfig()
		cfg.RegistrationRateLimit = &authserver.RegistrationRateLimitRunConfig{RequestsPerSecond: 0.001, Burst: 1}
		server, err := NewEmbeddedAuthServer(context.Background(), cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = server.Close() })

		register := func() *httptest.ResponseRecorder {
			body, err := json.Marshal(oauthproto.DynamicClientRegistrationRequest{
				RedirectURIs: []string{"http://127.0.0.1:8080/callback"},
			})
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			server.Handler().ServeHTTP(w, req)
			return w
		}
		require.Equal(t, http.StatusCreated, register().Code)
		w := register()
		assert.Equal(t, http.StatusTooManyRequests, w.Code, "burst 1 admits one request")
		assert.Equal(t, "1000", w.Header().Get("Retry-After"), "at 0.001/s the next token is 1000s away")
	})

	t.Run("Close succeeds", func(t *testing.T) {
		t.Parallel()

		cfg := createMinimalValidConfig()

		server, err := NewEmbeddedAuthServer(context.Background(), cfg)
		require.NoError(t, err)
		require.NotNil(t, server)

		// Close should succeed
		err = server.Close()
		require.NoError(t, err)

		// Close is idempotent - calling it again should not panic and should return
		// the same error (nil in this case)
		err = server.Close()
		require.NoError(t, err)
	})

	t.Run("invalid issuer URL returns error", func(t *testing.T) {
		t.Parallel()

		cfg := createMinimalValidConfig()
		cfg.Issuer = "not-a-valid-url"

		server, err := NewEmbeddedAuthServer(context.Background(), cfg)
		require.Error(t, err)
		assert.Nil(t, server)
	})

	t.Run("missing upstreams returns error", func(t *testing.T) {
		t.Parallel()

		cfg := createMinimalValidConfig()
		cfg.Upstreams = nil

		server, err := NewEmbeddedAuthServer(context.Background(), cfg)
		require.Error(t, err)
		assert.Nil(t, server)
	})

	t.Run("subject identifier audience outside allowed audiences returns error", func(t *testing.T) {
		t.Parallel()

		cfg := createMinimalValidConfig()

		server, err := NewEmbeddedAuthServer(context.Background(), cfg,
			WithSubjectIdentifierAudiences([]string{"https://other.example.com"}))
		require.ErrorContains(t, err, "subject identifier audience")
		assert.Nil(t, server)
	})

	t.Run("subject identifier audience within allowed audiences creates server", func(t *testing.T) {
		t.Parallel()

		cfg := createMinimalValidConfig()

		server, err := NewEmbeddedAuthServer(context.Background(), cfg,
			WithSubjectIdentifierAudiences([]string{"https://mcp.example.com"}))
		require.NoError(t, err)
		require.NoError(t, server.Close())
	})

	// This rejection is the case that proves the option reaches Config.Validate.
	t.Run("unsupported access token type returns error", func(t *testing.T) {
		t.Parallel()

		cfg := createMinimalValidConfig()

		server, err := NewEmbeddedAuthServer(context.Background(), cfg,
			WithAccessTokenType("application/at+jwt"))
		require.ErrorContains(t, err, "unsupported access token type")
		assert.Nil(t, server)
	})

	t.Run("missing allowed audiences returns error", func(t *testing.T) {
		t.Parallel()

		cfg := createMinimalValidConfig()
		cfg.AllowedAudiences = nil

		server, err := NewEmbeddedAuthServer(context.Background(), cfg)
		require.Error(t, err)
		assert.Nil(t, server)
	})

	// The operator, vMCP and thv all reach the upstream through this RunConfig
	// field, so this pins the userinfo scheme rule for every caller.
	for _, tc := range []struct {
		name              string
		insecureAllowHTTP bool
		wantErr           string
	}{
		{name: "plain-HTTP userinfo endpoint passes with upstream insecure_allow_http", insecureAllowHTTP: true},
		{name: "plain-HTTP userinfo endpoint without upstream insecure_allow_http returns error", wantErr: "invalid userinfo config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cfg := createMinimalValidConfig()
			cfg.Upstreams[0].OAuth2Config.UserInfo = &authserver.UserInfoRunConfig{
				EndpointURL: "http://identity-shim.default.svc.cluster.local/userinfo",
			}
			cfg.Upstreams[0].OAuth2Config.InsecureAllowHTTP = tc.insecureAllowHTTP

			server, err := NewEmbeddedAuthServer(context.Background(), cfg)
			if tc.wantErr == "" {
				require.NoError(t, err)
				require.NoError(t, server.Close())
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
			assert.Nil(t, server)
		})
	}
}

func TestWithConsentExemptClientIDsCopiesAndReplaces(t *testing.T) {
	t.Parallel()

	firstIDs := []string{"first-client"}
	firstOption := WithConsentExemptClientIDs(firstIDs)
	firstIDs[0] = "mutated-client"

	options := resolveEmbeddedAuthServerOptions([]EmbeddedAuthServerOption{firstOption})
	require.Equal(t, []string{"first-client"}, options.consentExemptClientIDs)

	secondIDs := []string{"second-client"}
	secondOption := WithConsentExemptClientIDs(secondIDs)
	secondIDs[0] = "also-mutated-client"
	options = resolveEmbeddedAuthServerOptions([]EmbeddedAuthServerOption{firstOption, secondOption})
	assert.Equal(t, []string{"second-client"}, options.consentExemptClientIDs)
}

func TestWithSubjectIdentifierAudiencesCopiesAndReplaces(t *testing.T) {
	t.Parallel()

	first := []string{"https://first.example.com"}
	firstOption := WithSubjectIdentifierAudiences(first)
	first[0] = "https://mutated.example.com"

	options := resolveEmbeddedAuthServerOptions([]EmbeddedAuthServerOption{firstOption})
	require.Equal(t, []string{"https://first.example.com"}, options.subjectIdentifierAudiences)

	second := []string{"https://second.example.com"}
	secondOption := WithSubjectIdentifierAudiences(second)
	second[0] = "https://also-mutated.example.com"
	options = resolveEmbeddedAuthServerOptions([]EmbeddedAuthServerOption{firstOption, secondOption})
	assert.Equal(t, []string{"https://second.example.com"}, options.subjectIdentifierAudiences)
}

func TestWithAccessTokenTypeReplacesValue(t *testing.T) {
	t.Parallel()

	options := resolveEmbeddedAuthServerOptions([]EmbeddedAuthServerOption{
		WithAccessTokenType("at+jwt"),
		WithAccessTokenType("JWT"),
	})
	assert.Equal(t, "JWT", options.accessTokenType)
}

func TestRunConfigAndResolvedConfigShareConsentPolicyValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		clientIDs         []string
		authorizationBase string
		issuer            string
		upstreamCount     int
		insecureAllowHTTP bool
		wantError         string
	}{
		{
			name:          "URL-shaped client ID",
			clientIDs:     []string{"https://client.example.com"},
			issuer:        "https://auth.example.com",
			upstreamCount: 1,
			wantError:     "consent_exempt_client_ids must not contain URL-shaped ID \"https://client.example.com\"",
		},
		{
			name:              "non-HTTPS authorization base",
			clientIDs:         []string{"client-id"},
			authorizationBase: "http://auth.example.com",
			issuer:            "https://auth.example.com",
			upstreamCount:     1,
			insecureAllowHTTP: true,
			wantError:         "consent_exempt_client_ids requires an HTTPS authorization endpoint base URL",
		},
		{
			name:      "missing upstream",
			clientIDs: []string{"client-id"},
			issuer:    "https://auth.example.com",
			wantError: "consent_exempt_client_ids requires at least one configured upstream",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			runConfig := &authserver.RunConfig{
				Issuer:                       tt.issuer,
				AuthorizationEndpointBaseURL: tt.authorizationBase,
				Upstreams:                    make([]authserver.UpstreamRunConfig, tt.upstreamCount),
				InsecureAllowHTTP:            tt.insecureAllowHTTP,
			}
			runConfigOptions := embeddedAuthServerOptions{consentExemptClientIDs: tt.clientIDs}
			runConfigErr := validateConsentPolicyForRunConfig(runConfig, runConfigOptions)

			resolvedConfig := &authserver.Config{
				Issuer:                       tt.issuer,
				AuthorizationEndpointBaseURL: tt.authorizationBase,
				Upstreams:                    make([]authserver.UpstreamConfig, tt.upstreamCount),
				ConsentExemptClientIDs:       tt.clientIDs,
				InsecureAllowHTTP:            tt.insecureAllowHTTP,
			}
			resolvedConfigErr := resolvedConfig.Validate()
			require.EqualError(t, runConfigErr, tt.wantError)
			require.EqualError(t, resolvedConfigErr, tt.wantError)
			require.EqualError(t, runConfigErr, resolvedConfigErr.Error(), "both config paths use shared consentpolicy validation")
		})
	}
}

func TestEmbeddedAuthServerConsentOptionConstructors(t *testing.T) {
	t.Parallel()

	t.Run("option reaches NewEmbeddedAuthServer validation", func(t *testing.T) {
		t.Parallel()

		cfg := minimalRunnerConsentConfig("https://auth.example.com")
		_, err := NewEmbeddedAuthServer(context.Background(), cfg, WithConsentExemptClientIDs([]string{"missing-client"}))
		require.ErrorContains(t, err, "failed to resolve consent-exempt client")
	})

	t.Run("storage constructor propagates consent exemption option", func(t *testing.T) {
		t.Parallel()

		baseStorage := storage.NewMemoryStorage()
		t.Cleanup(func() { require.NoError(t, baseStorage.Close()) })
		tracker := &closeTrackingDCRStorage{
			closeTrackingStorage: &closeTrackingStorage{Storage: baseStorage},
			DCRCredentialStore:   baseStorage,
		}
		_, err := NewEmbeddedAuthServerWithStorage(
			context.Background(),
			minimalRunnerConsentConfig("https://auth.example.com"),
			tracker,
			WithConsentExemptClientIDs([]string{"missing-client"}),
		)
		require.ErrorContains(t, err, "failed to resolve consent-exempt client")
		assert.Zero(t, tracker.closeCount.Load(), "failed construction must preserve caller-supplied storage")
	})

	t.Run("storage constructor borrows on success", func(t *testing.T) {
		t.Parallel()

		ctx := context.Background()
		baseStorage := storage.NewMemoryStorage()
		t.Cleanup(func() { require.NoError(t, baseStorage.Close()) })
		client := &fosite.DefaultClient{
			ID:            "exempt-client",
			Secret:        []byte("test-secret"),
			GrantTypes:    fosite.Arguments{"authorization_code"},
			ResponseTypes: fosite.Arguments{"code"},
			RedirectURIs:  []string{"https://client.example.com/callback"},
		}
		require.NoError(t, baseStorage.RegisterClient(ctx, client))
		tracker := &closeTrackingDCRStorage{
			closeTrackingStorage: &closeTrackingStorage{Storage: baseStorage},
			DCRCredentialStore:   baseStorage,
		}

		server, err := NewEmbeddedAuthServerWithStorage(
			ctx,
			minimalRunnerConsentConfig("https://auth.example.com"),
			tracker,
			WithConsentExemptClientIDs([]string{"exempt-client"}),
		)
		require.NoError(t, err)
		require.NoError(t, server.Close())
		require.NoError(t, server.Close())
		assert.Zero(t, tracker.closeCount.Load())
		_, err = baseStorage.GetClient(ctx, "exempt-client")
		require.NoError(t, err)
		replacement, err := NewEmbeddedAuthServerWithStorage(ctx, minimalRunnerConsentConfig("https://auth.example.com"), tracker)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, replacement.Close()) })
	})
}

func TestConsentPolicyRejectsBeforeUpstreamDiscovery(t *testing.T) {
	t.Parallel()

	var requestCount atomic.Int32
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requestCount.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(upstreamServer.Close)

	cfg := &authserver.RunConfig{
		SchemaVersion: authserver.CurrentSchemaVersion,
		Issuer:        upstreamServer.URL,
		Upstreams: []authserver.UpstreamRunConfig{{
			Name: "dcr-upstream",
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: upstreamServer.URL + "/authorize",
				TokenEndpoint:         upstreamServer.URL + "/token",
				DCRConfig: &authserver.DCRUpstreamConfig{
					DiscoveryURL: upstreamServer.URL + "/.well-known/oauth-authorization-server",
				},
			},
		}},
		AllowedAudiences: []string{"https://mcp.example.com"},
	}
	invalidOption := WithConsentExemptClientIDs([]string{"https://client.example.com"})

	_, err := NewEmbeddedAuthServer(context.Background(), cfg, invalidOption)
	require.ErrorContains(t, err, "URL-shaped ID")
	assert.Zero(t, requestCount.Load(), "NewEmbeddedAuthServer must reject invalid policy before storage creation and DCR discovery")

	tracker := &closeTrackingStorage{Storage: storage.NewMemoryStorage()}
	t.Cleanup(func() { require.NoError(t, tracker.Storage.Close()) })
	_, err = NewEmbeddedAuthServerWithStorage(context.Background(), cfg, tracker, invalidOption)
	require.ErrorContains(t, err, "URL-shaped ID")
	assert.Zero(t, requestCount.Load(), "storage constructor must reject invalid policy before DCR discovery")
	assert.Zero(t, tracker.closeCount.Load(), "supplied storage is borrowed even on early validation failure")
}

func TestIDJAGSubjectClaimsRejectBeforeUpstreamRegistration(t *testing.T) {
	t.Parallel()

	var requestCount atomic.Int32
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requestCount.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(upstreamServer.Close)

	secretFile := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(secretFile, []byte("0123456789abcdef0123456789abcdef"), 0o600))

	cfg := &authserver.RunConfig{
		SchemaVersion:    authserver.CurrentSchemaVersion,
		Issuer:           "https://as1.example.com",
		ScopesSupported:  []string{"openid", "offline_access"},
		AllowedAudiences: []string{"https://mcp.example.com", "https://broker.example.com/api"},
		Upstreams: []authserver.UpstreamRunConfig{{
			Name: "dcr-upstream",
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: upstreamServer.URL + "/authorize",
				TokenEndpoint:         upstreamServer.URL + "/token",
				DCRConfig: &authserver.DCRUpstreamConfig{
					DiscoveryURL: upstreamServer.URL + "/.well-known/oauth-authorization-server",
				},
			},
		}},
		DelegateClients: []authserver.DelegateClientRunConfig{{
			ClientID:         "broker",
			ClientSecretFile: secretFile,
			Scopes:           []string{"openid"},
			Audiences:        []string{"https://mcp.example.com"},
			TokenExchange: &authserver.DelegateClientTokenExchange{
				SelfIssuedSubjectTokens: authserver.SelfIssuedSubjectTokensRestricted,
				AllowedSourceClients:    []string{"mcp-client"},
				SubjectTokenAudiences:   []string{"https://broker.example.com/api"},
				ExchangeRefreshTokens:   &authserver.DelegateClientExchangeRefreshTokens{IDJAGMaxLifetime: "12h"},
				IDJAG: &authserver.DelegateClientIDJAG{Targets: []authserver.DelegateClientIDJAGTarget{{
					Issuer:                "https://as2.example.com",
					ClientID:              "broker-at-as2",
					Resources:             []string{"https://gw.example.com/mcp"},
					RequiredSubjectClaims: []string{"sub_id"},
				}}},
			},
		}},
	}

	tracker := &closeTrackingStorage{Storage: storage.NewMemoryStorage()}
	_, err := NewEmbeddedAuthServerWithStorage(context.Background(), cfg, tracker)
	require.Error(t, err)
	assert.ErrorContains(t, err, "required_subject_claims needs every token_exchange.subject_token_audiences entry")
	assert.ErrorContains(t, err, "set through the WithSubjectIdentifierAudiences option")
	assert.Zero(t, requestCount.Load(), "an unsatisfiable required_subject_claims must be refused before upstream DCR")
	assert.Zero(t, tracker.closeCount.Load(), "supplied storage is borrowed even on early validation failure")
}

func minimalRunnerConsentConfig(issuer string) *authserver.RunConfig {
	return &authserver.RunConfig{
		SchemaVersion:    authserver.CurrentSchemaVersion,
		Issuer:           issuer,
		AllowedAudiences: []string{"https://mcp.example.com"},
		Upstreams: []authserver.UpstreamRunConfig{{
			Name: "static-upstream",
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://upstream.example.com/authorize",
				TokenEndpoint:         "https://upstream.example.com/token",
				ClientID:              "upstream-client",
				RedirectURI:           issuer + "/oauth/callback",
			},
		}},
	}
}

func TestEmbeddedAuthServer_AuthorizationDetailsRegistryReachability(t *testing.T) {
	t.Parallel()

	registry, err := authorizationdetails.New(map[string]authorizationdetails.Type{
		"example": {
			GrantTypes: []string{oauthproto.GrantTypeTokenExchange},
			Grant: func(_ context.Context, req authorizationdetails.Request) (authorizationdetails.Result, error) {
				return authorizationdetails.Result{Entries: req.Entries}, nil
			},
		},
	})
	require.NoError(t, err)

	constructors := []struct {
		name      string
		construct func(*testing.T, context.Context, *authserver.RunConfig, ...EmbeddedAuthServerOption) (*EmbeddedAuthServer, error)
	}{
		{
			name: "NewEmbeddedAuthServer",
			construct: func(
				_ *testing.T, ctx context.Context, cfg *authserver.RunConfig, opts ...EmbeddedAuthServerOption,
			) (*EmbeddedAuthServer, error) {
				return NewEmbeddedAuthServer(ctx, cfg, opts...)
			},
		},
		{
			name: "NewEmbeddedAuthServerWithStorage",
			construct: func(
				t *testing.T, ctx context.Context, cfg *authserver.RunConfig, opts ...EmbeddedAuthServerOption,
			) (*EmbeddedAuthServer, error) {
				t.Helper()
				stor := storage.NewMemoryStorage()
				t.Cleanup(func() { require.NoError(t, stor.Close()) })
				return NewEmbeddedAuthServerWithStorage(ctx, cfg, stor, opts...)
			},
		},
	}

	cases := []struct {
		name   string
		grants *authserver.InboundGrantsRunConfig
		// refused rows use an OIDC upstream whose discovery endpoint counts requests.
		refused        bool
		trustedIssuers []tokenexchange.TrustedIssuer
	}{
		{
			// An explicit, empty inbound grants block leaves token exchange off.
			name:    "token exchange off",
			grants:  &authserver.InboundGrantsRunConfig{},
			refused: true,
		},
		{
			// No inbound grants block keeps the legacy default: token exchange on.
			name:   "token exchange on by default",
			grants: nil,
		},
		{
			name: "token exchange on explicitly",
			grants: &authserver.InboundGrantsRunConfig{
				TokenExchange: &authserver.TokenExchangeInboundGrantRunConfig{},
			},
		},
		{
			// ID-JAG redemption reads the registry for the claim.
			name:           "token exchange off, ID-JAG redemption on",
			grants:         jwtBearerOnlyGrants(tokenexchange.JWTBearerAssertionTypeIDJAG),
			trustedIssuers: jwtBearerTrustedIssuers(),
		},
		{
			// The plain RFC 7523 grant refuses the claim and never reads the
			// registry.
			name:           "token exchange off, plain JWT-bearer grant only",
			grants:         jwtBearerOnlyGrants(tokenexchange.JWTBearerAssertionTypeJWTBearer),
			trustedIssuers: jwtBearerTrustedIssuers(),
			refused:        true,
		},
	}

	for _, ctor := range constructors {
		for _, tc := range cases {
			t.Run(ctor.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				var discoveryRequests atomic.Int32
				upstreamServer := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					discoveryRequests.Add(1)
				}))
				t.Cleanup(upstreamServer.Close)

				upstream := authserver.UpstreamRunConfig{
					Name: "test-upstream",
					Type: authserver.UpstreamProviderTypeOAuth2,
					OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
						AuthorizationEndpoint: "https://example.com/authorize",
						TokenEndpoint:         "https://example.com/token",
						ClientID:              "test-client-id",
						RedirectURI:           "http://localhost:8080/oauth/callback",
					},
				}
				if tc.refused {
					upstream = authserver.UpstreamRunConfig{
						Name: "test-upstream",
						Type: authserver.UpstreamProviderTypeOIDC,
						OIDCConfig: &authserver.OIDCUpstreamRunConfig{
							IssuerURL:         upstreamServer.URL,
							ClientID:          "test-client-id",
							RedirectURI:       "http://localhost:8080/oauth/callback",
							InsecureAllowHTTP: true,
						},
					}
				}
				cfg := &authserver.RunConfig{
					SchemaVersion:    authserver.CurrentSchemaVersion,
					Issuer:           "http://localhost:8080",
					Upstreams:        []authserver.UpstreamRunConfig{upstream},
					AllowedAudiences: []string{"https://mcp.example.com"},
					InboundGrants:    tc.grants,
					TrustedIssuers:   tc.trustedIssuers,
				}

				server, err := ctor.construct(t, context.Background(), cfg, WithAuthorizationDetailsRegistry(registry))
				if !tc.refused {
					require.NoError(t, err)
					require.NotNil(t, server)
					t.Cleanup(func() { _ = server.Close() })
					return
				}
				require.ErrorIs(t, err, authserver.ErrAuthorizationDetailsRegistryUnreachable)
				assert.Nil(t, server)
				assert.ErrorContains(t, err, "authorization details registry requires token exchange or ID-JAG redemption to be enabled")
				assert.Zero(t, discoveryRequests.Load(), "the check must run before upstream discovery")
			})
		}
	}
}

// jwtBearerOnlyGrants enables the JWT-bearer grant for the trusted issuer
// "idp", accepting the given assertion types, and leaves token exchange off.
func jwtBearerOnlyGrants(types ...tokenexchange.JWTBearerAssertionType) *authserver.InboundGrantsRunConfig {
	return &authserver.InboundGrantsRunConfig{
		JWTBearer: &authserver.JWTBearerInboundGrantRunConfig{
			IssuerPolicies: []authserver.JWTBearerIssuerPolicyRunConfig{{
				IssuerRef:              "idp",
				MaxAssertionAge:        "5m",
				AcceptedAssertionTypes: types,
				SubjectBindings: []tokenexchange.JWTBearerSubjectBinding{{
					Subject:          "workload",
					AllowedResources: []string{"https://mcp.example.com"},
				}},
			}},
		},
	}
}

func jwtBearerTrustedIssuers() []tokenexchange.TrustedIssuer {
	return []tokenexchange.TrustedIssuer{{Name: "idp", IssuerURL: "https://idp.example.com"}}
}

// TestValidateAuthorizationDetailsRegistryForRunConfig pins the early check in
// NewEmbeddedAuthServer on its own: the constructor test above would still pass
// without it, because newEmbeddedAuthServerWithStorage refuses the same config
// later, after storage has been created.
func TestValidateAuthorizationDetailsRegistryForRunConfig(t *testing.T) {
	t.Parallel()

	registry, err := authorizationdetails.New(map[string]authorizationdetails.Type{
		"example": {
			GrantTypes: []string{oauthproto.GrantTypeTokenExchange},
			Grant: func(_ context.Context, req authorizationdetails.Request) (authorizationdetails.Result, error) {
				return authorizationdetails.Result{Entries: req.Entries}, nil
			},
		},
	})
	require.NoError(t, err)

	tests := []struct {
		name           string
		registry       *authorizationdetails.Registry
		grants         *authserver.InboundGrantsRunConfig
		trustedIssuers []tokenexchange.TrustedIssuer
		wantErr        error
	}{
		{
			name:     "registry with token exchange off is refused",
			registry: registry,
			grants:   &authserver.InboundGrantsRunConfig{},
			wantErr:  authserver.ErrAuthorizationDetailsRegistryUnreachable,
		},
		{
			name:     "registry with token exchange on by default passes",
			registry: registry,
		},
		{
			name:     "registry with token exchange on explicitly passes",
			registry: registry,
			grants: &authserver.InboundGrantsRunConfig{
				TokenExchange: &authserver.TokenExchangeInboundGrantRunConfig{},
			},
		},
		{
			name:           "registry with token exchange off and ID-JAG redemption on passes",
			registry:       registry,
			grants:         jwtBearerOnlyGrants(tokenexchange.JWTBearerAssertionTypeIDJAG),
			trustedIssuers: jwtBearerTrustedIssuers(),
		},
		{
			name:           "registry with token exchange off and only the plain JWT-bearer grant is refused",
			registry:       registry,
			grants:         jwtBearerOnlyGrants(tokenexchange.JWTBearerAssertionTypeJWTBearer),
			trustedIssuers: jwtBearerTrustedIssuers(),
			wantErr:        authserver.ErrAuthorizationDetailsRegistryUnreachable,
		},
		{
			name:   "no registry with token exchange off passes",
			grants: &authserver.InboundGrantsRunConfig{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := minimalRunnerConsentConfig("http://localhost:8080")
			cfg.InboundGrants = tt.grants
			cfg.TrustedIssuers = tt.trustedIssuers
			err := validateAuthorizationDetailsRegistryForRunConfig(
				cfg, embeddedAuthServerOptions{authorizationDetailsRegistry: tt.registry})
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestEmbeddedAuthServer_KeyProvider(t *testing.T) {
	t.Parallel()

	t.Run("returns non-nil KeyProvider after construction", func(t *testing.T) {
		t.Parallel()

		cfg := &authserver.RunConfig{
			SchemaVersion: authserver.CurrentSchemaVersion,
			Issuer:        "http://localhost:8080",
			Upstreams: []authserver.UpstreamRunConfig{
				{
					Name: "test-upstream",
					Type: authserver.UpstreamProviderTypeOAuth2,
					OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
						AuthorizationEndpoint: "https://example.com/authorize",
						TokenEndpoint:         "https://example.com/token",
						ClientID:              "test-client-id",
						RedirectURI:           "http://localhost:8080/oauth/callback",
					},
				},
			},
			AllowedAudiences: []string{"https://mcp.example.com"},
		}

		server, err := NewEmbeddedAuthServer(context.Background(), cfg)
		require.NoError(t, err)
		require.NotNil(t, server)
		defer func() { _ = server.Close() }()

		provider := server.KeyProvider()
		require.NotNil(t, provider, "KeyProvider should be non-nil after construction")

		// Verify it can return public keys
		pubKeys, err := provider.PublicKeys(context.Background())
		require.NoError(t, err)
		assert.NotEmpty(t, pubKeys, "KeyProvider should have at least one public key")
	})
}

// TestBuildUpstreamConfigs_CopiesDisplayName drives buildUpstreamConfigs, which runs
// validateUpstreamRunConfig, so the runner's upstream validation is shown to never
// reject a display name. The label is copied through unchanged for both upstream
// types; sanitizing happens only when the consent page renders it.
func TestBuildUpstreamConfigs_CopiesDisplayName(t *testing.T) {
	t.Parallel()

	upstreams := []authserver.UpstreamRunConfig{
		{
			Name: "okta", Type: authserver.UpstreamProviderTypeOIDC,
			OIDCConfig: &authserver.OIDCUpstreamRunConfig{
				IssuerURL: "https://okta.example.com", ClientID: "c", RedirectURI: "http://localhost:8080/callback",
			},
		},
		{
			Name: "okta", Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://okta.example.com/authorize", TokenEndpoint: "https://okta.example.com/token",
				ClientID: "c", RedirectURI: "http://localhost:8080/callback",
			},
		},
	}
	displayNames := map[string]string{
		"plain":           "Acme Okta",
		"control runes":   "Acme\u202e\u200b\nOkta",
		"whitespace only": " \t ",
		"html":            "<script>alert(1)</script>",
		"very long":       strings.Repeat("é", 1000),
	}
	for _, rc := range upstreams {
		for name, displayName := range displayNames {
			t.Run(string(rc.Type)+"/"+name, func(t *testing.T) {
				t.Parallel()
				rc := rc
				rc.DisplayName = displayName
				got, _, err := buildUpstreamConfigs(context.Background(), []authserver.UpstreamRunConfig{rc},
					"http://localhost:8080", newMemoryDCRStore(t), false)
				require.NoError(t, err)
				require.Len(t, got, 1)
				assert.Equal(t, "okta", got[0].Name)
				assert.Equal(t, displayName, got[0].DisplayName)
			})
		}
	}
}

func TestBuildUpstreamConfig(t *testing.T) {
	t.Parallel()

	t.Run("OIDC type returns UpstreamConfig with OIDCConfig", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Name: "google",
			Type: authserver.UpstreamProviderTypeOIDC,
			OIDCConfig: &authserver.OIDCUpstreamRunConfig{
				IssuerURL:   "https://accounts.google.com",
				ClientID:    "my-client-id",
				RedirectURI: "http://localhost:8080/callback",
				Scopes:      []string{"openid", "email"},
			},
		}

		cfg, err := buildUpstreamConfig(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		assert.Equal(t, "google", cfg.Name)
		assert.Equal(t, authserver.UpstreamProviderTypeOIDC, cfg.Type)
		require.NotNil(t, cfg.OIDCConfig, "OIDCConfig should be set for OIDC type")
		assert.Nil(t, cfg.OAuth2Config, "OAuth2Config should be nil for OIDC type")
		assert.Equal(t, "https://accounts.google.com", cfg.OIDCConfig.Issuer)
		assert.Equal(t, "my-client-id", cfg.OIDCConfig.ClientID)
		assert.Equal(t, []string{"openid", "email"}, cfg.OIDCConfig.Scopes)
	})

	t.Run("OAuth2 type returns UpstreamConfig with OAuth2Config", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Name: "github",
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://github.com/login/oauth/authorize",
				TokenEndpoint:         "https://github.com/login/oauth/access_token",
				ClientID:              "gh-client-id",
				RedirectURI:           "http://localhost:8080/callback",
			},
		}

		cfg, err := buildUpstreamConfig(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		assert.Equal(t, "github", cfg.Name)
		assert.Equal(t, authserver.UpstreamProviderTypeOAuth2, cfg.Type)
		require.NotNil(t, cfg.OAuth2Config, "OAuth2Config should be set for OAuth2 type")
		assert.Nil(t, cfg.OIDCConfig, "OIDCConfig should be nil for OAuth2 type")
		assert.Equal(t, "gh-client-id", cfg.OAuth2Config.ClientID)
		assert.Equal(t, "https://github.com/login/oauth/authorize", cfg.OAuth2Config.AuthorizationEndpoint)
	})

	t.Run("unknown type returns error", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Name: "unknown-provider",
			Type: authserver.UpstreamProviderType("saml"),
		}

		_, err := buildUpstreamConfig(rc, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported upstream type")
		assert.Contains(t, err.Error(), "saml")
	})

	t.Run("OIDC type with nil OIDCConfig returns error", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Name:       "broken",
			Type:       authserver.UpstreamProviderTypeOIDC,
			OIDCConfig: nil,
		}

		_, err := buildUpstreamConfig(rc, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "oidc_config required")
	})

	t.Run("OAuth2 type with nil OAuth2Config returns error", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Name:         "broken",
			Type:         authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: nil,
		}

		_, err := buildUpstreamConfig(rc, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "oauth2_config required")
	})
}

func TestBuildOIDCConfig(t *testing.T) {
	t.Parallel()

	t.Run("nil OIDCConfig returns error", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Type:       authserver.UpstreamProviderTypeOIDC,
			OIDCConfig: nil,
		}

		_, err := buildOIDCConfig(rc, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "oidc_config required")
	})

	t.Run("builds config with issuer and client credentials", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOIDC,
			OIDCConfig: &authserver.OIDCUpstreamRunConfig{
				IssuerURL:   "https://example.com",
				ClientID:    "test-client-id",
				RedirectURI: "http://localhost:8080/callback",
				Scopes:      []string{"openid", "profile"},
			},
		}

		cfg, err := buildOIDCConfig(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		// Verify issuer is set (discovery happens in factory)
		assert.Equal(t, "https://example.com", cfg.Issuer)

		// Verify client config is passed through
		assert.Equal(t, "test-client-id", cfg.ClientID)
		assert.Equal(t, "http://localhost:8080/callback", cfg.RedirectURI)
		assert.Equal(t, []string{"openid", "profile"}, cfg.Scopes)
	})

	t.Run("applies default scopes when not specified", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOIDC,
			OIDCConfig: &authserver.OIDCUpstreamRunConfig{
				IssuerURL:   "https://example.com",
				ClientID:    "test-client-id",
				RedirectURI: "http://localhost:8080/callback",
				// No scopes specified
			},
		}

		cfg, err := buildOIDCConfig(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		// Verify default scopes are applied
		assert.Equal(t, []string{"openid", "offline_access"}, cfg.Scopes)
	})

	t.Run("resolves client secret from file", func(t *testing.T) {
		t.Parallel()

		// Create secret file
		tmpDir := t.TempDir()
		secretFile := filepath.Join(tmpDir, "client-secret")
		require.NoError(t, os.WriteFile(secretFile, []byte("my-oidc-client-secret"), 0600))

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOIDC,
			OIDCConfig: &authserver.OIDCUpstreamRunConfig{
				IssuerURL:        "https://example.com",
				ClientID:         "test-client-id",
				ClientSecretFile: secretFile,
				RedirectURI:      "http://localhost:8080/callback",
			},
		}

		cfg, err := buildOIDCConfig(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		assert.Equal(t, "my-oidc-client-secret", cfg.ClientSecret)
	})

	t.Run("missing secret file returns error", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOIDC,
			OIDCConfig: &authserver.OIDCUpstreamRunConfig{
				IssuerURL:        "https://example.com",
				ClientID:         "test-client-id",
				ClientSecretFile: "/nonexistent/secret",
				RedirectURI:      "http://localhost:8080/callback",
			},
		}

		_, err := buildOIDCConfig(rc, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to resolve OIDC client secret")
	})

	t.Run("UserInfoOverride is ignored without error", func(t *testing.T) {
		t.Parallel()

		// UserInfoOverride is intentionally not propagated to upstream.OIDCConfig
		// because OIDC providers resolve identity from ID tokens, not UserInfo.
		// This test documents that behavior.
		rc := &authserver.UpstreamRunConfig{
			Name: "with-userinfo-override",
			Type: authserver.UpstreamProviderTypeOIDC,
			OIDCConfig: &authserver.OIDCUpstreamRunConfig{
				IssuerURL:   "https://example.com",
				ClientID:    "test-client-id",
				RedirectURI: "http://localhost:8080/callback",
				UserInfoOverride: &authserver.UserInfoRunConfig{
					EndpointURL: "https://example.com/userinfo",
				},
			},
		}

		cfg, err := buildOIDCConfig(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		// OIDCConfig has no UserInfo field - verify the config is otherwise valid
		assert.Equal(t, "https://example.com", cfg.Issuer)
		assert.Equal(t, "test-client-id", cfg.ClientID)
	})

	t.Run("propagates AdditionalAuthorizationParams", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOIDC,
			OIDCConfig: &authserver.OIDCUpstreamRunConfig{
				IssuerURL:   "https://example.com",
				ClientID:    "test-client-id",
				RedirectURI: "http://localhost:8080/callback",
				AdditionalAuthorizationParams: map[string]string{
					"access_type": "offline",
				},
			},
		}

		cfg, err := buildOIDCConfig(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		assert.Equal(t, map[string]string{"access_type": "offline"},
			cfg.AdditionalAuthorizationParams)
	})

	t.Run("propagates OmitScopeOnRefresh", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOIDC,
			OIDCConfig: &authserver.OIDCUpstreamRunConfig{
				IssuerURL:          "https://example.com",
				ClientID:           "test-client-id",
				RedirectURI:        "http://localhost:8080/callback",
				OmitScopeOnRefresh: true,
			},
		}

		cfg, err := buildOIDCConfig(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		assert.True(t, cfg.OmitScopeOnRefresh)
	})

	t.Run("propagates SubjectClaim", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOIDC,
			OIDCConfig: &authserver.OIDCUpstreamRunConfig{
				IssuerURL:    "https://example.com",
				ClientID:     "test-client-id",
				RedirectURI:  "http://localhost:8080/callback",
				SubjectClaim: "oid",
			},
		}

		cfg, err := buildOIDCConfig(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		assert.Equal(t, "oid", cfg.SubjectClaim)
	})

	t.Run("propagates AllowPrivateIPs", func(t *testing.T) {
		t.Parallel()

		rc := &authserver.UpstreamRunConfig{
			Type: authserver.UpstreamProviderTypeOIDC,
			OIDCConfig: &authserver.OIDCUpstreamRunConfig{
				IssuerURL:       "https://idp.example.com",
				ClientID:        "my-client-id",
				RedirectURI:     "http://localhost:8080/callback",
				AllowPrivateIPs: true,
			},
		}

		cfg, err := buildOIDCConfig(rc, false)
		require.NoError(t, err)
		require.NotNil(t, cfg)

		assert.True(t, cfg.AllowPrivateIPs)
	})
}

func TestCreateStorage(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	t.Run("nil config returns memory storage", func(t *testing.T) {
		t.Parallel()

		stor, err := createStorage(ctx, nil)
		require.NoError(t, err)
		require.NotNil(t, stor)
		_, ok := stor.(*storage.MemoryStorage)
		assert.True(t, ok, "expected MemoryStorage")
	})

	t.Run("empty type returns memory storage", func(t *testing.T) {
		t.Parallel()

		stor, err := createStorage(ctx, &storage.RunConfig{})
		require.NoError(t, err)
		require.NotNil(t, stor)
		_, ok := stor.(*storage.MemoryStorage)
		assert.True(t, ok, "expected MemoryStorage")
	})

	t.Run("explicit memory type returns memory storage", func(t *testing.T) {
		t.Parallel()

		stor, err := createStorage(ctx, &storage.RunConfig{
			Type: string(storage.TypeMemory),
		})
		require.NoError(t, err)
		require.NotNil(t, stor)
		_, ok := stor.(*storage.MemoryStorage)
		assert.True(t, ok, "expected MemoryStorage")
	})

	t.Run("negative max DCR clients returns error", func(t *testing.T) {
		t.Parallel()

		_, err := createStorage(ctx, &storage.RunConfig{MaxDCRClients: new(-1)})
		require.ErrorContains(t, err, "max_dcr_clients must not be negative")
	})

	t.Run("max DCR clients reaches memory storage", func(t *testing.T) {
		t.Parallel()

		stor, err := createStorage(ctx, &storage.RunConfig{MaxDCRClients: new(1)})
		require.NoError(t, err)
		ms, ok := stor.(*storage.MemoryStorage)
		require.True(t, ok, "expected MemoryStorage")
		t.Cleanup(func() { _ = ms.Close() })
		register := func(id string) error {
			client, err := registration.New(registration.Config{
				ID:                      id,
				TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodNone,
				RedirectURIs:            []string{"http://127.0.0.1/callback"},
			})
			require.NoError(t, err)
			return ms.RegisterClient(ctx, client)
		}
		require.NoError(t, register("first"))
		require.ErrorIs(t, register("second"), storage.ErrClientCapacity)
	})

	t.Run("unsupported type returns error", func(t *testing.T) {
		t.Parallel()

		_, err := createStorage(ctx, &storage.RunConfig{
			Type: "dynamodb",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported storage type")
	})

	t.Run("redis type with nil RedisConfig returns error", func(t *testing.T) {
		t.Parallel()

		_, err := createStorage(ctx, &storage.RunConfig{
			Type: string(storage.TypeRedis),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "redis config is required")
	})

}

// TestConvertRedisRunConfig covers the runner-owned conversion steps: nil
// guard and ACL credential resolution. Connection-mode topology validation is
// owned by the shared toolhive-core redis package and exercised in its tests.
func TestConvertRedisRunConfig(t *testing.T) {
	t.Parallel()

	t.Run("nil config returns error", func(t *testing.T) {
		t.Parallel()
		_, err := convertRedisRunConfig(nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "redis config is required")
	})

	t.Run("nil ACL user config resolves to no-auth", func(t *testing.T) {
		t.Parallel()
		cfg, err := convertRedisRunConfig(&storage.RedisRunConfig{
			Addr:      "redis.example.com:6379",
			KeyPrefix: "test:",
			// No ACLUserConfig: a no-auth connection to an unauthenticated Redis.
		})
		require.NoError(t, err)
		assert.Empty(t, cfg.Username)
		assert.Empty(t, cfg.Password)
	})

	t.Run("unset username env var returns error", func(t *testing.T) {
		t.Parallel()
		_, err := convertRedisRunConfig(&storage.RedisRunConfig{
			KeyPrefix: "test:",
			SentinelConfig: &storage.SentinelRunConfig{
				MasterName:    "mymaster",
				SentinelAddrs: []string{"localhost:26379"},
			},
			ACLUserConfig: &storage.ACLUserRunConfig{
				UsernameEnvVar: "NONEXISTENT_REDIS_USER_VAR_12345",
				PasswordEnvVar: "NONEXISTENT_REDIS_PASS_VAR_12345",
			},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to resolve Redis username")
	})

	t.Run("aclUser auth type with nil ACL config returns error", func(t *testing.T) {
		t.Parallel()
		// AuthType declares authenticated intent; a nil ACLUserConfig alongside
		// it is a misconfiguration, not a no-auth request, and must fail loudly
		// rather than silently downgrade to unauthenticated.
		_, err := convertRedisRunConfig(&storage.RedisRunConfig{
			Addr:      "redis.example.com:6379",
			KeyPrefix: "test:",
			AuthType:  storage.AuthTypeACLUser,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "requires acl_user_config")
	})

	t.Run("populated ACL config with unset password env var returns actionable error", func(t *testing.T) {
		t.Parallel()
		// A populated block with no password_env_var must return the same
		// actionable guidance as the empty-resolved-password case, not
		// resolveEnvVar's generic "environment variable name is empty".
		_, err := convertRedisRunConfig(&storage.RedisRunConfig{
			Addr:      "redis.example.com:6379",
			KeyPrefix: "test:",
			ACLUserConfig: &storage.ACLUserRunConfig{
				PasswordEnvVar: "", // populated block, but no password source
			},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no password_env_var")
		assert.Contains(t, err.Error(), "omit acl_user_config for a no-auth connection")
	})
}

// TestConvertRedisRunConfig_WithEnvVars tests convertRedisRunConfig with environment variables.
// These subtests use t.Setenv which is incompatible with t.Parallel.
func TestConvertRedisRunConfig_WithEnvVars(t *testing.T) {
	t.Run("valid config with env vars resolves correctly", func(t *testing.T) {
		t.Setenv("TEST_REDIS_USER_CONV", "myuser")
		t.Setenv("TEST_REDIS_PASS_CONV", "mypass")

		cfg, err := convertRedisRunConfig(&storage.RedisRunConfig{
			KeyPrefix: "thv:auth:ns:name:",
			SentinelConfig: &storage.SentinelRunConfig{
				MasterName:    "mymaster",
				SentinelAddrs: []string{"10.0.0.1:26379", "10.0.0.2:26379"},
				DB:            3,
			},
			ACLUserConfig: &storage.ACLUserRunConfig{
				UsernameEnvVar: "TEST_REDIS_USER_CONV",
				PasswordEnvVar: "TEST_REDIS_PASS_CONV",
			},
			DialTimeout:  "10s",
			ReadTimeout:  "5s",
			WriteTimeout: "3s",
		})
		require.NoError(t, err)

		require.NotNil(t, cfg.SentinelConfig)
		assert.Equal(t, "mymaster", cfg.SentinelConfig.MasterName)
		assert.Equal(t, []string{"10.0.0.1:26379", "10.0.0.2:26379"}, cfg.SentinelConfig.SentinelAddrs)
		assert.Equal(t, 3, cfg.DB)
		assert.Equal(t, "myuser", cfg.Username)
		assert.Equal(t, "mypass", cfg.Password)
		assert.Equal(t, 10*time.Second, cfg.DialTimeout)
		assert.Equal(t, 5*time.Second, cfg.ReadTimeout)
		assert.Equal(t, 3*time.Second, cfg.WriteTimeout)
	})

	t.Run("invalid timeout duration returns error", func(t *testing.T) {
		t.Setenv("TEST_REDIS_USER_TO", "myuser")
		t.Setenv("TEST_REDIS_PASS_TO", "mypass")

		_, err := convertRedisRunConfig(&storage.RedisRunConfig{
			KeyPrefix: "test:",
			SentinelConfig: &storage.SentinelRunConfig{
				MasterName:    "mymaster",
				SentinelAddrs: []string{"localhost:26379"},
			},
			ACLUserConfig: &storage.ACLUserRunConfig{
				UsernameEnvVar: "TEST_REDIS_USER_TO",
				PasswordEnvVar: "TEST_REDIS_PASS_TO",
			},
			DialTimeout: "not-a-duration",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid dial timeout")
	})

	t.Run("zero timeouts use defaults from RedisConfig", func(t *testing.T) {
		t.Setenv("TEST_REDIS_USER_ZT", "myuser")
		t.Setenv("TEST_REDIS_PASS_ZT", "mypass")

		cfg, err := convertRedisRunConfig(&storage.RedisRunConfig{
			KeyPrefix: "test:",
			SentinelConfig: &storage.SentinelRunConfig{
				MasterName:    "mymaster",
				SentinelAddrs: []string{"localhost:26379"},
			},
			ACLUserConfig: &storage.ACLUserRunConfig{
				UsernameEnvVar: "TEST_REDIS_USER_ZT",
				PasswordEnvVar: "TEST_REDIS_PASS_ZT",
			},
			// No timeouts set — should remain zero, defaults applied by NewRedisStorage
		})
		require.NoError(t, err)
		assert.Zero(t, cfg.DialTimeout)
		assert.Zero(t, cfg.ReadTimeout)
		assert.Zero(t, cfg.WriteTimeout)
	})

	t.Run("standalone addr, no sentinel config", func(t *testing.T) {
		t.Setenv("TOOLHIVE_AUTH_SERVER_REDIS_USERNAME", "user")
		t.Setenv("TOOLHIVE_AUTH_SERVER_REDIS_PASSWORD", "pass")
		cfg, err := convertRedisRunConfig(&storage.RedisRunConfig{
			Addr: "redis.example.com:6379",
			ACLUserConfig: &storage.ACLUserRunConfig{
				UsernameEnvVar: "TOOLHIVE_AUTH_SERVER_REDIS_USERNAME",
				PasswordEnvVar: "TOOLHIVE_AUTH_SERVER_REDIS_PASSWORD",
			},
			KeyPrefix: "thv:auth:ns:name:",
		})
		require.NoError(t, err)
		assert.Equal(t, "redis.example.com:6379", cfg.Addr)
		assert.Nil(t, cfg.SentinelConfig)
	})

	t.Run("empty UsernameEnvVar uses legacy password-only auth", func(t *testing.T) {
		t.Setenv("TEST_REDIS_PASS_LEGACY", "mypass")

		cfg, err := convertRedisRunConfig(&storage.RedisRunConfig{
			Addr:      "memorystore.example.com:6379",
			KeyPrefix: "thv:auth:ns:name:",
			ACLUserConfig: &storage.ACLUserRunConfig{
				UsernameEnvVar: "", // omitted: triggers legacy AUTH <password>
				PasswordEnvVar: "TEST_REDIS_PASS_LEGACY",
			},
		})
		require.NoError(t, err)
		assert.Empty(t, cfg.Username)
		assert.Equal(t, "mypass", cfg.Password)
	})

	t.Run("populated ACL config with empty-resolved password returns error", func(t *testing.T) {
		// Env var is set but empty: a populated ACL block that resolves to no
		// password is a misconfiguration (mis-keyed / unsynced secret), not a
		// request for no-auth, and must not silently downgrade to unauthenticated.
		t.Setenv("TEST_REDIS_PASS_EMPTY", "")

		_, err := convertRedisRunConfig(&storage.RedisRunConfig{
			Addr:      "redis.example.com:6379",
			KeyPrefix: "thv:auth:ns:name:",
			ACLUserConfig: &storage.ACLUserRunConfig{
				UsernameEnvVar: "", // no username; only the password path matters here
				PasswordEnvVar: "TEST_REDIS_PASS_EMPTY",
			},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "password is empty for a populated ACL user config")
	})

	t.Run("cluster mode resolves correctly", func(t *testing.T) {
		t.Setenv("TEST_REDIS_USER_CLUSTER", "clusteruser")
		t.Setenv("TEST_REDIS_PASS_CLUSTER", "clusterpass")

		cfg, err := convertRedisRunConfig(&storage.RedisRunConfig{
			Addr:        "discovery.example.com:6379",
			ClusterMode: true,
			ACLUserConfig: &storage.ACLUserRunConfig{
				UsernameEnvVar: "TEST_REDIS_USER_CLUSTER",
				PasswordEnvVar: "TEST_REDIS_PASS_CLUSTER",
			},
			KeyPrefix: "thv:auth:ns:name:",
		})
		require.NoError(t, err)
		assert.Equal(t, "discovery.example.com:6379", cfg.Addr)
		assert.True(t, cfg.ClusterMode)
		assert.Nil(t, cfg.SentinelConfig)
		assert.Equal(t, "clusteruser", cfg.Username)
		assert.Equal(t, "clusterpass", cfg.Password)
	})
}

// TestConvertRedisRunConfig_NoAuthWarns asserts a no-auth resolution (nil
// ACLUserConfig) emits exactly one startup WARN naming the store, while an
// authenticated resolution emits none. It swaps the process-global slog default,
// so it is not parallel.
//
//nolint:paralleltest // mutates the package-global slog.Default()
func TestConvertRedisRunConfig_NoAuthWarns(t *testing.T) {
	t.Run("no-auth emits one WARN naming the store", func(t *testing.T) {
		var buf syncBuffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
		t.Cleanup(func() { slog.SetDefault(previous) })

		_, err := convertRedisRunConfig(&storage.RedisRunConfig{
			Addr:      "redis.example.com:6379",
			KeyPrefix: "thv:auth:ns:name:",
		})
		require.NoError(t, err)

		logged := buf.String()
		// Count the distinctive message rather than the generic level=WARN
		// token, so an unrelated WARN captured by the process-global default
		// cannot skew the assertion.
		assert.Equal(t, 1, strings.Count(logged, "without authentication"))
		assert.Contains(t, logged, "redis.example.com:6379")
	})

	t.Run("no-auth WARN names the Sentinel master in Sentinel mode", func(t *testing.T) {
		var buf syncBuffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
		t.Cleanup(func() { slog.SetDefault(previous) })

		// Sentinel mode leaves Addr empty, so redisStoreName must fall back to
		// the master name for the store identifier in the WARN.
		_, err := convertRedisRunConfig(&storage.RedisRunConfig{
			KeyPrefix: "thv:auth:ns:name:",
			SentinelConfig: &storage.SentinelRunConfig{
				MasterName:    "mymaster",
				SentinelAddrs: []string{"localhost:26379"},
			},
		})
		require.NoError(t, err)

		logged := buf.String()
		assert.Equal(t, 1, strings.Count(logged, "without authentication"))
		assert.Contains(t, logged, "sentinel:mymaster")
	})

	t.Run("authenticated resolution emits no WARN", func(t *testing.T) {
		t.Setenv("TEST_REDIS_PASS_WARN", "mypass")

		var buf syncBuffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
		t.Cleanup(func() { slog.SetDefault(previous) })

		_, err := convertRedisRunConfig(&storage.RedisRunConfig{
			Addr:      "redis.example.com:6379",
			KeyPrefix: "thv:auth:ns:name:",
			ACLUserConfig: &storage.ACLUserRunConfig{
				PasswordEnvVar: "TEST_REDIS_PASS_WARN",
			},
		})
		require.NoError(t, err)
		assert.Equal(t, 0, strings.Count(buf.String(), "without authentication"))
	})
}

// TestCreateStorage_NoAuthRedisConnects covers the second half of issue #6550's
// suggested test #1: a config with no ACLUserConfig must not only yield empty
// credentials but actually connect to an unauthenticated Redis. It builds the
// storage backend through createStorage/convertRedisRunConfig (the production
// path) against a no-auth miniredis and proves a real round-trip succeeds.
func TestCreateStorage_NoAuthRedisConnects(t *testing.T) {
	t.Parallel()

	mr := miniredis.RunT(t) // miniredis requires no auth unless RequireAuth is set

	stor, err := createStorage(context.Background(), &storage.RunConfig{
		Type: string(storage.TypeRedis),
		RedisConfig: &storage.RedisRunConfig{
			Addr:      mr.Addr(),
			KeyPrefix: "test:noauth:",
			// No ACLUserConfig and no AuthType: a no-auth connection.
		},
	})
	require.NoError(t, err) // NewRedisStorage pings on construction, so this proves connectivity
	t.Cleanup(func() { _ = stor.Close() })

	// A real write/read round-trip proves the unauthenticated client is usable,
	// not merely that construction's ping succeeded.
	ctx := context.Background()
	require.NoError(t, stor.RegisterClient(ctx, &fosite.DefaultClient{ID: "noauth-client"}))
	got, err := stor.GetClient(ctx, "noauth-client")
	require.NoError(t, err)
	assert.Equal(t, "noauth-client", got.GetID())
}

// stubServer is a minimal authserver.Server implementation for testing
// RegisterHandlers. It returns a fixed http.Handler that writes a 200 response
// with a marker body, and no-ops on all other interface methods.
//
// CloseIdleConnections is not part of authserver.Server — it is the optional
// capability authserver.CloseIdleConnections detects — so this stub implements
// it only to assert that the wrapper forwards. capabilityFreeStubServer covers a
// server that does not. Note it must not be embedded to build that one: the
// method would be promoted and the capability satisfied after all.
type stubServer struct {
	handler    http.Handler
	idleCloses atomic.Int32
}

func (s *stubServer) Handler() http.Handler                                { return s.handler }
func (*stubServer) IDPTokenStorage() storage.UpstreamTokenStorage          { return nil }
func (*stubServer) UpstreamTokenRefresher() storage.UpstreamTokenRefresher { return nil }
func (*stubServer) DCRStore() storage.DCRCredentialStore                   { return nil }
func (s *stubServer) CloseIdleConnections()                                { s.idleCloses.Add(1) }
func (*stubServer) Close() error                                           { return nil }

// capabilityFreeStubServer omits CloseIdleConnections, as an out-of-tree
// authserver.Server implementation written before the capability existed would.
// It counts Close so a test can prove the wrapper does not fall back to it.
type capabilityFreeStubServer struct {
	closed atomic.Int32
}

func (*capabilityFreeStubServer) Handler() http.Handler                         { return nil }
func (*capabilityFreeStubServer) IDPTokenStorage() storage.UpstreamTokenStorage { return nil }
func (*capabilityFreeStubServer) DCRStore() storage.DCRCredentialStore          { return nil }

func (*capabilityFreeStubServer) UpstreamTokenRefresher() storage.UpstreamTokenRefresher {
	return nil
}

func (s *capabilityFreeStubServer) Close() error {
	s.closed.Add(1)
	return nil
}

func TestRoutes(t *testing.T) {
	t.Parallel()

	stub := &stubServer{
		handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	}
	eas := &EmbeddedAuthServer{server: stub}

	routes := eas.Routes()

	expectedKeys := []string{
		"/.well-known/openid-configuration",
		"/.well-known/openid-configuration/",
		"/.well-known/oauth-authorization-server",
		"/.well-known/oauth-authorization-server/",
		"/.well-known/jwks.json",
		"/oauth/",
	}

	require.Len(t, routes, len(expectedKeys), "Routes() should return exactly %d entries", len(expectedKeys))
	for _, key := range expectedKeys {
		handler, ok := routes[key]
		assert.True(t, ok, "Routes() should contain key %q", key)
		assert.NotNil(t, handler, "handler for %q should not be nil", key)
	}
}

func TestRegisterHandlers(t *testing.T) {
	t.Parallel()

	// Build an EmbeddedAuthServer backed by a stub that echoes the request path.
	stub := &stubServer{
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "handled:%s", r.URL.Path)
		}),
	}
	eas := &EmbeddedAuthServer{server: stub}

	mux := http.NewServeMux()
	eas.RegisterHandlers(mux)

	registeredPaths := []string{
		"/.well-known/openid-configuration",
		"/.well-known/oauth-authorization-server",
		"/.well-known/jwks.json",
	}

	for _, path := range registeredPaths {
		t.Run("registered path "+path, func(t *testing.T) {
			t.Parallel()

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, path, nil)
			mux.ServeHTTP(rec, req)

			assert.Equal(t, http.StatusOK, rec.Code,
				"expected 200 for registered path %s", path)
			assert.Equal(t, "handled:"+path, rec.Body.String(),
				"expected handler to receive the original path")
		})
	}

	// /oauth/ is registered as a prefix — any subpath should be routed.
	oauthSubPaths := []string{
		"/oauth/authorize",
		"/oauth/token",
		"/oauth/callback",
		"/oauth/register",
	}

	for _, path := range oauthSubPaths {
		t.Run("oauth prefix path "+path, func(t *testing.T) {
			t.Parallel()

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, path, nil)
			mux.ServeHTTP(rec, req)

			assert.Equal(t, http.StatusOK, rec.Code,
				"expected 200 for oauth subpath %s", path)
			assert.Equal(t, "handled:"+path, rec.Body.String(),
				"expected handler to receive the original path")
		})
	}

	t.Run("unregistered well-known path returns 404", func(t *testing.T) {
		t.Parallel()

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/.well-known/unknown", nil)
		mux.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code,
			"expected 404 for unregistered well-known path")
	})

	t.Run("unregistered root path returns 404", func(t *testing.T) {
		t.Parallel()

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/other", nil)
		mux.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code,
			"expected 404 for unregistered root path")
	})
}

// newMockAuthorizationServer stands up a mock authorization server that
// serves RFC 8414 discovery metadata and an RFC 7591 /register endpoint.
// Every request is counted via the returned *int32 so tests can assert that
// cache hits issue zero additional network I/O. The issuer advertised in
// metadata is the server's own URL (loopback), which satisfies the HTTPS
// redirect-URI policy in resolveUpstreamRedirectURI.
func newMockAuthorizationServer(t *testing.T) (*httptest.Server, *int32) {
	t.Helper()

	var total int32
	var server *httptest.Server

	mux := http.NewServeMux()

	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&total, 1)
		md := oauthproto.AuthorizationServerMetadata{
			Issuer:                            server.URL,
			AuthorizationEndpoint:             server.URL + "/authorize",
			TokenEndpoint:                     server.URL + "/token",
			RegistrationEndpoint:              server.URL + "/register",
			TokenEndpointAuthMethodsSupported: []string{"client_secret_basic", "client_secret_post"},
			ScopesSupported:                   []string{"openid", "profile"},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(md)
	})

	mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&total, 1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = r.Body.Close()
		var req oauthproto.DynamicClientRegistrationRequest
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := oauthproto.DynamicClientRegistrationResponse{
			ClientID:                "dcr-client-id",
			ClientSecret:            "dcr-client-secret",
			RegistrationAccessToken: "dcr-reg-token",
			TokenEndpointAuthMethod: req.TokenEndpointAuthMethod,
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(resp)
	})

	// Catch-all to count unexpected requests.
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&total, 1)
		w.WriteHeader(http.StatusNotFound)
	})

	server = httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server, &total
}

func TestNewEmbeddedAuthServerWithStorage_RequiredInputs(t *testing.T) {
	t.Parallel()

	t.Run("nil config returns error without panic or cleanup", func(t *testing.T) {
		t.Parallel()

		tracker := &closeTrackingStorage{Storage: storage.NewMemoryStorage()}
		t.Cleanup(func() { require.NoError(t, tracker.Storage.Close()) })

		server, err := NewEmbeddedAuthServerWithStorage(context.Background(), nil, tracker)
		require.Nil(t, server)
		require.EqualError(t, err, "config is required")
		assert.Zero(t, tracker.closeCount.Load())
	})

	t.Run("nil storage returns error", func(t *testing.T) {
		t.Parallel()

		server, err := NewEmbeddedAuthServerWithStorage(context.Background(), &authserver.RunConfig{}, nil)
		require.Nil(t, server)
		require.EqualError(t, err, "storage is required")
	})
}

// writeTestSPIFFEBundleFile writes a valid SPIFFE JWKS trust bundle for
// example.org, backed by a freshly generated self-signed CA, and returns its
// path. It gives the file bundle source (the only one with a live loader) real
// trust material to load in tests that need a fully constructed server.
func writeTestSPIFFEBundleFile(t *testing.T) string {
	t.Helper()

	authority := newSPIFFETestAuthority(t, "test authority")
	path := filepath.Join(t.TempDir(), "bundle.json")
	writeSPIFFEBundleFile(t, path, authority)
	return path
}

// writeTestSPIFFEListener writes a self-signed certificate and key for the
// auth server TLS listener that spiffe_x509 associations require.
func writeTestSPIFFEListener(t *testing.T) *authserver.TLSListenerRunConfig {
	t.Helper()

	certFile, keyFile := writeTestCertificate(t, t.TempDir(), "listener", makeTestCertificate(t, "auth.example.com"))
	return &authserver.TLSListenerRunConfig{CertFile: certFile, KeyFile: keyFile}
}

// TestNewEmbeddedAuthServer_SPIFFEAndJWTBearerGrant ensures the two independent
// inbound token-exchange configurations construct together through RunConfig.
func TestNewEmbeddedAuthServer_SPIFFEAndJWTBearerGrant(t *testing.T) {
	t.Parallel()

	cfg := &authserver.RunConfig{
		TLSListener:      writeTestSPIFFEListener(t),
		SchemaVersion:    authserver.CurrentSchemaVersion,
		Issuer:           "https://auth.example.com",
		ScopesSupported:  []string{"openid", "profile"},
		AllowedAudiences: []string{"https://mcp.example.com"},
		Upstreams: []authserver.UpstreamRunConfig{{
			Name: "static-upstream",
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://upstream.example.com/authorize",
				TokenEndpoint:         "https://upstream.example.com/token",
				ClientID:              "test-client-id",
				RedirectURI:           "https://auth.example.com/oauth/callback",
			},
		}},
		SPIFFETrustDomains: []authserver.SPIFFETrustDomainRunConfig{{
			Name:        "production",
			TrustDomain: "example.org",
			Methods:     []authserver.SPIFFEAuthenticationMethod{authserver.SPIFFEAuthenticationMethodX509},
			BundleSource: authserver.SPIFFEBundleSourceRunConfig{
				Type: authserver.SPIFFEBundleSourceTypeFile,
				File: &authserver.SPIFFEFileBundleSourceRunConfig{Path: writeTestSPIFFEBundleFile(t)},
			},
		}},
		InboundGrants: &authserver.InboundGrantsRunConfig{
			SPIFFEClientAuth: []authserver.SPIFFEClientAuthRunConfig{testSPIFFEAssociation("spiffe-client", "spiffe://example.org/ns/default/agent")},
		},
		TrustedIssuers: []tokenexchange.TrustedIssuer{{
			IssuerURL: "https://issuer.example.com",
			JWTBearerGrant: &tokenexchange.JWTBearerGrantPolicy{
				MaxAssertionAge: "5m",
				SubjectBindings: []tokenexchange.JWTBearerSubjectBinding{{
					Subject:          "workload",
					AllowedResources: []string{"https://mcp.example.com"},
				}},
			},
		}},
	}

	srv, err := NewEmbeddedAuthServer(context.Background(), cfg, WithListenerHost("localhost"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Close()) })
}

func TestNewEmbeddedAuthServer_SPIFFEGrantsDriveTokenExchangeDiscovery(t *testing.T) {
	t.Parallel()

	clientCredentials := authserver.SPIFFEClientAuthRunConfig{
		TrustDomainRef:   "production",
		PrincipalPattern: "spiffe://example.org/ns/default/cc",
		ClientID:         "spiffe-cc",
		Methods:          []authserver.SPIFFEAuthenticationMethod{authserver.SPIFFEAuthenticationMethodX509},
		Scopes:           []string{"openid"},
		Resources:        []string{"https://mcp.example.com"},
		GrantTypes:       []string{oauthproto.GrantTypeClientCredentials},
	}
	tokenExchange := testSPIFFEAssociation("spiffe-exchange", "spiffe://example.org/ns/default/exchange")

	tests := []struct {
		name         string
		associations []authserver.SPIFFEClientAuthRunConfig
		wantExchange bool
	}{
		{name: "client credentials only", associations: []authserver.SPIFFEClientAuthRunConfig{clientCredentials}},
		{
			name:         "token exchange only",
			associations: []authserver.SPIFFEClientAuthRunConfig{tokenExchange},
			wantExchange: true,
		},
		{
			name:         "mixed",
			associations: []authserver.SPIFFEClientAuthRunConfig{clientCredentials, tokenExchange},
			wantExchange: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := &authserver.RunConfig{
				TLSListener:      writeTestSPIFFEListener(t),
				SchemaVersion:    authserver.CurrentSchemaVersion,
				Issuer:           "https://auth.example.com",
				ScopesSupported:  []string{"openid", "profile"},
				AllowedAudiences: []string{"https://mcp.example.com"},
				Upstreams: []authserver.UpstreamRunConfig{{
					Name: "static-upstream",
					Type: authserver.UpstreamProviderTypeOAuth2,
					OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
						AuthorizationEndpoint: "https://upstream.example.com/authorize",
						TokenEndpoint:         "https://upstream.example.com/token",
						ClientID:              "test-client-id",
						RedirectURI:           "https://auth.example.com/oauth/callback",
					},
				}},
				SPIFFETrustDomains: []authserver.SPIFFETrustDomainRunConfig{{
					Name:        "production",
					TrustDomain: "example.org",
					Methods:     []authserver.SPIFFEAuthenticationMethod{authserver.SPIFFEAuthenticationMethodX509},
					BundleSource: authserver.SPIFFEBundleSourceRunConfig{
						Type: authserver.SPIFFEBundleSourceTypeFile,
						File: &authserver.SPIFFEFileBundleSourceRunConfig{Path: writeTestSPIFFEBundleFile(t)},
					},
				}},
				InboundGrants: &authserver.InboundGrantsRunConfig{SPIFFEClientAuth: tt.associations},
			}

			srv, err := NewEmbeddedAuthServer(context.Background(), cfg, WithListenerHost("localhost"))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, srv.Close()) })

			rec := httptest.NewRecorder()
			srv.Routes()["/.well-known/oauth-authorization-server"].ServeHTTP(
				rec, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
			require.Equal(t, http.StatusOK, rec.Code)

			var metadata struct {
				GrantTypesSupported []string `json:"grant_types_supported"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &metadata))
			assert.Equal(t, tt.wantExchange, slices.Contains(metadata.GrantTypesSupported, oauthproto.GrantTypeTokenExchange),
				"grant_types_supported: %v", metadata.GrantTypesSupported)
		})
	}
}

// TestNewEmbeddedAuthServer_SPIFFEAndCIMD exercises the RunConfig conversion
// and the production storage-decoration order with both features enabled.
func TestNewEmbeddedAuthServer_SPIFFEAndCIMD(t *testing.T) {
	t.Parallel()

	cfg := &authserver.RunConfig{
		TLSListener:      writeTestSPIFFEListener(t),
		SchemaVersion:    authserver.CurrentSchemaVersion,
		Issuer:           "https://auth.example.com",
		ScopesSupported:  []string{"openid", "profile"},
		AllowedAudiences: []string{"https://mcp.example.com"},
		CIMD: &authserver.CIMDRunConfig{
			Enabled:          true,
			CacheMaxSize:     16,
			CacheFallbackTTL: "5m",
		},
		Upstreams: []authserver.UpstreamRunConfig{{
			Name: "static-upstream",
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://upstream.example.com/authorize",
				TokenEndpoint:         "https://upstream.example.com/token",
				ClientID:              "test-client-id",
				RedirectURI:           "https://auth.example.com/oauth/callback",
			},
		}},
		SPIFFETrustDomains: []authserver.SPIFFETrustDomainRunConfig{{
			Name:        "production",
			TrustDomain: "example.org",
			Methods:     []authserver.SPIFFEAuthenticationMethod{authserver.SPIFFEAuthenticationMethodX509},
			BundleSource: authserver.SPIFFEBundleSourceRunConfig{
				Type: authserver.SPIFFEBundleSourceTypeFile,
				File: &authserver.SPIFFEFileBundleSourceRunConfig{Path: writeTestSPIFFEBundleFile(t)},
			},
		}},
		InboundGrants: &authserver.InboundGrantsRunConfig{
			SPIFFEClientAuth: []authserver.SPIFFEClientAuthRunConfig{testSPIFFEAssociation("spiffe-client", "spiffe://example.org/ns/default/agent")},
		},
	}

	srv, err := NewEmbeddedAuthServer(context.Background(), cfg, WithListenerHost("localhost"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Close()) })
}

// TestNewEmbeddedAuthServerWithStorage_SPIFFECollisionPrecedesDCR verifies that
// the deterministic static-ID collision gate runs before upstream DCR can issue
// a registration request.
func TestNewEmbeddedAuthServerWithStorage_SPIFFECollisionPrecedesDCR(t *testing.T) {
	t.Parallel()

	upstreamServer, requestCount := newMockAuthorizationServer(t)
	stor := storage.NewMemoryStorage()
	require.NoError(t, stor.RegisterClient(context.Background(), &fosite.DefaultClient{ID: "spiffe-client"}))

	cfg := &authserver.RunConfig{
		TLSListener:       writeTestSPIFFEListener(t),
		SchemaVersion:     authserver.CurrentSchemaVersion,
		Issuer:            "https://auth.example.com",
		InsecureAllowHTTP: true,
		ScopesSupported:   []string{"openid", "profile"},
		AllowedAudiences:  []string{"https://mcp.example.com"},
		SPIFFETrustDomains: []authserver.SPIFFETrustDomainRunConfig{{
			Name:        "production",
			TrustDomain: "example.org",
			Methods:     []authserver.SPIFFEAuthenticationMethod{authserver.SPIFFEAuthenticationMethodX509},
			BundleSource: authserver.SPIFFEBundleSourceRunConfig{
				Type: authserver.SPIFFEBundleSourceTypeFile,
				File: &authserver.SPIFFEFileBundleSourceRunConfig{Path: writeTestSPIFFEBundleFile(t)},
			},
		}},
		InboundGrants: &authserver.InboundGrantsRunConfig{
			SPIFFEClientAuth: []authserver.SPIFFEClientAuthRunConfig{testSPIFFEAssociation("spiffe-client", "spiffe://example.org/ns/default/agent")},
		},
		Upstreams: []authserver.UpstreamRunConfig{{
			Name: "dcr-upstream",
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: upstreamServer.URL + "/authorize",
				TokenEndpoint:         upstreamServer.URL + "/token",
				Scopes:                []string{"openid", "profile"},
				DCRConfig:             &authserver.DCRUpstreamConfig{DiscoveryURL: upstreamServer.URL + "/.well-known/oauth-authorization-server"},
			},
		}},
	}

	_, err := NewEmbeddedAuthServerWithStorage(context.Background(), cfg, stor, WithListenerHost("localhost"))
	require.ErrorIs(t, err, storage.ErrAlreadyExists)
	assert.Zero(t, atomic.LoadInt32(requestCount), "static collision must precede DCR network I/O")
}

func TestEmbeddedAuthServer_SPIFFESerializedRestartPolicy(t *testing.T) {
	t.Parallel()

	newConfig := func(scope string, includeAssociation bool) authserver.RunConfig {
		cfg := authserver.RunConfig{
			SchemaVersion:    authserver.CurrentSchemaVersion,
			Issuer:           "https://auth.example.com",
			ScopesSupported:  []string{"openid", "profile"},
			AllowedAudiences: []string{"https://mcp.example.com"},
			// A static OAuth2 upstream satisfies runtime configuration validation
			// without discovery or DCR network I/O during server construction.
			Upstreams: []authserver.UpstreamRunConfig{{
				Name: "static-upstream",
				Type: authserver.UpstreamProviderTypeOAuth2,
				OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
					AuthorizationEndpoint: "https://upstream.example.com/authorize",
					TokenEndpoint:         "https://upstream.example.com/token",
					ClientID:              "test-client-id",
					RedirectURI:           "https://auth.example.com/oauth/callback",
				},
			}},
		}
		if !includeAssociation {
			return cfg
		}
		cfg.TLSListener = &authserver.TLSListenerRunConfig{CertFile: "/tls/tls.crt", KeyFile: "/tls/tls.key"}
		cfg.SPIFFETrustDomains = []authserver.SPIFFETrustDomainRunConfig{{
			Name:        "production",
			TrustDomain: "example.org",
			Methods:     []authserver.SPIFFEAuthenticationMethod{authserver.SPIFFEAuthenticationMethodX509},
			BundleSource: authserver.SPIFFEBundleSourceRunConfig{
				Type: authserver.SPIFFEBundleSourceTypeFile,
				File: &authserver.SPIFFEFileBundleSourceRunConfig{Path: writeTestSPIFFEBundleFile(t)},
			},
		}}
		spiffeClient := testSPIFFEAssociation("spiffe-client", "spiffe://example.org/ns/default/agent")
		spiffeClient.Scopes = []string{scope}
		cfg.InboundGrants = &authserver.InboundGrantsRunConfig{
			SPIFFEClientAuth: []authserver.SPIFFEClientAuthRunConfig{spiffeClient},
		}
		return cfg
	}
	decode := func(t *testing.T, cfg authserver.RunConfig, yamlFormat bool) authserver.RunConfig {
		t.Helper()
		var encoded []byte
		var err error
		if yamlFormat {
			encoded, err = yaml.Marshal(cfg)
		} else {
			encoded, err = json.Marshal(cfg)
		}
		require.NoError(t, err)

		var decoded authserver.RunConfig
		if yamlFormat {
			err = yaml.Unmarshal(encoded, &decoded)
		} else {
			err = json.Unmarshal(encoded, &decoded)
		}
		require.NoError(t, err)
		return decoded
	}
	assertAuthority := func(t *testing.T, cfg authserver.RunConfig, scope string) {
		t.Helper()
		trust, err := authserver.NewSPIFFETrustConfig(
			cfg.SPIFFETrustDomains, cfg.InboundGrants, cfg.ScopesSupported, cfg.AllowedAudiences,
		)
		require.NoError(t, err)
		associations := trust.Associations()
		require.Len(t, associations, 1)
		assert.Equal(t, []string{scope}, associations[0].AuthorizationPolicy().Scopes())
	}

	for _, yamlFormat := range []bool{false, true} {
		yamlFormat := yamlFormat
		format := "JSON"
		if yamlFormat {
			format = "YAML"
		}
		t.Run(format, func(t *testing.T) {
			t.Parallel()

			// The "initial"/"changed" cases below prove serialization fidelity
			// and authority reconstruction directly against
			// NewSPIFFETrustConfig, and separately confirm RunConfig.Validate()
			// still accepts the decoded configuration.
			initial := decode(t, newConfig("openid", true), yamlFormat)
			assertAuthority(t, initial, "openid")
			require.NoError(t, initial.Validate())

			changed := decode(t, newConfig("profile", true), yamlFormat)
			assertAuthority(t, changed, "profile")
			require.NoError(t, changed.Validate())

			removed := decode(t, newConfig("", false), yamlFormat)
			trust, err := authserver.NewSPIFFETrustConfig(
				removed.SPIFFETrustDomains, nil, removed.ScopesSupported, removed.AllowedAudiences,
			)
			require.NoError(t, err)
			assert.Empty(t, trust.Associations())
			registry, err := authserver.NewSPIFFEAssociationRegistry(trust)
			require.NoError(t, err)
			assert.Nil(t, registry)
			// Every restart uses fresh memory. The initial and changed shapes
			// name listener certificate files that do not exist, so only the
			// SPIFFE-removed configuration can build a full server here.
			for range 2 {
				stor := storage.NewMemoryStorage()
				t.Cleanup(func() { require.NoError(t, stor.Close()) })
				server, err := NewEmbeddedAuthServerWithStorage(context.Background(), &removed, stor)
				require.NoError(t, err)
				require.NoError(t, server.Close())
			}
		})
	}
}

// sessionRecordingStorage observes token-session writes without adding a test
// hook to production storage. It embeds the real memory backend so every
// unoverridden storage operation retains its production behavior.
type sessionRecordingStorage struct {
	*storage.MemoryStorage
	authorizeCodeSessions atomic.Int32
	accessTokenSessions   atomic.Int32
	refreshTokenSessions  atomic.Int32
}

// dcrStorageDecorator combines a client lookup decorator with the base DCR store.
type dcrStorageDecorator struct {
	storage.Storage
	storage.DCRCredentialStore
}

func (s *sessionRecordingStorage) CreateAuthorizeCodeSession(ctx context.Context, code string, request fosite.Requester) error {
	s.authorizeCodeSessions.Add(1)
	return s.MemoryStorage.CreateAuthorizeCodeSession(ctx, code, request)
}

func (s *sessionRecordingStorage) CreateAccessTokenSession(
	ctx context.Context,
	signature string,
	request fosite.Requester,
) error {
	s.accessTokenSessions.Add(1)
	return s.MemoryStorage.CreateAccessTokenSession(ctx, signature, request)
}

func (s *sessionRecordingStorage) CreateRefreshTokenSession(
	ctx context.Context,
	signature string,
	accessSignature string,
	request fosite.Requester,
) error {
	s.refreshTokenSessions.Add(1)
	return s.MemoryStorage.CreateRefreshTokenSession(ctx, signature, accessSignature, request)
}

// TestEmbeddedAuthServer_SPIFFEClientIDAloneDoesNotAuthenticate pins that
// naming a SPIFFE association client, with a spoofed identity header and
// without any TLS client certificate, never authenticates it or creates a
// session. The listener-level tests cover the credentialed paths.
func TestEmbeddedAuthServer_SPIFFEClientIDAloneDoesNotAuthenticate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		methods []authserver.SPIFFEAuthenticationMethod
	}{
		{
			name:    "X.509 association fails closed without a certificate",
			methods: []authserver.SPIFFEAuthenticationMethod{authserver.SPIFFEAuthenticationMethodX509},
		},
		{
			name:    "JWT-only association is not authenticated by the default strategy",
			methods: []authserver.SPIFFEAuthenticationMethod{authserver.SPIFFEAuthenticationMethodJWT},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			spiffeClient := testSPIFFEAssociation("spiffe-client", "spiffe://example.org/ns/default/agent")
			spiffeClient.Methods = tt.methods
			cfg := authserver.RunConfig{
				SchemaVersion:    authserver.CurrentSchemaVersion,
				Issuer:           "https://auth.example.com",
				ScopesSupported:  []string{"openid"},
				AllowedAudiences: []string{"https://mcp.example.com"},
				Upstreams: []authserver.UpstreamRunConfig{{
					Name: "static-upstream",
					Type: authserver.UpstreamProviderTypeOAuth2,
					OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
						AuthorizationEndpoint: "https://upstream.example.com/authorize",
						TokenEndpoint:         "https://upstream.example.com/token",
						ClientID:              "upstream-client",
						RedirectURI:           "https://auth.example.com/oauth/callback",
					},
				}},
				SPIFFETrustDomains: []authserver.SPIFFETrustDomainRunConfig{{
					Name:        "production",
					TrustDomain: "example.org",
					Methods:     tt.methods,
					BundleSource: authserver.SPIFFEBundleSourceRunConfig{
						Type: authserver.SPIFFEBundleSourceTypeFile,
						File: &authserver.SPIFFEFileBundleSourceRunConfig{Path: writeTestSPIFFEBundleFile(t)},
					},
				}},
				InboundGrants: &authserver.InboundGrantsRunConfig{SPIFFEClientAuth: []authserver.SPIFFEClientAuthRunConfig{spiffeClient}},
			}
			if tt.methods[0] == authserver.SPIFFEAuthenticationMethodX509 {
				cfg.TLSListener = writeTestSPIFFEListener(t)
			}

			stor := &sessionRecordingStorage{MemoryStorage: storage.NewMemoryStorage()}
			embedded, err := NewEmbeddedAuthServerWithStorage(
				context.Background(), &cfg, &dcrStorageDecorator{Storage: stor, DCRCredentialStore: stor},
				WithListenerHost("localhost"))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, embedded.Close()) })

			httpServer := httptest.NewServer(embedded.Handler())
			t.Cleanup(httpServer.Close)

			t.Run("spoofed SPIFFE header", func(t *testing.T) {
				t.Parallel()

				form := url.Values{
					"grant_type":         {oauthproto.GrantTypeTokenExchange},
					"subject_token":      {"unvalidated-subject-token"},
					"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
					"client_id":          {"spiffe-client"},
					"scope":              {"openid"},
					"resource":           {"https://mcp.example.com"},
				}
				req, err := http.NewRequest(http.MethodPost, httpServer.URL+"/oauth/token", strings.NewReader(form.Encode()))
				require.NoError(t, err)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("X-SPIFFE-ID", "spiffe://example.org/ns/default/agent")

				resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
				require.NoError(t, err)
				t.Cleanup(func() {
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				})

				var body map[string]any
				require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
				assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
				assert.Equal(t, "invalid_client", body["error"])
				assert.NotContains(t, body, "access_token")
				assert.NotContains(t, body, "refresh_token")
				assert.NotContains(t, body, "id_token")
				assert.Zero(t, stor.authorizeCodeSessions.Load())
				assert.Zero(t, stor.accessTokenSessions.Load())
				assert.Zero(t, stor.refreshTokenSessions.Load())
			})
		})
	}
}

// buildUpstreamConfigs: on first call it registers with the mock AS and
// overlays the resolved client_id/client_secret; on second call it hits the
// in-memory store and issues zero additional HTTP requests; and neither call
// mutates the caller's original RunConfig.Upstreams slice.
func TestBuildUpstreamConfigs_DCR(t *testing.T) {
	t.Parallel()

	t.Run("DCR boot registers and overlays credentials", func(t *testing.T) {
		t.Parallel()

		server, requestCount := newMockAuthorizationServer(t)

		cfg := &authserver.RunConfig{
			SchemaVersion: authserver.CurrentSchemaVersion,
			Issuer:        server.URL,
			Upstreams: []authserver.UpstreamRunConfig{
				{
					Name: "dcr-upstream",
					Type: authserver.UpstreamProviderTypeOAuth2,
					OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
						// ClientID intentionally empty: triggers DCR.
						ClientID:              "",
						AuthorizationEndpoint: server.URL + "/authorize",
						TokenEndpoint:         server.URL + "/token",
						Scopes:                []string{"openid", "profile"},
						// The mock IdP is a loopback listener, and a registration endpoint read
						// out of its metadata is dialed under the strict server-supplied policy.
						DCRConfig: &authserver.DCRUpstreamConfig{
							DiscoveryURL: server.URL + "/.well-known/oauth-authorization-server",
						},
					},
				},
			},
			AllowedAudiences: []string{"https://mcp.example.com"},
		}

		store := newMemoryDCRStore(t)
		got, _, err := buildUpstreamConfigs(context.Background(), cfg.Upstreams, cfg.Issuer, store, false)
		require.NoError(t, err)
		require.Len(t, got, 1)

		// DCR-resolved credentials appear on the built OAuth2Config.
		require.NotNil(t, got[0].OAuth2Config)
		assert.Equal(t, "dcr-client-id", got[0].OAuth2Config.ClientID)
		assert.Equal(t, "dcr-client-secret", got[0].OAuth2Config.ClientSecret)

		// Store now contains the resolution under the canonical dcrkey.Key.
		redirectURI := server.URL + "/oauth/callback"
		key := dcrkey.Key{
			Issuer:      server.URL,
			UpstreamID:  server.URL,
			RedirectURI: redirectURI,
			ScopesHash:  dcrkey.ScopesHash([]string{"openid", "profile"}),
		}
		cached, ok, err := store.Get(context.Background(), key)
		require.NoError(t, err)
		require.True(t, ok, "store should contain the DCR resolution keyed by dcrkey.Key")
		assert.Equal(t, "dcr-client-id", cached.ClientID)

		// First call must have hit the mock AS at least once (metadata +
		// register). The exact count depends on well-known path fallbacks,
		// but it must be strictly greater than zero.
		assert.Greater(t, atomic.LoadInt32(requestCount), int32(0),
			"DCR boot should have issued network I/O to the mock AS")

		// Copy-before-mutate: the caller's original slice element is
		// unchanged — ClientID is still empty; DCRConfig is still set.
		assert.Equal(t, "", cfg.Upstreams[0].OAuth2Config.ClientID,
			"original OAuth2Config.ClientID must not be mutated by DCR resolution")
		assert.NotNil(t, cfg.Upstreams[0].OAuth2Config.DCRConfig,
			"original OAuth2Config.DCRConfig must not be cleared by DCR resolution")
	})

	t.Run("cache hit on second call skips discovery and registration", func(t *testing.T) {
		t.Parallel()

		server, requestCount := newMockAuthorizationServer(t)

		cfg := &authserver.RunConfig{
			SchemaVersion: authserver.CurrentSchemaVersion,
			Issuer:        server.URL,
			Upstreams: []authserver.UpstreamRunConfig{
				{
					Name: "dcr-upstream",
					Type: authserver.UpstreamProviderTypeOAuth2,
					OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
						ClientID:              "",
						AuthorizationEndpoint: server.URL + "/authorize",
						TokenEndpoint:         server.URL + "/token",
						Scopes:                []string{"openid", "profile"},
						// The mock IdP is a loopback listener, and a registration endpoint read
						// out of its metadata is dialed under the strict server-supplied policy.
						DCRConfig: &authserver.DCRUpstreamConfig{
							DiscoveryURL: server.URL + "/.well-known/oauth-authorization-server",
						},
					},
				},
			},
			AllowedAudiences: []string{"https://mcp.example.com"},
		}

		store := newMemoryDCRStore(t)

		// First call: populates the store.
		_, _, err := buildUpstreamConfigs(context.Background(), cfg.Upstreams, cfg.Issuer, store, false)
		require.NoError(t, err)
		firstCallRequests := atomic.LoadInt32(requestCount)
		require.Greater(t, firstCallRequests, int32(0),
			"first call should have issued network I/O")

		// Second call: must reuse the cache. Its only HTTP request is the
		// token-endpoint verification of the cached client, which the mock
		// AS answers with a non-OAuth 404, so the cached client is kept.
		got, _, err := buildUpstreamConfigs(context.Background(), cfg.Upstreams, cfg.Issuer, store, false)
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, "dcr-client-id", got[0].OAuth2Config.ClientID)
		assert.Equal(t, "dcr-client-secret", got[0].OAuth2Config.ClientSecret)

		assert.Equal(t, firstCallRequests+1, atomic.LoadInt32(requestCount),
			"second call must issue only the cached-client verification, no discovery or registration")

		// Copy-before-mutate still holds after both calls.
		assert.Equal(t, "", cfg.Upstreams[0].OAuth2Config.ClientID,
			"original OAuth2Config.ClientID must remain empty after both calls")
		assert.NotNil(t, cfg.Upstreams[0].OAuth2Config.DCRConfig,
			"original OAuth2Config.DCRConfig must remain set after both calls")
	})
}

// TestBuildUpstreamConfigs_DCRConfiguredAuthMethod drives a DCR upstream
// with a configured token endpoint auth method through registration and a
// cache hit, and checks the built OAuth2Config presents the registered
// secret with that method. The resolved run config has no DCRConfig and no
// secret source, so validating it with the method still set would reject
// it as a confidential client without a secret.
func TestBuildUpstreamConfigs_DCRConfiguredAuthMethod(t *testing.T) {
	t.Parallel()

	for _, method := range []string{
		oauthproto.TokenEndpointAuthMethodClientSecretPost,
		oauthproto.TokenEndpointAuthMethodClientSecretBasic,
	} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()

			server, _ := newMockAuthorizationServer(t)
			upstreams := []authserver.UpstreamRunConfig{{
				Name: "dcr-upstream",
				Type: authserver.UpstreamProviderTypeOAuth2,
				OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
					AuthorizationEndpoint:   server.URL + "/authorize",
					TokenEndpoint:           server.URL + "/token",
					TokenEndpointAuthMethod: method,
					Scopes:                  []string{"openid", "profile"},
					DCRConfig: &authserver.DCRUpstreamConfig{
						DiscoveryURL: server.URL + "/.well-known/oauth-authorization-server",
					},
				},
			}}
			store := newMemoryDCRStore(t)

			for _, pass := range []string{"registration", "cache hit"} {
				got, _, err := buildUpstreamConfigs(context.Background(), upstreams, server.URL, store, false)
				require.NoError(t, err, pass)
				require.Len(t, got, 1, pass)
				require.NotNil(t, got[0].OAuth2Config, pass)
				assert.Equal(t, "dcr-client-id", got[0].OAuth2Config.ClientID, pass)
				assert.Equal(t, "dcr-client-secret", got[0].OAuth2Config.ClientSecret, pass)
				assert.Equal(t, method, got[0].OAuth2Config.TokenEndpointAuthMethod, pass)
			}
			assert.Equal(t, method, upstreams[0].OAuth2Config.TokenEndpointAuthMethod,
				"the caller's run config must keep its configured method")
		})
	}
}

// TestBuildUpstreamConfigs_DCRDiscoveredTokenEndpointDialPolicy builds an
// OAuth2 upstream whose token endpoint is left to discovery and redeems a
// token through the resulting provider. A token endpoint the upstream's
// metadata names on an authority the operator did not configure is dialed
// under the server-supplied policy, so a loopback one is refused unless
// allow_private_ips is set. One on the discovery URL's authority, or one the
// operator configured, keeps the operator-configured policy.
func TestBuildUpstreamConfigs_DCRDiscoveredTokenEndpointDialPolicy(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		// otherAuthority makes the metadata name a token endpoint on a
		// second loopback listener rather than on the discovery server.
		otherAuthority  bool
		configured      bool
		allowPrivateIPs bool
		wantReached     bool
	}{
		"discovered on the discovery authority": {wantReached: true},
		"discovered on another authority":       {otherAuthority: true},
		"discovered on another authority with allow_private_ips": {
			otherAuthority: true, allowPrivateIPs: true, wantReached: true,
		},
		"configured on another authority": {otherAuthority: true, configured: true, wantReached: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var reached atomic.Bool
			tokenHandler := func(w http.ResponseWriter, _ *http.Request) {
				reached.Store(true)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"a","token_type":"Bearer"}`))
			}
			other := httptest.NewServer(http.HandlerFunc(tokenHandler))
			t.Cleanup(other.Close)

			var as *httptest.Server
			mux := http.NewServeMux()
			mux.HandleFunc("/token", tokenHandler)
			mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
				tokenEndpoint := as.URL + "/token"
				if tc.otherAuthority {
					tokenEndpoint = other.URL + "/token"
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(oauthproto.AuthorizationServerMetadata{
					Issuer:                            as.URL,
					AuthorizationEndpoint:             as.URL + "/authorize",
					TokenEndpoint:                     tokenEndpoint,
					RegistrationEndpoint:              as.URL + "/register",
					TokenEndpointAuthMethodsSupported: []string{"client_secret_post"},
				})
			})
			mux.HandleFunc("/register", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(oauthproto.DynamicClientRegistrationResponse{
					ClientID: "dcr-client-id", ClientSecret: "dcr-client-secret",
					TokenEndpointAuthMethod: "client_secret_post",
				})
			})
			as = httptest.NewServer(mux)
			t.Cleanup(as.Close)

			rc := &authserver.OAuth2UpstreamRunConfig{
				AllowPrivateIPs: tc.allowPrivateIPs,
				DCRConfig: &authserver.DCRUpstreamConfig{
					DiscoveryURL: as.URL + "/.well-known/oauth-authorization-server",
				},
			}
			if tc.configured {
				rc.TokenEndpoint = other.URL + "/token"
			}
			got, _, err := buildUpstreamConfigs(context.Background(), []authserver.UpstreamRunConfig{{
				Name: "dcr-upstream", Type: authserver.UpstreamProviderTypeOAuth2, OAuth2Config: rc,
			}}, as.URL, newMemoryDCRStore(t), false)
			require.NoError(t, err)
			require.Len(t, got, 1)

			provider, err := upstream.NewOAuth2Provider(got[0].OAuth2Config)
			require.NoError(t, err)
			t.Cleanup(provider.CloseIdleConnections)

			_, err = provider.RefreshTokens(context.Background(), "refresh-token", "")
			assert.Equal(t, tc.wantReached, reached.Load())
			if !tc.wantReached {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "private IP address")
			}
		})
	}
}

// TestNewEmbeddedAuthServer_DCRBoot drives the full NewEmbeddedAuthServer
// boot path against a mock upstream AS: signing keys are generated
// ephemerally, storage defaults to memory, and the DCR resolver runs
// inside the constructor. It verifies that (a) the constructor wires
// the shared storage.DCRCredentialStore into the DCR resolver (via the
// dcr.CredentialStore adapter passed to buildUpstreamConfigs), (b) that
// store is populated with the canonical dcrkey.Key after boot, and
// (c) the caller's original RunConfig.Upstreams[i] slice element is
// unchanged.
//
// This complements TestBuildUpstreamConfigs_DCR by exercising the full
// wiring — signing-key creation, HMAC secret defaults, storage
// instantiation, authserver.New() — rather than the internal helper in
// isolation.
func TestNewEmbeddedAuthServer_DCRBoot(t *testing.T) {
	t.Parallel()

	server, requestCount := newMockAuthorizationServer(t)

	cfg := &authserver.RunConfig{
		SchemaVersion: authserver.CurrentSchemaVersion,
		Issuer:        server.URL,
		Upstreams: []authserver.UpstreamRunConfig{
			{
				Name: "dcr-upstream",
				Type: authserver.UpstreamProviderTypeOAuth2,
				OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
					ClientID:              "",
					AuthorizationEndpoint: server.URL + "/authorize",
					TokenEndpoint:         server.URL + "/token",
					Scopes:                []string{"openid", "profile"},
					// The mock IdP is a loopback listener, and a registration endpoint read
					// out of its metadata is dialed under the strict server-supplied policy.
					DCRConfig: &authserver.DCRUpstreamConfig{
						DiscoveryURL: server.URL + "/.well-known/oauth-authorization-server",
					},
				},
			},
		},
		AllowedAudiences: []string{"https://mcp.example.com"},
	}

	// Retain a pointer to the caller's OAuth2Config to verify that the
	// constructor did not mutate it via the shared pointer.
	originalOAuth2 := cfg.Upstreams[0].OAuth2Config

	embed, err := NewEmbeddedAuthServer(context.Background(), cfg)
	require.NoError(t, err)
	require.NotNil(t, embed)
	t.Cleanup(func() { _ = embed.Close() })

	// The constructor must have wired a non-nil DCR store.
	dcrStore := embed.DCRStore()
	require.NotNil(t, dcrStore, "NewEmbeddedAuthServer must wire a DCR store")

	// The DCR registration must have hit the mock AS at least once.
	assert.Greater(t, atomic.LoadInt32(requestCount), int32(0),
		"DCR boot should have issued network I/O to the mock AS")

	// The store on the EmbeddedAuthServer contains the canonical
	// dcrkey.Key for this upstream — the accessor delegates to the
	// same storage.DCRCredentialStore createStorage produced, so a
	// successful boot persisted the resolution there directly (no
	// separate in-memory store was created).
	redirectURI := server.URL + "/oauth/callback"
	key := dcrkey.Key{
		Issuer:      server.URL,
		UpstreamID:  server.URL,
		RedirectURI: redirectURI,
		ScopesHash:  dcrkey.ScopesHash([]string{"openid", "profile"}),
	}
	cached, err := dcrStore.GetDCRCredentials(context.Background(), key)
	require.NoError(t, err, "DCR store on EmbeddedAuthServer must hold the DCR resolution")
	require.NotNil(t, cached)
	assert.Equal(t, "dcr-client-id", cached.ClientID)
	assert.Equal(t, "dcr-client-secret", cached.ClientSecret)

	// Copy-before-mutate: the caller's OAuth2Config pointer is unchanged.
	assert.Equal(t, "", originalOAuth2.ClientID,
		"NewEmbeddedAuthServer must not mutate the caller's OAuth2Config.ClientID")
	assert.NotNil(t, originalOAuth2.DCRConfig,
		"NewEmbeddedAuthServer must not clear the caller's OAuth2Config.DCRConfig")
	assert.Same(t, originalOAuth2, cfg.Upstreams[0].OAuth2Config,
		"NewEmbeddedAuthServer must not replace the caller's OAuth2Config pointer")
}

type closeObservingServer struct {
	authserver.Server
	closeFunc func() error
}

func (s *closeObservingServer) Close() error { return s.closeFunc() }

func TestEmbeddedAuthServer_OwnedStorageShutdown(t *testing.T) {
	t.Parallel()
	for _, cleanupFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("cleanupFails=%t", cleanupFails), func(t *testing.T) {
			t.Parallel()
			base := storage.NewMemoryStorage()
			tracker := &closeTrackingDCRStorage{
				closeTrackingStorage: &closeTrackingStorage{Storage: base},
				DCRCredentialStore:   base,
			}
			e, err := newOwnedEmbeddedAuthServer(t.Context(), minimalRunnerConsentConfig("https://owned-auth.example.com"), tracker,
				embeddedAuthServerOptions{})
			require.NoError(t, err)
			t.Cleanup(func() { _ = e.Close() })
			runtime := e.server
			var runtimeCloses atomic.Int32
			var wantErr, storageErr error
			if cleanupFails {
				wantErr = errors.New("runtime cleanup failure")
				storageErr = errors.New("storage cleanup failure")
				tracker.closeErr = storageErr
			}
			e.server = &closeObservingServer{Server: runtime, closeFunc: func() error {
				runtimeCloses.Add(1)
				assert.Zero(t, tracker.closeCount.Load(), "storage must outlive runtime shutdown")
				return errors.Join(runtime.Close(), wantErr)
			}}
			results := make(chan error, 16)
			for range cap(results) {
				go func() { results <- e.Close() }()
			}
			for range cap(results) {
				select {
				case err := <-results:
					if wantErr != nil {
						require.ErrorIs(t, err, wantErr)
						require.ErrorIs(t, err, storageErr)
					} else {
						require.NoError(t, err)
					}
					assert.Equal(t, e.closeErr, err)
				case <-time.After(5 * time.Second):
					t.Fatal("concurrent Close timed out")
				}
			}
			assert.Equal(t, e.closeErr, e.Close())
			assert.Equal(t, int32(1), runtimeCloses.Load())
			assert.Equal(t, int32(1), tracker.closeCount.Load())
		})
	}
}

// closeTrackingStorage counts backend Close calls without changing storage behavior.
type closeTrackingStorage struct {
	storage.Storage
	closeCount atomic.Int32
	closeErr   error
}

func (s *closeTrackingStorage) Close() error {
	s.closeCount.Add(1)
	return errors.Join(s.Storage.Close(), s.closeErr)
}

type closeTrackingDCRStorage struct {
	*closeTrackingStorage
	storage.DCRCredentialStore
}

// TestNewEmbeddedAuthServer_StorageOnDCRFailure reaches discovery, rather than
// failing early because the tracking wrapper lacks DCRCredentialStore.
func TestNewEmbeddedAuthServer_StorageOnDCRFailure(t *testing.T) {
	t.Parallel()

	for _, owned := range []bool{false, true} {
		t.Run(fmt.Sprintf("owned=%t", owned), func(t *testing.T) {
			t.Parallel()
			// Each subtest needs its own upstream. The DCR resolver merges concurrent
			// resolutions with the same issuer, upstream, redirect URI and scopes, so
			// with a shared server one subtest can join the other's in-flight request
			// and never send its own.
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
			}))
			t.Cleanup(server.Close)

			cfg := &authserver.RunConfig{
				SchemaVersion: authserver.CurrentSchemaVersion,
				Issuer:        server.URL,
				Upstreams: []authserver.UpstreamRunConfig{
					{
						Name: "dcr-upstream",
						Type: authserver.UpstreamProviderTypeOAuth2,
						OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
							ClientID:              "",
							AuthorizationEndpoint: server.URL + "/authorize",
							TokenEndpoint:         server.URL + "/token",
							Scopes:                []string{"openid", "profile"},
							DCRConfig: &authserver.DCRUpstreamConfig{
								DiscoveryURL: server.URL + "/.well-known/oauth-authorization-server",
							},
						},
					},
				},
				AllowedAudiences: []string{"https://mcp.example.com"},
			}
			base := storage.NewMemoryStorage()
			tracker := &closeTrackingDCRStorage{
				closeTrackingStorage: &closeTrackingStorage{Storage: base},
				DCRCredentialStore:   base,
			}
			before := requests.Load()
			var embed *EmbeddedAuthServer
			var err error
			if owned {
				embed, err = newOwnedEmbeddedAuthServer(t.Context(), cfg, tracker, embeddedAuthServerOptions{})
			} else {
				t.Cleanup(func() { require.NoError(t, base.Close()) })
				embed, err = NewEmbeddedAuthServerWithStorage(t.Context(), cfg, tracker)
			}
			require.ErrorContains(t, err, "discover authorization server metadata")
			assert.Greater(t, requests.Load(), before, "must reach the discovery endpoint")
			assert.Nil(t, embed)
			if owned {
				assert.Equal(t, int32(1), tracker.closeCount.Load())
			} else {
				assert.Zero(t, tracker.closeCount.Load())
				require.NoError(t, base.RegisterClient(t.Context(), &fosite.DefaultClient{ID: "still-usable"}))
			}
		})
	}
}

// TestNewEmbeddedAuthServer_TLSListenerClosesStorageOnError verifies that a
// TLS listener key-pair load failure also goes through the same
// deferred-cleanup gate as every other constructor error path.
//
// A missing TLS certificate file proves the storage is closed exactly once on
// the certificate-load error path.
func TestNewEmbeddedAuthServer_TLSListenerClosesStorageOnError(t *testing.T) {
	t.Parallel()

	baseStorage := storage.NewMemoryStorage()
	tracker := &closeTrackingDCRStorage{
		closeTrackingStorage: &closeTrackingStorage{Storage: baseStorage},
		DCRCredentialStore:   baseStorage,
	}

	cfg := &authserver.RunConfig{
		SchemaVersion: authserver.CurrentSchemaVersion,
		Issuer:        "http://localhost:8080",
		Upstreams: []authserver.UpstreamRunConfig{
			{
				Name: "test-upstream",
				Type: authserver.UpstreamProviderTypeOAuth2,
				OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
					AuthorizationEndpoint: "https://example.com/authorize",
					TokenEndpoint:         "https://example.com/token",
					ClientID:              "test-client-id",
					RedirectURI:           "http://localhost:8080/oauth/callback",
				},
			},
		},
		AllowedAudiences: []string{"https://mcp.example.com"},
		TLSListener: &authserver.TLSListenerRunConfig{
			CertFile: filepath.Join(t.TempDir(), "missing-cert.pem"),
			KeyFile:  filepath.Join(t.TempDir(), "missing-key.pem"),
		},
	}

	embed, err := newOwnedEmbeddedAuthServer(context.Background(), cfg, tracker, embeddedAuthServerOptions{listenerHost: "localhost"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "load auth server TLS listener certificate")
	assert.Nil(t, embed)
	assert.Equal(t, int32(1), tracker.closeCount.Load(),
		"a TLS listener certificate load failure must Close the storage exactly once via the deferred-cleanup gate")
}

func TestNewEmbeddedAuthServer_TLSListenerRequiresHost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		tlsListener       bool
		listenerHost      string
		publicConstructor bool
		wantError         string
	}{
		{
			name:        "TLS listener without host fails before certificate loading",
			tlsListener: true,
			wantError:   "auth server TLS listener host is required",
		},
		{
			name:              "public constructor rejects TLS listener without host",
			tlsListener:       true,
			publicConstructor: true,
			wantError:         "auth server TLS listener host is required",
		},
		{
			name: "no TLS listener without host remains valid",
		},
		{
			name:         "TLS listener with host proceeds to certificate loading",
			tlsListener:  true,
			listenerHost: "localhost",
			wantError:    "load auth server TLS listener certificate",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := &authserver.RunConfig{
				SchemaVersion: authserver.CurrentSchemaVersion,
				Issuer:        "http://localhost:8080",
				Upstreams: []authserver.UpstreamRunConfig{{
					Name: "test-upstream",
					Type: authserver.UpstreamProviderTypeOAuth2,
					OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
						AuthorizationEndpoint: "https://example.com/authorize",
						TokenEndpoint:         "https://example.com/token",
						ClientID:              "test-client-id",
						RedirectURI:           "http://localhost:8080/oauth/callback",
					},
				}},
				AllowedAudiences: []string{"https://mcp.example.com"},
			}
			if tt.tlsListener {
				cfg.TLSListener = &authserver.TLSListenerRunConfig{
					CertFile: filepath.Join(t.TempDir(), "missing-cert.pem"),
					KeyFile:  filepath.Join(t.TempDir(), "missing-key.pem"),
				}
			}

			var tracker *closeTrackingDCRStorage
			optionCalls := 0
			opts := []EmbeddedAuthServerOption{func(*embeddedAuthServerOptions) { optionCalls++ }}
			if tt.listenerHost != "" {
				opts = append(opts, WithListenerHost(tt.listenerHost))
			}
			var embed *EmbeddedAuthServer
			var err error
			if tt.publicConstructor {
				embed, err = NewEmbeddedAuthServer(context.Background(), cfg, opts...)
			} else {
				baseStorage := storage.NewMemoryStorage()
				t.Cleanup(func() { require.NoError(t, baseStorage.Close()) })
				tracker = &closeTrackingDCRStorage{
					closeTrackingStorage: &closeTrackingStorage{Storage: baseStorage},
					DCRCredentialStore:   baseStorage,
				}
				embed, err = NewEmbeddedAuthServerWithStorage(context.Background(), cfg, tracker, opts...)
			}
			assert.Equal(t, 1, optionCalls, "constructor options must be applied once")
			if tt.wantError != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantError)
				if tt.tlsListener && tt.listenerHost == "" {
					assert.NotContains(t, err.Error(), "certificate")
				}
				assert.Nil(t, embed)
				if tracker != nil {
					assert.Zero(t, tracker.closeCount.Load())
				}
				return
			}

			require.NoError(t, err)
			require.NotNil(t, embed)
			require.NoError(t, embed.Close())
			assert.Zero(t, tracker.closeCount.Load())
		})
	}
}

// TestEmbeddedAuthServer_DCRStoreContainsResolvedCredentials verifies that the
// owning constructor persists the upstream registration and exposes its store.
// Reads happen before Close because this constructor owns the backend.
func TestEmbeddedAuthServer_DCRStoreContainsResolvedCredentials(t *testing.T) {
	t.Parallel()

	server, requestCount := newMockAuthorizationServer(t)

	cfg := &authserver.RunConfig{
		SchemaVersion: authserver.CurrentSchemaVersion,
		Issuer:        server.URL,
		Upstreams: []authserver.UpstreamRunConfig{
			{
				Name: "dcr-upstream",
				Type: authserver.UpstreamProviderTypeOAuth2,
				OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
					ClientID:              "",
					AuthorizationEndpoint: server.URL + "/authorize",
					TokenEndpoint:         server.URL + "/token",
					Scopes:                []string{"openid", "profile"},
					// The mock IdP is a loopback listener, and a registration endpoint read
					// out of its metadata is dialed under the strict server-supplied policy.
					DCRConfig: &authserver.DCRUpstreamConfig{
						DiscoveryURL: server.URL + "/.well-known/oauth-authorization-server",
					},
				},
			},
		},
		AllowedAudiences: []string{"https://mcp.example.com"},
	}

	embed, err := NewEmbeddedAuthServer(context.Background(), cfg)
	require.NoError(t, err)
	require.NotNil(t, embed)
	t.Cleanup(func() { _ = embed.Close() })

	firstBootRequests := atomic.LoadInt32(requestCount)
	require.Greater(t, firstBootRequests, int32(0),
		"first boot must have issued network I/O to the mock AS during DCR")

	// Capture the storage instance the constructor wired into the DCR
	// store. This is the same backend the authserver itself was using; in
	// production it is shared across authserver state, so DCR survives
	// restart on the same backend.
	persistentStore := embed.DCRStore()
	require.NotNil(t, persistentStore,
		"NewEmbeddedAuthServer must surface a storage-level DCRCredentialStore")

	// Verify the persisted DCR row by issuing a Get against the captured
	// store BEFORE closing the server. Doing the Get pre-Close avoids
	// silently depending on whichever storage backend the test happens to
	// use staying readable after Close (a contract MemoryStorage honors
	// today but RedisStorage's closed connection pool does not). The
	// assertion proves the persistence boundary the production cross-
	// replica and cross-restart reuse paths depend on: that the
	// resolution lives in storage, not in process-local cache state.
	redirectURI := server.URL + "/oauth/callback"
	key := dcrkey.Key{
		Issuer:      server.URL,
		UpstreamID:  server.URL,
		RedirectURI: redirectURI,
		ScopesHash:  dcrkey.ScopesHash([]string{"openid", "profile"}),
	}
	creds, err := persistentStore.GetDCRCredentials(context.Background(), key)
	require.NoError(t, err,
		"DCR credentials must be readable from the captured store — "+
			"this is the persistence boundary cross-replica reuse depends on")
	require.NotNil(t, creds)
	assert.Equal(t, "dcr-client-id", creds.ClientID,
		"persisted ClientID must match the first boot's DCR resolution")
	assert.Equal(t, "dcr-client-secret", creds.ClientSecret,
		"persisted ClientSecret must match the first boot's DCR resolution")

	// Mock-AS request count is unchanged after the survival check — the
	// Get is a pure store read with no upstream traffic.
	assert.Equal(t, firstBootRequests, atomic.LoadInt32(requestCount),
		"GetDCRCredentials must not issue any HTTP requests to the mock AS")
}

// urlErrorOnCloseStorage wraps an authserver storage and returns a fixed
// URL-bearing error from Close. It exists so
// TestNewEmbeddedAuthServer_DeferredCleanupSanitizesLog can verify that the
// deferred-cleanup gate routes both closeErr and retErr through
// dcr.SanitizeErrorForLog, scrubbing any query / userinfo / fragment that might
// carry credentials in a future regression.
type urlErrorOnCloseStorage struct {
	*storage.MemoryStorage
	closeErr error
}

func (s *urlErrorOnCloseStorage) Close() error {
	// Intentionally drop the inner Close result: this test is about the log
	// path, not about double-closing the inner storage. Returning the
	// fixed error makes the slog capture deterministic.
	_ = s.MemoryStorage.Close()
	return s.closeErr
}

// syncBuffer is a concurrency-safe io.Writer over a bytes.Buffer, used by the
// slog-capturing tests below. slog.SetDefault is process-global, so while a
// capturing handler is installed, any goroutine in the test binary — not just
// the capturing test's own subtests — can write a record into it; a plain
// bytes.Buffer is a data race waiting for some concurrently running test to
// log, which is exactly what it became once a parallel parent was added.
// Mirrors the identically-named helper in pkg/authz/authorizers/cedar/
// core_test.go; kept as a separate copy since it is an unexported test type
// and not worth exporting across packages.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

//nolint:paralleltest // swaps the process-global slog default
func TestWarnDeprecatedInboundGrantFields(t *testing.T) {
	var buf syncBuffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	warnDeprecatedInboundGrantFields(nil)
	warnDeprecatedInboundGrantFields([]authserver.DeprecatedFieldPath{
		{Path: "delegate_clients", Replacement: "inbound_grants.token_exchange.delegate_clients"},
		{Path: "trusted_issuers[0].jwt_bearer_grant", Replacement: "inbound_grants.jwt_bearer.issuer_policies"},
	})

	logged := buf.String()
	assert.Equal(t, 1, strings.Count(logged, "level=WARN"))
	assert.Contains(t, logged, "delegate_clients -> inbound_grants.token_exchange.delegate_clients")
	assert.Contains(t, logged,
		"trusted_issuers[0].jwt_bearer_grant -> inbound_grants.jwt_bearer.issuer_policies")
	assert.NotContains(t, logged, "subject-value")
	assert.NotContains(t, logged, "spiffe://")
	assert.NotContains(t, logged, "secret-value")
}

// TestNewEmbeddedAuthServer_DeferredCleanupSanitizesLog pins the post-#5196
// invariant that the deferred-cleanup slog.Warn at the top of
// NewEmbeddedAuthServer routes both closeErr and retErr through
// dcr.SanitizeErrorForLog, so a future regression that drops the call (or that
// changes the error chain to inline an upstream response body containing a
// userinfo/query/fragment) cannot silently leak secrets to operator logs.
//
// The test injects a closeErr containing a URL with a secret-bearing query
// (?token=leak-marker) and a discovery URL whose host appears verbatim in
// the wrapped DCR error chain (so the captured slog record's `cause` field
// also exercises the sanitiser). It then asserts:
//   - the captured log record does NOT contain the literal secret marker;
//   - the captured log record DOES contain the host components, so
//     operators retain enough context to correlate the failure.
//
// NOT t.Parallel(): the test swaps slog.Default() and restores it via
// t.Cleanup. The capturing buffer is a syncBuffer, so a concurrent writer is
// not itself a data race — the reason to stay sequential is the swap/restore
// pair, which two overlapping capturing tests would interleave, leaving
// whichever restored last as the default and clobbering the other's capture.
//
//nolint:paralleltest // see comment above; mutates the package-global slog.Default()
func TestNewEmbeddedAuthServer_DeferredCleanupSanitizesLog(t *testing.T) {
	const (
		closeErrSecretMarker = "close-leak-marker-7f9c"
		retErrSecretMarker   = "ret-leak-marker-3b2a"
	)

	closeErr := fmt.Errorf(
		"redis: connection broken: https://primary:hidden@redis.example.com/0?token=%s",
		closeErrSecretMarker,
	)
	tracker := &urlErrorOnCloseStorage{
		MemoryStorage: storage.NewMemoryStorage(),
		closeErr:      closeErr,
	}

	// Discovery endpoint returns 500 so the DCR resolver fails and the
	// constructor reaches the deferred-cleanup gate. The query string
	// embedded in the discovery URL is what the resolver wraps into its
	// error chain via fmt.Errorf("...%w", err) — so retErr's text is the
	// vehicle for the second secret marker.
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(httpServer.Close)

	discoveryURL := httpServer.URL + "/.well-known/oauth-authorization-server?token=" + retErrSecretMarker

	cfg := &authserver.RunConfig{
		SchemaVersion: authserver.CurrentSchemaVersion,
		Issuer:        httpServer.URL,
		Upstreams: []authserver.UpstreamRunConfig{
			{
				Name: "dcr-upstream",
				Type: authserver.UpstreamProviderTypeOAuth2,
				OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
					ClientID:              "",
					AuthorizationEndpoint: httpServer.URL + "/authorize",
					TokenEndpoint:         httpServer.URL + "/token",
					Scopes:                []string{"openid", "profile"},
					DCRConfig: &authserver.DCRUpstreamConfig{
						DiscoveryURL: discoveryURL,
					},
				},
			},
		},
		AllowedAudiences: []string{"https://mcp.example.com"},
	}

	// Capture slog output by swapping the default logger for the duration
	// of this test. Restore on cleanup so parallel tests are unaffected.
	var buf syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	embed, err := newOwnedEmbeddedAuthServer(context.Background(), cfg, tracker, embeddedAuthServerOptions{})
	require.Error(t, err)
	assert.Nil(t, embed)

	logged := buf.String()

	// Defense in depth: both secret markers must be stripped before the
	// Warn record reaches operator logs.
	assert.NotContains(t, logged, closeErrSecretMarker,
		"closeErr secret marker must be sanitised before reaching the Warn record")
	assert.NotContains(t, logged, retErrSecretMarker,
		"retErr secret marker must be sanitised before reaching the Warn record")
	assert.NotContains(t, logged, "primary:hidden",
		"closeErr userinfo must be sanitised before reaching the Warn record")

	// The host components survive sanitisation so operators retain enough
	// context to correlate the failure with upstream logs.
	assert.Contains(t, logged, "redis.example.com",
		"closeErr host must remain in the Warn record after sanitisation")
}

// TestNewEmbeddedAuthServer_TrustedIssuers pins the RunConfig.TrustedIssuers
// -> Config.TrustedIssuers conversion (embeddedauthserver.go's resolvedCfg,
// ~line 244). "Construction succeeds" alone doesn't discriminate: deleting
// the resolvedCfg.TrustedIssuers assignment entirely still builds a server
// (it degrades to the empty-TrustedIssuers case, which is itself valid), so
// the no-trusted-issuers control subtest can't disagree with a broken one.
//
// Instead this uses an observable side effect that only fires if the field
// actually reached the Factory closure and NewMultiIssuerTokenValidator's
// constructor (not merely RunConfig.Validate/Config.Validate, both of which
// run before resolvedCfg is built): NewMultiIssuerTokenValidator logs a
// slog.Warn ("Trusted issuer has no allowed actors or actor matcher
// configured") for each TrustedIssuer with an empty AllowedActors and no
// ActorMatcher. Confirmed by mutation: deleting
// `TrustedIssuers: slices.Clone(cfg.TrustedIssuers)` from resolvedCfg's
// construction makes this test fail (the warning never fires because
// MultiIssuerTokenValidator is never even built — Factory falls back to the
// self-issued validator).
//
// What this does NOT cover: resolvedCfg has no exported accessor, so the
// mutate-the-caller's-slice-after-construction claim (slices.Clone protects
// the outer []TrustedIssuer from a later append/removal on cfg, but is
// shallow — a mutation reaching through a still-shared AllowedActors slice
// would not be caught by this outer clone) is not observable through this
// package's public API. Proving it would require a live token-exchange HTTP
// round trip against an external issuer (Step 7's HTTP-level integration
// tests), or a production-code accessor this task's scope excludes.
// NewMultiIssuerTokenValidator's own AllowedActors clone (see
// multi_issuer_validator.go) closes that gap at the layer where it actually
// matters for concurrent request handling.
func TestNewEmbeddedAuthServer_TrustedIssuers(t *testing.T) {
	t.Parallel()

	base := func() *authserver.RunConfig {
		return &authserver.RunConfig{
			SchemaVersion: authserver.CurrentSchemaVersion,
			Issuer:        "https://auth.example.com",
			Upstreams: []authserver.UpstreamRunConfig{
				{
					Name: "test-upstream",
					Type: authserver.UpstreamProviderTypeOAuth2,
					OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
						AuthorizationEndpoint: "https://example.com/authorize",
						TokenEndpoint:         "https://example.com/token",
						ClientID:              "test-client-id",
						RedirectURI:           "https://auth.example.com/oauth/callback",
					},
				},
			},
			AllowedAudiences: []string{"https://mcp.example.com"},
		}
	}

	t.Run("no trusted issuers builds server (control case)", func(t *testing.T) {
		t.Parallel()

		cfg := base()

		srv, err := NewEmbeddedAuthServer(context.Background(), cfg)
		require.NoError(t, err)
		require.NotNil(t, srv)
		require.NoError(t, srv.Close())
	})

	// NOT t.Parallel(): captures the package-global slog.Default() via
	// slog.SetDefault, which is atomic, and restores it via t.Cleanup.
	// The buffer itself is the only unsynchronized object in that swap, and
	// it's mutex-guarded (syncBuffer), so records emitted by any other test
	// running concurrently in this parallel phase land harmlessly. That's
	// fine here because the assertion below is Contains-only, which
	// tolerates foreign records mixed into the buffer.
	//nolint:paralleltest // see comment above
	t.Run("valid trusted issuers reach the Factory closure and validator constructor", func(t *testing.T) {
		cfg := base()
		cfg.TrustedIssuers = []tokenexchange.TrustedIssuer{
			{
				IssuerURL:        "https://idp.example.com",
				ExpectedAudience: "https://mcp.example.com",
				// AllowedActors intentionally empty: this is what makes
				// NewMultiIssuerTokenValidator log its warning, the
				// observable proof this test relies on.
				AllowedDelegateClients: []string{"*"},
			},
		}

		var buf syncBuffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
		t.Cleanup(func() { slog.SetDefault(prev) })

		srv, err := NewEmbeddedAuthServer(context.Background(), cfg)
		require.NoError(t, err)
		require.NotNil(t, srv)
		t.Cleanup(func() { _ = srv.Close() })

		assert.Contains(t, buf.String(), "Trusted issuer has no allowed actors or actor matcher configured")
	})
}

// TestNewEmbeddedAuthServer_CanonicalInboundGrants pins the
// RunConfig.InboundGrants -> Config wiring added by
// authserver.NormalizeInboundGrants and prepareInboundGrantConfiguration: a
// canonical delegate client and SPIFFE client resolve through the same
// startup path as their legacy equivalents, canonical jwt_bearer policy
// reaches discovery, and inbound_grants.token_exchange being explicitly
// omitted (while another family is set) actually disables and stops
// advertising RFC 8693 rather than merely being validated in isolation
// (TestNormalizeInboundGrants, in pkg/authserver, already covers the pure
// normalization; this proves it reaches a running server).
func TestNewEmbeddedAuthServer_CanonicalInboundGrants(t *testing.T) {
	t.Parallel()

	base := func() *authserver.RunConfig {
		return &authserver.RunConfig{
			SchemaVersion: authserver.CurrentSchemaVersion,
			Issuer:        "https://auth.example.com",
			Upstreams: []authserver.UpstreamRunConfig{
				{
					Name: "test-upstream",
					Type: authserver.UpstreamProviderTypeOAuth2,
					OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
						AuthorizationEndpoint: "https://example.com/authorize",
						TokenEndpoint:         "https://example.com/token",
						ClientID:              "test-client-id",
						RedirectURI:           "https://auth.example.com/oauth/callback",
					},
				},
			},
			ScopesSupported:  []string{"openid"},
			AllowedAudiences: []string{"https://mcp.example.com"},
		}
	}

	discoveryGrantTypes := func(t *testing.T, srv *EmbeddedAuthServer) []string {
		t.Helper()
		handler, ok := srv.Routes()["/.well-known/oauth-authorization-server"]
		require.True(t, ok, "discovery route must be registered")

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil)
		handler.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)

		var metadata oauthproto.AuthorizationServerMetadata
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&metadata))
		return metadata.GrantTypesSupported
	}

	t.Run("canonical delegate client alone builds a server with token exchange enabled", func(t *testing.T) {
		t.Parallel()

		secretFile := filepath.Join(t.TempDir(), "delegate-secret")
		require.NoError(t, os.WriteFile(secretFile, []byte("s3cr3t-value-that-is-long-enough-for-32-chars"), 0o600))

		cfg := base()
		cfg.InboundGrants = &authserver.InboundGrantsRunConfig{
			TokenExchange: &authserver.TokenExchangeInboundGrantRunConfig{
				DelegateClients: []authserver.DelegateClientRunConfig{{
					ClientID:         "coding-agent",
					ClientSecretFile: secretFile,
					Scopes:           []string{"openid"},
					Audiences:        []string{"https://mcp.example.com"},
				}},
			},
		}

		srv, err := NewEmbeddedAuthServer(context.Background(), cfg)
		require.NoError(t, err)
		require.NotNil(t, srv)
		t.Cleanup(func() { _ = srv.Close() })

		assert.Contains(t, discoveryGrantTypes(t, srv), oauthproto.GrantTypeTokenExchange,
			"canonical delegate client must not disable token exchange")
	})

	t.Run("inbound_grants with token_exchange omitted disables and stops advertising RFC 8693", func(t *testing.T) {
		t.Parallel()

		cfg := base()
		cfg.TrustedIssuers = []tokenexchange.TrustedIssuer{{Name: "idp", IssuerURL: "https://idp.example.com"}}
		cfg.InboundGrants = &authserver.InboundGrantsRunConfig{
			JWTBearer: &authserver.JWTBearerInboundGrantRunConfig{
				IssuerPolicies: []authserver.JWTBearerIssuerPolicyRunConfig{{
					IssuerRef:       "idp",
					MaxAssertionAge: "5m",
					SubjectBindings: []tokenexchange.JWTBearerSubjectBinding{{
						Subject:          "workload",
						AllowedResources: []string{"https://mcp.example.com"},
					}},
				}},
			},
		}

		srv, err := NewEmbeddedAuthServer(context.Background(), cfg)
		require.NoError(t, err)
		require.NotNil(t, srv)
		t.Cleanup(func() { _ = srv.Close() })

		grantTypes := discoveryGrantTypes(t, srv)
		assert.NotContains(t, grantTypes, oauthproto.GrantTypeTokenExchange,
			"inbound_grants present with token_exchange omitted must disable RFC 8693")
		assert.Contains(t, grantTypes, oauthproto.GrantTypeJWTBearer,
			"canonical jwt_bearer policy must still be advertised")
	})

	t.Run("canonical token exchange conflicts with legacy delegate_clients", func(t *testing.T) {
		t.Parallel()

		cfg := base()
		cfg.DelegateClients = []authserver.DelegateClientRunConfig{{
			ClientID:  "legacy-delegate",
			Scopes:    []string{"openid"},
			Audiences: []string{"https://mcp.example.com"},
		}}
		cfg.InboundGrants = &authserver.InboundGrantsRunConfig{
			TokenExchange: &authserver.TokenExchangeInboundGrantRunConfig{},
		}

		_, err := NewEmbeddedAuthServer(context.Background(), cfg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "conflicts with legacy delegate_clients")
	})
}

func TestResolveCIMDConfig(t *testing.T) {
	t.Parallel()

	t.Run("nil input returns zero values", func(t *testing.T) {
		t.Parallel()
		enabled, size, ttl := resolveCIMDConfig(nil)
		assert.False(t, enabled)
		assert.Zero(t, size)
		assert.Zero(t, ttl)
	})

	t.Run("non-nil input passes values through", func(t *testing.T) {
		t.Parallel()
		cfg := &authserver.CIMDRunConfig{
			Enabled:          true,
			CacheMaxSize:     128,
			CacheFallbackTTL: "10m",
		}
		enabled, size, ttl := resolveCIMDConfig(cfg)
		assert.True(t, enabled)
		assert.Equal(t, 128, size)
		assert.Equal(t, 10*time.Minute, ttl)
	})
}

//nolint:tparallel // t.Setenv mutates the process-wide environment.
func TestResolveDelegateClients(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "delegate-secret")
	emptySecretFile := filepath.Join(t.TempDir(), "empty-delegate-secret")
	require.NoError(t, os.WriteFile(secretFile, []byte("  file-secret\n"), 0600))
	require.NoError(t, os.WriteFile(emptySecretFile, nil, 0600))
	t.Setenv("TEST_DELEGATE_SECRET", "env-secret")
	t.Setenv("TEST_EMPTY_DELEGATE_SECRET", "")

	dir := t.TempDir()
	badJWKSFile := filepath.Join(dir, "bad.jwks")
	require.NoError(t, os.WriteFile(badJWKSFile, []byte("not json"), 0600))
	jwksKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	jwksJSON, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: &jwksKey.PublicKey, KeyID: "delegate-key", Algorithm: "ES256", Use: "sig",
	}}})
	require.NoError(t, err)
	goodJWKSFile := filepath.Join(dir, "good.jwks")
	require.NoError(t, os.WriteFile(goodJWKSFile, jwksJSON, 0600))

	tests := []struct {
		name     string
		clients  []authserver.DelegateClientRunConfig
		want     string
		wantKeys int
		wantErr  string
	}{
		{
			name: "file takes precedence and is trimmed",
			clients: []authserver.DelegateClientRunConfig{{
				ClientID: "delegate", ClientSecretFile: secretFile, ClientSecretEnvVar: "TEST_DELEGATE_SECRET",
				Scopes: []string{"openid"}, Audiences: []string{"audience"},
			}},
			want: "file-secret",
		},
		{
			name: "environment secret",
			clients: []authserver.DelegateClientRunConfig{{
				ClientID: "delegate", ClientSecretEnvVar: "TEST_DELEGATE_SECRET",
				Scopes: []string{"openid"}, Audiences: []string{"audience"},
			}},
			want: "env-secret",
		},
		{
			name:    "empty file is rejected",
			clients: []authserver.DelegateClientRunConfig{{ClientID: "delegate", ClientSecretFile: emptySecretFile}},
			wantErr: "resolved client secret is empty",
		},
		{
			name:    "unreadable file is rejected",
			clients: []authserver.DelegateClientRunConfig{{ClientID: "delegate", ClientSecretFile: filepath.Join(t.TempDir(), "missing")}},
			wantErr: "failed to read secret file",
		},
		{
			name:    "missing references are rejected",
			clients: []authserver.DelegateClientRunConfig{{ClientID: "delegate"}},
			wantErr: "resolved client secret is empty",
		},
		{
			name:    "empty environment is rejected",
			clients: []authserver.DelegateClientRunConfig{{ClientID: "delegate", ClientSecretEnvVar: "TEST_EMPTY_DELEGATE_SECRET"}},
			wantErr: "is not set",
		},
		{
			name: "private_key_jwt with missing jwks file is rejected",
			clients: []authserver.DelegateClientRunConfig{{
				ClientID: "delegate", TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
				JWKSFile: filepath.Join(dir, "missing.jwks"),
			}},
			wantErr: "failed to read jwks file",
		},
		{
			name: "private_key_jwt with malformed jwks file is rejected",
			clients: []authserver.DelegateClientRunConfig{{
				ClientID: "delegate", TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
				JWKSFile: badJWKSFile,
			}},
			wantErr: "failed to parse jwks file",
		},
		{
			name: "private_key_jwt loads keys and ignores secret references",
			clients: []authserver.DelegateClientRunConfig{{
				ClientID: "delegate", TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
				JWKSFile: goodJWKSFile, ClientSecretEnvVar: "TEST_DELEGATE_SECRET",
			}},
			wantKeys: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := resolveDelegateClients(tt.clients)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				assert.NotContains(t, err.Error(), "file-secret")
				assert.NotContains(t, err.Error(), "env-secret")
				return
			}
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.Equal(t, tt.want, got[0].ClientSecret)
			if tt.wantKeys > 0 {
				require.NotNil(t, got[0].JSONWebKeys)
				assert.Len(t, got[0].JSONWebKeys.Keys, tt.wantKeys)
			}
		})
	}
}

// go-jose v3 accepted trailing "=" on base64url JWK members; v4 does not, so
// an existing delegate JWKS file written with padding must still load.
func TestLoadJWKSFile_PaddedBase64URL(t *testing.T) {
	t.Parallel()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	padded := base64.URLEncoding.EncodeToString(key.N.Bytes())
	require.True(t, strings.HasSuffix(padded, "="))
	content := fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":"k1","use":"sig","alg":"RS256","n":%q,"e":"AQAB"}]}`, padded)

	path := filepath.Join(t.TempDir(), "keys.jwks")
	require.NoError(t, os.WriteFile(path, []byte(content), 0600))

	got, err := loadJWKSFile(path)
	require.NoError(t, err)
	require.Len(t, got.Keys, 1)
	assert.True(t, key.PublicKey.Equal(got.Keys[0].Key))
}

func TestResolveDelegateClients_CarriesExchangeRefreshTokens(t *testing.T) {
	t.Setenv("TEST_DELEGATE_REFRESH_SECRET", "0123456789abcdef0123456789abcdef")

	clients := []authserver.DelegateClientRunConfig{{
		ClientID: "delegate", ClientSecretEnvVar: "TEST_DELEGATE_REFRESH_SECRET",
		Scopes: []string{"openid"}, Audiences: []string{"https://mcp.example.com"},
		TokenExchange: &authserver.DelegateClientTokenExchange{
			SelfIssuedSubjectTokens: authserver.SelfIssuedSubjectTokensRestricted,
			SubjectTokenAudiences:   []string{"https://input.example.com"},
			AllowedSourceClients:    []string{"tui"},
			ExchangeRefreshTokens: &authserver.DelegateClientExchangeRefreshTokens{
				IDJAGMaxLifetime: "12h", RefreshTokenMaxLifetime: "720h",
			},
		},
	}}

	got, err := resolveDelegateClients(clients)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.NotNil(t, got[0].TokenExchange)
	assert.Equal(t, []string{"https://input.example.com"}, got[0].TokenExchange.SubjectTokenAudiences)
	require.NotNil(t, got[0].TokenExchange.ExchangeRefreshTokens)
	assert.Equal(t, "12h", got[0].TokenExchange.ExchangeRefreshTokens.IDJAGMaxLifetime)
	assert.Equal(t, "720h", got[0].TokenExchange.ExchangeRefreshTokens.RefreshTokenMaxLifetime)
}

func TestResolveDelegateClients_AccessTokenLifespan(t *testing.T) {
	t.Parallel()
	secretFile := filepath.Join(t.TempDir(), "delegate-secret")
	require.NoError(t, os.WriteFile(secretFile, []byte("0123456789abcdef0123456789abcdef"), 0600))

	tests := []struct {
		name     string
		lifespan string
		want     time.Duration
		wantErr  string
	}{
		{name: "omitted keeps the server lifespan", want: 0},
		{name: "parsed", lifespan: "30s", want: 30 * time.Second},
		{name: "zero is refused", lifespan: "0s", wantErr: "access_token_lifespan must be at least 2s"},
		{name: "sub-second is refused", lifespan: "100ms", wantErr: "access_token_lifespan must be at least 2s"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := resolveDelegateClients([]authserver.DelegateClientRunConfig{{
				ClientID: "delegate", ClientSecretFile: secretFile,
				Scopes: []string{"openid"}, Audiences: []string{"https://mcp.example.com"},
				AccessTokenLifespan: tt.lifespan,
			}})
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.Equal(t, tt.want, got[0].AccessTokenLifespan)
		})
	}
}

func TestResolveDelegateClients_ClonesPermissions(t *testing.T) {
	clients := []authserver.DelegateClientRunConfig{{
		ClientID: "delegate", ClientSecretEnvVar: "TEST_DELEGATE_CLONE_SECRET",
		Scopes: []string{"openid"}, Audiences: []string{"audience"},
		GrantTypes:   []string{oauthproto.GrantTypeTokenExchange},
		RedirectURIs: []string{"https://client.example/callback"},
	}}
	t.Setenv("TEST_DELEGATE_CLONE_SECRET", "secret")

	resolved, err := resolveDelegateClients(clients)
	require.NoError(t, err)
	clients[0].Scopes[0] = "changed"
	clients[0].Audiences[0] = "changed"
	clients[0].GrantTypes[0] = "changed"
	clients[0].RedirectURIs[0] = "changed"

	assert.Equal(t, "openid", resolved[0].Scopes[0])
	assert.Equal(t, "audience", resolved[0].Audiences[0])
	assert.Equal(t, oauthproto.GrantTypeTokenExchange, resolved[0].GrantTypes[0])
	assert.Equal(t, "https://client.example/callback", resolved[0].RedirectURIs[0])
}

// TestCloseIdleConnectionsDelegates pins that the wrapper forwards to the
// underlying server for live-safe pool draining rather than calling Close.
func TestCloseIdleConnectionsDelegates(t *testing.T) {
	t.Parallel()

	stub := &stubServer{}
	eas := &EmbeddedAuthServer{server: stub}

	eas.CloseIdleConnections()
	assert.Equal(t, int32(1), stub.idleCloses.Load())

	// Safe after Close: Close is sync.Once-guarded and draining an already
	// closed client's pool is a no-op, so a retire-then-shutdown sequence
	// cannot double-close anything.
	require.NoError(t, eas.Close())
	eas.CloseIdleConnections()
	assert.Equal(t, int32(2), stub.idleCloses.Load())
}

// TestCloseIdleConnectionsWithoutCapability pins that the wrapper degrades
// quietly when the underlying Server does not implement the optional capability,
// and in particular that it does not fall back to Close — the two are separate
// because Close also stops instance-owned workers.
func TestCloseIdleConnectionsWithoutCapability(t *testing.T) {
	t.Parallel()

	stub := &capabilityFreeStubServer{}
	eas := &EmbeddedAuthServer{server: stub}

	assert.NotPanics(t, eas.CloseIdleConnections)
	assert.Zero(t, stub.closed.Load(), "must not fall back to Close")
}

// testSPIFFEAssociation returns a valid token-exchange association for the
// "production" trust domain; callers override only the fields their case
// cares about.
func testSPIFFEAssociation(clientID, principal string) authserver.SPIFFEClientAuthRunConfig {
	return authserver.SPIFFEClientAuthRunConfig{
		TrustDomainRef:   "production",
		PrincipalPattern: principal,
		ClientID:         clientID,
		Methods:          []authserver.SPIFFEAuthenticationMethod{authserver.SPIFFEAuthenticationMethodX509},
		Scopes:           []string{"openid"},
		Resources:        []string{"https://mcp.example.com"},
		GrantTypes:       []string{oauthproto.GrantTypeTokenExchange},
	}
}

// storageChain lists a storage and everything below it, outermost first.
func storageChain(stor storage.UpstreamTokenStorage) []any {
	var chain []any
	for current := any(stor); current != nil; {
		chain = append(chain, current)
		unwrapper, ok := current.(interface{ Unwrap() storage.Storage })
		if !ok {
			break
		}
		current = unwrapper.Unwrap()
	}
	return chain
}

func countUserKeyed(chain []any) int {
	count := 0
	for _, layer := range chain {
		if _, ok := layer.(*storage.UserKeyedUpstreamStorage); ok {
			count++
		}
	}
	return count
}

func TestWithUserKeyedUpstreamStorage(t *testing.T) {
	t.Parallel()

	newTracker := func() *closeTrackingDCRStorage {
		base := storage.NewMemoryStorage()
		return &closeTrackingDCRStorage{
			closeTrackingStorage: &closeTrackingStorage{Storage: base},
			DCRCredentialStore:   base,
		}
	}

	t.Run("borrowed storage through the exported constructor", func(t *testing.T) {
		t.Parallel()
		tracker := newTracker()
		e, err := NewEmbeddedAuthServerWithStorage(t.Context(),
			minimalRunnerConsentConfig("https://keyed-borrowed.example.com"), tracker, WithUserKeyedUpstreamStorage())
		require.NoError(t, err)
		chain := storageChain(e.IDPTokenStorage())
		assert.IsType(t, &storage.UserKeyedUpstreamStorage{}, chain[0])
		assert.Equal(t, 1, countUserKeyed(chain))
		trackerLayers := 0
		for _, layer := range chain {
			if layer == any(tracker) {
				trackerLayers++
			}
		}
		assert.Equal(t, 1, trackerLayers, "Unwrap reaches the supplied storage once")
		require.NoError(t, e.Close())
		assert.Zero(t, tracker.closeCount.Load(), "borrowed storage is never closed")
		require.NoError(t, tracker.Storage.Close())
	})

	t.Run("no layer without the option", func(t *testing.T) {
		t.Parallel()
		tests := []struct {
			name             string
			suppliedByCaller bool
		}{
			{name: "on caller-supplied storage", suppliedByCaller: true},
			{name: "on runner-built storage"},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()
				var (
					e   *EmbeddedAuthServer
					err error
				)
				if tt.suppliedByCaller {
					tracker := newTracker()
					e, err = NewEmbeddedAuthServerWithStorage(t.Context(),
						minimalRunnerConsentConfig("https://keyed-off.example.com"), tracker)
					t.Cleanup(func() { _ = tracker.Storage.Close() })
				} else {
					e, err = NewEmbeddedAuthServer(t.Context(), minimalRunnerConsentConfig("https://keyed-runner.example.com"))
				}
				require.NoError(t, err)
				t.Cleanup(func() { _ = e.Close() })
				assert.Zero(t, countUserKeyed(storageChain(e.IDPTokenStorage())))
			})
		}
	})

	t.Run("runner-built storage refuses the option", func(t *testing.T) {
		t.Parallel()
		e, err := NewEmbeddedAuthServer(t.Context(),
			minimalRunnerConsentConfig("https://keyed-refused.example.com"), WithUserKeyedUpstreamStorage())
		require.Nil(t, e)
		require.ErrorContains(t, err, "does not support user-keyed upstream storage")
	})
}
