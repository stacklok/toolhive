// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/stacklok/toolhive/pkg/auth/discovery"
)

const (
	resourceMetadataPath = "/.well-known/resource-metadata"
)

func TestDiscoverIssuerAndScopes(t *testing.T) {
	t.Parallel()

	tests := []testCase{
		// Priority 1: Configured issuer takes precedence
		{
			name: "configured issuer takes precedence",
			config: &Config{
				Issuer: "https://configured.example.com",
				Scopes: []string{"openid", "profile"},
			},
			authInfo: &discovery.AuthInfo{
				Type:             "OAuth",
				Realm:            "https://realm.example.com",
				ResourceMetadata: "https://metadata.example.com",
			},
			remoteURL:      "https://server.example.com",
			expectedIssuer: "https://configured.example.com",
			expectedScopes: []string{"openid", "profile"},
			expectError:    false,
		},

		// Priority 2: Realm-derived issuer
		{
			name:   "valid realm URL derives issuer",
			config: &Config{},
			authInfo: &discovery.AuthInfo{
				Type:  "OAuth",
				Realm: "https://auth.example.com/realm/mcp",
			},
			remoteURL:      "https://server.example.com",
			expectedIssuer: "https://auth.example.com/realm/mcp",
			expectedScopes: nil,
			expectError:    false,
		},
		{
			name:   "realm with query and fragment stripped",
			config: &Config{},
			authInfo: &discovery.AuthInfo{
				Type:  "OAuth",
				Realm: "https://auth.example.com/realm?param=value#fragment",
			},
			remoteURL:      "https://server.example.com",
			expectedIssuer: "https://auth.example.com/realm",
			expectedScopes: nil,
			expectError:    false,
		},

		// Priority 3: Resource metadata
		// These tests use dynamic setup to create properly linked servers
		{
			name:   "valid resource metadata",
			config: &Config{},
			authInfo: &discovery.AuthInfo{
				Type:             "OAuth",
				ResourceMetadata: "dynamic", // Special marker for dynamic setup
			},
			remoteURL: "https://server.example.com",
			mockServers: map[string]*httptest.Server{
				"dynamic": nil, // Will be created with linked servers
			},
			expectedIssuer:     "dynamic", // Will be set to auth server URL
			expectedScopes:     nil,
			expectedAuthServer: true,
			expectError:        false,
		},
		{
			name:   "resource metadata with multiple auth servers",
			config: &Config{},
			authInfo: &discovery.AuthInfo{
				Type:             "OAuth",
				ResourceMetadata: "dynamic-multi", // Special marker for dynamic setup
			},
			remoteURL: "https://server.example.com",
			mockServers: map[string]*httptest.Server{
				"dynamic": nil, // Will be created with linked servers
			},
			expectedIssuer:     "dynamic", // Will be set to second auth server URL
			expectedScopes:     nil,
			expectedAuthServer: true,
			expectError:        false,
		},

		// Priority 4: Well-known discovery (Atlassian scenario)
		{
			name:   "well-known discovery with issuer mismatch",
			config: &Config{},
			authInfo: &discovery.AuthInfo{
				Type: "OAuth",
			},
			remoteURL: "https://mcp.atlassian.com/v1/sse",
			mockServers: map[string]*httptest.Server{
				"mcp.atlassian.com": createMockAuthServer(t, "https://atlassian-workers.example.com"),
			},
			expectedIssuer:     "https://atlassian-workers.example.com",
			expectedScopes:     []string{"openid", "profile"},
			expectedAuthServer: true,
			expectError:        false,
		},

		// Priority 5: URL-derived fallback
		{
			name:   "url derived fallback when well-known fails",
			config: &Config{},
			authInfo: &discovery.AuthInfo{
				Type: "OAuth",
			},
			remoteURL: "", // Will be set from mock server
			mockServers: map[string]*httptest.Server{
				"localhost": createMock404Server(t),
			},
			expectedIssuer: "", // Will be set dynamically to match server URL
			expectedScopes: nil,
			expectError:    false,
		},

		// Security test cases
		{
			name:   "http realm rejected for security",
			config: &Config{},
			authInfo: &discovery.AuthInfo{
				Type:  "OAuth",
				Realm: "http://insecure.example.com", // HTTP not HTTPS
			},
			remoteURL: "https://server.example.com",
			// Should fall through to well-known
			mockServers: map[string]*httptest.Server{
				"server.example.com": createMockAuthServer(t, "https://server.example.com"),
			},
			expectedIssuer:     "https://server.example.com",
			expectedScopes:     []string{"openid", "profile"},
			expectedAuthServer: true,
			expectError:        false,
		},
		{
			name:   "localhost http realm allowed",
			config: &Config{},
			authInfo: &discovery.AuthInfo{
				Type:  "OAuth",
				Realm: "http://localhost:8080",
			},
			remoteURL:      "https://server.example.com",
			expectedIssuer: "http://localhost:8080",
			expectedScopes: nil,
			expectError:    false,
		},
		{
			name:   "malformed resource metadata URL falls through to URL-derived issuer",
			config: &Config{},
			authInfo: &discovery.AuthInfo{
				Type:             "OAuth",
				ResourceMetadata: "not-a-url",
			},
			remoteURL:      "https://server.example.com",
			expectError:    false,
			expectedIssuer: "https://server.example.com",
		},

		// Edge cases
		{
			name:   "empty auth info",
			config: &Config{},
			authInfo: &discovery.AuthInfo{
				Type: "OAuth",
			},
			remoteURL: "https://server.example.com",
			mockServers: map[string]*httptest.Server{
				"server.example.com": createMockAuthServer(t, "https://server.example.com"),
			},
			expectedIssuer:     "https://server.example.com",
			expectedScopes:     []string{"openid", "profile"},
			expectedAuthServer: true,
			expectError:        false,
		},
		{
			name:   "all discovery methods fail",
			config: &Config{},
			authInfo: &discovery.AuthInfo{
				Type: "OAuth",
			},
			remoteURL: "", // Will be set from mock server
			mockServers: map[string]*httptest.Server{
				"localhost": createMock404Server(t),
			},
			expectedIssuer: "", // Will be set dynamically to match server URL
			expectedScopes: nil,
			expectError:    false,
		},
		{
			name:   "malformed remote URL",
			config: &Config{},
			authInfo: &discovery.AuthInfo{
				Type: "OAuth",
			},
			remoteURL:     "not-a-url",
			expectError:   true,
			errorContains: "could not determine OAuth issuer",
		},
		{
			name: "configured scopes used with discovered issuer",
			config: &Config{
				Scopes: []string{"custom", "scopes"},
			},
			authInfo: &discovery.AuthInfo{
				Type:  "OAuth",
				Realm: "https://auth.example.com",
			},
			remoteURL:      "https://server.example.com",
			expectedIssuer: "https://auth.example.com",
			expectedScopes: []string{"custom", "scopes"},
			expectError:    false,
		},
		{
			name:   "resource metadata with scopes",
			config: &Config{},
			authInfo: &discovery.AuthInfo{
				Type:             "OAuth",
				ResourceMetadata: "dynamic-scopes", // Special marker for dynamic setup
			},
			remoteURL: "https://server.example.com",
			mockServers: map[string]*httptest.Server{
				"dynamic": nil, // Will be created with linked servers
			},
			expectedIssuer:     "dynamic",                      // Will be set to auth server URL
			expectedScopes:     []string{"resource", "scopes"}, // Scopes from metadata are used
			expectedAuthServer: true,
			expectError:        false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Process test servers
			setup, authInfo, remoteURL, expectedIssuer := processTestServers(t, &tt)
			defer setup.cleanup()

			// Update expected issuer from processing
			if expectedIssuer != "" && expectedIssuer != tt.expectedIssuer {
				tt.expectedIssuer = expectedIssuer
			}

			handler := &Handler{
				config: tt.config,
			}

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			issuer, scopes, authServerInfo, _, err := handler.discoverIssuerAndScopes(
				ctx,
				authInfo,
				remoteURL,
			)

			if tt.expectError {
				require.Error(t, err)
				if tt.errorContains != "" {
					assert.Contains(t, err.Error(), tt.errorContains)
				}
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.expectedIssuer, issuer, "issuer mismatch")
			assert.Equal(t, tt.expectedScopes, scopes, "scopes mismatch")

			if tt.expectedAuthServer {
				assert.NotNil(t, authServerInfo, "expected auth server info")
				if authServerInfo != nil {
					assert.Equal(t, tt.expectedIssuer, authServerInfo.Issuer, "auth server issuer mismatch")
					assert.NotEmpty(t, authServerInfo.AuthorizationURL, "authorization URL should not be empty")
					assert.NotEmpty(t, authServerInfo.TokenURL, "token URL should not be empty")
				}
			} else {
				assert.Nil(t, authServerInfo, "expected no auth server info")
			}
		})
	}
}

// Helper functions to create mock servers

func createMockAuthServer(t *testing.T, issuer string) *httptest.Server {
	t.Helper()

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Handle all possible well-known paths
		if strings.Contains(r.URL.Path, "/.well-known/oauth-authorization-server") ||
			strings.Contains(r.URL.Path, "/.well-known/openid-configuration") {
			w.Header().Set("Content-Type", "application/json")
			// Use the provided issuer, or if empty, use the actual server URL
			actualIssuer := issuer
			if actualIssuer == "" {
				actualIssuer = "http://" + r.Host
			}
			json.NewEncoder(w).Encode(map[string]interface{}{
				"issuer":                 actualIssuer,
				"authorization_endpoint": actualIssuer + "/authorize",
				"token_endpoint":         actualIssuer + "/token",
				"registration_endpoint":  actualIssuer + "/register",
			})
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func createMock404Server(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
}

func createMockResourceMetadataServer(t *testing.T, authServers []string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == resourceMetadataPath {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"resource":              "https://resource.example.com",
				"authorization_servers": authServers,
			})
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func createMockResourceMetadataServerWithScopes(t *testing.T, authServers []string, scopes []string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == resourceMetadataPath {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"resource":              "https://resource.example.com",
				"authorization_servers": authServers,
				"scopes_supported":      scopes,
			})
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// Security-focused tests
func TestDiscoverIssuerAndScopes_Security(t *testing.T) {
	t.Parallel()

	t.Run("prevents issuer injection via realm", func(t *testing.T) {
		t.Parallel()
		handler := &Handler{
			config: &Config{},
		}

		// Try to inject a malicious issuer via realm
		authInfo := &discovery.AuthInfo{
			Type:  "OAuth",
			Realm: "https://evil.com/../../legitimate.com",
		}

		ctx := t.Context()
		issuer, _, _, _, err := handler.discoverIssuerAndScopes(ctx, authInfo, "https://server.example.com")

		require.NoError(t, err)
		// The path traversal should be normalized
		assert.NotContains(t, issuer, "..")
	})

	t.Run("validates HTTPS for non-localhost", func(t *testing.T) {
		t.Parallel()
		handler := &Handler{
			config: &Config{},
		}

		authInfo := &discovery.AuthInfo{
			Type:  "OAuth",
			Realm: "http://external.example.com", // HTTP not HTTPS
		}

		mockServer := createMockAuthServer(t, "https://fallback.example.com")
		defer mockServer.Close()

		ctx := t.Context()
		issuer, _, _, _, err := handler.discoverIssuerAndScopes(ctx, authInfo, mockServer.URL)

		require.NoError(t, err)
		// Should not use the insecure realm, should fall through
		assert.NotEqual(t, "http://external.example.com", issuer)
	})

	t.Run("handles malicious resource metadata response", func(t *testing.T) {
		t.Parallel()
		maliciousServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == resourceMetadataPath {
				// Send a huge response to try DoS
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(`{"resource": "`))
				for i := 0; i < 10000000; i++ {
					w.Write([]byte("A"))
				}
				w.Write([]byte(`"}`))
			}
		}))
		defer maliciousServer.Close()

		handler := &Handler{
			config: &Config{},
		}

		authInfo := &discovery.AuthInfo{
			Type:             "OAuth",
			ResourceMetadata: maliciousServer.URL + resourceMetadataPath,
		}

		ctx, cancel := context.WithTimeout(t.Context(), 1*time.Second)
		defer cancel()

		issuer, _, _, _, err := handler.discoverIssuerAndScopes(ctx, authInfo, "https://server.example.com")

		// Should not hang or crash; Priority 2 fails gracefully and falls through to URL-derived issuer
		require.NoError(t, err)
		assert.Equal(t, "https://server.example.com", issuer)
	})
}

// Test the helper functions
func TestTryDiscoverFromWellKnown(t *testing.T) {
	t.Parallel()

	t.Run("discovers actual issuer from localhost server", func(t *testing.T) {
		t.Parallel()
		// For localhost test servers, the issuer will be the server's HTTP URL
		mockServer := createMockAuthServer(t, "") // Will use actual server URL
		defer mockServer.Close()

		handler := &Handler{
			config: &Config{},
		}

		ctx := t.Context()
		issuer, scopes, authInfo, err := handler.tryDiscoverFromWellKnown(ctx, mockServer.URL, false)

		require.NoError(t, err)
		assert.Equal(t, mockServer.URL, issuer)                // For localhost, issuer matches server URL
		assert.Equal(t, []string{"openid", "profile"}, scopes) // Default scopes
		assert.NotNil(t, authInfo)
		assert.Equal(t, mockServer.URL, authInfo.Issuer)
	})

	t.Run("uses configured scopes", func(t *testing.T) {
		t.Parallel()
		mockServer := createMockAuthServer(t, "") // Will use actual server URL
		defer mockServer.Close()

		handler := &Handler{
			config: &Config{
				Scopes: []string{"custom", "scopes"},
			},
		}

		ctx := t.Context()
		issuer, scopes, _, err := handler.tryDiscoverFromWellKnown(ctx, mockServer.URL, false)

		require.NoError(t, err)
		assert.Equal(t, mockServer.URL, issuer) // For localhost, issuer matches server URL
		assert.Equal(t, []string{"custom", "scopes"}, scopes)
	})

	t.Run("handles discovery failure", func(t *testing.T) {
		t.Parallel()
		mockServer := createMock404Server(t)
		defer mockServer.Close()

		handler := &Handler{
			config: &Config{},
		}

		ctx := t.Context()
		_, _, _, err := handler.tryDiscoverFromWellKnown(ctx, mockServer.URL, false)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "well-known discovery failed")
	})
}

// TestDiscoveryPriorityChain tests that the discovery follows the correct priority order
func TestDiscoveryPriorityChain(t *testing.T) {
	t.Parallel()

	t.Run("configured issuer takes highest priority", func(t *testing.T) {
		t.Parallel()
		handler := &Handler{
			config: &Config{
				Issuer: "https://configured.example.com",
				Scopes: []string{"custom"},
			},
		}

		authInfo := &discovery.AuthInfo{
			Type:             "OAuth",
			Realm:            "https://realm.example.com",
			ResourceMetadata: "https://metadata.example.com",
		}

		ctx := context.Background()
		issuer, scopes, _, _, err := handler.discoverIssuerAndScopes(ctx, authInfo, "https://server.example.com")

		require.NoError(t, err)
		assert.Equal(t, "https://configured.example.com", issuer)
		assert.Equal(t, []string{"custom"}, scopes)
	})

	t.Run("realm URL used when no configured issuer", func(t *testing.T) {
		t.Parallel()
		handler := &Handler{
			config: &Config{},
		}

		authInfo := &discovery.AuthInfo{
			Type:  "OAuth",
			Realm: "https://realm.example.com/oauth",
		}

		ctx := context.Background()
		issuer, _, _, _, err := handler.discoverIssuerAndScopes(ctx, authInfo, "https://server.example.com")

		require.NoError(t, err)
		assert.Equal(t, "https://realm.example.com/oauth", issuer)
	})

	t.Run("non-URL realm falls through to URL derivation", func(t *testing.T) {
		t.Parallel()
		handler := &Handler{
			config: &Config{},
		}

		authInfo := &discovery.AuthInfo{
			Type:  "OAuth",
			Realm: "OAuth", // Not a URL, like Atlassian
		}

		ctx := context.Background()
		issuer, _, _, _, err := handler.discoverIssuerAndScopes(ctx, authInfo, "https://server.example.com")

		require.NoError(t, err)
		// Should fall through to URL-derived issuer
		assert.Equal(t, "https://server.example.com", issuer)
	})

	t.Run("empty auth info falls through to URL derivation", func(t *testing.T) {
		t.Parallel()
		handler := &Handler{
			config: &Config{},
		}

		authInfo := &discovery.AuthInfo{
			Type: "OAuth",
		}

		ctx := context.Background()
		issuer, _, _, _, err := handler.discoverIssuerAndScopes(ctx, authInfo, "https://server.example.com/path")

		require.NoError(t, err)
		assert.Equal(t, "https://server.example.com", issuer)
	})
}

func TestTryDiscoverFromResourceMetadata_EmptyScopes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		configScopes   []string
		metadataScopes []string
		expectedScopes []string
		description    string
	}{
		{
			name:           "metadata with no scopes_supported - scopes remain empty",
			configScopes:   nil,
			metadataScopes: nil, // RFC 9728: scopes_supported is optional
			expectedScopes: nil,
			description:    "RFC 9728 compliant: when metadata has no scopes_supported, don't add defaults",
		},
		{
			name:           "metadata with empty scopes_supported - scopes remain empty",
			configScopes:   nil,
			metadataScopes: []string{},
			expectedScopes: nil,
			description:    "When metadata explicitly has empty scopes, don't add defaults",
		},
		{
			name:           "metadata with scopes but user configured scopes - user config wins",
			configScopes:   []string{"custom1", "custom2"},
			metadataScopes: []string{"metadata1", "metadata2"},
			expectedScopes: []string{"custom1", "custom2"},
			description:    "User-configured scopes take precedence over metadata scopes",
		},
		{
			name:           "metadata with scopes and no user config - use metadata scopes",
			configScopes:   nil,
			metadataScopes: []string{"incidents_read", "incidents_write"},
			expectedScopes: []string{"incidents_read", "incidents_write"},
			description:    "When no user config, use scopes from metadata",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Create an auth server first (needed for validation)
			authServer := createMockAuthServer(t, "")
			defer authServer.Close()

			// Create a metadata server that references the auth server
			metadataServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Serve well-known metadata
				if strings.Contains(r.URL.Path, "oauth-protected-resource") {
					metadata := map[string]interface{}{
						"resource":                 "https://example.com",
						"authorization_servers":    []string{authServer.URL}, // Point to our mock auth server
						"bearer_methods_supported": []string{"header"},
					}
					if len(tt.metadataScopes) > 0 {
						metadata["scopes_supported"] = tt.metadataScopes
					}
					// If metadataScopes is nil, don't include the field (RFC 9728: scopes_supported is optional)
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(metadata)
					return
				}
				w.WriteHeader(http.StatusNotFound)
			}))
			defer metadataServer.Close()

			// Create handler with test config
			handler := &Handler{
				config: &Config{
					Scopes: tt.configScopes,
				},
			}

			ctx := context.Background()
			metadataURL := metadataServer.URL + "/.well-known/oauth-protected-resource"

			// Call tryDiscoverFromResourceMetadata
			issuer, scopes, authServerInfo, err := handler.tryDiscoverFromResourceMetadata(ctx, metadataURL, false)

			// Verify results
			require.NoError(t, err, tt.description)
			assert.NotEmpty(t, issuer, "Should have discovered issuer")
			assert.NotNil(t, authServerInfo, "Should have auth server info")

			// CRITICAL TEST: Verify scopes behavior
			if tt.expectedScopes == nil {
				assert.Nil(t, scopes, "%s - scopes should be nil, not empty slice or defaults", tt.description)
			} else {
				assert.Equal(t, tt.expectedScopes, scopes, tt.description)
			}
		})
	}
}

// TestAuthenticate_BearerToken tests bearer token authentication
func TestAuthenticate_BearerToken(t *testing.T) {
	t.Parallel()

	resolvedBearerConfig := &Config{BearerToken: "bearer-token-ref,target=bearer_token"}
	resolvedBearerConfig.SetResolvedBearerToken("resolved-bearer-token")

	tests := []struct {
		name        string
		config      *Config
		remoteURL   string
		expectError bool
		expectToken bool
		tokenValue  string
	}{
		{
			name: "bearer token authentication succeeds",
			config: &Config{
				BearerToken: "my-bearer-token-123",
			},
			remoteURL:   "https://example.com/mcp",
			expectError: false,
			expectToken: true,
			tokenValue:  "my-bearer-token-123",
		},
		{
			name:        "resolved bearer token authentication succeeds",
			config:      resolvedBearerConfig,
			remoteURL:   "https://example.com/mcp",
			expectError: false,
			expectToken: true,
			tokenValue:  "resolved-bearer-token",
		},
		{
			name: "empty bearer token returns nil token source",
			config: &Config{
				BearerToken: "",
			},
			remoteURL:   "https://example.com/mcp",
			expectError: false,
			expectToken: false,
		},
		{
			name: "bearer token takes priority over OAuth client secret",
			config: &Config{
				BearerToken:  "my-token",
				ClientSecret: "client-secret",
			},
			remoteURL:   "https://example.com/mcp",
			expectError: false,
			expectToken: true,
			tokenValue:  "my-token",
		},
		{
			name: "bearer token takes priority over OAuth issuer",
			config: &Config{
				BearerToken: "my-token",
				Issuer:      "https://issuer.example.com",
			},
			remoteURL:   "https://example.com/mcp",
			expectError: false,
			expectToken: true,
			tokenValue:  "my-token",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			handler := NewHandler(tt.config)
			ctx := context.Background()

			tokenSource, err := handler.Authenticate(ctx, tt.remoteURL)

			require.NoError(t, err)

			if tt.expectToken {
				require.NotNil(t, tokenSource, "Expected token source but got nil")
				token, err := tokenSource.Token()
				require.NoError(t, err)
				assert.Equal(t, tt.tokenValue, token.AccessToken)
				assert.Equal(t, "Bearer", token.TokenType)
			} else {
				assert.Nil(t, tokenSource, "Expected nil token source but got one")
			}
		})
	}
}

// TestAuthenticate_BearerTokenPriority tests that bearer token takes priority over OAuth detection
func TestAuthenticate_BearerTokenPriority(t *testing.T) {
	t.Parallel()

	// Create a mock server that would normally trigger OAuth detection
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Return WWW-Authenticate header that would trigger OAuth detection
		w.Header().Set("WWW-Authenticate", `Bearer realm="https://auth.example.com", resource_metadata="https://metadata.example.com"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer mockServer.Close()

	handler := NewHandler(&Config{
		BearerToken: "my-bearer-token",
	})

	ctx := context.Background()
	tokenSource, err := handler.Authenticate(ctx, mockServer.URL)

	// Should use bearer token, not attempt OAuth detection
	require.NoError(t, err)
	require.NotNil(t, tokenSource)

	token, err := tokenSource.Token()
	require.NoError(t, err)
	assert.Equal(t, "my-bearer-token", token.AccessToken)
	assert.Equal(t, "Bearer", token.TokenType)
}

// retrieveErr constructs an *oauth2.RetrieveError with the given error code,
// matching what golang.org/x/oauth2 returns for token endpoint errors.
func retrieveErr(code string) *oauth2.RetrieveError {
	return &oauth2.RetrieveError{ErrorCode: code}
}

// TestIsCIMDRejectionError covers the isCIMDRejectionError helper used in the CIMD retry path.
func TestIsCIMDRejectionError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "nil error returns false",
			err:  nil,
			want: false,
		},
		{
			name: "invalid_client triggers retry",
			err:  retrieveErr("invalid_client"),
			want: true,
		},
		{
			name: "unauthorized_client triggers retry",
			err:  retrieveErr("unauthorized_client"),
			want: true,
		},
		{
			name: "invalid_request does not trigger retry",
			err:  retrieveErr("invalid_request"),
			want: false,
		},
		{
			name: "access_denied does not trigger retry",
			err:  retrieveErr("access_denied"),
			want: false,
		},
		// Authorization-endpoint rejections — flow.go format: "OAuth error: <code> - <desc>"
		{
			name: "auth callback invalid_client triggers retry",
			err:  fmt.Errorf("OAuth error: invalid_client - client not recognised"),
			want: true,
		},
		{
			name: "auth callback unauthorized_client triggers retry",
			err:  fmt.Errorf("OAuth error: unauthorized_client - not allowed"),
			want: true,
		},
		{
			name: "auth callback invalid_request does not trigger retry",
			err:  fmt.Errorf("OAuth error: invalid_request - missing param"),
			want: false,
		},
		{
			name: "auth callback access_denied does not trigger retry",
			err:  fmt.Errorf("OAuth error: access_denied - user denied"),
			want: false,
		},
		// Non-OAuth errors must not trigger retry.
		{
			name: "network error does not trigger retry",
			err:  fmt.Errorf("dial tcp: connection refused"),
			want: false,
		},
		{
			name: "timeout error does not trigger retry",
			err:  fmt.Errorf("OAuth flow timed out after 5m0s - user did not complete authentication"),
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, isCIMDRejectionError(tt.err))
		})
	}
}

// TestAuthenticate_BearerTokenDiscovery tests that bearer token discovery works correctly
func TestAuthenticate_BearerTokenDiscovery(t *testing.T) {
	t.Parallel()

	t.Run("bearer token discovery returns helpful error when token not configured", func(t *testing.T) {
		t.Parallel()

		// Create a mock server that requires simple bearer token (no OAuth flow)
		mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			// Handle both GET and POST requests for discovery
			// Return WWW-Authenticate header with just "Bearer" (no realm/resource_metadata)
			w.Header().Set("WWW-Authenticate", `Bearer`)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer mockServer.Close()

		handler := NewHandler(&Config{
			BearerToken: "", // No bearer token configured
		})

		ctx := context.Background()
		tokenSource, err := handler.Authenticate(ctx, mockServer.URL)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "server requires bearer token authentication")
		assert.Contains(t, err.Error(), "--remote-auth-bearer-token")
		assert.Contains(t, err.Error(), "TOOLHIVE_REMOTE_AUTH_BEARER_TOKEN")
		assert.Nil(t, tokenSource)
	})

	t.Run("bearer token discovery succeeds when token is configured", func(t *testing.T) {
		t.Parallel()

		handler := NewHandler(&Config{
			BearerToken: "my-configured-token",
		})

		// Create a mock server - but token is configured so discovery won't be called
		mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("WWW-Authenticate", `Bearer`)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer mockServer.Close()

		ctx := context.Background()
		tokenSource, err := handler.Authenticate(ctx, mockServer.URL)

		require.NoError(t, err)
		require.NotNil(t, tokenSource)

		token, err := tokenSource.Token()
		require.NoError(t, err)
		assert.Equal(t, "my-configured-token", token.AccessToken)
		assert.Equal(t, "Bearer", token.TokenType)
	})
}

// TestResolveClientCredentials verifies the credential selection priority in
// resolveClientCredentials: CachedCIMDClientID > CachedClientID (DCR) >
// statically-configured ClientID.
func TestResolveClientCredentials(t *testing.T) {
	t.Parallel()

	resolvedStaticConfig := &Config{
		ClientID:     "static-client-id",
		ClientSecret: "client-secret-ref,target=oauth_secret",
	}
	resolvedStaticConfig.SetResolvedClientSecret("resolved-static-secret")

	tests := []struct {
		name             string
		config           *Config
		wantClientID     string
		wantClientSecret string
	}{
		{
			name: "CachedCIMDClientID takes precedence over DCR and static credentials",
			config: &Config{
				ClientID:           "static-client-id",
				ClientSecret:       "static-secret",
				CachedClientID:     "dcr-client-id",
				CachedCIMDClientID: "https://toolhive.dev/oauth/client-metadata.json",
			},
			wantClientID:     "https://toolhive.dev/oauth/client-metadata.json",
			wantClientSecret: "",
		},
		{
			name: "CachedCIMDClientID returns empty secret (token_endpoint_auth_method=none)",
			config: &Config{
				CachedCIMDClientID: "https://toolhive.dev/oauth/client-metadata.json",
			},
			wantClientID:     "https://toolhive.dev/oauth/client-metadata.json",
			wantClientSecret: "",
		},
		{
			// When CachedClientID is set the DCR client_id is used, but because
			// CachedClientSecretRef is empty (no secret reference stored) the
			// function falls through to the statically-configured ClientSecret.
			name: "CachedClientID used when CachedCIMDClientID is empty",
			config: &Config{
				ClientID:       "static-client-id",
				ClientSecret:   "static-secret",
				CachedClientID: "dcr-client-id",
			},
			wantClientID:     "dcr-client-id",
			wantClientSecret: "static-secret",
		},
		{
			name: "static credentials used when no cached credentials exist",
			config: &Config{
				ClientID:     "static-client-id",
				ClientSecret: "static-secret",
			},
			wantClientID:     "static-client-id",
			wantClientSecret: "static-secret",
		},
		{
			name:             "resolved static credentials used when no cached credentials exist",
			config:           resolvedStaticConfig,
			wantClientID:     "static-client-id",
			wantClientSecret: "resolved-static-secret",
		},
		{
			name:             "all empty returns empty strings",
			config:           &Config{},
			wantClientID:     "",
			wantClientSecret: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			h := &Handler{config: tt.config}
			gotClientID, gotClientSecret := h.resolveClientCredentials(context.Background())

			assert.Equal(t, tt.wantClientID, gotClientID, "clientID mismatch")
			assert.Equal(t, tt.wantClientSecret, gotClientSecret, "clientSecret mismatch")
		})
	}
}

// TestBuildOAuthFlowConfig_ThreadsAllowPrivateIPs pins that performOAuthFlow's
// allowPrivateIPs parameter reaches the built OAuthFlowConfig. Without this,
// a future refactor could silently drop the SSRF-guard decision computed in
// Authenticate/discoverIssuerAndScopes without any test failing.
func TestBuildOAuthFlowConfig_ThreadsAllowPrivateIPs(t *testing.T) {
	t.Parallel()

	config := &Config{ClientSecret: "client-secret-ref,target=oauth_secret"}
	config.SetResolvedClientSecret("resolved-client-secret")
	h := &Handler{config: config}

	flowConfig := h.buildOAuthFlowConfig([]string{"openid"}, nil, true)
	assert.True(t, flowConfig.AllowPrivateIPs,
		"allowPrivateIPs=true must reach OAuthFlowConfig.AllowPrivateIPs")
	assert.Equal(t, "resolved-client-secret", flowConfig.ClientSecret)

	flowConfig = h.buildOAuthFlowConfig([]string{"openid"}, nil, false)
	assert.False(t, flowConfig.AllowPrivateIPs,
		"allowPrivateIPs=false must reach OAuthFlowConfig.AllowPrivateIPs")
}

// createMockAuthServerWithMetadata creates a mock OAuth/OIDC authorization server
// advertising the specified scopes_supported and grant_types_supported.
func createMockAuthServerWithMetadata(
	t *testing.T,
	scopesSupported []string,
	grantTypesSupported []string,
) *httptest.Server {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/.well-known/oauth-authorization-server") ||
			strings.Contains(r.URL.Path, "/.well-known/openid-configuration") {
			actualIssuer := "http://" + r.Host
			doc := map[string]any{
				"issuer":                 actualIssuer,
				"authorization_endpoint": actualIssuer + "/oauth/authorize",
				"token_endpoint":         actualIssuer + "/oauth/token",
				"registration_endpoint":  actualIssuer + "/oauth/register",
				"jwks_uri":               actualIssuer + "/.well-known/jwks.json",
			}
			if scopesSupported != nil {
				doc["scopes_supported"] = scopesSupported
			}
			if grantTypesSupported != nil {
				doc["grant_types_supported"] = grantTypesSupported
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(doc)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(server.Close)
	return server
}

// TestDiscoverIssuerAndScopes_ResourceMetadataPriorityAndOfflineAccess covers
// RFC 9728 resource_metadata precedence over realm, AS metadata scope fallback,
// automatic offline_access inclusion when supported, and explicit scope preservation.
func TestDiscoverIssuerAndScopes_ResourceMetadataPriorityAndOfflineAccess(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		configScopes      []string
		useConfiguredIss  bool
		includeRealm      bool
		includePRM        bool
		prmFails          bool
		prmScopes         []string
		asScopes          []string
		asGrantTypes      []string
		wantScopes        []string
		wantIssuerFromPRM bool
		wantIssuerTrusted bool
	}{
		{
			name:              "HTTPS realm and resource_metadata present - prefers resource_metadata and adds offline_access",
			includeRealm:      true,
			includePRM:        true,
			prmScopes:         []string{"openid"},
			asScopes:          []string{"openid", "profile", "email", "offline_access"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantScopes:        []string{"openid", "offline_access"},
			wantIssuerFromPRM: true,
			wantIssuerTrusted: false,
		},
		{
			name:              "PRM minimal scopes + AS offline_access with omitted grant_types_supported adds offline_access",
			includeRealm:      true,
			includePRM:        true,
			prmScopes:         []string{"openid"},
			asScopes:          []string{"openid", "profile", "offline_access"},
			asGrantTypes:      nil, // omitted per RFC 8414
			wantScopes:        []string{"openid", "offline_access"},
			wantIssuerFromPRM: true,
		},
		{
			name:              "PRM minimal scopes + AS without refresh_token grant does not inject offline_access",
			includePRM:        true,
			prmScopes:         []string{"openid"},
			asScopes:          []string{"openid", "offline_access"},
			asGrantTypes:      []string{"authorization_code"},
			wantScopes:        []string{"openid"},
			wantIssuerFromPRM: true,
		},
		{
			name:              "AS without offline_access does not inject offline_access",
			includePRM:        true,
			prmScopes:         []string{"openid"},
			asScopes:          []string{"openid", "profile", "email"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantScopes:        []string{"openid"},
			wantIssuerFromPRM: true,
		},
		{
			name:              "PRM already includes offline_access - no duplicate",
			includePRM:        true,
			prmScopes:         []string{"openid", "offline_access"},
			asScopes:          []string{"openid", "profile", "offline_access"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantScopes:        []string{"openid", "offline_access"},
			wantIssuerFromPRM: true,
		},
		{
			name:              "PRM omits scopes_supported - omits scope parameter instead of sending offline_access alone or full AS list",
			includePRM:        true,
			prmScopes:         nil,
			asScopes:          []string{"openid", "profile", "email", "offline_access", "okta.users.manage"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantScopes:        nil,
			wantIssuerFromPRM: true,
		},
		{
			name:              "explicit config scopes preserved verbatim even when AS advertises offline_access",
			configScopes:      []string{"openid", "custom:read"},
			includeRealm:      true,
			includePRM:        true,
			prmScopes:         []string{"openid", "mcp"},
			asScopes:          []string{"openid", "profile", "email", "offline_access"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantScopes:        []string{"openid", "custom:read"},
			wantIssuerFromPRM: true,
		},
		{
			name:              "failed resource_metadata falls back to realm with empty scopes instead of offline_access alone or full AS list",
			includeRealm:      true,
			includePRM:        true,
			prmFails:          true,
			asScopes:          []string{"openid", "profile", "offline_access", "okta.users.manage"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantScopes:        nil,
			wantIssuerFromPRM: false,
		},
		{
			name:              "no resource_metadata with many AS scopes and no offline_access omits scopes on realm path",
			includeRealm:      true,
			asScopes:          []string{"openid", "profile", "okta.users.manage", "admin:all"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantScopes:        nil,
			wantIssuerFromPRM: false,
		},
		{
			name:              "configured issuer with empty scopes omits scope parameter instead of offline_access alone or full AS list",
			useConfiguredIss:  true,
			asScopes:          []string{"openid", "profile", "offline_access", "okta.users.manage"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantScopes:        nil,
			wantIssuerTrusted: true,
		},
		{
			name:              "configured issuer with many AS scopes and no offline_access keeps scopes empty",
			useConfiguredIss:  true,
			asScopes:          []string{"openid", "profile", "okta.users.manage", "admin:all"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantScopes:        nil,
			wantIssuerTrusted: true,
		},
		{
			name:              "well-known fallback keeps defaults plus offline_access, not full AS scope list",
			asScopes:          []string{"openid", "profile", "email", "offline_access", "okta.users.manage"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantScopes:        []string{"openid", "profile", "offline_access"},
			wantIssuerFromPRM: false,
		},
		{
			name:              "well-known fallback with many AS scopes and no offline_access keeps defaults only",
			asScopes:          []string{"openid", "profile", "okta.users.manage", "admin:all"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantScopes:        []string{"openid", "profile"},
			wantIssuerFromPRM: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			asServer := createMockAuthServerWithMetadata(t, tc.asScopes, tc.asGrantTypes)

			var (
				prmServer *httptest.Server
				authInfo  = &discovery.AuthInfo{Type: "Bearer"}
				remoteURL = asServer.URL
			)

			if tc.includePRM {
				if tc.prmFails {
					prmServer = createMock404Server(t)
					t.Cleanup(prmServer.Close)
				} else {
					prmServer = createMockResourceMetadataServerWithScopes(t, []string{asServer.URL}, tc.prmScopes)
					t.Cleanup(prmServer.Close)
				}
				authInfo.ResourceMetadata = prmServer.URL + resourceMetadataPath
				remoteURL = prmServer.URL
			}

			if tc.includeRealm {
				if tc.prmFails || !tc.includePRM {
					// Realm points to our working AS so realm path succeeds.
					authInfo.Realm = asServer.URL
				} else {
					// Valid HTTPS realm URL that must NOT shadow resource_metadata.
					authInfo.Realm = "https://realm-should-not-win.example.com"
				}
			}

			cfg := &Config{Scopes: tc.configScopes}
			if tc.useConfiguredIss {
				cfg.Issuer = asServer.URL
			}

			handler := NewHandler(cfg)
			issuer, scopes, authServerInfo, allowPrivateIPs, err := handler.discoverIssuerAndScopes(
				t.Context(), authInfo, remoteURL,
			)
			require.NoError(t, err)
			assert.Equal(t, asServer.URL, issuer, "expected issuer from authorization server")
			assert.Equal(t, tc.wantScopes, scopes, "resolved scopes mismatch")
			require.NotNil(t, authServerInfo)
			assert.Equal(t, tc.asScopes, authServerInfo.ScopesSupported)
			assert.Equal(t, tc.asGrantTypes, authServerInfo.GrantTypesSupported)

			// Verify buildOAuthFlowConfig forwards scopes and trust posture accurately.
			flowConfig := handler.buildOAuthFlowConfig(scopes, authServerInfo, allowPrivateIPs)
			assert.Equal(t, tc.wantScopes, flowConfig.Scopes)
			assert.Equal(t, tc.wantIssuerTrusted, flowConfig.IssuerTrusted)
			assert.Equal(t, asServer.URL+"/oauth/authorize", flowConfig.AuthorizeURL)
			assert.Equal(t, asServer.URL+"/oauth/token", flowConfig.TokenURL)
			assert.Equal(t, asServer.URL+"/oauth/register", flowConfig.RegistrationEndpoint)
		})
	}
}

// TestDiscoverIssuerAndScopes_SSRFInvariantsPreserved verifies that prioritizing
// resource_metadata over realm does not weaken CWE-918 SSRF protections: when
// remoteURL is public, a server-supplied loopback resource_metadata URL is
// blocked before any HTTP request reaches it, AllowPrivateIPs stays false, and
// IssuerTrusted remains false.
func TestDiscoverIssuerAndScopes_SSRFInvariantsPreserved(t *testing.T) {
	t.Parallel()

	var prmHits int32
	internalPRM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&prmHits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(internalPRM.Close)

	authInfo := &discovery.AuthInfo{
		Type:             "Bearer",
		Realm:            "https://public-realm.example.com",
		ResourceMetadata: internalPRM.URL + resourceMetadataPath,
	}

	handler := NewHandler(&Config{})
	issuer, scopes, authServerInfo, allowPrivateIPs, err := handler.discoverIssuerAndScopes(
		t.Context(), authInfo, "https://public-mcp.example.com/gw/mcp",
	)
	require.NoError(t, err)
	assert.EqualValues(t, 0, atomic.LoadInt32(&prmHits),
		"loopback resource_metadata must be blocked by blockPrivateIPs when remoteURL is public")
	assert.False(t, allowPrivateIPs, "public remoteURL must keep allowPrivateIPs=false")
	assert.Equal(t, "https://public-realm.example.com", issuer,
		"blocked resource_metadata should fall back to realm")
	assert.Nil(t, scopes)
	assert.Nil(t, authServerInfo)

	flowConfig := handler.buildOAuthFlowConfig(scopes, authServerInfo, allowPrivateIPs)
	assert.False(t, flowConfig.AllowPrivateIPs)
	assert.False(t, flowConfig.IssuerTrusted)
	assert.False(t, flowConfig.TokenEndpointTrusted)
}
