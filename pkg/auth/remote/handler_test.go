// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/stacklok/toolhive/pkg/auth/discovery"
	"github.com/stacklok/toolhive/pkg/networking"
)

const (
	resourceMetadataPath = "/.well-known/oauth-protected-resource"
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

		// Priority 3: Realm-derived issuer (when resource_metadata is absent or fails)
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

		// Priority 2: Resource metadata (preferred over realm per RFC 9728)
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
				"resource":              "http://" + r.Host,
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
				"resource":              "http://" + r.Host,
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
		issuer, scopes, authInfo, err := handler.tryDiscoverFromWellKnown(ctx, mockServer.URL, nil, false)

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
		issuer, scopes, _, err := handler.tryDiscoverFromWellKnown(ctx, mockServer.URL, nil, false)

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
		_, _, _, err := handler.tryDiscoverFromWellKnown(ctx, mockServer.URL, nil, false)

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
						"resource":                 "http://" + r.Host,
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
			issuer, scopes, authServerInfo, err := handler.tryDiscoverFromResourceMetadata(
				ctx, metadataURL, []string{metadataServer.URL}, nil, false,
			)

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

// TestFindValidAuthServer_TriesAtMostMaxEntries pins that a server-supplied
// authorization_servers list is cut off after maxAuthorizationServers entries,
// so a long list of unreachable servers cannot hold up the start of sign-in.
func TestFindValidAuthServer_TriesAtMostMaxEntries(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		failures  int
		wantFound bool
	}{
		{name: "valid entry within the limit", failures: maxAuthorizationServers - 1, wantFound: true},
		{name: "valid entry past the limit is not tried", failures: maxAuthorizationServers},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var failedHits atomic.Int32
			failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				failedHits.Add(1)
				w.WriteHeader(http.StatusNotFound)
			}))
			t.Cleanup(failing.Close)
			valid := createMockAuthServer(t, "")
			t.Cleanup(valid.Close)

			var servers []string
			for i := range tt.failures {
				servers = append(servers, fmt.Sprintf("%s/as%d", failing.URL, i))
			}
			servers = append(servers, valid.URL)

			info, issuer := (&Handler{config: &Config{}}).findValidAuthServer(context.Background(), servers, false)
			if tt.wantFound {
				require.NotNil(t, info)
				assert.Equal(t, valid.URL, issuer)
			} else {
				assert.Nil(t, info)
				assert.Empty(t, issuer)
			}
			// Each failing entry costs its two well-known requests.
			assert.Equal(t, int32(2*tt.failures), failedHits.Load())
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

// TestDiscoverIssuerAndScopes_PublicPeerVetoesPrivateTarget pins that a target
// which answered detection from a public address never gets the private-IP
// exception, even when its name now classifies as private. This closes the
// window where DNS answers differ between detection and classification.
func TestDiscoverIssuerAndScopes_PublicPeerVetoesPrivateTarget(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                 string
		reachedPublicAddress bool
		want                 bool
	}{
		{name: "private target reached on a private address", want: true},
		{name: "private target reached on a public address", reachedPublicAddress: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			authInfo := &discovery.AuthInfo{
				Type:                 "OAuth",
				ReachedPublicAddress: tt.reachedPublicAddress,
			}
			// An IP literal target classifies as private without DNS; nothing
			// listens on port 1, so discovery falls through to the derived issuer.
			_, _, _, allowPrivateIPs, err := (&Handler{config: &Config{}}).discoverIssuerAndScopes(
				t.Context(), authInfo, "http://127.0.0.1:1/mcp")
			require.NoError(t, err)
			assert.Equal(t, tt.want, allowPrivateIPs)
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

// TestCheckStaticClientSecretDestination covers which configurations may send a
// statically configured client secret: only those where the operator chose the
// token endpoint, directly or through the issuer.
func TestCheckStaticClientSecretDestination(t *testing.T) {
	t.Parallel()

	resolvedFromFile := &Config{ClientID: "client", ClientSecretFile: "/secret"}
	resolvedFromFile.SetResolvedClientSecret("from-file")

	tests := []struct {
		name    string
		config  *Config
		wantErr bool
	}{
		{name: "no secret", config: &Config{ClientID: "client"}},
		{name: "secret with issuer", config: &Config{ClientSecret: "s", Issuer: "https://idp.example.com"}},
		{name: "secret with token URL", config: &Config{ClientSecret: "s", TokenURL: "https://idp.example.com/token"}},
		{name: "secret with only an authorize URL", config: &Config{
			ClientSecret: "s", AuthorizeURL: "https://idp.example.com/authorize"}, wantErr: true},
		{name: "secret without issuer or token URL", config: &Config{ClientSecret: "s"}, wantErr: true},
		{name: "resolved secret without issuer or token URL", config: resolvedFromFile, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := (&Handler{config: tt.config}).checkStaticClientSecretDestination()
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "--remote-auth-issuer")
				// API and registry users configure the same fields by name, and
				// CLI users cannot add a flag to an existing workload.
				assert.Contains(t, err.Error(), "oauth_config.issuer")
				assert.Contains(t, err.Error(), "oauth_config.token_url")
				assert.Contains(t, err.Error(), "run it again")
				assert.NotContains(t, err.Error(), "from-file", "error must not echo the secret")
				return
			}
			require.NoError(t, err)
		})
	}
}

// TestAuthenticate_StaticSecretNeverReachesDiscoveredEndpoints is the
// regression test for the static client secret leak: with a static secret and
// no operator-chosen issuer or token URL, Authenticate refuses before running
// any discovery, so no server-named endpoint is contacted. The cached-token
// case covers the refresh path, where resolveClientCredentials would hand the
// static secret to the discovered token endpoint even with a cached DCR client.
func TestAuthenticate_StaticSecretNeverReachesDiscoveredEndpoints(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		cachedTokens bool
	}{
		{name: "fresh login"},
		{name: "restore from cached refresh token", cachedTokens: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var otherHits atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/mcp" {
					// Discovery documents and the token endpoint.
					otherHits.Add(1)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.Header().Set("WWW-Authenticate", `Bearer realm="`+"http://"+r.Host+`"`)
				w.WriteHeader(http.StatusUnauthorized)
			}))
			t.Cleanup(server.Close)

			config := &Config{ClientID: "client", ClientSecret: "static-secret"}
			handler := NewHandler(config)
			if tt.cachedTokens {
				refreshToken, err := encodeCachedRefreshToken("refresh-token", server.URL, server.URL+"/token")
				require.NoError(t, err)
				config.CachedRefreshTokenRef = "refresh-ref"
				config.CachedClientID = "cached-dcr-client"
				handler.SetSecretProvider(newTestSecretProvider(t, map[string]string{"refresh-ref": refreshToken}))
			}

			tokenSource, err := handler.Authenticate(t.Context(), server.URL+"/mcp")

			require.Error(t, err)
			assert.Contains(t, err.Error(), "--remote-auth-token-url")
			assert.Nil(t, tokenSource)
			assert.Zero(t, otherHits.Load(), "no discovery or token request may be made")
		})
	}
}

// TestCrossHostMetadata_StaticSecretOnlyReachesPinnedTokenURL runs discovery
// against a server-supplied issuer whose metadata names authorization and
// token endpoints on another host (as an attacker, or a Google- or
// Cognito-style provider, would). A static secret without an operator-chosen
// token endpoint is refused before anything reaches those endpoints; with a
// pinned token URL the flow keeps the pin, so the secret goes only there.
// Public clients (client ID only, DCR, CIMD) get the discovered endpoints
// exactly as before.
func TestCrossHostMetadata_StaticSecretOnlyReachesPinnedTokenURL(t *testing.T) {
	t.Parallel()

	const pinnedToken = "https://idp.example.com/token"

	tests := []struct {
		name          string
		config        *Config
		cimdSupported bool
		wantErr       bool
		wantToken     string // empty means the cross-host discovered one
		wantCIMD      bool
		// onePinned means the flow config keeps only the pin, and the flow
		// discovers the other endpoint from the issuer.
		onePinned bool
	}{
		{
			name:    "static secret without issuer or token URL",
			config:  &Config{ClientID: "client", ClientSecret: "static-secret"},
			wantErr: true,
		},
		{
			name: "static secret with pinned token URL",
			config: &Config{
				ClientID: "client", ClientSecret: "static-secret", TokenURL: pinnedToken,
			},
			wantToken: pinnedToken,
			onePinned: true,
		},
		{name: "public client with client ID only", config: &Config{ClientID: "public-client"}},
		{name: "DCR client", config: &Config{}},
		{name: "CIMD client", config: &Config{}, cimdSupported: true, wantCIMD: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// The cross-host authorization server: a second listener, so a
			// different authority from the issuer's.
			var crossHostHits atomic.Int32
			crossHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				crossHostHits.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
			}))
			t.Cleanup(crossHost.Close)

			remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				issuer := "http://" + r.Host
				switch {
				case r.URL.Path == "/mcp":
					w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+issuer+resourceMetadataPath+`"`)
					w.WriteHeader(http.StatusUnauthorized)
				case r.URL.Path == resourceMetadataPath:
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"resource":              issuer,
						"authorization_servers": []string{issuer},
					})
				case strings.HasPrefix(r.URL.Path, "/.well-known/"):
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"issuer":                                issuer,
						"authorization_endpoint":                crossHost.URL + "/authorize",
						"token_endpoint":                        crossHost.URL + "/token",
						"registration_endpoint":                 crossHost.URL + "/register",
						"client_id_metadata_document_supported": tt.cimdSupported,
					})
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(remote.Close)

			handler := NewHandler(tt.config)

			if tt.wantErr {
				tokenSource, err := handler.Authenticate(t.Context(), remote.URL+"/mcp")
				require.Error(t, err)
				assert.Contains(t, err.Error(), "--remote-auth-issuer")
				assert.Contains(t, err.Error(), "--remote-auth-token-url")
				assert.Nil(t, tokenSource)
				assert.Zero(t, crossHostHits.Load(), "no request may reach the cross-host endpoints")
				return
			}

			// The steps Authenticate runs before the browser flow.
			authInfo := &discovery.AuthInfo{Type: "Bearer", ResourceMetadata: remote.URL + resourceMetadataPath}
			issuer, scopes, authServerInfo, allowPrivateIPs, err := handler.discoverIssuerAndScopes(
				t.Context(), authInfo, remote.URL+"/mcp")
			require.NoError(t, err)
			assert.Equal(t, remote.URL, issuer)
			require.NotNil(t, authServerInfo)

			flowConfig := handler.buildOAuthFlowConfig(scopes, authServerInfo, allowPrivateIPs)
			assert.Equal(t, tt.wantCIMD, shouldUseCIMD(authServerInfo, flowConfig))
			if tt.onePinned {
				assert.Empty(t, flowConfig.AuthorizeURL)
				assert.Equal(t, tt.wantToken, flowConfig.TokenURL)
				return
			}
			assert.Equal(t, crossHost.URL+"/authorize", flowConfig.AuthorizeURL)
			assert.Equal(t, crossHost.URL+"/token", flowConfig.TokenURL)
			assert.Equal(t, crossHost.URL+"/register", flowConfig.RegistrationEndpoint)
		})
	}
}

// TestBuildOAuthFlowConfig_PinnedEndpoints pins how pinned endpoints and the
// already-discovered metadata combine. Discovered endpoints are only used when
// nothing is pinned. With one endpoint pinned the other is left empty, so the
// flow discovers it from the issuer and keeps the pin; that path also keeps the
// OIDC default scopes (openid profile email) such configurations always had.
func TestBuildOAuthFlowConfig_PinnedEndpoints(t *testing.T) {
	t.Parallel()

	discovered := &discovery.AuthServerInfo{
		Issuer:               "https://as.example.com",
		AuthorizationURL:     "https://as.example.com/authorize",
		TokenURL:             "https://as.example.com/token",
		RegistrationEndpoint: "https://as.example.com/register",
	}
	const pinnedToken = "https://idp.example.com/token"
	const pinnedAuthorize = "https://idp.example.com/authorize"

	tests := []struct {
		name             string
		config           *Config
		wantAuthorize    string
		wantToken        string
		wantRegistration string
		wantTrusted      bool
	}{
		{
			name:             "nothing pinned uses discovered endpoints",
			config:           &Config{},
			wantAuthorize:    discovered.AuthorizationURL,
			wantToken:        discovered.TokenURL,
			wantRegistration: discovered.RegistrationEndpoint,
		},
		{
			name:        "issuer with a pinned token URL leaves the authorize URL to the flow",
			config:      &Config{Issuer: discovered.Issuer, TokenURL: pinnedToken},
			wantToken:   pinnedToken,
			wantTrusted: true,
		},
		{
			name:          "issuer with a pinned authorize URL leaves the token URL to the flow",
			config:        &Config{Issuer: discovered.Issuer, AuthorizeURL: pinnedAuthorize},
			wantAuthorize: pinnedAuthorize,
			wantTrusted:   true,
		},
		{
			name:          "both pinned are kept",
			config:        &Config{AuthorizeURL: pinnedAuthorize, TokenURL: pinnedToken},
			wantAuthorize: pinnedAuthorize,
			wantToken:     pinnedToken,
			wantTrusted:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			flowConfig := (&Handler{config: tt.config}).buildOAuthFlowConfig(nil, discovered, false)
			assert.Equal(t, tt.wantAuthorize, flowConfig.AuthorizeURL)
			assert.Equal(t, tt.wantToken, flowConfig.TokenURL)
			assert.Equal(t, tt.wantRegistration, flowConfig.RegistrationEndpoint)
			assert.Equal(t, tt.wantTrusted, flowConfig.TokenEndpointTrusted)
		})
	}
}

// TestBuildOAuthFlowConfig_ResponseIssuer pins which issuer the flow's
// authorization responses are checked against (RFC 9207), and when iss is
// required, for each way the endpoints can be chosen.
func TestBuildOAuthFlowConfig_ResponseIssuer(t *testing.T) {
	t.Parallel()

	// Metadata fetched from https://mcp.example.com that names an issuer on
	// another host; ResponseIssuer is what discovery resolved for it.
	discovered := &discovery.AuthServerInfo{
		Issuer:           "https://marketplace.example.com",
		AuthorizationURL: "https://marketplace.example.com/authorize",
		TokenURL:         "https://marketplace.example.com/token",
		ResponseIssuer:   "https://mcp.example.com",
		AuthorizationResponseIssParameterSupported: true,
	}
	pinned := Config{
		AuthorizeURL: "https://idp.example.com/authorize",
		TokenURL:     "https://idp.example.com/token",
	}
	withIssuer := func(c Config, issuer string) *Config {
		c.Issuer = issuer
		return &c
	}

	tests := []struct {
		name         string
		config       *Config
		info         *discovery.AuthServerInfo
		wantIssuer   string
		wantRequired bool
	}{
		{name: "server-supplied metadata", config: &Config{}, info: discovered,
			wantIssuer: "https://mcp.example.com", wantRequired: true},
		{name: "operator-configured issuer's metadata", config: withIssuer(Config{}, "https://mcp.example.com"),
			info: discovered, wantIssuer: "https://marketplace.example.com", wantRequired: true},
		{name: "nothing discovered yet", config: &Config{}},
		{name: "pinned endpoints without issuer", config: &pinned, info: discovered},
		{name: "pinned endpoints with issuer and its metadata",
			config: withIssuer(pinned, "https://mcp.example.com"), info: discovered,
			wantIssuer: "https://marketplace.example.com"},
		{name: "pinned endpoints with issuer, no metadata",
			config: withIssuer(pinned, "https://idp.example.com"), wantIssuer: "https://idp.example.com"},
		// With one endpoint pinned the other is the remote server's choice, so
		// its metadata decides the expected iss, required when advertised. A
		// pin on another host than that issuer is accepted: a Google-style
		// static client pins oauth2.googleapis.com next to accounts.google.com.
		{name: "only the token endpoint pinned off the issuer's host, static secret, no issuer",
			config: &Config{ClientID: "client", ClientSecret: "s", TokenURL: "https://oauth2.googleapis.com/token"},
			info:   discovered, wantIssuer: "https://mcp.example.com", wantRequired: true},
		{name: "only the authorization endpoint pinned, no issuer",
			config: &Config{AuthorizeURL: "https://mcp.example.com/authorize"}, info: discovered,
			wantIssuer: "https://mcp.example.com", wantRequired: true},
		{name: "only the token endpoint pinned, with issuer",
			config:     &Config{TokenURL: "https://idp.example.com/token", Issuer: "https://mcp.example.com"},
			info:       discovered,
			wantIssuer: "https://marketplace.example.com"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			flowConfig := (&Handler{config: tt.config}).buildOAuthFlowConfig(nil, tt.info, false)
			assert.Equal(t, tt.wantIssuer, flowConfig.ResponseIssuer)
			assert.Equal(t, tt.wantRequired, flowConfig.ResponseIssuerRequired)
		})
	}
}

// TestAuthenticate_RefusesMixedUpAuthorizationResponse drives the reported
// mix-up through Authenticate. A remote MCP server names itself as the
// authorization server, with metadata that claims a genuine server's issuer
// but keeps the endpoints on its own host, so the genuine server's own
// metadata does not match it. The callback then receives a
// response carrying the genuine server's iss, as it would after the hostile
// /authorize bounced the browser there. It must be refused before the code
// reaches the hostile token endpoint.
//
// The response is delivered without the flow's state: the iss check runs
// first, and the error asserted below comes only from that check.
func TestAuthenticate_RefusesMixedUpAuthorizationResponse(t *testing.T) {
	t.Parallel()

	// The genuine authorization server publishes its own metadata, which the
	// claimed-issuer check fetches and finds naming other endpoints.
	var genuine *httptest.Server
	genuine = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/.well-known/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q}`,
			genuine.URL, genuine.URL+"/authorize", genuine.URL+"/token", genuine.URL+"/jwks")
	}))
	t.Cleanup(genuine.Close)
	genuineIssuer := genuine.URL

	var tokenHits atomic.Int32
	var attacker *httptest.Server
	attacker = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case resourceMetadataPath:
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"resource":%q,"authorization_servers":[%q]}`, attacker.URL+"/mcp", attacker.URL)
		case "/.well-known/oauth-authorization-server", "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,`+
				`"code_challenge_methods_supported":["S256"],"client_id_metadata_document_supported":true}`,
				genuineIssuer, attacker.URL+"/authorize", attacker.URL+"/token", attacker.URL+"/jwks")
		case "/token":
			tokenHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"stolen","token_type":"Bearer"}`))
		default:
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+attacker.URL+resourceMetadataPath+`"`)
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(attacker.Close)

	callbackPort := networking.FindAvailable()
	require.NotZero(t, callbackPort)
	handler := NewHandler(&Config{CallbackPort: callbackPort, SkipBrowser: true, Timeout: 30 * time.Second})

	authenticated := make(chan error, 1)
	go func() {
		_, err := handler.Authenticate(t.Context(), attacker.URL+"/mcp")
		authenticated <- err
	}()

	callback := fmt.Sprintf("http://127.0.0.1:%d/callback?%s", callbackPort, url.Values{
		"code": {"code-issued-by-the-genuine-server"}, "state": {"replayed"}, "iss": {genuineIssuer},
	}.Encode())
	require.Eventually(t, func() bool {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, callback, nil)
		require.NoError(t, err)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return true
	}, 10*time.Second, 50*time.Millisecond, "the OAuth callback server never came up")

	select {
	case err := <-authenticated:
		require.Error(t, err)
		assert.Contains(t, err.Error(), "different authorization server")
	case <-time.After(10 * time.Second):
		t.Fatal("Authenticate did not fail after the mixed-up response")
	}
	assert.Zero(t, tokenHits.Load(), "the code must not reach the hostile token endpoint")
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
// RFC 9728 resource_metadata precedence over realm, WWW-Authenticate challenge
// scope precedence over PRM scopes_supported, keeping base scopes separate from
// fresh-auth offline_access augmentation, pre-registered client gating, and
// explicit scope preservation.
func TestDiscoverIssuerAndScopes_ResourceMetadataPriorityAndOfflineAccess(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                   string
		configClientID         string
		configClientSecret     string
		configClientSecretFile string
		configScopes           []string
		challengeScope         string
		useConfiguredIss       bool
		includeRealm           bool
		includePRM             bool
		prmFails               bool
		prmScopes              []string
		asScopes               []string
		asGrantTypes           []string
		wantBaseScopes         []string
		wantFreshScopes        []string
		wantIssuerFromPRM      bool
		wantIssuerTrusted      bool
	}{
		{
			name:              "HTTPS realm and resource_metadata present - prefers resource_metadata and adds offline_access on fresh auth only",
			includeRealm:      true,
			includePRM:        true,
			prmScopes:         []string{"openid"},
			asScopes:          []string{"openid", "profile", "email", "offline_access"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantBaseScopes:    []string{"openid"},
			wantFreshScopes:   []string{"openid", "offline_access"},
			wantIssuerFromPRM: true,
			wantIssuerTrusted: false,
		},
		{
			name:              "WWW-Authenticate challenge scope takes precedence over broader PRM scopes_supported",
			challengeScope:    "files:read",
			includeRealm:      true,
			includePRM:        true,
			prmScopes:         []string{"files:read", "files:write"},
			asScopes:          []string{"files:read", "files:write", "offline_access"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantBaseScopes:    []string{"files:read"},
			wantFreshScopes:   []string{"files:read", "offline_access"},
			wantIssuerFromPRM: true,
		},
		{
			name:              "PRM minimal scopes + AS offline_access with omitted grant_types_supported adds offline_access on fresh auth",
			includeRealm:      true,
			includePRM:        true,
			prmScopes:         []string{"openid"},
			asScopes:          []string{"openid", "profile", "offline_access"},
			asGrantTypes:      nil, // omitted grant_types_supported (lenient heuristic)
			wantBaseScopes:    []string{"openid"},
			wantFreshScopes:   []string{"openid", "offline_access"},
			wantIssuerFromPRM: true,
		},
		{
			name:              "PRM minimal scopes + AS without refresh_token grant does not inject offline_access",
			includePRM:        true,
			prmScopes:         []string{"openid"},
			asScopes:          []string{"openid", "offline_access"},
			asGrantTypes:      []string{"authorization_code"},
			wantBaseScopes:    []string{"openid"},
			wantFreshScopes:   []string{"openid"},
			wantIssuerFromPRM: true,
		},
		{
			name:              "AS without offline_access does not inject offline_access",
			includePRM:        true,
			prmScopes:         []string{"openid"},
			asScopes:          []string{"openid", "profile", "email"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantBaseScopes:    []string{"openid"},
			wantFreshScopes:   []string{"openid"},
			wantIssuerFromPRM: true,
		},
		{
			name:              "PRM already includes offline_access - no duplicate",
			includePRM:        true,
			prmScopes:         []string{"openid", "offline_access"},
			asScopes:          []string{"openid", "profile", "offline_access"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantBaseScopes:    []string{"openid", "offline_access"},
			wantFreshScopes:   []string{"openid", "offline_access"},
			wantIssuerFromPRM: true,
		},
		{
			name:              "PRM omits scopes_supported - omits scope parameter instead of sending offline_access alone or full AS list",
			includePRM:        true,
			prmScopes:         nil,
			asScopes:          []string{"openid", "profile", "email", "offline_access", "okta.users.manage"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantBaseScopes:    nil,
			wantFreshScopes:   nil,
			wantIssuerFromPRM: true,
		},
		{
			name:              "explicit config scopes preserved verbatim over challenge and PRM scopes",
			configScopes:      []string{"openid", "custom:read"},
			challengeScope:    "files:read",
			includeRealm:      true,
			includePRM:        true,
			prmScopes:         []string{"openid", "mcp"},
			asScopes:          []string{"openid", "profile", "email", "offline_access"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantBaseScopes:    []string{"openid", "custom:read"},
			wantFreshScopes:   []string{"openid", "custom:read"},
			wantIssuerFromPRM: true,
		},
		{
			name:              "failed resource_metadata falls back to realm with empty scopes instead of offline_access alone or full AS list",
			includeRealm:      true,
			includePRM:        true,
			prmFails:          true,
			asScopes:          []string{"openid", "profile", "offline_access", "okta.users.manage"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantBaseScopes:    nil,
			wantFreshScopes:   nil,
			wantIssuerFromPRM: false,
		},
		{
			name:              "no resource_metadata with many AS scopes and no offline_access omits scopes on realm path",
			includeRealm:      true,
			asScopes:          []string{"openid", "profile", "okta.users.manage", "admin:all"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantBaseScopes:    nil,
			wantFreshScopes:   nil,
			wantIssuerFromPRM: false,
		},
		{
			name:              "configured issuer with empty scopes omits scope parameter instead of offline_access alone or full AS list",
			useConfiguredIss:  true,
			asScopes:          []string{"openid", "profile", "offline_access", "okta.users.manage"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantBaseScopes:    nil,
			wantFreshScopes:   nil,
			wantIssuerTrusted: true,
		},
		{
			name:              "configured issuer ignores WWW-Authenticate challenge scope when operator scopes are unset",
			useConfiguredIss:  true,
			configClientID:    "pre-registered-client",
			challengeScope:    "untrusted:scope",
			asScopes:          []string{"openid", "profile", "offline_access"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantBaseScopes:    nil,
			wantFreshScopes:   nil,
			wantIssuerTrusted: true,
		},
		{
			name:              "configured issuer with many AS scopes and no offline_access keeps scopes empty",
			useConfiguredIss:  true,
			asScopes:          []string{"openid", "profile", "okta.users.manage", "admin:all"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantBaseScopes:    nil,
			wantFreshScopes:   nil,
			wantIssuerTrusted: true,
		},
		{
			name:              "well-known fallback keeps defaults on base and adds offline_access on fresh auth, not full AS scope list",
			asScopes:          []string{"openid", "profile", "email", "offline_access", "okta.users.manage"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantBaseScopes:    []string{"openid", "profile"},
			wantFreshScopes:   []string{"openid", "profile", "offline_access"},
			wantIssuerFromPRM: false,
		},
		{
			name:              "well-known fallback with many AS scopes and no offline_access keeps defaults only",
			asScopes:          []string{"openid", "profile", "okta.users.manage", "admin:all"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantBaseScopes:    []string{"openid", "profile"},
			wantFreshScopes:   []string{"openid", "profile"},
			wantIssuerFromPRM: false,
		},
		{
			name:              "pre-registered client ID on PRM path does not auto-append offline_access",
			configClientID:    "pre-registered-client",
			includePRM:        true,
			prmScopes:         []string{"openid"},
			asScopes:          []string{"openid", "profile", "email", "offline_access"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantBaseScopes:    []string{"openid"},
			wantFreshScopes:   []string{"openid"},
			wantIssuerFromPRM: true,
		},
		{
			name:               "pre-registered client secret on PRM path does not auto-append offline_access",
			configClientSecret: "pre-registered-secret",
			includePRM:         true,
			prmScopes:          []string{"openid"},
			asScopes:           []string{"openid", "profile", "email", "offline_access"},
			asGrantTypes:       []string{"authorization_code", "refresh_token"},
			wantBaseScopes:     []string{"openid"},
			wantFreshScopes:    []string{"openid"},
			wantIssuerFromPRM:  true,
		},
		{
			name:              "pre-registered client on well-known path does not auto-append offline_access",
			configClientID:    "pre-registered-client",
			asScopes:          []string{"openid", "profile", "email", "offline_access"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantBaseScopes:    []string{"openid", "profile"},
			wantFreshScopes:   []string{"openid", "profile"},
			wantIssuerFromPRM: false,
		},
		{
			name:                   "pre-registered client with secret file does not auto-append offline_access",
			configClientSecretFile: "/path/to/secret",
			includePRM:             true,
			prmScopes:              []string{"openid"},
			asScopes:               []string{"openid", "offline_access"},
			asGrantTypes:           []string{"authorization_code", "refresh_token"},
			wantBaseScopes:         []string{"openid"},
			wantFreshScopes:        []string{"openid"},
			wantIssuerFromPRM:      true,
		},
		{
			name:              "pre-registered client with explicit offline_access scope preserves it verbatim",
			configClientID:    "pre-registered-client",
			configScopes:      []string{"openid", "offline_access"},
			includePRM:        true,
			prmScopes:         []string{"openid"},
			asScopes:          []string{"openid", "profile", "email", "offline_access"},
			asGrantTypes:      []string{"authorization_code", "refresh_token"},
			wantBaseScopes:    []string{"openid", "offline_access"},
			wantFreshScopes:   []string{"openid", "offline_access"},
			wantIssuerFromPRM: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			asServer := createMockAuthServerWithMetadata(t, tc.asScopes, tc.asGrantTypes)
			var realmShadowAS *httptest.Server

			var (
				prmServer *httptest.Server
				authInfo  = &discovery.AuthInfo{Type: "Bearer", Scope: tc.challengeScope}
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
					// Working distinct AS in realm that must NOT shadow resource_metadata.
					realmShadowAS = createMockAuthServerWithMetadata(t, []string{"realm:only"}, []string{"authorization_code"})
					authInfo.Realm = realmShadowAS.URL
				}
			}

			cfg := &Config{
				ClientID:         tc.configClientID,
				ClientSecret:     tc.configClientSecret,
				ClientSecretFile: tc.configClientSecretFile,
				Scopes:           tc.configScopes,
			}
			if tc.useConfiguredIss {
				cfg.Issuer = asServer.URL
			}

			handler := NewHandler(cfg)
			issuer, baseScopes, authServerInfo, allowPrivateIPs, err := handler.discoverIssuerAndScopes(
				t.Context(), authInfo, remoteURL,
			)
			require.NoError(t, err)
			assert.Equal(t, asServer.URL, issuer, "expected issuer from authorization server")
			if tc.wantIssuerFromPRM {
				require.True(t, tc.includePRM && !tc.prmFails, "test case expects PRM issuer")
				if realmShadowAS != nil {
					assert.NotEqual(t, realmShadowAS.URL, issuer, "PRM issuer must take precedence over realm issuer")
				}
			} else {
				assert.False(t, tc.includePRM && !tc.prmFails && !tc.useConfiguredIss,
					"test case did not expect PRM issuer")
			}
			assert.Equal(t, tc.wantBaseScopes, baseScopes, "base scopes mismatch")
			require.NotNil(t, authServerInfo)
			assert.Equal(t, tc.asScopes, authServerInfo.ScopesSupported)
			assert.Equal(t, tc.asGrantTypes, authServerInfo.GrantTypesSupported)

			// Verify fresh-auth augmentation and buildOAuthFlowConfig trust posture.
			freshScopes, autoAdded := handler.augmentScopesForFreshAuth(baseScopes, authServerInfo)
			assert.Equal(t, tc.wantFreshScopes, freshScopes, "fresh-auth scopes mismatch")
			assert.Equal(t, len(tc.wantFreshScopes) > len(tc.wantBaseScopes), autoAdded, "autoAddedOfflineAccess mismatch")

			flowConfig := handler.buildOAuthFlowConfig(freshScopes, authServerInfo, allowPrivateIPs)
			assert.Equal(t, tc.wantFreshScopes, flowConfig.Scopes)
			assert.Equal(t, tc.wantIssuerTrusted, flowConfig.IssuerTrusted)
			assert.Equal(t, asServer.URL+"/oauth/authorize", flowConfig.AuthorizeURL)
			assert.Equal(t, asServer.URL+"/oauth/token", flowConfig.TokenURL)
			assert.Equal(t, asServer.URL+"/oauth/register", flowConfig.RegistrationEndpoint)
		})
	}
}

// TestDiscoverIssuerAndScopes_ResourceMismatchIsHardError verifies RFC 9728 §3.3:
// when a server on the same host points resource_metadata to a valid PRM for a
// different resource path, discovery fails hard with ErrResourceMismatch instead
// of reading its authorization_servers/scopes_supported or silently falling back
// to realm.
func TestDiscoverIssuerAndScopes_ResourceMismatchIsHardError(t *testing.T) {
	t.Parallel()

	asServer := createMockAuthServerWithMetadata(
		t,
		[]string{"openid", "offline_access"},
		[]string{"authorization_code", "refresh_token"},
	)

	var sharedHost *httptest.Server
	sharedHost = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == resourceMetadataPath {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				// Valid PRM on the exact same host, but for /api-b/mcp instead of /api-a/mcp.
				"resource":              sharedHost.URL + "/api-b/mcp",
				"authorization_servers": []string{asServer.URL},
				"scopes_supported":      []string{"admin:write"},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(sharedHost.Close)

	authInfo := &discovery.AuthInfo{
		Type:             "Bearer",
		Realm:            asServer.URL,
		ResourceMetadata: sharedHost.URL + resourceMetadataPath,
	}

	handler := NewHandler(&Config{})
	issuer, scopes, authServerInfo, _, err := handler.discoverIssuerAndScopes(
		t.Context(), authInfo, sharedHost.URL+"/api-a/mcp",
	)
	require.Error(t, err)
	assert.ErrorIs(t, err, discovery.ErrResourceMismatch)
	assert.Contains(t, err.Error(), "--remote-auth-resource")
	assert.Contains(t, err.Error(), "--remote-auth-issuer")
	assert.Empty(t, issuer)
	assert.Nil(t, scopes)
	assert.Nil(t, authServerInfo)

	t.Run("missing resource field in PRM is also a hard error without realm fallback", func(t *testing.T) {
		t.Parallel()

		missingResourceServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == resourceMetadataPath {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"authorization_servers": []string{asServer.URL},
					"scopes_supported":      []string{"admin:write"},
				})
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		t.Cleanup(missingResourceServer.Close)

		ai := &discovery.AuthInfo{
			Type:             "Bearer",
			Realm:            asServer.URL,
			ResourceMetadata: missingResourceServer.URL + resourceMetadataPath,
		}
		iss, sc, info, _, discoverErr := NewHandler(&Config{}).discoverIssuerAndScopes(
			t.Context(), ai, missingResourceServer.URL+"/api-a/mcp",
		)
		require.Error(t, discoverErr)
		assert.ErrorIs(t, discoverErr, discovery.ErrMissingResource)
		assert.ErrorIs(t, discoverErr, discovery.ErrResourceMismatch)
		assert.Contains(t, discoverErr.Error(), "--remote-auth-issuer")
		assert.NotContains(t, discoverErr.Error(), "--remote-auth-resource")
		assert.Empty(t, iss)
		assert.Nil(t, sc)
		assert.Nil(t, info)
	})
}

// TestDiscoverIssuerAndScopes_ExplicitResourceOverrideValidatesAgainstRemoteURL
// verifies that PRM resource validation accepts either remoteURL or a non-empty
// --remote-auth-resource, so:
//   - origin-only or non-HTTP RFC 8707 audiences still succeed when PRM matches remoteURL,
//   - port-forward / alternate-hostname setups succeed when --remote-auth-resource
//     matches the PRM's published resource URI,
//   - flowConfig.Resource preserves the explicit RFC 8707 override.
func TestDiscoverIssuerAndScopes_ExplicitResourceOverrideValidatesAgainstRemoteURL(t *testing.T) {
	t.Parallel()

	asServer := createMockAuthServerWithMetadata(
		t,
		[]string{"openid", "offline_access"},
		[]string{"authorization_code", "refresh_token"},
	)

	tests := []struct {
		name           string
		prmResource    func(serverURL string) string
		configResource func(serverURL string) string
		remotePath     string
	}{
		{
			name:           "origin-only --remote-auth-resource succeeds when PRM matches remoteURL",
			prmResource:    func(u string) string { return u + "/api" },
			configResource: func(u string) string { return u },
			remotePath:     "/api",
		},
		{
			name:           "vendor api:// audience succeeds when PRM matches remoteURL",
			prmResource:    func(u string) string { return u + "/api" },
			configResource: func(string) string { return "api://vendor-mcp-audience" },
			remotePath:     "/api",
		},
		{
			name:           "port-forward remoteURL succeeds when --remote-auth-resource matches PRM resource",
			prmResource:    func(string) string { return "https://mcp.internal.example/mcp" },
			configResource: func(string) string { return "https://mcp.internal.example/mcp" },
			remotePath:     "/mcp",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var mcpServer *httptest.Server
			mcpServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == resourceMetadataPath {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"resource":              tc.prmResource(mcpServer.URL),
						"authorization_servers": []string{asServer.URL},
						"scopes_supported":      []string{"openid"},
					})
					return
				}
				w.WriteHeader(http.StatusNotFound)
			}))
			t.Cleanup(mcpServer.Close)

			authInfo := &discovery.AuthInfo{
				Type:             "Bearer",
				ResourceMetadata: mcpServer.URL + resourceMetadataPath,
			}

			cfgRes := tc.configResource(mcpServer.URL)
			handler := NewHandler(&Config{Resource: cfgRes})
			issuer, baseScopes, authServerInfo, allowPrivateIPs, err := handler.discoverIssuerAndScopes(
				t.Context(), authInfo, mcpServer.URL+tc.remotePath,
			)
			require.NoError(t, err)
			assert.Equal(t, asServer.URL, issuer)
			assert.Equal(t, []string{"openid"}, baseScopes)

			flowConfig := handler.buildOAuthFlowConfig(baseScopes, authServerInfo, allowPrivateIPs)
			assert.Equal(t, cfgRes, flowConfig.Resource,
				"explicit RFC 8707 resource override must still be preserved on OAuthFlowConfig")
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

func TestAugmentScopesForFreshAuth(t *testing.T) {
	t.Parallel()

	asWithOffline := &discovery.AuthServerInfo{
		ScopesSupported:     []string{"openid", "offline_access"},
		GrantTypesSupported: []string{"authorization_code", "refresh_token"},
	}

	tests := []struct {
		name           string
		cfg            *Config
		baseScopes     []string
		authServerInfo *discovery.AuthServerInfo
		want           []string
		wantAutoAdded  bool
	}{
		{
			name:           "nil authServerInfo leaves base scopes untouched",
			cfg:            &Config{},
			baseScopes:     []string{"openid"},
			authServerInfo: nil,
			want:           []string{"openid"},
			wantAutoAdded:  false,
		},
		{
			name:           "empty base scopes stays nil",
			cfg:            &Config{},
			baseScopes:     nil,
			authServerInfo: asWithOffline,
			want:           nil,
			wantAutoAdded:  false,
		},
		{
			name:           "appends offline_access for DCR/CIMD flow with non-empty base scopes",
			cfg:            &Config{},
			baseScopes:     []string{"openid"},
			authServerInfo: asWithOffline,
			want:           []string{"openid", "offline_access"},
			wantAutoAdded:  true,
		},
		{
			name:           "explicit config scopes returned untouched",
			cfg:            &Config{Scopes: []string{"openid"}},
			baseScopes:     []string{"openid"},
			authServerInfo: asWithOffline,
			want:           []string{"openid"},
			wantAutoAdded:  false,
		},
		{
			name:           "base scopes already containing offline_access sets autoAdded false",
			cfg:            &Config{},
			baseScopes:     []string{"openid", "offline_access"},
			authServerInfo: asWithOffline,
			want:           []string{"openid", "offline_access"},
			wantAutoAdded:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			handler := NewHandler(tc.cfg)
			got, autoAdded := handler.augmentScopesForFreshAuth(tc.baseScopes, tc.authServerInfo)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.wantAutoAdded, autoAdded)
		})
	}
}

// TestAuthenticate_AuthorizeURLScopes drives Handler.Authenticate end-to-end
// (detection -> PRM -> AS discovery -> performOAuthFlow -> DCR -> oauth.Flow)
// and inspects the actual authorize URL scope query parameter emitted by the
// OAuth flow. This verifies the live wiring for:
//   - auto-appending offline_access for DCR clients,
//   - NOT auto-appending offline_access for pre-registered clients,
//   - stripping only auto-added offline_access when DCR omits it from its
//     RFC 7591 registration response while preserving other requested scopes.
//
//nolint:paralleltest // redirects process-wide os.Stderr to capture the printed authorize URL
func TestAuthenticate_AuthorizeURLScopes(t *testing.T) {
	tests := []struct {
		name               string
		clientID           string
		prmScopes          []string
		dcrRespScope       string
		wantDCRReqScope    string
		wantAuthorizeScope string
	}{
		{
			name:               "DCR client requests PRM scope plus auto-added offline_access on authorize URL",
			prmScopes:          []string{"openid"},
			dcrRespScope:       "openid offline_access",
			wantDCRReqScope:    "openid offline_access",
			wantAuthorizeScope: "openid offline_access",
		},
		{
			name:               "pre-registered client omits auto-added offline_access on authorize URL",
			clientID:           "pre-registered-client",
			prmScopes:          []string{"openid"},
			wantAuthorizeScope: "openid",
		},
		{
			name:               "DCR server omitting auto-added offline_access strips only offline_access on authorize URL",
			prmScopes:          []string{"openid", "mcp:read"},
			dcrRespScope:       "openid",
			wantDCRReqScope:    "openid mcp:read offline_access",
			wantAuthorizeScope: "openid mcp:read",
		},
	}

	for _, tc := range tests {
		//nolint:paralleltest // shares process-wide os.Stderr capture with parent test
		t.Run(tc.name, func(t *testing.T) {
			var gotDCRScope atomic.Value
			var server *httptest.Server
			server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/mcp":
					w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+server.URL+resourceMetadataPath+`"`)
					w.WriteHeader(http.StatusUnauthorized)
				case resourceMetadataPath:
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"resource":              server.URL + "/mcp",
						"authorization_servers": []string{server.URL},
						"scopes_supported":      tc.prmScopes,
					})
				case "/.well-known/oauth-authorization-server", "/.well-known/openid-configuration":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"issuer":                                server.URL,
						"authorization_endpoint":                server.URL + "/authorize",
						"token_endpoint":                        server.URL + "/token",
						"registration_endpoint":                 server.URL + "/register",
						"jwks_uri":                              server.URL + "/jwks",
						"code_challenge_methods_supported":      []string{"S256"},
						"scopes_supported":                      []string{"openid", "mcp:read", "offline_access"},
						"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
						"response_types_supported":              []string{"code"},
						"token_endpoint_auth_methods_supported": []string{"none"},
					})
				case "/register":
					var body map[string]any
					_ = json.NewDecoder(r.Body).Decode(&body)
					if s, ok := body["scope"].(string); ok {
						gotDCRScope.Store(s)
					}
					resp := map[string]any{
						"client_id":                  "dcr-client-id",
						"token_endpoint_auth_method": "none",
						"redirect_uris":              body["redirect_uris"],
					}
					if tc.dcrRespScope != "" {
						resp["scope"] = tc.dcrRespScope
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(resp)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(server.Close)

			callbackPort := networking.FindAvailable()
			require.NotZero(t, callbackPort)

			// Capture the authorize URL printed to os.Stderr when SkipBrowser is true.
			origStderr := os.Stderr
			rPipe, wPipe, err := os.Pipe()
			require.NoError(t, err)
			os.Stderr = wPipe

			authURLCh := make(chan string, 1)
			scanDone := make(chan struct{})
			go func() {
				defer close(scanDone)
				const prefix = "Please open this URL in your browser: "
				scanner := bufio.NewScanner(rPipe)
				for scanner.Scan() {
					line := scanner.Text()
					if idx := strings.Index(line, prefix); idx != -1 {
						select {
						case authURLCh <- strings.TrimSpace(line[idx+len(prefix):]):
						default:
						}
					}
				}
			}()

			ctx, cancel := context.WithCancel(t.Context())
			handler := NewHandler(&Config{
				ClientID:     tc.clientID,
				CallbackPort: callbackPort,
				SkipBrowser:  true,
				Timeout:      10 * time.Second,
			})

			authDone := make(chan error, 1)
			go func() {
				_, authErr := handler.Authenticate(ctx, server.URL+"/mcp")
				authDone <- authErr
			}()

			var capturedAuthURL string
			select {
			case capturedAuthURL = <-authURLCh:
			case authErr := <-authDone:
				cancel()
				os.Stderr = origStderr
				_ = wPipe.Close()
				<-scanDone
				_ = rPipe.Close()
				t.Fatalf("Authenticate returned before emitting authorize URL: %v", authErr)
			case <-time.After(10 * time.Second):
				cancel()
				<-authDone
				os.Stderr = origStderr
				_ = wPipe.Close()
				<-scanDone
				_ = rPipe.Close()
				t.Fatal("timed out waiting for authorize URL")
			}

			// Cancel the waiting callback server and cleanly restore os.Stderr.
			cancel()
			<-authDone
			os.Stderr = origStderr
			_ = wPipe.Close()
			<-scanDone
			_ = rPipe.Close()

			parsed, err := url.Parse(capturedAuthURL)
			require.NoError(t, err, "captured authorize URL must parse: %q", capturedAuthURL)
			assert.Equal(t, tc.wantAuthorizeScope, parsed.Query().Get("scope"),
				"authorize URL scope query parameter mismatch")

			if tc.wantDCRReqScope != "" {
				dcrScope, _ := gotDCRScope.Load().(string)
				assert.Equal(t, tc.wantDCRReqScope, dcrScope, "DCR registration scope mismatch")
			}
		})
	}
}
