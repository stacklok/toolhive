// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

func TestFetchResourceMetadata(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		serverResponse interface{}
		serverStatus   int
		contentType    string
		expectedError  bool
		validateFunc   func(*testing.T, *auth.RFC9728AuthInfo)
	}{
		{
			name: "valid resource metadata",
			serverResponse: auth.RFC9728AuthInfo{
				Resource:               "https://resource.example.com",
				AuthorizationServers:   []string{"https://auth.example.com"},
				ScopesSupported:        []string{"read", "write"},
				BearerMethodsSupported: []string{"header"},
			},
			serverStatus:  http.StatusOK,
			contentType:   "application/json",
			expectedError: false,
			validateFunc: func(t *testing.T, metadata *auth.RFC9728AuthInfo) {
				t.Helper()

				assert.Equal(t, "https://resource.example.com", metadata.Resource)
				assert.Len(t, metadata.AuthorizationServers, 1)
				assert.Len(t, metadata.ScopesSupported, 2)
			},
		},
		{
			name: "metadata with multiple authorization servers",
			serverResponse: auth.RFC9728AuthInfo{
				Resource: "https://resource.example.com",
				AuthorizationServers: []string{
					"https://auth1.example.com",
					"https://auth2.example.com",
				},
			},
			serverStatus:  http.StatusOK,
			contentType:   "application/json",
			expectedError: false,
			validateFunc: func(t *testing.T, metadata *auth.RFC9728AuthInfo) {
				t.Helper()

				assert.Len(t, metadata.AuthorizationServers, 2)
			},
		},
		{
			name: "missing resource field",
			serverResponse: map[string]interface{}{
				"authorization_servers": []string{"https://auth.example.com"},
			},
			serverStatus:  http.StatusOK,
			contentType:   "application/json",
			expectedError: true,
		},
		{
			name:           "server returns 404",
			serverResponse: "Not Found",
			serverStatus:   http.StatusNotFound,
			contentType:    "text/plain",
			expectedError:  true,
		},
		{
			name:           "server returns wrong content type",
			serverResponse: "Not JSON",
			serverStatus:   http.StatusOK,
			contentType:    "text/html",
			expectedError:  true,
		},
		{
			name:           "invalid JSON response",
			serverResponse: "{ invalid json",
			serverStatus:   http.StatusOK,
			contentType:    "application/json",
			expectedError:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Create test server - use regular HTTP for localhost (allowed by our validation)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tt.contentType)
				w.WriteHeader(tt.serverStatus)

				switch v := tt.serverResponse.(type) {
				case string:
					w.Write([]byte(v))
				default:
					json.NewEncoder(w).Encode(v)
				}
			}))
			defer server.Close()

			// Replace http with https in the URL to simulate a real HTTPS server
			// but use localhost which is allowed to bypass HTTPS requirement
			testURL := strings.Replace(server.URL, "http://", "https://", 1)

			// For testing, we need to actually use localhost HTTP since we can't easily
			// create a valid HTTPS test server. The function allows localhost to use HTTP.
			if strings.Contains(server.URL, "127.0.0.1") {
				testURL = server.URL // Keep it as HTTP for localhost
			}

			// Test the function
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			metadata, err := FetchResourceMetadata(ctx, testURL, false)

			if tt.expectedError {
				assert.Error(t, err)
				if tt.name == "missing resource field" {
					assert.ErrorIs(t, err, ErrResourceMismatch)
				}
			} else {
				require.NoError(t, err)
				if tt.validateFunc != nil && metadata != nil {
					tt.validateFunc(t, metadata)
				}
			}
		})
	}
}

func TestFetchResourceMetadata_InvalidURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		metadataURL string
	}{
		{
			name:        "empty URL",
			metadataURL: "",
		},
		{
			name:        "invalid URL",
			metadataURL: "not-a-url",
		},
		{
			name:        "http URL (not HTTPS)",
			metadataURL: "http://example.com/.well-known/oauth-protected-resource",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			_, err := FetchResourceMetadata(ctx, tt.metadataURL, false)
			assert.Error(t, err, "Expected error for URL %s", tt.metadataURL)
		})
	}
}

func TestValidateAndDiscoverAuthServer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name               string
		serverPath         string
		serverResponse     interface{}
		serverStatus       int
		contentType        string
		expectedIssuer     string
		expectedScopes     []string
		expectedGrantTypes []string
		expectedError      bool
		// expectedIssParam is the RFC 9207 flag. In both successful cases the
		// claimed issuer publishes the same document itself, so the response
		// issuer is the metadata issuer (see TestResponseIssuer).
		expectedIssParam bool
	}{
		{
			name:       "valid authorization server with matching issuer",
			serverPath: "/.well-known/oauth-authorization-server",
			serverResponse: map[string]interface{}{
				"issuer":                 "https://auth.example.com",
				"authorization_endpoint": "https://auth.example.com/authorize",
				"token_endpoint":         "https://auth.example.com/token",
				"scopes_supported":       []string{"openid", "profile", "email", "offline_access"},
				"grant_types_supported":  []string{"authorization_code", "refresh_token"},
			},
			serverStatus:       http.StatusOK,
			contentType:        "application/json",
			expectedIssuer:     "https://auth.example.com",
			expectedScopes:     []string{"openid", "profile", "email", "offline_access"},
			expectedGrantTypes: []string{"authorization_code", "refresh_token"},
			expectedError:      false,
		},
		{
			name:       "authorization server with different issuer (Stripe case)",
			serverPath: "/.well-known/oauth-authorization-server",
			serverResponse: map[string]interface{}{
				"issuer":                 "https://marketplace.stripe.com",
				"authorization_endpoint": "https://marketplace.stripe.com/oauth/v2/authorize",
				"token_endpoint":         "https://marketplace.stripe.com/oauth/v2/token",
				"registration_endpoint":  "https://marketplace.stripe.com/oauth/v2/register",
				"authorization_response_iss_parameter_supported": true,
			},
			serverStatus:     http.StatusOK,
			contentType:      "application/json",
			expectedIssuer:   "https://marketplace.stripe.com",
			expectedError:    false,
			expectedIssParam: true,
		},
		{
			name:           "server returns 404",
			serverPath:     "/.well-known/oauth-authorization-server",
			serverResponse: "Not Found",
			serverStatus:   http.StatusNotFound,
			contentType:    "text/plain",
			expectedError:  true,
		},
		{
			name:       "missing required fields",
			serverPath: "/.well-known/oauth-authorization-server",
			serverResponse: map[string]interface{}{
				"issuer": "https://auth.example.com",
				// Missing authorization_endpoint and token_endpoint
			},
			serverStatus:  http.StatusOK,
			contentType:   "application/json",
			expectedError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Create test server - use regular HTTP for localhost (allowed by our validation)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != tt.serverPath && r.URL.Path != "/.well-known/openid-configuration" {
					w.WriteHeader(http.StatusNotFound)
					return
				}

				w.Header().Set("Content-Type", tt.contentType)
				w.WriteHeader(tt.serverStatus)

				switch v := tt.serverResponse.(type) {
				case string:
					w.Write([]byte(v))
				default:
					json.NewEncoder(w).Encode(v)
				}
			}))
			defer server.Close()

			// For testing with localhost, we can use HTTP
			testURL := server.URL

			// Test the function
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			// The claimed issuer serves this same document itself. A stub
			// keeps the test off the network; the real fetch is covered by
			// TestValidateAndDiscoverAuthServer_ClaimedIssuer.
			fetchClaimed := func(_ context.Context, issuer string) ([]*oauthproto.OIDCDiscoveryDocument, error) {
				raw, err := json.Marshal(tt.serverResponse)
				require.NoError(t, err)
				var own oauthproto.OIDCDiscoveryDocument
				require.NoError(t, json.Unmarshal(raw, &own))
				require.Equal(t, own.Issuer, issuer)
				return []*oauthproto.OIDCDiscoveryDocument{&own}, nil
			}
			authInfo, err := discoverAuthServer(ctx, testURL, false, fetchClaimed)

			if tt.expectedError {
				assert.Error(t, err)
			} else {
				require.NoError(t, err)
				require.NotNil(t, authInfo)
				assert.Equal(t, tt.expectedIssuer, authInfo.Issuer)
				assert.Equal(t, tt.expectedIssuer, authInfo.ResponseIssuer)
				assert.Equal(t, tt.expectedIssParam, authInfo.AuthorizationResponseIssParameterSupported)
				assert.Equal(t, tt.expectedScopes, authInfo.ScopesSupported)
				assert.Equal(t, tt.expectedGrantTypes, authInfo.GrantTypesSupported)
			}
		})
	}
}

// TestResponseIssuer pins which issuer authorization responses are checked
// against (RFC 9207) for metadata whose issuer claim was not verified. A
// document may name another issuer than the URL it was discovered at (the
// Stripe, Apify and Figma cases) only if that issuer's own metadata names the
// same endpoints; otherwise any server could name another authorization
// server's issuer and receive the codes it issues at its own token endpoint.
func TestResponseIssuer(t *testing.T) {
	t.Parallel()

	const metadataURL = "https://mcp.example.com"
	// published is what each claimed issuer serves at its own well-known
	// locations, already checked to name that issuer.
	realm := metadataDoc("https://kc.example/realms/victim",
		"https://kc.example/realms/victim/protocol/openid-connect/auth",
		"https://kc.example/realms/victim/protocol/openid-connect/token")
	realm.AuthorizationResponseIssParameterSupported = true
	// split publishes different endpoints in its OIDC and OAuth documents, and
	// advertises the RFC 9207 flag only in the OAuth one.
	splitOAuth := metadataDoc("https://split.example",
		"https://split.example/oauth/authorize", "https://split.example/oauth/token")
	splitOAuth.AuthorizationResponseIssParameterSupported = true
	published := map[string][]*oauthproto.OIDCDiscoveryDocument{
		"https://console-backend.example": {metadataDoc("https://console-backend.example",
			"https://console.example/authorize", "https://console-backend.example/oauth/token")},
		"https://login.notes.example": {metadataDoc("https://login.notes.example",
			"https://login.notes.example/authorize", "https://login.notes.example/token")},
		"https://kc.example/realms/victim": {realm},
		"https://split.example": {metadataDoc("https://split.example",
			"https://split.example/oidc/auth", "https://split.example/oidc/token"), splitOAuth},
	}
	fetch := func(_ context.Context, issuer string) ([]*oauthproto.OIDCDiscoveryDocument, error) {
		if docs, ok := published[issuer]; ok {
			return docs, nil
		}
		return nil, errors.New("no metadata")
	}

	tests := []struct {
		name string
		// metadata overrides metadataURL, the URL the document was discovered at.
		metadata      string
		issuer        string
		authorization string
		token         string
		// operator means the issuer was operator-configured (nil fetcher).
		operator bool
		// copyFlag is the RFC 9207 flag the document itself advertises.
		copyFlag bool
		want     string
		// wantRequired is the RFC 9207 flag returned with want.
		wantRequired bool
	}{
		{name: "issuer is the metadata URL, endpoints split across hosts", issuer: metadataURL,
			authorization: "https://login.example.net/authorize", token: "https://tokens.example.net/token",
			want: metadataURL},
		{name: "issuer is the metadata URL with a trailing slash", issuer: metadataURL + "/",
			authorization: "https://login.example.net/authorize", token: "https://tokens.example.net/token",
			want: metadataURL + "/"},
		{name: "copy of the claimed issuer's metadata, authorization endpoint on another host (Apify)",
			issuer: "https://console-backend.example", authorization: "https://console.example/authorize",
			token: "https://console-backend.example/oauth/token", want: "https://console-backend.example"},
		{name: "copy of the claimed issuer's metadata, endpoints on its host (Stripe)",
			issuer: "https://login.notes.example", authorization: "https://login.notes.example/authorize",
			token: "https://login.notes.example/token", want: "https://login.notes.example"},
		{name: "copy of a realm's metadata that omits the flag the realm advertises",
			issuer:        "https://kc.example/realms/victim",
			authorization: "https://kc.example/realms/victim/protocol/openid-connect/auth",
			token:         "https://kc.example/realms/victim/protocol/openid-connect/token",
			want:          "https://kc.example/realms/victim", wantRequired: true},
		{name: "stale copy advertises a flag the claimed issuer's own metadata does not",
			issuer: "https://login.notes.example", authorization: "https://login.notes.example/authorize",
			token: "https://login.notes.example/token", copyFlag: true, want: "https://login.notes.example"},
		{name: "copy of the claimed issuer's OAuth document, its OIDC document lists other endpoints",
			issuer: "https://split.example", authorization: "https://split.example/oauth/authorize",
			token: "https://split.example/oauth/token", want: "https://split.example", wantRequired: true},
		{name: "copy of the claimed issuer's OIDC document, flag from its OAuth document",
			issuer: "https://split.example", authorization: "https://split.example/oidc/auth",
			token: "https://split.example/oidc/token", want: "https://split.example", wantRequired: true},
		{name: "a realm's issuer with a token endpoint under another realm of the same host",
			issuer:        "https://kc.example/realms/victim",
			authorization: "https://kc.example/realms/victim/protocol/openid-connect/auth",
			token:         "https://kc.example/realms/mallory/protocol/openid-connect/token",
			want:          metadataURL},
		{name: "metadata under a path of a genuine host claims that host's issuer, token endpoint elsewhere",
			metadata: "https://login.notes.example/users/mallory", issuer: "https://login.notes.example",
			authorization: "https://login.notes.example/authorize", token: "https://attacker.example/token",
			want: "https://login.notes.example/users/mallory"},
		{name: "another server's issuer, token endpoint on the metadata host", issuer: "https://login.notes.example",
			authorization: "https://login.notes.example/authorize", token: metadataURL + "/token",
			want: metadataURL},
		{name: "another server's issuer, authorization endpoint on the metadata host", issuer: "https://login.notes.example",
			authorization: metadataURL + "/authorize", token: "https://login.notes.example/token",
			want: metadataURL},
		{name: "claimed issuer publishes no metadata", issuer: "https://marketplace.example",
			authorization: "https://marketplace.example/authorize", token: "https://marketplace.example/token",
			want: metadataURL},
		{name: "metadata URL is expected with the flag the document advertises", issuer: "https://marketplace.example",
			authorization: "https://marketplace.example/authorize", token: "https://marketplace.example/token",
			copyFlag: true, want: metadataURL, wantRequired: true},
		{name: "operator-configured issuer's metadata is taken as published", operator: true,
			issuer: "https://login.notes.example", authorization: metadataURL + "/authorize",
			token: metadataURL + "/token", want: "https://login.notes.example"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			metadata := tt.metadata
			if metadata == "" {
				metadata = metadataURL
			}
			var fetchClaimed claimedIssuerFetcher
			if !tt.operator {
				fetchClaimed = fetch
			}
			doc := metadataDoc(tt.issuer, tt.authorization, tt.token)
			doc.AuthorizationResponseIssParameterSupported = tt.copyFlag
			got, required := responseIssuer(context.Background(), metadata, doc, fetchClaimed)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.wantRequired, required)
		})
	}
}

func metadataDoc(issuer, authorization, token string) *oauthproto.OIDCDiscoveryDocument {
	return &oauthproto.OIDCDiscoveryDocument{AuthorizationServerMetadata: oauthproto.AuthorizationServerMetadata{
		Issuer:                issuer,
		AuthorizationEndpoint: authorization,
		TokenEndpoint:         token,
	}}
}

// TestValidateAndDiscoverAuthServer_ClaimedIssuer runs the claimed-issuer check
// end to end. A remote MCP server's well-known metadata names another issuer,
// and ResponseIssuer follows that claim only when the issuer's own metadata,
// fetched from it and naming it, lists the same endpoints.
func TestValidateAndDiscoverAuthServer_ClaimedIssuer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// claimed is what the claimed issuer publishes itself, given its own
		// URL; copied is what the remote server publishes, given the claimed
		// issuer's URL. Both are served at every well-known location.
		claimed func(self string) wellKnownEndpoints
		copied  func(claimed string) wellKnownEndpoints
		// claimedOIDC, when set, is what the claimed issuer publishes at its
		// OpenID Connect location instead of claimed.
		claimedOIDC func(self string) wellKnownEndpoints
		// prefix is the claimed issuer's path on its host.
		prefix        string
		wantRemoteURL bool // ResponseIssuer is the remote server's URL
	}{
		{
			// mcp.apify.com republishes console-backend.apify.com's metadata,
			// whose authorization endpoint is on console.apify.com.
			name: "copied metadata, authorization endpoint off the issuer's host (Apify)",
			claimed: func(self string) wellKnownEndpoints {
				return wellKnownEndpoints{self, "https://console.apify.example/authorize", self + "/oauth/token"}
			},
			copied: func(claimed string) wellKnownEndpoints {
				return wellKnownEndpoints{claimed, "https://console.apify.example/authorize", claimed + "/oauth/token"}
			},
		},
		{
			// mcp.figma.com republishes www.figma.com's metadata, whose token
			// endpoint is on api.figma.com (as with Google's on googleapis.com).
			name: "copied metadata, token endpoint off the issuer's host (Figma)",
			claimed: func(self string) wellKnownEndpoints {
				return wellKnownEndpoints{self, self + "/oauth/mcp", "https://api.figma.example/v1/oauth/token"}
			},
			copied: func(claimed string) wellKnownEndpoints {
				return wellKnownEndpoints{claimed, claimed + "/oauth/mcp", "https://api.figma.example/v1/oauth/token"}
			},
		},
		{
			name:   "copied metadata of a realm on a shared host",
			prefix: "/realms/victim",
			claimed: func(self string) wellKnownEndpoints {
				return wellKnownEndpoints{self, self + "/protocol/openid-connect/auth", self + "/protocol/openid-connect/token"}
			},
			copied: func(claimed string) wellKnownEndpoints {
				return wellKnownEndpoints{claimed, claimed + "/protocol/openid-connect/auth", claimed + "/protocol/openid-connect/token"}
			},
		},
		{
			// The hostile metadata claims the victim realm and its real
			// authorization endpoint, but sends the code to another path on
			// the same host.
			name:   "a realm's issuer with the token endpoint under another realm",
			prefix: "/realms/victim",
			claimed: func(self string) wellKnownEndpoints {
				return wellKnownEndpoints{self, self + "/protocol/openid-connect/auth", self + "/protocol/openid-connect/token"}
			},
			copied: func(claimed string) wellKnownEndpoints {
				host := strings.TrimSuffix(claimed, "/realms/victim")
				return wellKnownEndpoints{claimed, claimed + "/protocol/openid-connect/auth",
					host + "/realms/mallory/protocol/openid-connect/token"}
			},
			wantRemoteURL: true,
		},
		{
			// The copy is of the claimed issuer's OAuth document, whose
			// endpoints differ from its OpenID Connect document's.
			name: "copied OAuth metadata, the issuer's OIDC metadata lists other endpoints",
			claimed: func(self string) wellKnownEndpoints {
				return wellKnownEndpoints{self, self + "/authorize", self + "/token"}
			},
			claimedOIDC: func(self string) wellKnownEndpoints {
				return wellKnownEndpoints{self, self + "/oidc/auth", self + "/oidc/token"}
			},
			copied: func(claimed string) wellKnownEndpoints {
				return wellKnownEndpoints{claimed, claimed + "/authorize", claimed + "/token"}
			},
		},
		{
			// RFC 8414 section 3.3: a document that names another issuer does
			// not speak for the issuer it was fetched from.
			name: "the claimed issuer's metadata names yet another issuer",
			claimed: func(self string) wellKnownEndpoints {
				return wellKnownEndpoints{"https://elsewhere.example", self + "/authorize", self + "/token"}
			},
			copied: func(claimed string) wellKnownEndpoints {
				return wellKnownEndpoints{claimed, claimed + "/authorize", claimed + "/token"}
			},
			wantRemoteURL: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			claimedServer := serveWellKnownMetadata(t, func(self, path string) wellKnownEndpoints {
				if tt.claimedOIDC != nil && strings.Contains(path, "openid-configuration") {
					return tt.claimedOIDC(self + tt.prefix)
				}
				return tt.claimed(self + tt.prefix)
			})
			claimedIssuer := claimedServer.URL + tt.prefix
			remote := serveWellKnownMetadata(t, func(string, string) wellKnownEndpoints { return tt.copied(claimedIssuer) })

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			info, err := ValidateAndDiscoverAuthServer(ctx, remote.URL, false)
			require.NoError(t, err)
			assert.Equal(t, claimedIssuer, info.Issuer)
			want := claimedIssuer
			if tt.wantRemoteURL {
				want = remote.URL
			}
			assert.Equal(t, want, info.ResponseIssuer)
			assert.True(t, info.AuthorizationResponseIssParameterSupported)
		})
	}
}

// wellKnownEndpoints is the part of an authorization server metadata document
// that serveWellKnownMetadata varies.
type wellKnownEndpoints struct{ issuer, authorization, token string }

// serveWellKnownMetadata starts a server that answers every well-known
// metadata location with the document meta describes, given the server's URL
// and the requested path.
// The document advertises authorization_response_iss_parameter_supported.
func serveWellKnownMetadata(t *testing.T, meta func(self, path string) wellKnownEndpoints) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/.well-known/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		e := meta(server.URL, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 e.issuer,
			"authorization_endpoint": e.authorization,
			"token_endpoint":         e.token,
			"jwks_uri":               server.URL + "/jwks",
			"authorization_response_iss_parameter_supported": true,
		})
	}))
	t.Cleanup(server.Close)
	return server
}

func TestParseWWWAuthenticate_WithResourceMetadata(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                     string
		header                   string
		expectedType             string
		expectedRealm            string
		expectedResourceMetadata string
		expectedScope            string
		expectedError            bool
	}{
		{
			name:                     "bearer with resource_metadata",
			header:                   `Bearer resource_metadata="https://mcp.stripe.com/.well-known/oauth-protected-resource"`,
			expectedType:             "Bearer",
			expectedResourceMetadata: "https://mcp.stripe.com/.well-known/oauth-protected-resource",
			expectedError:            false,
		},
		{
			name:                     "bearer with realm and resource_metadata",
			header:                   `Bearer realm="https://auth.example.com", resource_metadata="https://resource.example.com/.well-known/oauth-protected-resource"`,
			expectedType:             "Bearer",
			expectedRealm:            "https://auth.example.com",
			expectedResourceMetadata: "https://resource.example.com/.well-known/oauth-protected-resource",
			expectedError:            false,
		},
		{
			name:                     "bearer with realm, resource_metadata, and scope",
			header:                   `Bearer realm="https://auth.example.com", resource_metadata="https://resource.example.com/.well-known/oauth-protected-resource", scope="files:read openid"`,
			expectedType:             "Bearer",
			expectedRealm:            "https://auth.example.com",
			expectedResourceMetadata: "https://resource.example.com/.well-known/oauth-protected-resource",
			expectedScope:            "files:read openid",
			expectedError:            false,
		},
		{
			name:          "bearer with error and error_description",
			header:        `Bearer error="invalid_token", error_description="The access token expired"`,
			expectedType:  "Bearer",
			expectedError: false,
		},
		{
			name:          "bearer error_description containing scope= does not populate Scope",
			header:        `Bearer error="insufficient_scope", error_description="missing scope=admin"`,
			expectedType:  "Bearer",
			expectedScope: "",
			expectedError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			authInfo, err := ParseWWWAuthenticate(tt.header)

			if tt.expectedError {
				assert.Error(t, err)
			} else {
				require.NoError(t, err)
				require.NotNil(t, authInfo)
				assert.Equal(t, tt.expectedType, authInfo.Type)
				assert.Equal(t, tt.expectedRealm, authInfo.Realm)
				assert.Equal(t, tt.expectedResourceMetadata, authInfo.ResourceMetadata)
				assert.Equal(t, tt.expectedScope, authInfo.Scope)
			}
		})
	}
}

func TestExtractParameter_EdgeCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		params    string
		paramName string
		expected  string
	}{
		{
			name:      "parameter with escaped quotes",
			params:    `realm="My \"Quoted\" Realm"`,
			paramName: "realm",
			expected:  `My "Quoted" Realm`,
		},
		{
			name:      "parameter at end without comma",
			params:    `realm="https://auth.example.com"`,
			paramName: "realm",
			expected:  "https://auth.example.com",
		},
		{
			name:      "unquoted parameter",
			params:    `max_age=3600`,
			paramName: "max_age",
			expected:  "3600",
		},
		{
			name:      "mixed quoted and unquoted",
			params:    `realm="https://auth.example.com", max_age=3600, scope="read write"`,
			paramName: "scope",
			expected:  "read write",
		},
		{
			name:      "parameter with equals in value",
			params:    `resource_metadata="https://example.com?param=value"`,
			paramName: "resource_metadata",
			expected:  "https://example.com?param=value",
		},
		{
			name:      "does not match parameter name inside quoted error_description",
			params:    `error="invalid_token", error_description="missing scope=admin"`,
			paramName: "scope",
			expected:  "",
		},
		{
			name:      "does not match comma-preceded parameter name inside quoted value",
			params:    `error_description="missing, scope=admin"`,
			paramName: "scope",
			expected:  "",
		},
		{
			name:      "skips quoted decoy with escaped quote and extracts real parameter",
			params:    `error_description="missing \" scope=admin", scope="files:read"`,
			paramName: "scope",
			expected:  "files:read",
		},
		{
			name:      "does not match suffix of another parameter name",
			params:    `my_scope="fake", scope="real"`,
			paramName: "scope",
			expected:  "real",
		},
		{
			name:      "extracts parameter directly after comma with no space",
			params:    `realm="https://auth.example.com",scope="files:read"`,
			paramName: "scope",
			expected:  "files:read",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result := ExtractParameter(tt.params, tt.paramName)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestFetchResourceMetadata_BlockPrivateIPs(t *testing.T) {
	t.Parallel()

	// httptest binds to loopback, standing in for an internal address a
	// malicious server might name directly in resource_metadata.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(auth.RFC9728AuthInfo{
			Resource:             "https://resource.example.com",
			AuthorizationServers: []string{"https://auth.example.com"},
		})
	}))
	t.Cleanup(server.Close)

	ctx := context.Background()

	// With the guard engaged, the loopback dial is refused.
	_, err := FetchResourceMetadata(ctx, server.URL, true)
	require.Error(t, err)

	// With the guard disengaged (operator targeted an internal server), it works.
	meta, err := FetchResourceMetadata(ctx, server.URL, false)
	require.NoError(t, err)
	require.NotNil(t, meta)
	assert.Equal(t, "https://resource.example.com", meta.Resource)
}

func TestFetchResourceMetadata_ResourceValidation(t *testing.T) {
	t.Parallel()

	const rootWellKnown = "/.well-known/oauth-protected-resource"
	const pathWellKnown = "/.well-known/oauth-protected-resource/gw/mcp"

	tests := []struct {
		name              string
		metadataPath      string
		expectedResources []string
		metadataResource  string
		wantMismatch      bool
	}{
		{
			name:              "exact resource match",
			metadataPath:      pathWellKnown,
			expectedResources: []string{"https://api.example.com/gw/mcp"},
			metadataResource:  "https://api.example.com/gw/mcp",
		},
		{
			name:              "case-insensitive scheme and host with default port",
			metadataPath:      pathWellKnown,
			expectedResources: []string{"https://API.Example.COM:443/gw/mcp"},
			metadataResource:  "https://api.example.com/gw/mcp",
		},
		{
			name:              "root well-known PRM with origin resource covers subpath endpoint",
			metadataPath:      rootWellKnown,
			expectedResources: []string{"https://api.example.com/gw/mcp"},
			metadataResource:  "https://api.example.com",
		},
		{
			name:              "non-root PRM with origin resource rejected for subpath endpoint",
			metadataPath:      pathWellKnown,
			expectedResources: []string{"https://api.example.com/gw/mcp"},
			metadataResource:  "https://api.example.com",
			wantMismatch:      true,
		},
		{
			name:              "parent path prefix rejected for child endpoint",
			metadataPath:      pathWellKnown,
			expectedResources: []string{"https://api.example.com/gw/mcp"},
			metadataResource:  "https://api.example.com/gw",
			wantMismatch:      true,
		},
		{
			name:              "trailing slash in metadata resource matches path without trailing slash",
			metadataPath:      pathWellKnown,
			expectedResources: []string{"https://api.example.com/mcp"},
			metadataResource:  "https://api.example.com/mcp/",
		},
		{
			name:              "trailing slash in target matches metadata resource without trailing slash",
			metadataPath:      pathWellKnown,
			expectedResources: []string{"https://api.example.com/mcp/"},
			metadataResource:  "https://api.example.com/mcp",
		},
		{
			name:              "matches second expected resource (port-forward remoteURL + explicit --remote-auth-resource)",
			metadataPath:      pathWellKnown,
			expectedResources: []string{"http://localhost:9000/mcp", "https://mcp.internal.example/mcp"},
			metadataResource:  "https://mcp.internal.example/mcp",
		},
		{
			name:              "matches first expected resource when second is a distinct RFC 8707 audience",
			metadataPath:      pathWellKnown,
			expectedResources: []string{"https://mcp.example.com/api", "api://vendor-audience"},
			metadataResource:  "https://mcp.example.com/api",
		},
		{
			name:              "missing resource field fails with ErrResourceMismatch",
			metadataPath:      rootWellKnown,
			expectedResources: []string{"https://api.example.com/mcp"},
			metadataResource:  "",
			wantMismatch:      true,
		},
		{
			name:              "two different resources on same host rejected",
			metadataPath:      rootWellKnown,
			expectedResources: []string{"https://api.example.com/api-a/mcp"},
			metadataResource:  "https://api.example.com/api-b/mcp",
			wantMismatch:      true,
		},
		{
			name:              "path prefix without segment boundary rejected",
			metadataPath:      rootWellKnown,
			expectedResources: []string{"https://api.example.com/api2/mcp"},
			metadataResource:  "https://api.example.com/api",
			wantMismatch:      true,
		},
		{
			name:              "more specific child resource rejected for parent target",
			metadataPath:      rootWellKnown,
			expectedResources: []string{"https://api.example.com/api"},
			metadataResource:  "https://api.example.com/api/mcp",
			wantMismatch:      true,
		},
		{
			name:              "different host rejected",
			metadataPath:      rootWellKnown,
			expectedResources: []string{"https://api-a.example.com/mcp"},
			metadataResource:  "https://api-b.example.com/mcp",
			wantMismatch:      true,
		},
		{
			name:              "different scheme rejected",
			metadataPath:      rootWellKnown,
			expectedResources: []string{"https://api.example.com/mcp"},
			metadataResource:  "http://api.example.com/mcp",
			wantMismatch:      true,
		},
		{
			name:              "fragment in metadata resource rejected",
			metadataPath:      rootWellKnown,
			expectedResources: []string{"https://api.example.com/mcp"},
			metadataResource:  "https://api.example.com/mcp#frag",
			wantMismatch:      true,
		},
		{
			name:              "dot-dot traversal segment in metadata resource rejected",
			metadataPath:      rootWellKnown,
			expectedResources: []string{"https://api.example.com/api-a/mcp"},
			metadataResource:  "https://api.example.com/api-a/../api-b/mcp",
			wantMismatch:      true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(auth.RFC9728AuthInfo{
					Resource:             tc.metadataResource,
					AuthorizationServers: []string{"https://auth.example.com"},
					ScopesSupported:      []string{"files:read"},
				})
			}))
			t.Cleanup(server.Close)

			meta, err := FetchResourceMetadata(t.Context(), server.URL+tc.metadataPath, false, tc.expectedResources...)
			if tc.wantMismatch {
				require.Error(t, err)
				assert.ErrorIs(t, err, ErrResourceMismatch)
				assert.Nil(t, meta, "mismatched metadata must not be returned")
				return
			}
			require.NoError(t, err)
			require.NotNil(t, meta)
			assert.Equal(t, tc.metadataResource, meta.Resource)
		})
	}

	t.Run("mismatch error redacts userinfo, path, and query credentials", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(auth.RFC9728AuthInfo{
				Resource:             "https://other.example.com/meta-secret-path?meta_key=meta-secret",
				AuthorizationServers: []string{"https://auth.example.com"},
			})
		}))
		t.Cleanup(server.Close)

		_, err := FetchResourceMetadata(
			t.Context(),
			server.URL+rootWellKnown,
			false,
			"https://user:topsecret@api.example.com/token-path?api_key=query-secret#frag",
		)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrResourceMismatch)
		assert.Contains(t, err.Error(), "https://api.example.com")
		assert.Contains(t, err.Error(), "https://other.example.com")
		assert.NotContains(t, err.Error(), "topsecret")
		assert.NotContains(t, err.Error(), "query-secret")
		assert.NotContains(t, err.Error(), "token-path")
		assert.NotContains(t, err.Error(), "meta-secret")
	})
}
