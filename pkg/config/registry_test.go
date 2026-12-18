// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/networking"
)

const testAPIEndpoint = "/v0.1/servers"

func TestDetectRegistryType(t *testing.T) { //nolint:tparallel,paralleltest // Cannot use t.Parallel() on subtests using t.Setenv()
	tests := []struct {
		name              string
		input             string
		allowPrivateIPs   bool
		expectedType      string
		expectedCleanPath string
		setupMockServer   func() *httptest.Server
	}{
		{
			name:              "file protocol",
			input:             "file:///path/to/registry.json",
			allowPrivateIPs:   false,
			expectedType:      RegistryTypeFile,
			expectedCleanPath: "/path/to/registry.json",
		},
		{
			name:              "URL with .json extension",
			input:             "https://example.com/registry.json",
			allowPrivateIPs:   false,
			expectedType:      RegistryTypeURL,
			expectedCleanPath: "https://example.com/registry.json",
		},
		{
			name:              "local file path",
			input:             "/path/to/registry.json",
			allowPrivateIPs:   false,
			expectedType:      RegistryTypeFile,
			expectedCleanPath: "/path/to/registry.json",
		},
		{
			name:            "URL without .json returning valid registry JSON",
			allowPrivateIPs: true,
			expectedType:    RegistryTypeURL,
			setupMockServer: func() *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/":
						w.Header().Set("Content-Type", "application/json")
						json.NewEncoder(w).Encode(map[string]interface{}{
							"$schema": "https://example.com/schema.json",
							"version": "1.0.0",
							"meta":    map[string]interface{}{"last_updated": "2025-01-01T00:00:00Z"},
							"data": map[string]interface{}{
								"servers": []interface{}{
									map[string]interface{}{"name": "io.example.test-server"},
								},
							},
						})
					default:
						w.WriteHeader(http.StatusNotFound)
					}
				}))
			},
		},
		{
			name:            "URL without .json but has /v0.1/servers (API endpoint)",
			allowPrivateIPs: true,
			expectedType:    RegistryTypeAPI,
			setupMockServer: func() *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case testAPIEndpoint:
						// Return success for MCP Registry API endpoint
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusOK)
						if r.Method == http.MethodGet {
							// Return proper MCP Registry API response structure
							json.NewEncoder(w).Encode(map[string]interface{}{
								"servers": []interface{}{},
								"metadata": map[string]interface{}{
									"nextCursor": "",
								},
							})
						}
					case "/":
						// Return non-JSON response
						w.Header().Set("Content-Type", "text/html")
						w.WriteHeader(http.StatusOK)
						if r.Method == http.MethodGet {
							w.Write([]byte("<html>API Root</html>"))
						}
					default:
						http.NotFound(w, r)
					}
				}))
			},
		},
		{
			name:            "URL without .json, no valid JSON, no openapi.yaml (defaults to URL)",
			allowPrivateIPs: true,
			expectedType:    RegistryTypeURL,
			setupMockServer: func() *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					// Return 404 for everything
					http.NotFound(w, r)
				}))
			},
		},
	}

	for _, tt := range tests {
		tt := tt // capture range variable
		t.Run(tt.name, func(t *testing.T) {
			// Enable HTTP for test servers that use httptest.NewServer (not TLS)
			// This is needed because the networking client requires HTTPS by default
			if tt.setupMockServer != nil {
				t.Setenv("INSECURE_DISABLE_URL_VALIDATION", "true")
			} else {
				t.Parallel()
			}

			input := tt.input
			expectedCleanPath := tt.expectedCleanPath

			// Setup mock server if needed
			if tt.setupMockServer != nil {
				server := tt.setupMockServer()
				defer server.Close()
				input = server.URL
				expectedCleanPath = server.URL
			}

			registryType, cleanPath := DetectRegistryType(input, tt.allowPrivateIPs)

			assert.Equal(t, tt.expectedType, registryType, "registry type should match")
			if expectedCleanPath != "" {
				assert.Equal(t, expectedCleanPath, cleanPath, "clean path should match")
			}
		})
	}
}

func TestIsValidRegistryJSON(t *testing.T) {
	t.Parallel()

	upstreamWithServer := map[string]interface{}{
		"$schema": "https://example.com/schema.json",
		"version": "1.0.0",
		"meta":    map[string]interface{}{"last_updated": "2025-01-01T00:00:00Z"},
		"data": map[string]interface{}{
			"servers": []interface{}{
				map[string]interface{}{"name": "io.example.test"},
			},
		},
	}

	tests := []struct {
		name             string
		setupServer      func() *httptest.Server
		expectedError    bool
		expectErrMessage string
	}{
		{
			name: "valid upstream registry with servers",
			setupServer: func() *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					json.NewEncoder(w).Encode(upstreamWithServer)
				}))
			},
			expectedError: false,
		},
		{
			name: "invalid JSON - not JSON at all",
			setupServer: func() *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					w.Write([]byte("<html>Not JSON</html>"))
				}))
			},
			expectedError: true,
		},
		{
			name: "server error",
			setupServer: func() *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusInternalServerError)
				}))
			},
			expectedError: true,
		},
		{
			name: "upstream registry with empty servers list",
			setupServer: func() *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					json.NewEncoder(w).Encode(map[string]interface{}{
						"$schema": "https://example.com/schema.json",
						"version": "1.0.0",
						"meta":    map[string]interface{}{},
						"data":    map[string]interface{}{"servers": []interface{}{}},
					})
				}))
			},
			expectedError: true,
		},
		{
			name: "valid upstream registry with skills",
			setupServer: func() *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					json.NewEncoder(w).Encode(map[string]interface{}{
						"$schema": "https://example.com/schema.json",
						"version": "1.0.0",
						"meta":    map[string]interface{}{},
						"data": map[string]interface{}{
							"servers": []interface{}{},
							"skills": []map[string]interface{}{
								{
									"name":        "test-skill",
									"description": "Test skill",
								},
							},
						},
					})
				}))
			},
			expectedError: false,
		},
		{
			name: "legacy registry returns migration hint",
			setupServer: func() *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{
						"version": "1.0.0",
						"servers": {"test": {"image": "test:latest"}}
					}`))
				}))
			},
			expectedError:    true,
			expectErrMessage: "thv registry convert",
		},
	}

	for _, tt := range tests {
		tt := tt // capture range variable
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := tt.setupServer()
			defer server.Close()

			client := &http.Client{}
			err := isValidRegistryJSON(client, server.URL)

			if tt.expectedError {
				require.Error(t, err, "isValidRegistryJSON should return an error")
				if tt.expectErrMessage != "" {
					assert.Contains(t, err.Error(), tt.expectErrMessage)
				}
				return
			}
			assert.NoError(t, err, "isValidRegistryJSON should not return an error")
		})
	}
}

func TestValidateRegistryFileStructure_UpstreamFormat(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		content        string
		expectError    bool
		errMsgContains string
	}{
		{
			name: "valid upstream format with servers",
			content: `{
				"$schema": "https://cdn.mcpregistry.io/schema/v0/registry.json",
				"version": "1.0.0",
				"meta": {"last_updated": "2025-01-01T00:00:00Z"},
				"data": {
					"servers": [
						{
							"name": "io.example.test",
							"description": "Test",
							"packages": [{"registryType": "oci", "identifier": "test:latest", "transport": {"type": "stdio"}}]
						}
					]
				}
			}`,
			expectError: false,
		},
		{
			name: "upstream format with empty servers",
			content: `{
				"$schema": "https://cdn.mcpregistry.io/schema/v0/registry.json",
				"version": "1.0.0",
				"meta": {"last_updated": "2025-01-01T00:00:00Z"},
				"data": {"servers": []}
			}`,
			expectError:    true,
			errMsgContains: "no servers, skills, or plugins",
		},
		{
			name: "legacy format with top-level servers returns migration hint",
			content: `{
				"version": "1.0.0",
				"servers": {"test": {"image": "test:latest"}}
			}`,
			expectError:    true,
			errMsgContains: "thv registry convert",
		},
		{
			name: "legacy format with top-level remote_servers returns migration hint",
			content: `{
				"version": "1.0.0",
				"remote_servers": {"test": {"url": "https://example.com"}}
			}`,
			expectError:    true,
			errMsgContains: "thv registry convert",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			path := tmpDir + "/registry.json"
			require.NoError(t, os.WriteFile(path, []byte(tt.content), 0644))

			err := validateRegistryFileStructure(path)
			if tt.expectError {
				require.Error(t, err)
				if tt.errMsgContains != "" {
					assert.Contains(t, err.Error(), tt.errMsgContains)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestIsValidRegistryJSON_UpstreamFormat(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		body          string
		expectedError bool
	}{
		{
			name: "valid upstream format",
			body: `{
				"$schema": "https://cdn.mcpregistry.io/schema/v0/registry.json",
				"version": "1.0.0",
				"meta": {"last_updated": "2025-01-01T00:00:00Z"},
				"data": {
					"servers": [
						{
							"name": "io.example.test",
							"description": "Test",
							"packages": [{"registryType": "oci", "identifier": "test:latest", "transport": {"type": "stdio"}}]
						}
					]
				}
			}`,
			expectedError: false,
		},
		{
			name: "upstream format with no servers",
			body: `{
				"$schema": "https://cdn.mcpregistry.io/schema/v0/registry.json",
				"version": "1.0.0",
				"meta": {"last_updated": "2025-01-01T00:00:00Z"},
				"data": {"servers": []}
			}`,
			expectedError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()

			client := &http.Client{}
			err := isValidRegistryJSON(client, server.URL)
			if tt.expectedError {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestProbeRegistryURL(t *testing.T) { //nolint:tparallel,paralleltest // Cannot use t.Parallel() on subtests using t.Setenv()
	tests := []struct {
		name            string
		allowPrivateIPs bool
		setupServer     func() *httptest.Server
		expectedType    string
	}{
		{
			name:            "valid registry JSON - should return RegistryTypeURL",
			allowPrivateIPs: true,
			setupServer: func() *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/":
						w.Header().Set("Content-Type", "application/json")
						json.NewEncoder(w).Encode(map[string]interface{}{
							"$schema": "https://example.com/schema.json",
							"version": "1.0.0",
							"meta":    map[string]interface{}{},
							"data": map[string]interface{}{
								"servers": []interface{}{
									map[string]interface{}{"name": "io.example.test-server"},
								},
							},
						})
					default:
						w.WriteHeader(http.StatusNotFound)
					}
				}))
			},
			expectedType: RegistryTypeURL,
		},
		{
			name:            "API with /v0.1/servers - should return RegistryTypeAPI",
			allowPrivateIPs: true,
			setupServer: func() *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case testAPIEndpoint:
						// Support GET with proper API response structure
						if r.Method == http.MethodGet {
							w.Header().Set("Content-Type", "application/json")
							w.WriteHeader(http.StatusOK)
							// Return proper MCP Registry API response structure
							json.NewEncoder(w).Encode(map[string]interface{}{
								"servers": []interface{}{},
								"metadata": map[string]interface{}{
									"nextCursor": "",
								},
							})
						} else {
							w.WriteHeader(http.StatusMethodNotAllowed)
						}
					case "/":
						// Return invalid JSON to trigger API endpoint check
						w.Header().Set("Content-Type", "text/html")
						w.WriteHeader(http.StatusOK)
						w.Write([]byte("<html>API</html>"))
					default:
						http.NotFound(w, r)
					}
				}))
			},
			expectedType: RegistryTypeAPI,
		},
		{
			name:            "neither valid JSON nor API - defaults to RegistryTypeURL",
			allowPrivateIPs: true,
			setupServer: func() *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					http.NotFound(w, r)
				}))
			},
			expectedType: RegistryTypeURL,
		},
	}

	for _, tt := range tests {
		tt := tt // capture range variable
		t.Run(tt.name, func(t *testing.T) {
			// Enable HTTP for test servers (all tests in this function use httptest.NewServer)
			// Note: Cannot use t.Parallel() with t.Setenv()
			t.Setenv("INSECURE_DISABLE_URL_VALIDATION", "true")

			server := tt.setupServer()
			defer server.Close()

			result := probeRegistryURL(server.URL, tt.allowPrivateIPs)

			assert.Equal(t, tt.expectedType, result, "probeRegistryURL result should match expected type")
		})
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type trackingReadCloser struct {
	reader         io.Reader
	drained        bool
	closed         bool
	readAfterClose bool
	closeErr       error
}

func (b *trackingReadCloser) Read(p []byte) (int, error) {
	if b.closed {
		b.readAfterClose = true
		return 0, http.ErrBodyReadAfterClose
	}
	n, err := b.reader.Read(p)
	if errors.Is(err, io.EOF) {
		b.drained = true
	}
	return n, err
}

func (b *trackingReadCloser) Close() error {
	b.closed = true
	return b.closeErr
}

func newProbeTestClient(t *testing.T, expectedMethod, bodyContent string, roundTripErr error) (*http.Client, *trackingReadCloser) {
	t.Helper()
	var body *trackingReadCloser
	if roundTripErr == nil {
		body = &trackingReadCloser{reader: strings.NewReader(bodyContent)}
	}
	client := &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			assert.Equal(t, expectedMethod, req.Method)
			if roundTripErr != nil {
				return nil, roundTripErr
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       body,
				Request:    req,
			}, nil
		}),
	}
	return client, body
}

func TestCheckRegistryPrivateIP(t *testing.T) {
	t.Parallel()

	const targetURL = "https://registry.example.com/registry.json"

	tests := []struct {
		name         string
		bodyContent  string
		roundTripErr error
		wantErr      bool
	}{
		{
			name:        "success drains and closes response body",
			bodyContent: `{"version":"1.0.0"}`,
		},
		{
			name:         "private IP error returns RegistryError",
			roundTripErr: errors.New(networking.ErrPrivateIpAddress),
			wantErr:      true,
		},
		{
			name:         "non-private transport error returns nil",
			roundTripErr: errors.New("temporary failure"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client, body := newProbeTestClient(t, http.MethodGet, tt.bodyContent, tt.roundTripErr)
			err := checkRegistryPrivateIP(client, targetURL)

			if body != nil {
				assert.True(t, body.drained, "response body should be drained")
				assert.True(t, body.closed, "response body should be closed")
				assert.False(t, body.readAfterClose, "response body should be drained before closing")
			}

			if !tt.wantErr {
				assert.NoError(t, err)
				return
			}

			var regErr *RegistryError
			require.ErrorAs(t, err, &regErr)
			assert.Equal(t, RegistryTypeURL, regErr.Type)
			assert.Equal(t, targetURL, regErr.URL)
			assert.True(t, regErr.IsUnreachable())
			assert.Contains(t, err.Error(), networking.ErrPrivateIpAddress)
		})
	}
}

func TestCheckRegistryAPIReachable(t *testing.T) {
	t.Parallel()

	const targetURL = "https://registry.example.com/api"

	tests := []struct {
		name         string
		roundTripErr error
		wantErr      bool
	}{
		{
			name: "success drains and closes response body",
		},
		{
			name:         "transport error returns RegistryError",
			roundTripErr: errors.New("connection refused"),
			wantErr:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client, body := newProbeTestClient(t, http.MethodHead, "", tt.roundTripErr)
			err := checkRegistryAPIReachable(client, targetURL)

			if body != nil {
				assert.True(t, body.drained, "response body should be drained")
				assert.True(t, body.closed, "response body should be closed")
				assert.False(t, body.readAfterClose, "response body should be drained before closing")
			}

			if !tt.wantErr {
				assert.NoError(t, err)
				return
			}

			var regErr *RegistryError
			require.ErrorAs(t, err, &regErr)
			assert.Equal(t, RegistryTypeAPI, regErr.Type)
			assert.Equal(t, targetURL, regErr.URL)
			assert.True(t, regErr.IsUnreachable())
		})
	}
}

func TestDrainAndCloseBody(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		makeResp    func() (*http.Response, *trackingReadCloser)
		wantDrained bool
	}{
		{
			name: "nil response",
			makeResp: func() (*http.Response, *trackingReadCloser) {
				return nil, nil
			},
		},
		{
			name: "nil response body",
			makeResp: func() (*http.Response, *trackingReadCloser) {
				return &http.Response{}, nil
			},
		},
		{
			name: "close error still drains and calls close",
			makeResp: func() (*http.Response, *trackingReadCloser) {
				body := &trackingReadCloser{
					reader:   strings.NewReader("payload"),
					closeErr: errors.New("close failed"),
				}
				return &http.Response{Body: body}, body
			},
			wantDrained: true,
		},
		{
			name: "read error still calls close",
			makeResp: func() (*http.Response, *trackingReadCloser) {
				body := &trackingReadCloser{
					reader: iotest.ErrReader(errors.New("read failed")),
				}
				return &http.Response{Body: body}, body
			},
			wantDrained: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			resp, body := tt.makeResp()
			drainAndCloseBody(resp)

			if body != nil {
				assert.Equal(t, tt.wantDrained, body.drained)
				assert.True(t, body.closed)
				assert.False(t, body.readAfterClose)
			}
		})
	}
}

func TestSetRegistryRejectsPrivateIP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		call     func(Provider, string) error
		url      string
		wantType string
	}{
		{
			name: "setRegistryURL rejects private IP",
			call: func(p Provider, u string) error {
				return setRegistryURL(p, u, false)
			},
			url:      "https://127.0.0.1/registry.json",
			wantType: RegistryTypeURL,
		},
		{
			name: "setRegistryAPI rejects private IP",
			call: func(p Provider, u string) error {
				return setRegistryAPI(p, u, false)
			},
			url:      "https://127.0.0.1/api",
			wantType: RegistryTypeAPI,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			provider := NewPathProvider(filepath.Join(t.TempDir(), "config.yaml"))
			_, err := provider.LoadOrCreateConfig()
			require.NoError(t, err)

			err = tt.call(provider, tt.url)
			var regErr *RegistryError
			require.ErrorAs(t, err, &regErr)
			assert.Equal(t, tt.wantType, regErr.Type)
			assert.Equal(t, tt.url, regErr.URL)
			assert.True(t, regErr.IsUnreachable())
		})
	}
}
