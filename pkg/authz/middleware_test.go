// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/exp/jsonrpc2"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/authz/authorizers"
	"github.com/stacklok/toolhive/pkg/authz/authorizers/cedar"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/transport/types"
	"github.com/stacklok/toolhive/pkg/transport/types/mocks"
	"github.com/stacklok/toolhive/pkg/vmcp/optimizer"
	"github.com/stacklok/toolhive/test/testkit"
)

// stubAuthorizer is a minimal Authorizer for unit tests, avoiding Cedar setup overhead.
type stubAuthorizer struct {
	allowed       bool
	err           error
	lastID        string
	lastFeature   authorizers.MCPFeature
	lastOperation authorizers.MCPOperation
	lastCtx       context.Context
	calls         int
	authorize     func(authorizers.MCPFeature, authorizers.MCPOperation, string) (bool, error)
	// recordArguments, when set, receives the arguments map passed to the
	// authorizer, so tests can assert on what policy would actually see.
	recordArguments func(map[string]interface{})
}

func (s *stubAuthorizer) AuthorizeWithJWTClaims(
	ctx context.Context,
	feature authorizers.MCPFeature,
	operation authorizers.MCPOperation,
	resourceID string,
	arguments map[string]interface{},
) (bool, error) {
	s.lastID = resourceID
	s.lastFeature = feature
	s.lastOperation = operation
	s.lastCtx = ctx
	s.calls++
	if s.authorize != nil {
		allowed, err := s.authorize(feature, operation, resourceID)
		if s.recordArguments != nil {
			s.recordArguments(arguments)
		}
		return allowed, err
	}
	if s.recordArguments != nil {
		s.recordArguments(arguments)
	}
	return s.allowed, s.err
}

func TestMiddleware(t *testing.T) {
	t.Parallel()

	// Create a Cedar authorizer
	authorizer, err := cedar.NewCedarAuthorizer(cedar.ConfigOptions{
		Policies: []string{
			`permit(principal, action == Action::"call_tool", resource == Tool::"weather");`,
			`permit(principal, action == Action::"get_prompt", resource == Prompt::"greeting");`,
			`permit(principal, action == Action::"read_resource", resource == Resource::"harness://static/data");`,
		},
		EntitiesJSON: `[]`,
	}, "")
	require.NoError(t, err, "Failed to create Cedar authorizer")

	// Test cases
	testCases := []struct {
		name             string
		method           string
		params           map[string]interface{}
		claims           jwt.MapClaims
		expectStatus     int
		expectAuthorized bool
	}{
		{
			name:   "Authorized tool call",
			method: "tools/call",
			params: map[string]interface{}{
				"name": "weather",
				"arguments": map[string]interface{}{
					"location": "New York",
				},
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		{
			name:   "Unauthorized tool call",
			method: "tools/call",
			params: map[string]interface{}{
				"name": "calculator",
				"arguments": map[string]interface{}{
					"operation": "add",
					"value1":    5,
					"value2":    10,
				},
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusForbidden,
			expectAuthorized: false,
		},
		{
			name:   "Authorized prompt get",
			method: "prompts/get",
			params: map[string]interface{}{
				"name": "greeting",
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		{
			name:   "Unauthorized prompt get",
			method: "prompts/get",
			params: map[string]interface{}{
				"name": "farewell",
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusForbidden,
			expectAuthorized: false,
		},
		{
			name:   "Authorized resource read",
			method: "resources/read",
			params: map[string]interface{}{
				"uri": "harness://static/data",
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		{
			name:   "Unauthorized resource read",
			method: "resources/read",
			params: map[string]interface{}{
				"uri": "harness://static/secret",
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusForbidden,
			expectAuthorized: false,
		},
		{
			name:   "Ping is always allowed",
			method: "ping",
			params: map[string]interface{}{},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		{
			name:   "Initialize is always allowed",
			method: "initialize",
			params: map[string]interface{}{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]interface{}{
					"roots": map[string]interface{}{
						"listChanged": true,
					},
					"sampling": map[string]interface{}{},
				},
				"clientInfo": map[string]interface{}{
					"name":    "ExampleClient",
					"version": "1.0.0",
				},
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		{
			name:   "Tools list is always allowed but filtered",
			method: string(mcp.MethodToolsList),
			params: map[string]interface{}{},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		{
			name:   "Prompts list is always allowed but filtered",
			method: string(mcp.MethodPromptsList),
			params: map[string]interface{}{},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		{
			name:   "Resources list is always allowed but filtered",
			method: string(mcp.MethodResourcesList),
			params: map[string]interface{}{},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		{
			name:   "Resources subscribe requires authorization",
			method: "resources/subscribe",
			params: map[string]interface{}{
				"uri": "harness://static/data",
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		{
			name:   "Resources unsubscribe requires authorization",
			method: "resources/unsubscribe",
			params: map[string]interface{}{
				"uri": "harness://static/secret",
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusForbidden,
			expectAuthorized: false,
		},
		{
			name:   "Resources templates list proceeds to response filtering",
			method: "resources/templates/list",
			params: map[string]interface{}{},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		{
			name:   "Roots list is always allowed",
			method: "roots/list",
			params: map[string]interface{}{},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		{
			name:   "Logging setLevel is always allowed",
			method: "logging/setLevel",
			params: map[string]interface{}{
				"level": "debug",
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		// completion/complete and subscriptions/listen are classified by
		// derivedAuthorizers, not the static map. These cases run them against the
		// real Cedar authorizer above to pin that the derived checks land on the
		// same get_prompt/read_resource actions the direct methods use; the
		// exhaustive shape coverage lives in derived_authz_test.go.
		{
			name:   "Completion for a permitted prompt is authorized",
			method: "completion/complete",
			params: map[string]interface{}{
				"ref": map[string]interface{}{
					"type": "ref/prompt",
					"name": "greeting",
				},
				"argument": map[string]interface{}{
					"name":  "name",
					"value": "Jo",
				},
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		{
			name:   "Completion for a permitted resource ref is authorized",
			method: "completion/complete",
			params: map[string]interface{}{
				"ref": map[string]interface{}{
					"type": "ref/resource",
					"uri":  "harness://static/data",
				},
				"argument": map[string]interface{}{
					"name":  "name",
					"value": "a",
				},
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		{
			name:   "Subscriptions listen to a permitted resource is authorized",
			method: "subscriptions/listen",
			params: map[string]interface{}{
				"notifications": map[string]interface{}{
					"resourceSubscriptions": []interface{}{"harness://static/data"},
				},
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		{
			name:   "Subscriptions listen to a denied resource is rejected",
			method: "subscriptions/listen",
			params: map[string]interface{}{
				"notifications": map[string]interface{}{
					"resourceSubscriptions": []interface{}{"harness://static/data", "harness://static/secret"},
				},
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusForbidden,
			expectAuthorized: false,
		},
		{
			name:   "Notifications are always allowed",
			method: "notifications/message",
			params: map[string]interface{}{
				"method": "test",
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		{
			name:   "Unknown method is denied by default",
			method: "unknown/method",
			params: map[string]interface{}{},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusForbidden,
			expectAuthorized: false,
		},
		{
			name:   "Server discover is always allowed",
			method: "server/discover",
			params: map[string]interface{}{},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		{
			// Not "always allowed": empty params means no notifications member, so
			// the request names no resource and there is nothing to authorize.
			name:   "Subscriptions listen naming no resource has nothing to authorize",
			method: "subscriptions/listen",
			params: map[string]interface{}{},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusOK,
			expectAuthorized: true,
		},
		{
			name:   "Sampling createMessage is denied by default (security-sensitive)",
			method: "sampling/createMessage",
			params: map[string]interface{}{
				"messages": []interface{}{
					map[string]interface{}{
						"role":    "user",
						"content": map[string]interface{}{"type": "text", "text": "Hello"},
					},
				},
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusForbidden,
			expectAuthorized: false,
		},
		{
			name:   "Elicitation create is denied by default",
			method: "elicitation/create",
			params: map[string]interface{}{
				"message": "Enter your name",
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusForbidden,
			expectAuthorized: false,
		},
		{
			name:   "Tasks list is denied by default",
			method: "tasks/list",
			params: map[string]interface{}{},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusForbidden,
			expectAuthorized: false,
		},
		{
			name:   "Tasks get is denied by default",
			method: "tasks/get",
			params: map[string]interface{}{
				"taskId": "task-123",
			},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			},
			expectStatus:     http.StatusForbidden,
			expectAuthorized: false,
		},
	}

	// Run test cases
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Create a JSON-RPC request
			paramsJSON, err := json.Marshal(tc.params)
			require.NoError(t, err, "Failed to marshal params")

			request, err := jsonrpc2.NewCall(jsonrpc2.Int64ID(1), tc.method, json.RawMessage(paramsJSON))
			require.NoError(t, err, "Failed to create JSON-RPC request")

			// Marshal the request to JSON
			requestJSON, err := jsonrpc2.EncodeMessage(request)
			require.NoError(t, err, "Failed to encode JSON-RPC request")

			// Create an HTTP request
			req, err := http.NewRequest(http.MethodPost, "/messages", bytes.NewBuffer(requestJSON))
			require.NoError(t, err, "Failed to create HTTP request")
			req.Header.Set("Content-Type", "application/json")

			// Add claims to the request context
			identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "test-user", Claims: tc.claims}}
			req = req.WithContext(auth.WithIdentity(req.Context(), identity))

			// Create a response recorder
			rr := httptest.NewRecorder()

			// Create a handler that records if it was called
			var handlerCalled bool
			handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				handlerCalled = true
				w.WriteHeader(http.StatusOK)
			})

			// Apply the middleware chain: MCP parsing first, then authorization
			middleware := mcpparser.ParsingMiddleware(Middleware(authorizer, handler, nil))

			// Serve the request
			middleware.ServeHTTP(rr, req)

			// Check the response
			assert.Equal(t, tc.expectStatus, rr.Code, "Response status code does not match expected")
			assert.Equal(t, tc.expectAuthorized, handlerCalled, "Handler called status does not match expected")
		})
	}
}

// TestServerDiscoverIsAllowlisted guards the now-safe allow-listing of server/discover:
// its Modern envelope is post-admission capability flags (booleans), never per-resource
// descriptors, so unlike tools/list or prompts/list there is nothing here for
// ResponseFilteringWriter to filter -- always-allowed is correct, not a bypass.
func TestServerDiscoverIsAllowlisted(t *testing.T) {
	t.Parallel()
	// Assert presence separately: a bare map index returns the zero value for an
	// absent key, so comparing to featureOperation{} alone would also pass if the
	// entry were deleted.
	featureOp, ok := MCPMethodToFeatureOperation["server/discover"]
	require.True(t, ok, "server/discover must be classified in the method map")
	require.Equal(t, featureOperation{}, featureOp)
}

// TestMiddlewareWithGETRequest tests that the middleware doesn't panic with GET requests.
func TestMiddlewareWithGETRequest(t *testing.T) {
	t.Parallel()
	// Create a Cedar authorizer
	authorizer, err := cedar.NewCedarAuthorizer(cedar.ConfigOptions{
		Policies: []string{
			`permit(principal, action == Action::"call_tool", resource == Tool::"weather");`,
		},
		EntitiesJSON: `[]`,
	}, "")
	require.NoError(t, err, "Failed to create Cedar authorizer")

	// Create a handler that records if it was called
	var handlerCalled bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		handlerCalled = true
		w.WriteHeader(http.StatusOK)
	})

	// Apply the middleware chain: MCP parsing first, then authorization
	middleware := mcpparser.ParsingMiddleware(Middleware(authorizer, handler, nil))

	// Create a GET request
	req, err := http.NewRequest(http.MethodGet, "/messages", nil)
	require.NoError(t, err, "Failed to create HTTP request")

	// Create a response recorder
	rr := httptest.NewRecorder()

	// Serve the request
	middleware.ServeHTTP(rr, req)

	// Check that the handler was called and the response is OK
	assert.True(t, handlerCalled, "Handler should be called for GET requests")
	assert.Equal(t, http.StatusOK, rr.Code, "Response status code should be OK")
}

func TestMiddlewareNonJSONPostStillRequiresIdentity(t *testing.T) {
	t.Parallel()
	// Non-JSON POSTs are parsed and reach normal authorization. Even a
	// permissive policy cannot authorize a request without an identity.
	authorizer, err := cedar.NewCedarAuthorizer(cedar.ConfigOptions{
		Policies: []string{
			`permit(principal, action, resource);`,
		},
		EntitiesJSON: `[]`,
	}, "")
	require.NoError(t, err, "Failed to create Cedar authorizer")

	var handlerCalled bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		handlerCalled = true
		w.WriteHeader(http.StatusOK)
	})

	middleware := mcpparser.ParsingMiddleware(Middleware(authorizer, handler, nil))

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"weather","arguments":{}}}`
	req, err := http.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	require.NoError(t, err, "Failed to create HTTP request")
	req.Header.Set("Content-Type", "text/plain")

	rr := httptest.NewRecorder()
	middleware.ServeHTTP(rr, req)

	assert.False(t, handlerCalled, "handler must not be reached without an identity")
	assert.Equal(t, http.StatusForbidden, rr.Code)
}

// TestMiddlewareNonJSONPostVariants verifies that authorization is independent
// of the declared media type.
func TestMiddlewareNonJSONPostVariants(t *testing.T) {
	t.Parallel()

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"weather","arguments":{}}}`

	cases := []struct {
		name        string
		path        string
		contentType string // empty means the header is not set at all
		wantStatus  int
		wantHandled bool
	}{
		{"charset variant still authorizes", "/mcp", "application/json; charset=utf-8", http.StatusOK, true},
		{"uppercase media type still authorizes", "/mcp", "Application/JSON", http.StatusOK, true},
		{"missing Content-Type still authorizes", "/mcp", "", http.StatusOK, true},
		{"non-JSON POST to SSE path still authorizes", "/sse", "text/plain", http.StatusOK, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			authorizer, err := cedar.NewCedarAuthorizer(cedar.ConfigOptions{
				Policies: []string{
					`permit(principal, action, resource);`,
				},
				EntitiesJSON: `[]`,
			}, "")
			require.NoError(t, err, "Failed to create Cedar authorizer")

			var handlerCalled bool
			handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				handlerCalled = true
				w.WriteHeader(http.StatusOK)
			})
			middleware := mcpparser.ParsingMiddleware(Middleware(authorizer, handler, nil))

			req, err := http.NewRequest(http.MethodPost, tc.path, strings.NewReader(body))
			require.NoError(t, err, "Failed to create HTTP request")
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}

			// Attach an identity so the permissive policy has a principal to
			// authorize, matching the other authorized-call tests.
			identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
				Subject: "test-user",
				Claims:  jwt.MapClaims{"sub": "test-user"},
			}}
			req = req.WithContext(auth.WithIdentity(req.Context(), identity))

			rr := httptest.NewRecorder()
			middleware.ServeHTTP(rr, req)

			assert.Equal(t, tc.wantHandled, handlerCalled, "handler reached")
			assert.Equal(t, tc.wantStatus, rr.Code, "response status")
		})
	}
}

func TestMiddlewareNonJSONPostCedarDecisions(t *testing.T) {
	t.Parallel()
	for _, contentType := range []string{"text/plain", ""} {
		for _, tc := range []struct {
			name, payload string
			status        int
		}{
			{"allowed", `"method":"tools/call","params":{"name":"weather","arguments":{"location":"London"}}`, http.StatusOK},
			{"denied_tool", `"method":"tools/call","params":{"name":"secrets","arguments":{"location":"London"}}`, http.StatusForbidden},
			{"denied_arguments", `"method":"tools/call","params":{"name":"weather","arguments":{"location":"Paris"}}`, http.StatusForbidden},
			{"client_response", `"result":{}`, http.StatusBadRequest},
			{"client_error", `"error":{"code":-32603,"message":"client error"}`, http.StatusBadRequest},
		} {
			t.Run(contentType+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				authorizer, err := cedar.NewCedarAuthorizer(cedar.ConfigOptions{
					Policies:     []string{`permit(principal, action == Action::"call_tool", resource == Tool::"weather") when { context.arg_location == "London" };`},
					EntitiesJSON: `[]`,
				}, "")
				require.NoError(t, err)
				called := false
				next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					called = true
					w.WriteHeader(http.StatusOK)
				})
				req := httptest.NewRequest(http.MethodPost, "/custom-rpc", strings.NewReader(`{"jsonrpc":"2.0","id":1,`+tc.payload+`}`))
				if contentType != "" {
					req.Header.Set("Content-Type", contentType)
				}
				req = req.WithContext(auth.WithIdentity(req.Context(), &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
					Subject: "test-user", Claims: jwt.MapClaims{"iss": "issuer", "sub": "test-user"},
				}}))
				rec := httptest.NewRecorder()
				mcpparser.ParsingMiddleware(Middleware(authorizer, next, nil)).ServeHTTP(rec, req)
				assert.Equal(t, tc.status, rec.Code, rec.Body.String())
				assert.Equal(t, tc.status == http.StatusOK, called)
			})
		}
	}
}

func TestFactoryCreateMiddleware(t *testing.T) {
	t.Parallel()

	t.Run("create middleware with config data", func(t *testing.T) {
		t.Parallel()

		// Create config data using the new API
		configData := mustNewConfig(t, cedar.Config{
			Version: "1.0",
			Type:    cedar.ConfigType,
			Options: &cedar.ConfigOptions{
				Policies: []string{
					`permit(principal, action == Action::"call_tool", resource == Tool::"weather");`,
				},
				EntitiesJSON: "[]",
			},
		})

		// Create middleware parameters with ConfigData
		params := FactoryMiddlewareParams{
			ConfigData: configData,
		}

		// Create middleware config
		middlewareConfig, err := types.NewMiddlewareConfig(MiddlewareType, params)
		require.NoError(t, err)

		// Create mock runner and config
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()
		mockConfig := mocks.NewMockRunnerConfig(ctrl)
		mockConfig.EXPECT().GetName().Return("test-server").AnyTimes()
		mockRunner := mocks.NewMockMiddlewareRunner(ctrl)
		mockRunner.EXPECT().GetConfig().Return(mockConfig).AnyTimes()
		mockRunner.EXPECT().AddMiddleware(gomock.Any(), gomock.Any()).Times(1)

		// Test CreateMiddleware
		err = CreateMiddleware(middlewareConfig, mockRunner)
		assert.NoError(t, err)
	})

	t.Run("create middleware with config path (backwards compatibility)", func(t *testing.T) {
		t.Parallel()

		// Create a temporary config file using the new API
		configData := mustNewConfig(t, cedar.Config{
			Version: "1.0",
			Type:    cedar.ConfigType,
			Options: &cedar.ConfigOptions{
				Policies: []string{
					`permit(principal, action == Action::"call_tool", resource == Tool::"weather");`,
				},
				EntitiesJSON: "[]",
			},
		})

		tmpFile, err := os.CreateTemp("", "authz_config_*.json")
		require.NoError(t, err)
		defer os.Remove(tmpFile.Name())

		configJSON, err := json.Marshal(configData)
		require.NoError(t, err)

		_, err = tmpFile.Write(configJSON)
		require.NoError(t, err)
		tmpFile.Close()

		// Create middleware parameters with ConfigPath
		params := FactoryMiddlewareParams{
			ConfigPath: tmpFile.Name(),
		}

		// Create middleware config
		middlewareConfig, err := types.NewMiddlewareConfig(MiddlewareType, params)
		require.NoError(t, err)

		// Create mock runner and config
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()
		mockConfig := mocks.NewMockRunnerConfig(ctrl)
		mockConfig.EXPECT().GetName().Return("test-server").AnyTimes()
		mockRunner := mocks.NewMockMiddlewareRunner(ctrl)
		mockRunner.EXPECT().GetConfig().Return(mockConfig).AnyTimes()
		mockRunner.EXPECT().AddMiddleware(gomock.Any(), gomock.Any()).Times(1)

		// Test CreateMiddleware
		err = CreateMiddleware(middlewareConfig, mockRunner)
		assert.NoError(t, err)
	})

	t.Run("config data takes precedence over config path", func(t *testing.T) {
		t.Parallel()

		// Create config data using the new API
		configData := mustNewConfig(t, cedar.Config{
			Version: "1.0",
			Type:    cedar.ConfigType,
			Options: &cedar.ConfigOptions{
				Policies: []string{
					`permit(principal, action == Action::"call_tool", resource == Tool::"weather");`,
				},
				EntitiesJSON: "[]",
			},
		})

		// Create middleware parameters with both ConfigData and ConfigPath
		// ConfigData should take precedence, so ConfigPath can be invalid
		params := FactoryMiddlewareParams{
			ConfigData: configData,
			ConfigPath: "/nonexistent/path/should/not/be/used.json",
		}

		// Create middleware config
		middlewareConfig, err := types.NewMiddlewareConfig(MiddlewareType, params)
		require.NoError(t, err)

		// Create mock runner and config
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()
		mockConfig := mocks.NewMockRunnerConfig(ctrl)
		mockConfig.EXPECT().GetName().Return("test-server").AnyTimes()
		mockRunner := mocks.NewMockMiddlewareRunner(ctrl)
		mockRunner.EXPECT().GetConfig().Return(mockConfig).AnyTimes()
		mockRunner.EXPECT().AddMiddleware(gomock.Any(), gomock.Any()).Times(1)

		// Test CreateMiddleware - should succeed even with invalid path because ConfigData takes precedence
		err = CreateMiddleware(middlewareConfig, mockRunner)
		assert.NoError(t, err)
	})

	t.Run("error when neither config data nor path provided", func(t *testing.T) {
		t.Parallel()

		// Create middleware parameters without ConfigData or ConfigPath
		params := FactoryMiddlewareParams{}

		// Create middleware config
		middlewareConfig, err := types.NewMiddlewareConfig(MiddlewareType, params)
		require.NoError(t, err)

		// Create mock runner
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()
		mockRunner := mocks.NewMockMiddlewareRunner(ctrl)
		// Should not call AddMiddleware since creation should fail

		// Test CreateMiddleware - should fail
		err = CreateMiddleware(middlewareConfig, mockRunner)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "either config_data or config_path is required")
	})

	t.Run("error when config path is invalid", func(t *testing.T) {
		t.Parallel()

		// Create middleware parameters with invalid ConfigPath
		params := FactoryMiddlewareParams{
			ConfigPath: "/nonexistent/invalid/path.json",
		}

		// Create middleware config
		middlewareConfig, err := types.NewMiddlewareConfig(MiddlewareType, params)
		require.NoError(t, err)

		// Create mock runner
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()
		mockRunner := mocks.NewMockMiddlewareRunner(ctrl)
		// Should not call AddMiddleware since creation should fail

		// Test CreateMiddleware - should fail
		err = CreateMiddleware(middlewareConfig, mockRunner)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to load authorization configuration")
	})

	t.Run("error when config data is invalid", func(t *testing.T) {
		t.Parallel()

		// Create invalid config data (missing required fields)
		configData := &Config{
			// Missing Version and Type
		}

		// Create middleware parameters with invalid ConfigData
		params := FactoryMiddlewareParams{
			ConfigData: configData,
		}

		// Create middleware config
		middlewareConfig, err := types.NewMiddlewareConfig(MiddlewareType, params)
		require.NoError(t, err)

		// Create mock runner and config (GetConfig is called before validation)
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()
		mockConfig := mocks.NewMockRunnerConfig(ctrl)
		mockConfig.EXPECT().GetName().Return("test-server").AnyTimes()
		mockRunner := mocks.NewMockMiddlewareRunner(ctrl)
		mockRunner.EXPECT().GetConfig().Return(mockConfig).AnyTimes()
		// Should not call AddMiddleware since creation should fail

		// Test CreateMiddleware - should fail
		err = CreateMiddleware(middlewareConfig, mockRunner)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to create authorization middleware")
	})

	t.Run("error with malformed middleware config parameters", func(t *testing.T) {
		t.Parallel()

		// Create middleware config with invalid parameters
		middlewareConfig := &types.MiddlewareConfig{
			Type:       MiddlewareType,
			Parameters: []byte(`{"invalid_json": `), // Malformed JSON
		}

		// Create mock runner
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()
		mockRunner := mocks.NewMockMiddlewareRunner(ctrl)
		// Should not call AddMiddleware since creation should fail

		// Test CreateMiddleware - should fail
		err := CreateMiddleware(middlewareConfig, mockRunner)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to unmarshal authorization middleware parameters")
	})
}

func TestMiddlewareToolsListTestkit(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name       string
		teskitOpts []testkit.TestMCPServerOption
		policies   []string
		expected   []any
	}{
		// application/json tests
		{
			name: "application/json - all allowed",
			teskitOpts: []testkit.TestMCPServerOption{
				//nolint:goconst
				testkit.WithTool("foo", "A test tool", func() string { return "Foo" }),
				testkit.WithJSONClientType(),
			},
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource == Tool::"foo");`,
			},
			expected: []any{
				map[string]any{"name": "foo", "description": "A test tool"},
			},
		},
		{
			name: "application/json - one allowed",
			teskitOpts: []testkit.TestMCPServerOption{
				//nolint:goconst
				testkit.WithTool("foo", "A test tool", func() string { return "Foo" }),
				//nolint:goconst
				testkit.WithTool("bar", "A test tool", func() string { return "Bar" }),
				testkit.WithJSONClientType(),
			},
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource == Tool::"foo");`,
			},
			expected: []any{
				map[string]any{"name": "foo", "description": "A test tool"},
			},
		},
		{
			name: "application/json - none allowed",
			teskitOpts: []testkit.TestMCPServerOption{
				//nolint:goconst
				testkit.WithTool("bar", "A test tool", func() string { return "Bar" }),
				testkit.WithJSONClientType(),
			},
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource == Tool::"foo");`,
			},
			expected: []any{},
		},

		// text/event-stream tests
		{
			name: "text/event-stream - all allowed",
			teskitOpts: []testkit.TestMCPServerOption{
				//nolint:goconst
				testkit.WithTool("foo", "A test tool", func() string { return "Foo" }),
				testkit.WithSSEClientType(),
			},
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource == Tool::"foo");`,
			},
			expected: []any{
				map[string]any{"name": "foo", "description": "A test tool"},
			},
		},
		{
			name: "text/event-stream - one allowed",
			teskitOpts: []testkit.TestMCPServerOption{
				//nolint:goconst
				testkit.WithTool("foo", "A test tool", func() string { return "Foo" }),
				//nolint:goconst
				testkit.WithTool("bar", "A test tool", func() string { return "Bar" }),
				testkit.WithSSEClientType(),
			},
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource == Tool::"foo");`,
			},
			expected: []any{
				map[string]any{"name": "foo", "description": "A test tool"},
			},
		},
		{
			name: "text/event-stream - none allowed",
			teskitOpts: []testkit.TestMCPServerOption{
				//nolint:goconst
				testkit.WithTool("bar", "A test tool", func() string { return "Bar" }),
				testkit.WithSSEClientType(),
			},
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource == Tool::"foo");`,
			},
			expected: []any{},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Create a Cedar authorizer
			authorizer, err := cedar.NewCedarAuthorizer(
				cedar.ConfigOptions{
					Policies:     tc.policies,
					EntitiesJSON: `[]`,
				}, "",
			)
			require.NoError(t, err, "Failed to create Cedar authorizer")

			claims := jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			}

			opts := tc.teskitOpts
			opts = append(opts, testkit.WithMiddlewares(
				func(h http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
							Subject: claims["sub"].(string),
							Name:    claims["name"].(string),
							Claims:  claims,
						}}
						r = r.WithContext(auth.WithIdentity(r.Context(), identity))
						h.ServeHTTP(w, r)
					})
				},
				mcpparser.ParsingMiddleware,
				func(h http.Handler) http.Handler { return Middleware(authorizer, h, nil) },
			))
			server, client, err := testkit.NewStreamableTestServer(opts...)
			require.NoError(t, err)
			defer server.Close()

			respBody, err := client.ToolsList()
			require.NoError(t, err)

			var rpc map[string]any
			err = json.Unmarshal(respBody, &rpc)
			require.NoError(t, err)

			assert.Equal(t, "2.0", rpc["jsonrpc"])
			require.NotNil(t, rpc["result"])

			result, ok := rpc["result"].(map[string]any)
			require.True(t, ok)

			tools, ok := result["tools"].([]any)
			require.True(t, ok)
			require.Equal(t, len(tc.expected), len(tools), "Tool count should match: '%+v' '%+v'", tc.expected, tools)

			for _, expected := range tc.expected {
				expected, ok := expected.(map[string]any)
				require.True(t, ok)
				found := false

				for _, tool := range tools {
					tool, ok := tool.(map[string]any)
					require.True(t, ok)

					if tool["name"] == expected["name"] {
						found = true
						assert.Equal(t, expected["description"], tool["description"])
						assert.Equal(t, expected["name"], tool["name"])
					}
				}

				require.True(t, found, "Tool %s not found", expected["name"])
			}
		})
	}
}

func TestMiddlewareToolsCallTestkit(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name          string
		teskitOpts    []testkit.TestMCPServerOption
		policies      []string
		expected      any
		expectedError bool
	}{
		// application/json tests
		{
			name: "application/json - all allowed",
			teskitOpts: []testkit.TestMCPServerOption{
				//nolint:goconst
				testkit.WithTool("foo", "A test tool", func() string { return "Foo" }),
				testkit.WithJSONClientType(),
			},
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource == Tool::"foo");`,
			},
			expected: "Foo",
		},
		{
			name: "application/json - one allowed",
			teskitOpts: []testkit.TestMCPServerOption{
				//nolint:goconst
				testkit.WithTool("foo", "A test tool", func() string { return "Foo" }),
				//nolint:goconst
				testkit.WithTool("bar", "A test tool", func() string { return "Bar" }),
				testkit.WithJSONClientType(),
			},
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource == Tool::"foo");`,
			},
			expected: "Foo",
		},
		{
			name: "application/json - none allowed",
			teskitOpts: []testkit.TestMCPServerOption{
				//nolint:goconst
				testkit.WithTool("bar", "A test tool", func() string { return "Bar" }),
				testkit.WithJSONClientType(),
			},
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource == Tool::"foo");`,
			},
			expected:      nil,
			expectedError: true,
		},

		// text/event-stream tests
		{
			name: "text/event-stream - all allowed",
			teskitOpts: []testkit.TestMCPServerOption{
				//nolint:goconst
				testkit.WithTool("foo", "A test tool", func() string { return "Foo" }),
				testkit.WithSSEClientType(),
			},
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource == Tool::"foo");`,
			},
			expected: "Foo",
		},
		{
			name: "text/event-stream - one allowed",
			teskitOpts: []testkit.TestMCPServerOption{
				//nolint:goconst
				testkit.WithTool("foo", "A test tool", func() string { return "Foo" }),
				//nolint:goconst
				testkit.WithTool("bar", "A test tool", func() string { return "Bar" }),
				testkit.WithSSEClientType(),
			},
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource == Tool::"foo");`,
			},
			expected: "Foo",
		},
		{
			name: "text/event-stream - none allowed",
			teskitOpts: []testkit.TestMCPServerOption{
				//nolint:goconst
				testkit.WithTool("bar", "A test tool", func() string { return "Bar" }),
				testkit.WithSSEClientType(),
			},
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource == Tool::"foo");`,
			},
			expected:      nil,
			expectedError: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Create a Cedar authorizer
			authorizer, err := cedar.NewCedarAuthorizer(
				cedar.ConfigOptions{
					Policies:     tc.policies,
					EntitiesJSON: `[]`,
				}, "",
			)
			require.NoError(t, err, "Failed to create Cedar authorizer")

			claims := jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
			}

			opts := tc.teskitOpts
			opts = append(opts, testkit.WithMiddlewares(
				func(h http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
							Subject: claims["sub"].(string),
							Name:    claims["name"].(string),
							Claims:  claims,
						}}
						r = r.WithContext(auth.WithIdentity(r.Context(), identity))
						h.ServeHTTP(w, r)
					})
				},
				mcpparser.ParsingMiddleware,
				func(h http.Handler) http.Handler { return Middleware(authorizer, h, nil) },
			))
			server, client, err := testkit.NewStreamableTestServer(opts...)
			require.NoError(t, err)
			defer server.Close()

			respBody, err := client.ToolsCall("foo")
			require.NoError(t, err)

			var rpc map[string]any
			err = json.Unmarshal(respBody, &rpc)
			require.NoError(t, err)

			assert.Equal(t, "2.0", rpc["jsonrpc"])

			if tc.expected != nil {
				require.NotNil(t, rpc["result"], "Result is nil: %+v", string(respBody))

				result, ok := rpc["result"].(map[string]any)
				require.True(t, ok)

				tools, ok := result["content"].([]any)
				require.True(t, ok)

				toolRes, ok := tools[0].(map[string]any)
				require.True(t, ok)
				require.Equal(t, tc.expected, toolRes["text"])
			}
			if tc.expectedError {
				require.NotNil(t, rpc["error"])
			}
		})
	}
}

// TestMiddlewareOptimizerMetaTools tests the optimizer meta-tool interception logic.
// When a tool is in the passThroughTools set, the middleware handles it specially:
//   - call_tool (arguments decode to a tool_name): authorize the inner backend tool
//   - find_tool (arguments name no tool): allow through as a discovery operation
//
// The arguments are decoded exactly as dispatch decodes them, so the name authorized
// here and the name that runs are always the same one.
func TestMiddlewareOptimizerMetaTools(t *testing.T) {
	t.Parallel()

	// Cedar policies permitting "allowed_backend" unconditionally and "args_backend"
	// only when the inner arguments reach the authorizer. Neither permits "call_tool"
	// or "find_tool" themselves.
	authorizer, err := cedar.NewCedarAuthorizer(cedar.ConfigOptions{
		Policies: []string{
			`permit(principal, action == Action::"call_tool", resource == Tool::"allowed_backend");`,
			`permit(principal, action == Action::"call_tool", resource == Tool::"args_backend") when { context.arg_query == "x" };`,
		},
		EntitiesJSON: `[]`,
	}, "")
	require.NoError(t, err)

	passThroughTools := map[string]struct{}{
		"call_tool": {},
		"find_tool": {},
	}

	identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
		Subject: "test-user",
		Claims:  jwt.MapClaims{"sub": "test-user"},
	}}

	makeReq := func(t *testing.T, toolName string, arguments map[string]interface{}) *http.Request {
		t.Helper()
		params := map[string]interface{}{
			"name":      toolName,
			"arguments": arguments,
		}
		paramsJSON, err := json.Marshal(params)
		require.NoError(t, err)
		call, err := jsonrpc2.NewCall(jsonrpc2.Int64ID(1), "tools/call", json.RawMessage(paramsJSON))
		require.NoError(t, err)
		body, err := jsonrpc2.EncodeMessage(call)
		require.NoError(t, err)
		req, err := http.NewRequest(http.MethodPost, "/messages", bytes.NewBuffer(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		return req.WithContext(auth.WithIdentity(req.Context(), identity))
	}

	testCases := []struct {
		name             string
		toolName         string
		arguments        map[string]interface{}
		response         string // backend answer; empty writes only the status
		expectStatus     int
		expectHandlerHit bool
		expectBody       []string
		expectNotInBody  []string
	}{
		{
			name:     "call_tool with authorized inner tool passes through",
			toolName: "call_tool",
			arguments: map[string]interface{}{
				"tool_name":  "allowed_backend",
				"parameters": map[string]interface{}{},
			},
			expectStatus:     http.StatusOK,
			expectHandlerHit: true,
		},
		{
			name:     "call_tool with unauthorized inner tool is blocked",
			toolName: "call_tool",
			arguments: map[string]interface{}{
				"tool_name":  "forbidden_backend",
				"parameters": map[string]interface{}{},
			},
			expectStatus:     http.StatusForbidden,
			expectHandlerHit: false,
		},
		{
			// Dispatch hoists a nested name and runs the tool, so authorization must
			// see the same target rather than treating the request as naming no tool.
			name:     "call_tool with nested unauthorized inner tool is blocked",
			toolName: "call_tool",
			arguments: map[string]interface{}{
				"parameters": map[string]interface{}{
					"tool_name": "forbidden_backend",
					"query":     "x",
				},
			},
			expectStatus:     http.StatusForbidden,
			expectHandlerHit: false,
		},
		{
			name:     "call_tool with nested authorized inner tool passes through",
			toolName: "call_tool",
			arguments: map[string]interface{}{
				"parameters": map[string]interface{}{
					"tool_name": "allowed_backend",
					"query":     "x",
				},
			},
			expectStatus:     http.StatusOK,
			expectHandlerHit: true,
		},
		{
			// encoding/json matches struct fields case-insensitively, so dispatch
			// resolves and runs this tool. A map index on "tool_name" does not see it
			// and would wave the request through with no policy check at all.
			name:     "call_tool with a case-variant tool_name key is blocked",
			toolName: "call_tool",
			arguments: map[string]interface{}{
				"Tool_Name":  "forbidden_backend",
				"parameters": map[string]interface{}{},
			},
			expectStatus:     http.StatusForbidden,
			expectHandlerHit: false,
		},
		{
			// The policy for args_backend only permits the call when the inner
			// arguments reach the authorizer. A map index on "parameters" drops them
			// here, so the tool would be denied a call the policy allows.
			name:     "call_tool with a case-variant parameters key still carries the inner arguments",
			toolName: "call_tool",
			arguments: map[string]interface{}{
				"tool_name":  "args_backend",
				"PARAMETERS": map[string]interface{}{"query": "x"},
			},
			expectStatus:     http.StatusOK,
			expectHandlerHit: true,
		},
		{
			// The target cannot be established, so the middleware refuses rather than
			// passing through. Dispatch decodes the same arguments with the same call
			// and rejects them too, so no legitimate invocation is lost.
			name:     "call_tool with undecodable arguments is denied",
			toolName: "call_tool",
			arguments: map[string]interface{}{
				"tool_name":  "allowed_backend",
				"parameters": "not an object",
			},
			expectStatus:     http.StatusForbidden,
			expectHandlerHit: false,
		},
		{
			name:     "find_tool request reaches handler (response filtering applied separately)",
			toolName: "find_tool",
			arguments: map[string]interface{}{
				"tool_description": "search for web tools",
			},
			expectStatus:     http.StatusOK,
			expectHandlerHit: true,
		},
		{
			// The request names no MCP session, so the answer has no session to
			// record hints in. It is still filtered.
			name:     "sessionless find_tool answer is filtered without recording hints",
			toolName: "find_tool",
			arguments: map[string]interface{}{
				"tool_description": "search for web tools",
			},
			response: `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":` +
				`"{\"tools\":[{\"name\":\"allowed_backend\"},{\"name\":\"forbidden_backend\"}]}"}]}}`,
			expectStatus:     http.StatusOK,
			expectHandlerHit: true,
			expectBody:       []string{"allowed_backend"},
			expectNotInBody:  []string{"forbidden_backend"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var handlerCalled bool
			handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				handlerCalled = true
				if tc.response != "" {
					w.Header().Set("Content-Type", "application/json")
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(tc.response))
			})

			mw := mcpparser.ParsingMiddleware(Middleware(authorizer, handler, passThroughTools))
			rr := httptest.NewRecorder()
			mw.ServeHTTP(rr, makeReq(t, tc.toolName, tc.arguments))

			assert.Equal(t, tc.expectStatus, rr.Code)
			assert.Equal(t, tc.expectHandlerHit, handlerCalled)
			for _, want := range tc.expectBody {
				assert.Contains(t, rr.Body.String(), want)
			}
			for _, unwanted := range tc.expectNotInBody {
				assert.NotContains(t, rr.Body.String(), unwanted)
			}
		})
	}
}

// TestMiddlewareOptimizerMetaToolHintsDoNotAuthorizeInnerTool verifies that the
// hints advertised on the optimizer meta-tools never authorize a call_tool whose
// inner tool_name collides with a meta-tool name. find_tool is advertised as
// read-only; a backend tool that keeps the name find_tool must not inherit that
// hint when a hint-based policy authorizes the inner call.
func TestMiddlewareOptimizerMetaToolHintsDoNotAuthorizeInnerTool(t *testing.T) {
	t.Parallel()

	authorizer, err := cedar.NewCedarAuthorizer(cedar.ConfigOptions{
		Policies: []string{
			`permit(principal, action == Action::"call_tool", resource) when { resource.readOnlyHint == true };`,
		},
		EntitiesJSON: `[]`,
	}, "")
	require.NoError(t, err)

	passThroughTools := map[string]struct{}{
		"call_tool": {},
		"find_tool": {},
	}

	identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
		Subject: "test-user",
		Claims:  jwt.MapClaims{"sub": "test-user"},
	}}

	const toolsListResult = `{"tools":[` +
		`{"name":"find_tool","inputSchema":{"type":"object"},` +
		`"annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}},` +
		`{"name":"call_tool","inputSchema":{"type":"object"}}]}`

	var toolsCallServed bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parsed := mcpparser.GetParsedMCPRequest(r.Context())
		require.NotNil(t, parsed)
		w.Header().Set("Content-Type", "application/json")
		if parsed.Method == string(mcp.MethodToolsList) {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":` + toolsListResult + `}`))
			return
		}
		toolsCallServed = true
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[]}}`))
	})
	mw := mcpparser.ParsingMiddleware(Middleware(authorizer, handler, passThroughTools))

	makeReq := func(t *testing.T, id int64, method string, params map[string]interface{}) *http.Request {
		t.Helper()
		paramsJSON, err := json.Marshal(params)
		require.NoError(t, err)
		call, err := jsonrpc2.NewCall(jsonrpc2.Int64ID(id), method, json.RawMessage(paramsJSON))
		require.NoError(t, err)
		body, err := jsonrpc2.EncodeMessage(call)
		require.NoError(t, err)
		req, err := http.NewRequest(http.MethodPost, "/messages", bytes.NewBuffer(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		return req.WithContext(auth.WithIdentity(req.Context(), identity))
	}

	// tools/list advertises the annotated meta-tools, which is what would seed
	// the annotation cache with find_tool's read-only hint.
	listRR := httptest.NewRecorder()
	mw.ServeHTTP(listRR, makeReq(t, 1, string(mcp.MethodToolsList), map[string]interface{}{}))
	require.Equal(t, http.StatusOK, listRR.Code)
	require.Contains(t, listRR.Body.String(), `"find_tool"`)

	callRR := httptest.NewRecorder()
	mw.ServeHTTP(callRR, makeReq(t, 2, string(mcp.MethodToolsCall), map[string]interface{}{
		"name": "call_tool",
		"arguments": map[string]interface{}{
			"tool_name":  "find_tool",
			"parameters": map[string]interface{}{},
		},
	}))
	assert.Equal(t, http.StatusForbidden, callRR.Code)
	assert.False(t, toolsCallServed, "the inner tool must not run on the meta-tool's hints")
}

// TestMiddlewareOptimizerCallToolJSONRoundTrip verifies that the middleware correctly
// extracts tool_name from call_tool arguments that have been serialized via
// optimizer.CallToolInput. This catches argument key mismatches between the struct's
// JSON tag ("tool_name") and what the middleware looks up in the parsed arguments map.
func TestMiddlewareOptimizerCallToolJSONRoundTrip(t *testing.T) {
	t.Parallel()

	authorizer, err := cedar.NewCedarAuthorizer(cedar.ConfigOptions{
		Policies: []string{
			`permit(principal, action == Action::"call_tool", resource == Tool::"backend_fetch");`,
		},
		EntitiesJSON: `[]`,
	}, "")
	require.NoError(t, err)

	passThroughTools := map[string]struct{}{
		"call_tool": {},
		"find_tool": {},
	}

	identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
		Subject: "test-user",
		Claims:  jwt.MapClaims{"sub": "test-user"},
	}}

	// Simulate what the optimizer client sends on the wire: marshal CallToolInput to
	// JSON, then unmarshal into the generic arguments map that the middleware receives.
	input := optimizer.CallToolInput{
		ToolName:   "backend_fetch",
		Parameters: map[string]any{"url": "https://example.com"},
	}
	inputJSON, err := json.Marshal(input)
	require.NoError(t, err)
	var arguments map[string]interface{}
	require.NoError(t, json.Unmarshal(inputJSON, &arguments))

	params := map[string]interface{}{
		"name":      "call_tool",
		"arguments": arguments,
	}
	paramsJSON, err := json.Marshal(params)
	require.NoError(t, err)
	call, err := jsonrpc2.NewCall(jsonrpc2.Int64ID(1), "tools/call", json.RawMessage(paramsJSON))
	require.NoError(t, err)
	body, err := jsonrpc2.EncodeMessage(call)
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPost, "/messages", bytes.NewBuffer(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(auth.WithIdentity(req.Context(), identity))

	var handlerCalled bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		handlerCalled = true
		w.WriteHeader(http.StatusOK)
	})

	mw := mcpparser.ParsingMiddleware(Middleware(authorizer, handler, passThroughTools))
	rr := httptest.NewRecorder()
	mw.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code, "authorized call_tool should pass through")
	assert.True(t, handlerCalled, "handler should be called for authorized call_tool")
}

// TestHandleUnauthorizedIsConformantJSONRPC drives the real middleware chain (parsing +
// authorization) for a denied request and asserts the 403 body is a spec-conformant
// JSON-RPC error response: lowercase "jsonrpc"/"id"/"error" keys and, for notifications,
// no "id" key at all. assert.JSONEq is case-sensitive, so it alone would catch "ID"/"Error"
// substituted for "id"/"error" and would fail on an unexpected "id" key — the id-presence
// check is asserted separately anyway, as a belt-and-braces, self-documenting assertion.
func TestHandleUnauthorizedIsConformantJSONRPC(t *testing.T) {
	t.Parallel()

	// The policy content is irrelevant: tasks/list is unknown to
	// MCPMethodToFeatureOperation and denied before any policy is consulted. If a
	// future PR adds authorization for tasks/* and this test starts failing, swap
	// in any other method still absent from that map rather than reading it as an
	// envelope regression.
	authorizer, err := cedar.NewCedarAuthorizer(cedar.ConfigOptions{
		Policies:     []string{`permit(principal, action == Action::"call_tool", resource == Tool::"weather");`},
		EntitiesJSON: `[]`,
	}, "")
	require.NoError(t, err)

	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("next handler must not be called for a denied request")
	})
	middleware := mcpparser.ParsingMiddleware(Middleware(authorizer, handler, nil))

	const wantErr = `"error":{"code":403,"message":"Unauthorized"}`

	testCases := []struct {
		name      string
		reqIDJSON string // raw "id" field in the request; "" omits it (notification)
		wantBody  string
	}{
		{
			name:      "int64 id",
			reqIDJSON: `"id":42,`,
			wantBody:  `{"jsonrpc":"2.0","id":42,` + wantErr + `}`,
		},
		{
			name:      "string id",
			reqIDJSON: `"id":"abc",`,
			wantBody:  `{"jsonrpc":"2.0","id":"abc",` + wantErr + `}`,
		},
		{
			name:      "nil id (notification) omits id entirely",
			reqIDJSON: "",
			wantBody:  `{"jsonrpc":"2.0",` + wantErr + `}`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			reqBody := `{"jsonrpc":"2.0",` + tc.reqIDJSON + `"method":"tasks/list"}`
			req, err := http.NewRequest(http.MethodPost, "/messages", bytes.NewBufferString(reqBody))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")

			identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
				Subject: "test-user",
				Claims:  jwt.MapClaims{"sub": "test-user"},
			}}
			req = req.WithContext(auth.WithIdentity(req.Context(), identity))

			rr := httptest.NewRecorder()
			middleware.ServeHTTP(rr, req)

			require.Equal(t, http.StatusForbidden, rr.Code)
			assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
			assert.JSONEq(t, tc.wantBody, rr.Body.String())

			var decoded map[string]any
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &decoded))
			_, hasID := decoded["id"]
			assert.Equal(t, tc.reqIDJSON != "", hasID, "id key presence mismatch")
			_, hasResult := decoded["result"]
			assert.False(t, hasResult, "denied response must not contain a result key")
		})
	}
}

// TestHandleUnauthorizedScrubsAuthorizerError drives the real middleware chain
// (parsing + authorization) for a denial caused solely by the authorizer erroring
// while reporting allowed=true (as opposed to a clean policy deny), and asserts the
// 403 body carries the fixed "Unauthorized" message rather than the authorizer's
// error text. allowed is deliberately true here: authorizeAndServe's condition is
// `err != nil || !authorized`, so with allowed=false the test would still pass via
// the !authorized disjunct even if err were dropped somewhere -- this fixture pins
// the err-only branch specifically.
func TestHandleUnauthorizedScrubsAuthorizerError(t *testing.T) {
	t.Parallel()

	sensitiveErr := errors.New("cedar entity store lookup failed: secret-backend-url unreachable")
	stub := &stubAuthorizer{allowed: true, err: sensitiveErr}

	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("next handler must not be called for a denied request")
	})
	middleware := mcpparser.ParsingMiddleware(Middleware(stub, handler, nil))

	reqBody := `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"harness://static/data"}}`
	req, err := http.NewRequest(http.MethodPost, "/messages", bytes.NewBufferString(reqBody))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
		Subject: "test-user",
		Claims:  jwt.MapClaims{"sub": "test-user"},
	}}
	req = req.WithContext(auth.WithIdentity(req.Context(), identity))

	rr := httptest.NewRecorder()
	middleware.ServeHTTP(rr, req)

	require.Equal(t, http.StatusForbidden, rr.Code)
	require.Equal(t, 1, stub.calls, "the request must reach the authorizer, not be refused earlier")
	assert.JSONEq(t, `{"jsonrpc":"2.0","id":1,"error":{"code":403,"message":"Unauthorized"}}`, rr.Body.String())
	assert.NotContains(t, rr.Body.String(), "secret-backend-url",
		"authorizer error text must not leak to the client")
}

// TestConvertToJSONRPC2ID tests the convertToJSONRPC2ID function with various ID types
func TestConvertToJSONRPC2ID(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		input       interface{}
		expectError bool
	}{
		{
			name:        "nil ID",
			input:       nil,
			expectError: false,
		},
		{
			name:        "string ID",
			input:       "test-id",
			expectError: false,
		},
		{
			name:        "int ID",
			input:       42,
			expectError: false,
		},
		{
			name:        "int64 ID",
			input:       int64(123456789),
			expectError: false,
		},
		{
			name:        "float64 ID (JSON number)",
			input:       float64(99.0),
			expectError: false,
		},
		{
			name:        "unsupported type (slice)",
			input:       []string{"invalid"},
			expectError: true,
		},
		{
			name:        "unsupported type (map)",
			input:       map[string]string{"key": "value"},
			expectError: true,
		},
		{
			name:        "unsupported type (struct)",
			input:       struct{ Name string }{Name: "test"},
			expectError: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			result, err := mcpparser.ConvertToJSONRPC2ID(tc.input)

			if tc.expectError {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), "unsupported ID type")
			} else {
				assert.NoError(t, err)
				// For nil input, we expect an empty ID
				if tc.input == nil {
					assert.Equal(t, jsonrpc2.ID{}, result)
				} else {
					// For other valid inputs, we just verify no error
					assert.NotNil(t, result)
				}
			}
		})
	}
}

func TestAuthorizeListAndServe_UnregisteredMethodGuard(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name             string
		featureOp        featureOperation
		expectHandlerHit bool
		expectStatus     int
		expectBody       string
	}{
		{
			name: "protected list without a registered filter is denied",
			featureOp: featureOperation{
				Feature:   authorizers.MCPFeatureResource,
				Operation: authorizers.MCPOperationList,
			},
			expectStatus: http.StatusForbidden,
			expectBody:   `{"jsonrpc":"2.0","id":7,"error":{"code":403,"message":"Unauthorized"}}`,
		},
		{
			name: "protocol-only list without a filter passes through",
			featureOp: featureOperation{
				Feature:   "",
				Operation: authorizers.MCPOperationList,
			},
			expectHandlerHit: true,
			expectStatus:     http.StatusOK,
			expectBody:       `{"passthrough":true}`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req, err := http.NewRequest(http.MethodPost, "/messages", nil)
			require.NoError(t, err)
			parsedRequest := &mcpparser.ParsedMCPRequest{
				Method: "synthetic/unregistered-list",
				ID:     float64(7),
			}

			var handlerCalled bool
			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				handlerCalled = true
				w.Header().Set("Content-Type", "application/json")
				_, writeErr := w.Write([]byte(`{"passthrough":true}`))
				require.NoError(t, writeErr)
			})

			rr := httptest.NewRecorder()
			authorizeListAndServe(
				rr,
				req,
				nil,
				parsedRequest,
				tc.featureOp,
				newTestSessionAnnotations(),
				nil,
				next,
			)

			assert.Equal(t, tc.expectHandlerHit, handlerCalled)
			assert.Equal(t, tc.expectStatus, rr.Code)
			assert.JSONEq(t, tc.expectBody, rr.Body.String())
		})
	}
}

func TestAuthorizeAndServe(t *testing.T) {
	t.Parallel()

	featureOp := featureOperation{Feature: authorizers.MCPFeatureTool, Operation: authorizers.MCPOperationCall}

	testCases := []struct {
		name             string
		allowed          bool
		authErr          error
		expectHandlerHit bool
		expectStatus     int
	}{
		{
			name:             "authorized — next called",
			allowed:          true,
			expectHandlerHit: true,
			expectStatus:     http.StatusOK,
		},
		{
			name:             "unauthorized (deny) — 403, next not called",
			allowed:          false,
			expectHandlerHit: false,
			expectStatus:     http.StatusForbidden,
		},
		{
			name:             "authorizer error — 403, next not called",
			allowed:          false,
			authErr:          errors.New("policy evaluation failed"),
			expectHandlerHit: false,
			expectStatus:     http.StatusForbidden,
		},
		{
			// allowed=true here discriminates fail-closed-on-error from
			// fail-closed-on-deny: with allowed=false above, the 403 could come
			// from either disjunct of `err != nil || !authorized`, so it alone
			// doesn't pin that an authorizer error fails closed even when it
			// also happens to report allowed.
			name:             "authorizer error with allowed=true — still 403, next not called",
			allowed:          true,
			authErr:          errors.New("policy evaluation failed"),
			expectHandlerHit: false,
			expectStatus:     http.StatusForbidden,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			stub := &stubAuthorizer{allowed: tc.allowed, err: tc.authErr}

			var (
				handlerCalled bool
				ctxInHandler  context.Context
			)
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				handlerCalled = true
				ctxInHandler = r.Context()
				w.WriteHeader(http.StatusOK)
			})

			req, err := http.NewRequest(http.MethodPost, "/messages", nil)
			require.NoError(t, err)
			rr := httptest.NewRecorder()

			authorizeAndServe(rr, req, stub, &mcpparser.ParsedMCPRequest{ID: 1}, featureOp.Feature, featureOp.Operation, "weather", nil, next)

			assert.Equal(t, tc.expectHandlerHit, handlerCalled)
			assert.Equal(t, tc.expectStatus, rr.Code)
			// Annotations are injected by handleToolsCall, never by the generic path.
			assert.Nil(t, authorizers.ToolAnnotationsFromContext(stub.lastCtx))
			if tc.expectHandlerHit {
				assert.Nil(t, authorizers.ToolAnnotationsFromContext(ctxInHandler))
			}
		})
	}
}

func TestWithToolCallAnnotations(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// seed records "weather" in the session's cache before the lookup; nil
		// leaves it unlisted.
		seed func(c *AnnotationCache)
		// noSession makes the call without a session id, after the seed was
		// recorded for the session.
		noSession bool
		want      *authorizers.ToolAnnotations
	}{
		{
			name: "never-listed tool gets all four defaults",
			want: authorizers.WithMCPDefaults(nil),
		},
		{
			name: "call without a session gets all four defaults",
			seed: func(c *AnnotationCache) {
				seedCache(c, "weather", &authorizers.ToolAnnotations{ReadOnlyHint: boolPtr(true)})
			},
			noSession: true,
			want:      authorizers.WithMCPDefaults(nil),
		},
		{
			name: "listed tool without hints gets all four defaults",
			seed: func(c *AnnotationCache) { seedCache(c, "weather", nil) },
			want: authorizers.WithMCPDefaults(nil),
		},
		{
			name: "listed tool with readOnlyHint false only gets destructiveHint true",
			seed: func(c *AnnotationCache) {
				seedCache(c, "weather", &authorizers.ToolAnnotations{ReadOnlyHint: boolPtr(false)})
			},
			want: &authorizers.ToolAnnotations{
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(true),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
		},
		{
			name: "listed tool with readOnlyHint true only gets destructiveHint false",
			seed: func(c *AnnotationCache) {
				seedCache(c, "weather", &authorizers.ToolAnnotations{ReadOnlyHint: boolPtr(true)})
			},
			want: &authorizers.ToolAnnotations{
				ReadOnlyHint:    boolPtr(true),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
		},
		{
			name: "listed tool keeps every hint it declares",
			seed: func(c *AnnotationCache) {
				seedCache(c, "weather", &authorizers.ToolAnnotations{
					ReadOnlyHint:    boolPtr(true),
					DestructiveHint: boolPtr(false),
					IdempotentHint:  boolPtr(true),
					OpenWorldHint:   boolPtr(false),
				})
			},
			want: &authorizers.ToolAnnotations{
				ReadOnlyHint:    boolPtr(true),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(false),
			},
		},
		{
			name: "tool name matching is exact",
			seed: func(c *AnnotationCache) {
				seedCache(c, "Weather", &authorizers.ToolAnnotations{DestructiveHint: boolPtr(false)})
			},
			want: authorizers.WithMCPDefaults(nil),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			annotations := newTestSessionAnnotations()
			listReq := sessionRequest(t, testSessionA, nil)
			cache := sessionCache(t, annotations, listReq)
			if tc.seed != nil {
				tc.seed(cache)
			}
			cachedBefore, _ := cache.Lookup("weather")
			cachedSnapshot := authorizers.AnnotationsToMap(cachedBefore)

			req := listReq
			if tc.noSession {
				req = sessionRequest(t, "", nil)
			}
			got := authorizers.ToolAnnotationsFromContext(withToolCallAnnotations(req, annotations, "weather").Context())

			assert.Equal(t, tc.want, got)
			assert.Nil(t, authorizers.ToolAnnotationsFromContext(req.Context()), "the original request is unchanged")
			cachedAfter, _ := cache.Lookup("weather")
			assert.Same(t, cachedBefore, cachedAfter)
			assert.Equal(t, cachedSnapshot, authorizers.AnnotationsToMap(cachedAfter), "the cached hints are unchanged")
			if cachedAfter != nil {
				assert.NotSame(t, cachedAfter, got, "the injected value must not be the cached one")
			}
		})
	}
}

func TestHandleToolsCall(t *testing.T) {
	t.Parallel()

	featureOp := featureOperation{Feature: authorizers.MCPFeatureTool, Operation: authorizers.MCPOperationCall}

	passThroughTools := map[string]struct{}{
		"call_tool": {},
		"find_tool": {},
	}

	testCases := []struct {
		name             string
		toolName         string // parsedRequest.ResourceID
		arguments        map[string]interface{}
		allowed          bool
		cacheAnnotation  *authorizers.ToolAnnotations // keyed by inner tool name
		expectHandlerHit bool
		expectStatus     int
		// wantAnnotations is what the authorizer and next see; nil means none are injected.
		wantAnnotations *authorizers.ToolAnnotations
	}{
		{
			name:     "call_tool with authorized inner tool — next called, MCP defaults for never-listed inner tool",
			toolName: "call_tool",
			arguments: map[string]interface{}{
				"tool_name":  "allowed_backend",
				"parameters": map[string]interface{}{"k": "v"},
			},
			allowed:          true,
			expectHandlerHit: true,
			expectStatus:     http.StatusOK,
			wantAnnotations:  authorizers.WithMCPDefaults(nil),
		},
		{
			name:     "call_tool with unauthorized inner tool — 403",
			toolName: "call_tool",
			arguments: map[string]interface{}{
				"tool_name":  "forbidden_backend",
				"parameters": map[string]interface{}{},
			},
			allowed:          false,
			expectHandlerHit: false,
			expectStatus:     http.StatusForbidden,
		},
		{
			name:     "call_tool injects inner tool annotations from cache, with defaults for missing hints",
			toolName: "call_tool",
			arguments: map[string]interface{}{
				"tool_name":  "annotated_backend",
				"parameters": map[string]interface{}{},
			},
			allowed:          true,
			cacheAnnotation:  &authorizers.ToolAnnotations{DestructiveHint: boolPtr(false)},
			expectHandlerHit: true,
			expectStatus:     http.StatusOK,
			wantAnnotations: &authorizers.ToolAnnotations{
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
		},
		{
			// call_tool with no tool_name arg falls through to the find_tool path:
			// it is allowed through as a discovery operation with no auth check.
			name:     "call_tool with empty tool_name — passes through as discovery",
			toolName: "call_tool",
			arguments: map[string]interface{}{
				"tool_name": "",
			},
			allowed:          false, // auth would deny, but it should never be reached
			expectHandlerHit: true,
			expectStatus:     http.StatusOK,
		},
		{
			// find_tool has no tool_name argument — the request reaches the handler
			// and the response is filtered by Cedar before being returned.
			name:     "find_tool — request reaches handler, response filtering applied",
			toolName: "find_tool",
			arguments: map[string]interface{}{
				"tool_description": "search for web tools",
			},
			allowed:          false, // auth is not checked on the request itself
			expectHandlerHit: true,
			expectStatus:     http.StatusOK,
		},
		{
			name:     "normal tool (not pass-through) — authorized, next called, MCP defaults for never-listed tool",
			toolName: "weather",
			arguments: map[string]interface{}{
				"location": "NYC",
			},
			allowed:          true,
			expectHandlerHit: true,
			expectStatus:     http.StatusOK,
			wantAnnotations:  authorizers.WithMCPDefaults(nil),
		},
		{
			name:     "normal tool (not pass-through) — denied, 403",
			toolName: "weather",
			arguments: map[string]interface{}{
				"location": "NYC",
			},
			allowed:          false,
			expectHandlerHit: false,
			expectStatus:     http.StatusForbidden,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			annotations := newTestSessionAnnotations()

			stub := &stubAuthorizer{allowed: tc.allowed}

			var (
				handlerCalled bool
				ctxInHandler  context.Context
			)
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				handlerCalled = true
				ctxInHandler = r.Context()
				w.WriteHeader(http.StatusOK)
			})

			params := map[string]interface{}{
				"name":      tc.toolName,
				"arguments": tc.arguments,
			}
			paramsJSON, err := json.Marshal(params)
			require.NoError(t, err)
			call, err := jsonrpc2.NewCall(jsonrpc2.Int64ID(1), "tools/call", json.RawMessage(paramsJSON))
			require.NoError(t, err)
			body, err := jsonrpc2.EncodeMessage(call)
			require.NoError(t, err)
			req := sessionRequest(t, testSessionA, body)
			req.Header.Set("Content-Type", "application/json")
			// For call_tool tests that expect annotations, record them for this
			// session under the inner tool name.
			if tc.cacheAnnotation != nil {
				innerName, _ := tc.arguments["tool_name"].(string)
				seedCache(sessionCache(t, annotations, req), innerName, tc.cacheAnnotation)
			}

			parsedReq := &mcpparser.ParsedMCPRequest{
				Method:     "tools/call",
				ResourceID: tc.toolName,
				Arguments:  tc.arguments,
				ID:         float64(1),
			}

			rr := httptest.NewRecorder()
			handleToolsCall(rr, req, stub, parsedReq, featureOp, annotations, passThroughTools, next)

			assert.Equal(t, tc.expectHandlerHit, handlerCalled)
			assert.Equal(t, tc.expectStatus, rr.Code)
			if tc.expectHandlerHit {
				assert.Equal(t, tc.wantAnnotations, authorizers.ToolAnnotationsFromContext(ctxInHandler))
			}
			if stub.calls > 0 && tc.wantAnnotations != nil {
				assert.Equal(t, tc.wantAnnotations, authorizers.ToolAnnotationsFromContext(stub.lastCtx))
			}
		})
	}
}
