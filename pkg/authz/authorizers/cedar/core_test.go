// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package cedar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
	"github.com/stacklok/toolhive/pkg/authz/authorizers"
)

// makeUnsignedJWT creates a JWT with the given claims using the "none" algorithm.
// This is only used in tests; the production code parses without verification.
func makeUnsignedJWT(claims jwt.MapClaims) string {
	token := jwt.NewWithClaims(jwt.SigningMethodNone, claims)
	signed, err := token.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		panic("makeUnsignedJWT: " + err.Error())
	}
	return signed
}

// TestNewCedarAuthorizer tests the creation of a new Cedar authorizer with different configurations.
func TestNewCedarAuthorizer(t *testing.T) {
	t.Parallel()

	// Test cases
	testCases := []struct {
		name              string
		policies          []string
		entitiesJSON      string
		roleClaimName     string
		serverName        string
		expectError       bool
		errorType         error
		wantRoleClaimName string
		wantServerName    string
	}{
		{
			name:         "Valid policy and empty entities",
			policies:     []string{`permit(principal, action, resource);`},
			entitiesJSON: `[]`,
			expectError:  false,
		},
		{
			name:         "Multiple valid policies",
			policies:     []string{`permit(principal, action, resource);`, `forbid(principal, action, resource);`},
			entitiesJSON: `[]`,
			expectError:  false,
		},
		{
			name:         "Invalid policy",
			policies:     []string{`invalid policy syntax`},
			entitiesJSON: `[]`,
			expectError:  true,
			errorType:    ErrInvalidPolicy,
		},
		{
			name:         "Policy entry with multiple statements is rejected",
			policies:     []string{`permit(principal, action, resource); forbid(principal, action, resource);`},
			entitiesJSON: `[]`,
			expectError:  true,
			errorType:    ErrInvalidPolicy,
		},
		{
			name:         "Policy entry with trailing garbage after semicolon is rejected",
			policies:     []string{`permit(principal, action, resource); trailing garbage`},
			entitiesJSON: `[]`,
			expectError:  true,
			errorType:    ErrInvalidPolicy,
		},
		{
			name:         "Empty string policy entry is rejected",
			policies:     []string{``},
			entitiesJSON: `[]`,
			expectError:  true,
			errorType:    ErrInvalidPolicy,
		},
		{
			name:         "Comment-only policy entry is rejected",
			policies:     []string{`// only a comment`},
			entitiesJSON: `[]`,
			expectError:  true,
			errorType:    ErrInvalidPolicy,
		},
		{
			name: "Single policy with semicolons in strings and comments is accepted",
			policies: []string{
				`/* ; */ permit(principal == Client::"a;b", action, resource) when { context.claim_note == "x;\"y;z" }; // trailing ;`,
			},
			entitiesJSON: `[]`,
			expectError:  false,
		},
		{
			name:         "No policies",
			policies:     []string{},
			entitiesJSON: `[]`,
			expectError:  true,
			errorType:    ErrNoPolicies,
		},
		{
			name:         "Invalid entities JSON",
			policies:     []string{`permit(principal, action, resource);`},
			entitiesJSON: `invalid json`,
			expectError:  true,
		},
		{
			name:         "Valid policy and valid entities",
			policies:     []string{`permit(principal, action, resource);`},
			entitiesJSON: `[{"uid": {"type": "User", "id": "alice"}, "attrs": {}, "parents": []}]`,
			expectError:  false,
		},
		{
			name:              "Stores configured role claim",
			policies:          []string{`permit(principal, action, resource);`},
			entitiesJSON:      `[]`,
			roleClaimName:     "roles",
			expectError:       false,
			wantRoleClaimName: "roles",
		},
		{
			name:              "Stores URI-style role claim",
			policies:          []string{`permit(principal, action, resource);`},
			entitiesJSON:      `[]`,
			roleClaimName:     "https://example.com/roles",
			expectError:       false,
			wantRoleClaimName: "https://example.com/roles",
		},
		{
			name:           "Stores server name",
			policies:       []string{`permit(principal, action, resource);`},
			entitiesJSON:   `[]`,
			serverName:     "my-mcp-server",
			expectError:    false,
			wantServerName: "my-mcp-server",
		},
	}

	// Run test cases
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Create a Cedar authorizer
			authorizer, err := NewCedarAuthorizer(ConfigOptions{
				Policies:      tc.policies,
				EntitiesJSON:  tc.entitiesJSON,
				RoleClaimName: tc.roleClaimName,
			}, tc.serverName)

			// Check error expectations
			if tc.expectError {
				assert.Error(t, err, "Expected an error but got none")
				if tc.errorType != nil {
					assert.ErrorIs(t, err, tc.errorType, "Expected error type %v but got %v", tc.errorType, err)
				}
				assert.Nil(t, authorizer, "Expected nil authorizer when error occurs")
			} else {
				assert.NoError(t, err, "Unexpected error: %v", err)
				require.NotNil(t, authorizer, "Cedar authorizer is nil")

				cedarAuthz, ok := authorizer.(*Authorizer)
				require.True(t, ok)
				assert.Equal(t, tc.wantRoleClaimName, cedarAuthz.roleClaimName)
				assert.Equal(t, tc.wantServerName, cedarAuthz.serverName)
			}
		})
	}
}

// TestAuthorizeWithJWTClaims tests the AuthorizeWithJWTClaims function with different roles in claims.
func TestAuthorizeWithJWTClaims(t *testing.T) {
	t.Parallel()
	// Test cases
	testCases := []struct {
		name             string
		policies         []string
		claims           jwt.MapClaims
		feature          authorizers.MCPFeature
		operation        authorizers.MCPOperation
		resourceID       string
		arguments        map[string]interface{}
		expectAuthorized bool
	}{
		{
			name: "User with correct name can call weather tool",
			policies: []string{`
			permit(
				principal,
				action == Action::"call_tool",
				resource == Tool::"weather"
			)
			when {
				context.claim_name == "John Doe"
			};
			`},
			claims: jwt.MapClaims{
				"sub":   "user123",
				"name":  "John Doe",
				"roles": []string{"user", "reader"},
			},
			feature:          authorizers.MCPFeatureTool,
			operation:        authorizers.MCPOperationCall,
			resourceID:       "weather",
			arguments:        nil,
			expectAuthorized: true,
		},
		{
			name: "User with incorrect name cannot call weather tool",
			policies: []string{`
			permit(
				principal,
				action == Action::"call_tool",
				resource == Tool::"weather"
			)
			when {
				context.claim_name == "John Doe"
			};
			`},
			claims: jwt.MapClaims{
				"sub":   "user123",
				"name":  "Jane Smith",
				"roles": []string{"user", "reader"},
			},
			feature:          authorizers.MCPFeatureTool,
			operation:        authorizers.MCPOperationCall,
			resourceID:       "weather",
			arguments:        nil,
			expectAuthorized: false,
		},
		{
			name: "Admin user can call any tool",
			policies: []string{`
			permit(
				principal,
				action == Action::"call_tool",
				resource
			)
			when {
				context.claim_role == "admin"
			};
			`},
			claims: map[string]interface{}{
				"sub":  "admin123",
				"name": "Admin User",
				"role": "admin",
			},
			feature:          authorizers.MCPFeatureTool,
			operation:        authorizers.MCPOperationCall,
			resourceID:       "any_tool",
			arguments:        nil,
			expectAuthorized: true,
		},
		{
			name: "User with specific argument value can call tool",
			policies: []string{`
			permit(
				principal,
				action == Action::"call_tool",
				resource == Tool::"calculator"
			)
			when {
				context.arg_operation == "add" && context.arg_value1 == 5
			};
			`},
			claims: map[string]interface{}{
				"sub":  "user123",
				"name": "John Doe",
			},
			feature:    authorizers.MCPFeatureTool,
			operation:  authorizers.MCPOperationCall,
			resourceID: "calculator",
			arguments: map[string]interface{}{
				"operation": "add",
				"value1":    5,
				"value2":    10,
			},
			expectAuthorized: true,
		},
		{
			name: "User with specific role in array can access resource",
			policies: []string{`
			permit(
				principal,
				action == Action::"read_resource",
				resource == Resource::"sensitive_data"
			)
			when {
				context.claim_groups.contains("editor")
			};
			`},
			claims: jwt.MapClaims{
				"sub":    "user123",
				"name":   "John Doe",
				"groups": []string{"reader", "editor", "viewer"},
			},
			feature:          authorizers.MCPFeatureResource,
			operation:        authorizers.MCPOperationRead,
			resourceID:       "sensitive_data",
			arguments:        nil,
			expectAuthorized: true,
		},
		{
			name: "Resource entity exposes name attribute for Cedar schema",
			policies: []string{`
			permit(
				principal,
				action == Action::"read_resource",
				resource
			)
			when {
				resource.name == "sensitive_data"
			};
			`},
			claims: jwt.MapClaims{
				"sub": "user123",
			},
			feature:          authorizers.MCPFeatureResource,
			operation:        authorizers.MCPOperationRead,
			resourceID:       "sensitive_data",
			arguments:        nil,
			expectAuthorized: true,
		},
		{
			name: "Resource entity retains uri attribute for backward compat",
			policies: []string{`
			permit(
				principal,
				action == Action::"read_resource",
				resource
			)
			when {
				resource.uri == "sensitive_data"
			};
			`},
			claims: jwt.MapClaims{
				"sub": "user123",
			},
			feature:          authorizers.MCPFeatureResource,
			operation:        authorizers.MCPOperationRead,
			resourceID:       "sensitive_data",
			arguments:        nil,
			expectAuthorized: true,
		},
		{
			name: "Resource name and uri attributes carry the same value",
			policies: []string{`
			permit(
				principal,
				action == Action::"read_resource",
				resource
			)
			when {
				resource.name == resource.uri
			};
			`},
			claims: jwt.MapClaims{
				"sub": "user123",
			},
			feature:          authorizers.MCPFeatureResource,
			operation:        authorizers.MCPOperationRead,
			resourceID:       "sensitive_data",
			arguments:        nil,
			expectAuthorized: true,
		},
		{
			name: "User can get prompt",
			policies: []string{`
			permit(
				principal,
				action == Action::"get_prompt",
				resource == Prompt::"greeting"
			);
			`},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
				"role": "user",
			},
			feature:          authorizers.MCPFeaturePrompt,
			operation:        authorizers.MCPOperationGet,
			resourceID:       "greeting",
			arguments:        nil,
			expectAuthorized: true,
		},
		{
			name: "User can list tools",
			policies: []string{`
			permit(
				principal,
				action == Action::"list_tools",
				resource == FeatureType::"tool"
			);
			`},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
				"role": "user",
			},
			feature:          authorizers.MCPFeatureTool,
			operation:        authorizers.MCPOperationList,
			resourceID:       "",
			arguments:        nil,
			expectAuthorized: true,
		},
		{
			name: "User can list prompts",
			policies: []string{`
			permit(
				principal,
				action == Action::"list_prompts",
				resource == FeatureType::"prompt"
			);
			`},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
				"role": "user",
			},
			feature:          authorizers.MCPFeaturePrompt,
			operation:        authorizers.MCPOperationList,
			resourceID:       "",
			arguments:        nil,
			expectAuthorized: true,
		},
		{
			name: "User can list resources",
			policies: []string{`
			permit(
				principal,
				action == Action::"list_resources",
				resource == FeatureType::"resource"
			);
			`},
			claims: jwt.MapClaims{
				"sub":  "user123",
				"name": "John Doe",
				"role": "user",
			},
			feature:          authorizers.MCPFeatureResource,
			operation:        authorizers.MCPOperationList,
			resourceID:       "",
			arguments:        nil,
			expectAuthorized: true,
		},
		{
			name: "Delegated access permitted when act claim matches SPIFFE ID pattern",
			policies: []string{`
			permit(
				principal,
				action == Action::"call_tool",
				resource == Tool::"deploy"
			)
			when {
				context.claim_sub == "user@example.com" &&
				context has claim_act &&
				context.claim_act.sub like "spiffe://toolhive.dev/ns/agents/sa/*"
			};
			`},
			claims: jwt.MapClaims{
				"sub": "user@example.com",
				"act": map[string]interface{}{
					"sub": "spiffe://toolhive.dev/ns/agents/sa/devops-agent",
				},
			},
			feature:          authorizers.MCPFeatureTool,
			operation:        authorizers.MCPOperationCall,
			resourceID:       "deploy",
			arguments:        nil,
			expectAuthorized: true,
		},
		{
			name: "Delegated access denied when act claim has wrong SPIFFE ID",
			policies: []string{`
			permit(
				principal,
				action == Action::"call_tool",
				resource == Tool::"deploy"
			)
			when {
				context.claim_sub == "user@example.com" &&
				context has claim_act &&
				context.claim_act.sub like "spiffe://toolhive.dev/ns/agents/sa/*"
			};
			`},
			claims: jwt.MapClaims{
				"sub": "user@example.com",
				"act": map[string]interface{}{
					"sub": "spiffe://evil.example.com/ns/agents/sa/attacker",
				},
			},
			feature:          authorizers.MCPFeatureTool,
			operation:        authorizers.MCPOperationCall,
			resourceID:       "deploy",
			arguments:        nil,
			expectAuthorized: false,
		},
		{
			name: "Forbid delegated access to admin tools when act claim present",
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource);`,
				`forbid(principal, action == Action::"call_tool", resource == Tool::"admin_reset")
				when { context has claim_act };`,
			},
			claims: jwt.MapClaims{
				"sub": "user@example.com",
				"act": map[string]interface{}{
					"sub": "spiffe://toolhive.dev/ns/agents/sa/devops-agent",
				},
			},
			feature:          authorizers.MCPFeatureTool,
			operation:        authorizers.MCPOperationCall,
			resourceID:       "admin_reset",
			arguments:        nil,
			expectAuthorized: false,
		},
		{
			name: "Direct access to admin tools allowed when no act claim",
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource);`,
				`forbid(principal, action == Action::"call_tool", resource == Tool::"admin_reset")
				when { context has claim_act };`,
			},
			claims: jwt.MapClaims{
				"sub": "user@example.com",
			},
			feature:          authorizers.MCPFeatureTool,
			operation:        authorizers.MCPOperationCall,
			resourceID:       "admin_reset",
			arguments:        nil,
			expectAuthorized: true,
		},
		{
			name: "Policy with has operator does not match when act claim absent",
			policies: []string{`
			permit(
				principal,
				action == Action::"call_tool",
				resource == Tool::"deploy"
			)
			when {
				context has claim_act &&
				context.claim_act.sub like "spiffe://toolhive.dev/ns/agents/sa/*"
			};
			`},
			claims: jwt.MapClaims{
				"sub": "user@example.com",
			},
			feature:          authorizers.MCPFeatureTool,
			operation:        authorizers.MCPOperationCall,
			resourceID:       "deploy",
			arguments:        nil,
			expectAuthorized: false,
		},
	}

	// Run test cases
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Create a context
			ctx := context.Background()

			// Create a Cedar authorizer
			authorizer, err := NewCedarAuthorizer(ConfigOptions{
				Policies:     tc.policies,
				EntitiesJSON: `[]`,
			}, "")
			require.NoError(t, err, "Failed to create Cedar authorizer")

			// Create a context with JWT claims
			identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "test-user", Claims: tc.claims}}
			claimsCtx := auth.WithIdentity(ctx, identity)

			// Test authorization
			authorized, err := authorizer.AuthorizeWithJWTClaims(claimsCtx, tc.feature, tc.operation, tc.resourceID, tc.arguments)
			assert.NoError(t, err, "Authorization error")
			assert.Equal(t, tc.expectAuthorized, authorized, "Authorization result does not match expectation")
		})
	}
}

// TestAuthorizeWithJWTClaimsErrors tests error cases for AuthorizeWithJWTClaims.
func TestAuthorizeWithJWTClaimsErrors(t *testing.T) {
	t.Parallel()
	// Create a context
	ctx := context.Background()

	// Create a Cedar authorizer
	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies:     []string{`permit(principal, action, resource);`},
		EntitiesJSON: `[]`,
	}, "")
	require.NoError(t, err, "Failed to create Cedar authorizer")

	// Test cases
	testCases := []struct {
		name        string
		setupCtx    func(context.Context) context.Context
		feature     authorizers.MCPFeature
		operation   authorizers.MCPOperation
		resourceID  string
		arguments   map[string]interface{}
		expectError bool
		errorType   error
	}{
		{
			name: "Missing claims in context",
			setupCtx: func(ctx context.Context) context.Context {
				// Don't add claims to the context
				return ctx
			},
			feature:     authorizers.MCPFeatureTool,
			operation:   authorizers.MCPOperationCall,
			resourceID:  "weather",
			arguments:   nil,
			expectError: true,
			errorType:   ErrMissingPrincipal,
		},
		{
			name: "Missing sub claim",
			setupCtx: func(ctx context.Context) context.Context {
				// Add claims without sub
				claims := jwt.MapClaims{
					"name": "John Doe",
					"role": "user",
				}
				identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "", Claims: claims}}
				return auth.WithIdentity(ctx, identity)
			},
			feature:     authorizers.MCPFeatureTool,
			operation:   authorizers.MCPOperationCall,
			resourceID:  "weather",
			arguments:   nil,
			expectError: true,
			errorType:   ErrMissingPrincipal,
		},
		{
			name: "Empty sub claim",
			setupCtx: func(ctx context.Context) context.Context {
				// Add claims with empty sub
				claims := jwt.MapClaims{
					"sub":  "",
					"name": "John Doe",
					"role": "user",
				}
				identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "", Claims: claims}}
				return auth.WithIdentity(ctx, identity)
			},
			feature:     authorizers.MCPFeatureTool,
			operation:   authorizers.MCPOperationCall,
			resourceID:  "weather",
			arguments:   nil,
			expectError: true,
			errorType:   ErrMissingPrincipal,
		},
		{
			name: "Unsupported feature/operation combination",
			setupCtx: func(ctx context.Context) context.Context {
				// Add valid claims
				claims := jwt.MapClaims{
					"sub":  "user123",
					"name": "John Doe",
					"role": "user",
				}
				identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "user123", Claims: claims}}
				return auth.WithIdentity(ctx, identity)
			},
			feature:     "invalid_feature",
			operation:   "invalid_operation",
			resourceID:  "resource",
			arguments:   nil,
			expectError: true,
		},
	}

	// Run test cases
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Setup context
			testCtx := tc.setupCtx(ctx)

			// Test authorization
			_, err := authorizer.AuthorizeWithJWTClaims(testCtx, tc.feature, tc.operation, tc.resourceID, tc.arguments)
			assert.Error(t, err, "Expected an error")
			if tc.errorType != nil {
				assert.ErrorIs(t, err, tc.errorType, "Expected error type %v but got %v", tc.errorType, err)
			}
		})
	}
}

// TestExtractConfig tests the ExtractConfig function
func TestExtractConfig(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		config      *authorizers.Config
		expectError bool
		errorMsg    string
	}{
		{
			name:        "Nil config",
			config:      nil,
			expectError: true,
			errorMsg:    "config is nil",
		},
		{
			name: "Empty raw config",
			config: &authorizers.Config{
				Version: "1.0",
				Type:    ConfigType,
			},
			expectError: true,
			errorMsg:    "config has no raw data",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			config, err := ExtractConfig(tc.config)

			if tc.expectError {
				assert.Error(t, err)
				if tc.errorMsg != "" {
					assert.Contains(t, err.Error(), tc.errorMsg)
				}
				assert.Nil(t, config)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, config)
		})
	}
}

// TestExtractConfigValid tests ExtractConfig with a valid config
func TestExtractConfigValid(t *testing.T) {
	t.Parallel()

	// Create a valid Cedar config
	cedarConfig := Config{
		Version: "1.0",
		Type:    ConfigType,
		Options: &ConfigOptions{
			Policies:     []string{`permit(principal, action, resource);`},
			EntitiesJSON: "[]",
		},
	}

	// Create an authorizers.Config from it
	authzConfig, err := authorizers.NewConfig(cedarConfig)
	require.NoError(t, err)

	// Extract the Cedar config
	extracted, err := ExtractConfig(authzConfig)
	require.NoError(t, err)
	require.NotNil(t, extracted)
	require.NotNil(t, extracted.Options)
	assert.Equal(t, cedarConfig.Version, extracted.Version)
	assert.Equal(t, cedarConfig.Type, extracted.Type)
	assert.Equal(t, cedarConfig.Options.Policies, extracted.Options.Policies)
}

// TestExtractConfigMissingCedarField tests ExtractConfig with missing cedar field
func TestExtractConfigMissingCedarField(t *testing.T) {
	t.Parallel()

	// Create a config without the cedar field
	authzConfig, err := authorizers.NewConfig(map[string]interface{}{
		"version": "1.0",
		"type":    ConfigType,
		// No "cedar" field
	})
	require.NoError(t, err)

	// Extract should fail
	_, err = ExtractConfig(authzConfig)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "cedar config is nil")
}

// TestFactoryValidateConfig tests the Factory.ValidateConfig method
func TestFactoryValidateConfig(t *testing.T) {
	t.Parallel()

	factory := &Factory{}

	testCases := []struct {
		name        string
		rawConfig   string
		expectError bool
		errorMsg    string
	}{
		{
			name:        "Invalid JSON",
			rawConfig:   `{"invalid`,
			expectError: true,
			errorMsg:    "failed to parse configuration",
		},
		{
			name:        "Missing cedar field",
			rawConfig:   `{"version":"1.0","type":"cedarv1"}`,
			expectError: true,
			errorMsg:    "cedar configuration is required",
		},
		{
			name:        "Empty policies",
			rawConfig:   `{"version":"1.0","type":"cedarv1","cedar":{"policies":[]}}`,
			expectError: true,
			errorMsg:    "at least one policy is required",
		},
		{
			name:        "Valid config",
			rawConfig:   `{"version":"1.0","type":"cedarv1","cedar":{"policies":["permit(principal, action, resource);"]}}`,
			expectError: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := factory.ValidateConfig([]byte(tc.rawConfig))

			if tc.expectError {
				assert.Error(t, err)
				if tc.errorMsg != "" {
					assert.Contains(t, err.Error(), tc.errorMsg)
				}
				return
			}

			assert.NoError(t, err)
		})
	}
}

// TestFactoryCreateAuthorizer tests the Factory.CreateAuthorizer method
func TestFactoryCreateAuthorizer(t *testing.T) {
	t.Parallel()

	factory := &Factory{}

	testCases := []struct {
		name        string
		rawConfig   string
		expectError bool
		errorMsg    string
	}{
		{
			name:        "Invalid JSON",
			rawConfig:   `{"invalid`,
			expectError: true,
			errorMsg:    "failed to parse configuration",
		},
		{
			name:        "Missing cedar field",
			rawConfig:   `{"version":"1.0","type":"cedarv1"}`,
			expectError: true,
			errorMsg:    "cedar configuration is required",
		},
		{
			name:        "Valid config",
			rawConfig:   `{"version":"1.0","type":"cedarv1","cedar":{"policies":["permit(principal, action, resource);"]}}`,
			expectError: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			authorizer, err := factory.CreateAuthorizer([]byte(tc.rawConfig), "testServer")

			if tc.expectError {
				assert.Error(t, err)
				if tc.errorMsg != "" {
					assert.Contains(t, err.Error(), tc.errorMsg)
				}
				assert.Nil(t, authorizer)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, authorizer)

			cedarAuthz, ok := authorizer.(*Authorizer)
			require.True(t, ok)
			assert.Equal(t, "testServer", cedarAuthz.serverName)
		})
	}
}

//nolint:paralleltest,tparallel // Subtests cannot be parallelized as they modify shared authorizer state
func TestUpdatePolicies(t *testing.T) {
	t.Parallel()

	// Create a Cedar authorizer
	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies:     []string{`permit(principal, action, resource);`},
		EntitiesJSON: `[]`,
	}, "")
	require.NoError(t, err)

	// Cast to concrete type to access UpdatePolicies
	cedarAuthorizer, ok := authorizer.(*Authorizer)
	require.True(t, ok)

	testCases := []struct {
		name        string
		policies    []string
		expectError bool
		errorType   error
	}{
		{
			name:        "Empty policies",
			policies:    []string{},
			expectError: true,
			errorType:   ErrNoPolicies,
		},
		{
			name:        "Invalid policy",
			policies:    []string{`invalid policy syntax`},
			expectError: true,
			errorType:   ErrInvalidPolicy,
		},
		{
			name:        "Policy entry with multiple statements is rejected",
			policies:    []string{`permit(principal, action, resource); forbid(principal, action, resource);`},
			expectError: true,
			errorType:   ErrInvalidPolicy,
		},
		{
			name:        "Policy entry with trailing garbage is rejected",
			policies:    []string{`permit(principal, action, resource); trailing garbage`},
			expectError: true,
			errorType:   ErrInvalidPolicy,
		},
		{
			name:        "Comment-only policy entry is rejected",
			policies:    []string{`/* only comment */`},
			expectError: true,
			errorType:   ErrInvalidPolicy,
		},
		{
			name:        "Valid policy",
			policies:    []string{`forbid(principal, action, resource);`},
			expectError: false,
		},
		{
			name:        "Multiple valid policies",
			policies:    []string{`permit(principal, action, resource);`, `forbid(principal == Client::"evil", action, resource);`},
			expectError: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := cedarAuthorizer.UpdatePolicies(tc.policies)

			if tc.expectError {
				assert.Error(t, err)
				if tc.errorType != nil {
					assert.ErrorIs(t, err, tc.errorType)
				}
				return
			}

			assert.NoError(t, err)
		})
	}
}

//nolint:paralleltest,tparallel // Subtests cannot be parallelized as they modify shared authorizer state
func TestUpdateEntities(t *testing.T) {
	t.Parallel()

	// Create a Cedar authorizer
	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies:     []string{`permit(principal, action, resource);`},
		EntitiesJSON: `[]`,
	}, "")
	require.NoError(t, err)

	// Cast to concrete type to access UpdateEntities
	cedarAuthorizer, ok := authorizer.(*Authorizer)
	require.True(t, ok)

	testCases := []struct {
		name         string
		entitiesJSON string
		expectError  bool
	}{
		{
			name:         "Invalid JSON",
			entitiesJSON: `invalid`,
			expectError:  true,
		},
		{
			name:         "Empty array",
			entitiesJSON: `[]`,
			expectError:  false,
		},
		{
			name:         "Valid entities",
			entitiesJSON: `[{"uid": {"type": "User", "id": "alice"}, "attrs": {}, "parents": []}]`,
			expectError:  false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := cedarAuthorizer.UpdateEntities(tc.entitiesJSON)

			if tc.expectError {
				assert.Error(t, err)
				return
			}

			assert.NoError(t, err)
		})
	}
}

// TestEntityOperations tests AddEntity, RemoveEntity, and GetEntity methods
func TestEntityOperations(t *testing.T) {
	t.Parallel()

	// Create a Cedar authorizer
	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies:     []string{`permit(principal, action, resource);`},
		EntitiesJSON: `[]`,
	}, "")
	require.NoError(t, err)

	// Cast to concrete type to access entity methods
	cedarAuthorizer, ok := authorizer.(*Authorizer)
	require.True(t, ok)

	// Get entity factory
	factory := cedarAuthorizer.GetEntityFactory()
	require.NotNil(t, factory)

	// Create a test entity using the factory
	uid, entity := factory.CreatePrincipalEntity("Client", "testuser", map[string]interface{}{
		"name": "Test User",
	})

	// Add entity
	cedarAuthorizer.AddEntity(entity)

	// Get entity
	retrieved, found := cedarAuthorizer.GetEntity(uid)
	assert.True(t, found)
	assert.Equal(t, uid, retrieved.UID)

	// Remove entity
	cedarAuthorizer.RemoveEntity(uid)

	// Verify entity is removed
	_, found = cedarAuthorizer.GetEntity(uid)
	assert.False(t, found)
}

// TestGetEntityNotFound tests GetEntity for a non-existent entity
func TestGetEntityNotFound(t *testing.T) {
	t.Parallel()

	// Create a Cedar authorizer
	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies:     []string{`permit(principal, action, resource);`},
		EntitiesJSON: `[]`,
	}, "")
	require.NoError(t, err)

	// Cast to concrete type
	cedarAuthorizer, ok := authorizer.(*Authorizer)
	require.True(t, ok)

	// Create a UID that doesn't exist
	factory := cedarAuthorizer.GetEntityFactory()
	uid, _ := factory.CreatePrincipalEntity("Client", "nonexistent", nil)

	// Try to get it
	_, found := cedarAuthorizer.GetEntity(uid)
	assert.False(t, found)
}

// TestIsAuthorizedErrors tests error cases for IsAuthorized
func TestIsAuthorizedErrors(t *testing.T) {
	t.Parallel()

	// Create a Cedar authorizer
	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies:     []string{`permit(principal, action, resource);`},
		EntitiesJSON: `[]`,
	}, "")
	require.NoError(t, err)

	// Cast to concrete type
	cedarAuthorizer, ok := authorizer.(*Authorizer)
	require.True(t, ok)

	testCases := []struct {
		name        string
		principal   string
		action      string
		resource    string
		expectError bool
		errorType   error
	}{
		{
			name:        "Empty principal",
			principal:   "",
			action:      "Action::test",
			resource:    "Resource::test",
			expectError: true,
			errorType:   ErrMissingPrincipal,
		},
		{
			name:        "Empty action",
			principal:   "Client::test",
			action:      "",
			resource:    "Resource::test",
			expectError: true,
			errorType:   ErrMissingAction,
		},
		{
			name:        "Empty resource",
			principal:   "Client::test",
			action:      "Action::test",
			resource:    "",
			expectError: true,
			errorType:   ErrMissingResource,
		},
		{
			name:        "Invalid principal format",
			principal:   "invalid",
			action:      "Action::test",
			resource:    "Resource::test",
			expectError: true,
		},
		{
			name:        "Invalid action format",
			principal:   "Client::test",
			action:      "invalid",
			resource:    "Resource::test",
			expectError: true,
		},
		{
			name:        "Invalid resource format",
			principal:   "Client::test",
			action:      "Action::test",
			resource:    "invalid",
			expectError: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := cedarAuthorizer.IsAuthorized(tc.principal, tc.action, tc.resource, nil)

			if tc.expectError {
				assert.Error(t, err)
				if tc.errorType != nil {
					assert.ErrorIs(t, err, tc.errorType)
				}
				return
			}

			assert.NoError(t, err)
		})
	}
}

// TestIsAuthorizedWithEntities tests IsAuthorized with custom entities
func TestIsAuthorizedWithEntities(t *testing.T) {
	t.Parallel()

	// Create a Cedar authorizer with a policy that checks entity attributes
	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies: []string{`
			permit(
				principal,
				action == Action::"call_tool",
				resource
			);
		`},
		EntitiesJSON: `[]`,
	}, "")
	require.NoError(t, err)

	// Cast to concrete type
	cedarAuthorizer, ok := authorizer.(*Authorizer)
	require.True(t, ok)

	// Get factory and create entities
	factory := cedarAuthorizer.GetEntityFactory()
	entities, err := factory.CreateEntitiesForRequest(
		"Client::testuser",
		"Action::call_tool",
		"Tool::weather",
		map[string]interface{}{"name": "Test User"},
		map[string]interface{}{"name": "weather"},
		nil,
		"",
	)
	require.NoError(t, err)

	// Test authorization with custom entities
	authorized, err := cedarAuthorizer.IsAuthorized(
		"Client::testuser",
		"Action::call_tool",
		"Tool::weather",
		map[string]interface{}{},
		entities,
	)
	assert.NoError(t, err)
	assert.True(t, authorized)
}

// TestServerScopedPolicyWithMCPParent verifies end-to-end Cedar evaluation
// with a server-scoped policy. When the authorizer has a serverName, resource
// entities get an MCP parent and `resource in MCP::"<server>"` matches.
// When serverName is empty, the same policy denies because there is no parent.
func TestServerScopedPolicyWithMCPParent(t *testing.T) {
	t.Parallel()

	policy := `permit(
		principal,
		action == Action::"call_tool",
		resource in MCP::"test-server"
	);`

	// The MCP entity must be present in the entity store for Cedar's `in`
	// operator to traverse the parent chain. In production this comes from
	// entities_json managed by the enterprise controller.
	mcpEntity := `[{"uid":{"type":"MCP","id":"test-server"},"parents":[],"attrs":{}}]`

	tests := []struct {
		name       string
		serverName string
		wantAllow  bool
	}{
		{
			name:       "serverName_matches_policy_permits",
			serverName: "test-server",
			wantAllow:  true,
		},
		{
			name:       "empty_serverName_policy_denies",
			serverName: "",
			wantAllow:  false,
		},
		{
			name:       "wrong_serverName_policy_denies",
			serverName: "other-server",
			wantAllow:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			authorizer, err := NewCedarAuthorizer(ConfigOptions{
				Policies:     []string{policy},
				EntitiesJSON: mcpEntity,
			}, tt.serverName)
			require.NoError(t, err)

			identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "testuser", Claims: map[string]interface{}{"sub": "testuser"}}}
			ctx := auth.WithIdentity(context.Background(), identity)

			authorized, err := authorizer.AuthorizeWithJWTClaims(ctx, authorizers.MCPFeatureTool, authorizers.MCPOperationCall, "weather", nil)
			assert.NoError(t, err)
			assert.Equal(t, tt.wantAllow, authorized,
				"serverName=%q: expected allow=%v", tt.serverName, tt.wantAllow)
		})
	}
}

// TestParseUpstreamJWTClaims tests the parseUpstreamJWTClaims helper.
func TestParseUpstreamJWTClaims(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		token       string
		wantErr     bool
		errContains string
		checkClaims func(t *testing.T, claims jwt.MapClaims)
	}{
		{
			name: "valid_jwt_with_groups_claim",
			token: makeUnsignedJWT(jwt.MapClaims{
				"sub":    "upstream-user",
				"groups": []interface{}{"eng", "platform"},
			}),
			wantErr: false,
			checkClaims: func(t *testing.T, claims jwt.MapClaims) {
				t.Helper()
				sub, err := claims.GetSubject()
				require.NoError(t, err)
				assert.Equal(t, "upstream-user", sub)
				_, ok := claims["groups"]
				assert.True(t, ok, "expected 'groups' claim to be present")
			},
		},
		{
			name: "valid_jwt_minimal_claims",
			token: makeUnsignedJWT(jwt.MapClaims{
				"sub": "user42",
				"iss": "https://idp.example.com",
			}),
			wantErr: false,
			checkClaims: func(t *testing.T, claims jwt.MapClaims) {
				t.Helper()
				sub, err := claims.GetSubject()
				require.NoError(t, err)
				assert.Equal(t, "user42", sub)
			},
		},
		{
			name:        "opaque_token_returns_error",
			token:       "opaque-token-not-a-jwt",
			wantErr:     true,
			errContains: "upstream token is not a parseable JWT",
		},
		{
			name:        "empty_string_returns_error",
			token:       "",
			wantErr:     true,
			errContains: "upstream token is not a parseable JWT",
		},
		{
			name:        "random_base64_not_jwt",
			token:       "aGVsbG8=.d29ybGQ=",
			wantErr:     true,
			errContains: "upstream token is not a parseable JWT",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			claims, err := parseUpstreamJWTClaims(tt.token)

			if tt.wantErr {
				require.Error(t, err)
				if tt.errContains != "" {
					assert.Contains(t, err.Error(), tt.errContains)
				}
				assert.Nil(t, claims)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, claims)
			if tt.checkClaims != nil {
				tt.checkClaims(t, claims)
			}
		})
	}
}

// TestAuthorizeWithJWTClaims_UpstreamProvider tests AuthorizeWithJWTClaims
// when primaryUpstreamProvider is set, exercising the upstream token path.
func TestAuthorizeWithJWTClaims_UpstreamProvider(t *testing.T) {
	t.Parallel()

	const providerName = "github"

	// Policy that allows a call only when the upstream claim_sub matches.
	policy := `
		permit(
			principal,
			action == Action::"call_tool",
			resource == Tool::"deploy"
		)
		when {
			context.claim_sub == "upstream-user"
		};
	`

	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies:                []string{policy},
		EntitiesJSON:            `[]`,
		PrimaryUpstreamProvider: providerName,
	}, "")
	require.NoError(t, err)

	upstreamToken := makeUnsignedJWT(jwt.MapClaims{
		"sub": "upstream-user",
		"iss": "https://idp.example.com",
	})

	tests := []struct {
		name          string
		identity      *auth.Identity
		wantAuthorize bool
		wantErr       bool
		errContains   string
	}{
		{
			name: "upstream_token_present_and_authorized",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				UpstreamTokens: map[string]string{
					providerName: upstreamToken,
				},
			},
			wantAuthorize: true,
		},
		{
			name: "upstream_token_present_but_wrong_sub",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				UpstreamTokens: map[string]string{
					providerName: makeUnsignedJWT(jwt.MapClaims{
						"sub": "different-upstream-user",
					}),
				},
			},
			wantAuthorize: false,
		},
		{
			name: "upstream_tokens_empty_map_missing_primary_provider_errors",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				// A non-nil empty map means a session exists but has no stored tokens.
				UpstreamTokens: map[string]string{},
			},
			wantErr:     true,
			errContains: "upstream token for provider",
		},
		{
			name: "upstream_tokens_populated_other_provider_missing_primary_errors",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				// The session has another provider's token, not the configured primary.
				UpstreamTokens: map[string]string{"other-provider": upstreamToken},
			},
			wantErr:     true,
			errContains: "upstream token for provider",
		},
		{
			name: "upstream_tokens_primary_provider_empty_token_errors",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				// The configured provider is present but its stored token is empty.
				UpstreamTokens: map[string]string{providerName: ""},
			},
			wantErr:     true,
			errContains: "upstream token for provider",
		},
		{
			name: "upstream_token_opaque_falls_back_to_request_claims_denied",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				UpstreamTokens: map[string]string{
					providerName: "opaque-token-cannot-be-parsed",
				},
			},
			// An opaque upstream token (Google's ya29.*, GitHub's gho_*, etc.)
			// with no stored id_token triggers the fallback to identity.Claims.
			// Here the request-token sub does not match the policy, so
			// authorization is correctly denied based on policy evaluation
			// rather than a parse-time error.
			wantAuthorize: false,
		},
		{
			name: "upstream_token_opaque_falls_back_to_request_claims_permitted",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "upstream-user",
					Claims:  map[string]any{"sub": "upstream-user"},
				},
				UpstreamTokens: map[string]string{
					providerName: "opaque-token-cannot-be-parsed",
				},
			},
			// When the upstream token is not a JWT and no id_token is stored,
			// Cedar evaluates against the request-token claims, so a policy
			// matching the request token's own sub permits. That sub is
			// ToolHive's internal user ID, not the upstream subject; see
			// TestAuthorizeWithJWTClaims_OpaqueUpstreamTokenPrincipal.
			wantAuthorize: true,
		},
		{
			name: "upstream_token_jwt_shaped_but_malformed_still_errors",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				UpstreamTokens: map[string]string{
					// Three-segment shape (looks like a JWT) but the segments are
					// not valid base64-encoded JSON — i.e. a tampered or
					// corrupted JWT. The fallback path MUST NOT trigger here:
					// silently degrading a tampered upstream JWT to fallback
					// claims would be a security regression.
					providerName: "not-base64.not-base64.not-base64",
				},
			},
			wantErr:     true,
			errContains: "failed to parse upstream token",
		},
		{
			name: "session_less_grant_falls_back_to_request_claims_permitted",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "upstream-user",
					Claims:  map[string]any{"sub": "upstream-user"},
				},
				SessionlessGrant: true,
				UpstreamTokens:   nil,
			},
			wantAuthorize: true,
		},
		{
			name: "raw_delegation_chain_does_not_fall_back",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "upstream-user",
					Claims:  map[string]any{"sub": "upstream-user"},
					DelegationChain: &audit.DelegationChain{
						Chain: []audit.DelegatedActor{
							{Subject: "delegated-agent", Issuer: "https://thv.example.com"},
						},
					},
				},
				UpstreamTokens: nil,
			},
			wantErr:     true,
			errContains: "no session-less grant provenance",
		},
		{
			name: "raw_no_session_marker_does_not_fall_back",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "upstream-user",
					Claims: map[string]any{
						"sub": "upstream-user",
						// An RFC 7523 JWT-bearer token: the auth server stamped
						// this marker because the grant links to no upstream login.
						claimnames.NoUpstreamSessionKey: true,
					},
				},
				UpstreamTokens: nil,
			},
			wantErr:     true,
			errContains: "no session-less grant provenance",
		},
		{
			name: "upstream_tokens_nil_without_sessionless_grant_errors",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "upstream-user",
					// Nil map and neither marker: nothing states why credentials
					// are absent, so request claims must not drive policy even
					// though they would satisfy the policy.
					Claims: map[string]any{"sub": "upstream-user"},
				},
				UpstreamTokens: nil,
			},
			wantErr:     true,
			errContains: "no session-less grant provenance",
		},
		{
			name: "anonymous_identity_errors_under_pinned_provider",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "anonymous",
					// The shape pkg/auth/anonymous.go produces. It must never
					// reach policy evaluation while a provider is pinned.
					Claims: map[string]any{
						"sub":   "anonymous",
						"iss":   "toolhive-local",
						"email": "anonymous@localhost",
					},
				},
				UpstreamTokens: nil,
			},
			wantErr:     true,
			errContains: "no session-less grant provenance",
		},
		{
			name: "malformed_act_claim_is_not_a_delegation_statement",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "upstream-user",
					Claims:  map[string]any{"sub": "upstream-user"},
					// ParseDelegationChain never fails: a non-object "act" yields
					// a chain that is Malformed with no hops, leaving
					// DelegationChain non-nil. Garbage in act is not a statement
					// that the token has no upstream session.
					DelegationChain: &audit.DelegationChain{
						Chain:           []audit.DelegatedActor{},
						Malformed:       true,
						MalformedReason: audit.MalformedReasonActNotObject,
					},
				},
				UpstreamTokens: nil,
			},
			wantErr:     true,
			errContains: "no session-less grant provenance",
		},
		{
			name: "empty_act_object_is_not_a_delegation_statement",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "upstream-user",
					Claims:  map[string]any{"sub": "upstream-user"},
					// A bare "act": {} parses to one hop with no iss and no sub.
					// It names no actor, so it asserts no delegation.
					DelegationChain: &audit.DelegationChain{
						Chain: []audit.DelegatedActor{},
					},
				},
				UpstreamTokens: nil,
			},
			wantErr:     true,
			errContains: "no session-less grant provenance",
		},
		{
			name: "no_session_marker_false_errors",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "upstream-user",
					Claims: map[string]any{
						"sub":                           "upstream-user",
						claimnames.NoUpstreamSessionKey: false,
					},
				},
				UpstreamTokens: nil,
			},
			wantErr:     true,
			errContains: "no session-less grant provenance",
		},
		{
			name: "upstream_token_has_no_sub_claim",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				UpstreamTokens: map[string]string{
					providerName: makeUnsignedJWT(jwt.MapClaims{
						"iss": "https://idp.example.com",
						// intentionally no "sub"
					}),
				},
			},
			// `sub` is in idTokenClaimsNeverSupplemented, so the request
			// token's subject must NOT stand in: the AS-issued subject is an
			// internal user ID, and supplementing it would silently retarget the
			// Cedar principal instead of failing closed. An upstream access token
			// with no `sub` violates RFC 9068 and stays an error.
			wantErr:     true,
			errContains: "missing principal",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := auth.WithIdentity(context.Background(), tt.identity)

			authorized, err := authorizer.AuthorizeWithJWTClaims(
				ctx,
				authorizers.MCPFeatureTool,
				authorizers.MCPOperationCall,
				"deploy",
				nil,
			)

			if tt.wantErr {
				require.Error(t, err)
				if tt.errContains != "" {
					assert.Contains(t, err.Error(), tt.errContains)
				}
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantAuthorize, authorized)
		})
	}
}

// TestMergeIDTokenClaims covers which id_token claims may stand in for a
// missing access-token claim, and which may never do so.
func TestMergeIDTokenClaims(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		accessTokenClaims jwt.MapClaims
		idTokenClaims     jwt.MapClaims
		withheld          []string
		wantMerged        jwt.MapClaims
		wantFilled        []string
	}{
		{
			name:              "access_token_wins_on_shared_profile_claims",
			accessTokenClaims: jwt.MapClaims{"sub": "okta|alice", "email": "at@example.com", "name": "AT Alice"},
			idTokenClaims:     jwt.MapClaims{"sub": "okta|alice", "email": "idt@example.com", "name": "IDT Alice"},
			wantMerged:        jwt.MapClaims{"sub": "okta|alice", "email": "at@example.com", "name": "AT Alice"},
			wantFilled:        nil,
		},
		{
			// The #5916 shape: provider asserts email in the id_token only.
			name:              "id_token_fills_missing_profile_claims",
			accessTokenClaims: jwt.MapClaims{"sub": "okta|alice", "iss": "https://idp.example.com"},
			idTokenClaims:     jwt.MapClaims{"sub": "okta|alice", "email": "alice@example.com", "name": "Alice"},
			wantMerged: jwt.MapClaims{
				"sub":   "okta|alice",
				"iss":   "https://idp.example.com",
				"email": "alice@example.com",
				"name":  "Alice",
			},
			// Sorted, so the logged claim list is stable across runs.
			wantFilled: []string{"email", "name"},
		},
		{
			// #6049: these are asserted by the same IdP for the same login as the
			// access token's claims, so they are admitted. Withholding them would be a
			// deny-all trap for every `principal in THVGroup::"..."` policy against a
			// provider that puts group membership in the id_token only.
			//
			// The invariant that a group claim on the TOOLHIVE-ISSUED token grants
			// nothing is a different property and is pinned elsewhere
			// (TestResolveClaimsUpstreamSupplement's leaked-from-as-token fixtures,
			// TestAuthorizeWithJWTClaims_UpstreamProviderWithGroups/toolhive_groups_ignored_when_upstream_configured,
			// and integration_test.go's direct_groups_ignored_when_upstream_configured).
			name:              "authorization_bearing_claims_are_filled_from_the_id_token",
			accessTokenClaims: jwt.MapClaims{"sub": "okta|alice"},
			idTokenClaims: jwt.MapClaims{
				"groups": []interface{}{"platform-eng"},
				"roles":  []interface{}{"admin"},
				"hd":     "example.com",
			},
			wantMerged: jwt.MapClaims{
				"sub":    "okta|alice",
				"groups": []interface{}{"platform-eng"},
				"roles":  []interface{}{"admin"},
				"hd":     "example.com",
			},
			wantFilled: []string{"groups", "hd", "roles"},
		},
		{
			// The deliberate split within "authorization-bearing": a group is a fact
			// about the USER, which either token reports equally well, whereas a scope
			// is the authority THIS TOKEN carries — and only the presented access
			// token's authority is at issue. A provider emitting `scope` in an id_token
			// (non-standard) may be echoing what was REQUESTED rather than granted, and
			// granular consent makes requested-minus-granted routine, so supplementing
			// it could satisfy a scope gate on authority the access token lacks.
			// Unlike a group claim name, `scope`/`scp` are standardized names, so
			// excluding them by name is effective rather than cosmetic.
			name:              "delegated_scope_claims_are_never_filled_from_the_id_token",
			accessTokenClaims: jwt.MapClaims{"sub": "okta|alice"},
			idTokenClaims: jwt.MapClaims{
				"scope": "tools:write tools:read",
				"scp":   []interface{}{"Mail.ReadWrite"},
			},
			wantMerged: jwt.MapClaims{"sub": "okta|alice"},
			wantFilled: nil,
		},
		{
			// And an access token that does assert a scope keeps its own, so the
			// id_token can neither supply nor broaden the delegated grant.
			name: "access_token_scope_is_not_broadened_by_the_id_token",
			accessTokenClaims: jwt.MapClaims{
				"sub": "okta|alice", "scp": []interface{}{"Mail.Read"},
			},
			idTokenClaims: jwt.MapClaims{
				"scp": []interface{}{"Mail.Read", "Mail.ReadWrite", "Files.ReadWrite.All"},
			},
			wantMerged: jwt.MapClaims{
				"sub": "okta|alice", "scp": []interface{}{"Mail.Read"},
			},
			wantFilled: nil,
		},
		{
			// A custom namespaced group claim, the shape GroupClaimName exists for.
			// A fixed allow-list of claim names could not admit this, since the name
			// is chosen by the deployment's IdP rather than by ToolHive.
			name:              "custom_namespaced_claims_are_filled_from_the_id_token",
			accessTokenClaims: jwt.MapClaims{"sub": "okta|alice"},
			idTokenClaims: jwt.MapClaims{
				"https://example.com/groups": []interface{}{"platform-eng"},
				"cognito:groups":             []interface{}{"admins"},
			},
			wantMerged: jwt.MapClaims{
				"sub":                        "okta|alice",
				"https://example.com/groups": []interface{}{"platform-eng"},
				"cognito:groups":             []interface{}{"admins"},
			},
			wantFilled: []string{"cognito:groups", "https://example.com/groups"},
		},
		{
			// An id_token's registered and provider-specific token-describing claims
			// describe that token. Merging them would overwrite the access token's own
			// aud/exp with different-meaning values, or report ToolHive's own
			// auth-server client as the requesting client.
			name: "id_token_token_describing_claims_are_never_filled_or_overwritten",
			accessTokenClaims: jwt.MapClaims{
				"sub": "okta|alice", "aud": "api://resource", "exp": 2000000000,
			},
			idTokenClaims: jwt.MapClaims{
				"iss": "https://idp.example.com", "aud": "toolhive-as-client", "exp": 1000000000,
				"nbf": 999999999, "iat": 999999999, "jti": "id-abc",
				"nonce": "n-abc", "at_hash": "h-abc", "c_hash": "hc-abc", "s_hash": "hs-abc",
				"azp": "client-x", "sid": "sess-abc", "client_id": "toolhive-as-client",
				"typ": "ID", "token_use": "id", "uti": "uti-abc", "rh": "rh-abc",
				"idtyp": "user", "ver": "2.0",
				"appid": "client-x", "appidacr": "1", "azpacr": "1", "cid": "client-x",
				"gty": "client-credentials", "allowed-origins": []interface{}{"https://app.example.com"},
				"session_state": "sess-abc", "xms_cc": []interface{}{"cp1"}, "acrs": []interface{}{"c1"},
				"cnf":                   map[string]interface{}{"jkt": "thumb"},
				"act":                   map[string]interface{}{"sub": "agent"},
				"may_act":               map[string]interface{}{"sub": "agent"},
				"authorization_details": []interface{}{map[string]interface{}{"type": "payment"}},
			},
			wantMerged: jwt.MapClaims{
				"sub": "okta|alice", "aud": "api://resource", "exp": 2000000000,
			},
			wantFilled: nil,
		},
		{
			// `auth_time`/`acr`/`amr` describe the authentication event both tokens
			// came out of, not the id_token, so they are admitted alongside the user's
			// own claims — a step-up-auth gate can be satisfied by what the provider
			// actually asserted about the login.
			name:              "login_describing_claims_are_filled_from_the_id_token",
			accessTokenClaims: jwt.MapClaims{"sub": "okta|alice"},
			idTokenClaims: jwt.MapClaims{
				"auth_time": 1700000000,
				"acr":       "urn:mace:incommon:iap:silver",
				"amr":       []interface{}{"mfa", "pwd"},
			},
			wantMerged: jwt.MapClaims{
				"sub":       "okta|alice",
				"auth_time": 1700000000,
				"acr":       "urn:mace:incommon:iap:silver",
				"amr":       []interface{}{"mfa", "pwd"},
			},
			wantFilled: []string{"acr", "amr", "auth_time"},
		},
		{
			// Precedence is fill-only, not union: an access token asserting a PARTIAL
			// group list keeps exactly that list. Per-audience claim filtering means
			// the access token's list is the provider's answer for THIS resource
			// server; unioning the id_token's would widen beyond it.
			name: "partial_access_token_group_list_is_not_unioned_with_the_id_token",
			accessTokenClaims: jwt.MapClaims{
				"sub": "okta|alice", "groups": []interface{}{"platform-eng"},
			},
			idTokenClaims: jwt.MapClaims{
				"groups": []interface{}{"platform-eng", "sre", "finance-admins"},
			},
			wantMerged: jwt.MapClaims{
				"sub": "okta|alice", "groups": []interface{}{"platform-eng"},
			},
			wantFilled: nil,
		},
		{
			// `sub` becomes the Cedar principal entity ID, where Cedar offers no
			// `has`-style guard, so it fails closed rather than being chosen for us.
			name:              "subject_is_never_filled_from_the_id_token",
			accessTokenClaims: jwt.MapClaims{"iss": "https://idp.example.com"},
			idTokenClaims:     jwt.MapClaims{"sub": "okta|alice", "email": "alice@example.com"},
			wantMerged: jwt.MapClaims{
				"iss":   "https://idp.example.com",
				"email": "alice@example.com",
			},
			wantFilled: []string{"email"},
		},
		{
			// Never fabricate: a claim absent from both tokens stays absent so
			// `has`-guarded policies keep failing closed.
			name:              "claim_absent_from_both_stays_absent",
			accessTokenClaims: jwt.MapClaims{"sub": "okta|alice"},
			idTokenClaims:     jwt.MapClaims{"sub": "okta|alice"},
			wantMerged:        jwt.MapClaims{"sub": "okta|alice"},
			wantFilled:        nil,
		},
		{
			// A key the access token maps to nil is still "asserted by the access
			// token": presence, not truthiness, decides precedence.
			name:              "explicit_nil_access_token_value_still_wins",
			accessTokenClaims: jwt.MapClaims{"email": nil},
			idTokenClaims:     jwt.MapClaims{"email": "alice@example.com"},
			wantMerged:        jwt.MapClaims{"email": nil},
			wantFilled:        nil,
		},
		{
			// Per-request exclusions (defaultGroupClaimsToWithhold) are skipped like
			// the fixed deny-list, while other claims still fill.
			name:              "withheld_names_are_not_filled",
			accessTokenClaims: jwt.MapClaims{"sub": "okta|alice", "roles": []interface{}{"admin"}},
			idTokenClaims: jwt.MapClaims{
				"groups": []interface{}{"eng"},
				"email":  "alice@example.com",
			},
			withheld: []string{"groups", "cognito:groups"},
			wantMerged: jwt.MapClaims{
				"sub":   "okta|alice",
				"roles": []interface{}{"admin"},
				"email": "alice@example.com",
			},
			wantFilled: []string{"email"},
		},
		{
			name:              "nil_inputs_yield_empty_result",
			accessTokenClaims: nil,
			idTokenClaims:     nil,
			wantMerged:        jwt.MapClaims{},
			wantFilled:        nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Snapshot the inputs so the no-mutation contract can be asserted.
			accessBefore := maps.Clone(tt.accessTokenClaims)
			idTokenBefore := maps.Clone(tt.idTokenClaims)

			merged, filled := mergeIDTokenClaims(tt.accessTokenClaims, tt.idTokenClaims, tt.withheld)

			assert.Equal(t, tt.wantMerged, merged)
			assert.Equal(t, tt.wantFilled, filled)
			assert.Equal(t, accessBefore, tt.accessTokenClaims, "access token claims must not be mutated")
			assert.Equal(t, idTokenBefore, tt.idTokenClaims, "id token claims must not be mutated")

			// The result must not alias either input, since the caller adds
			// synthetic keys to the claim set it receives.
			merged["injected-by-caller"] = true
			assert.NotContains(t, tt.accessTokenClaims, "injected-by-caller")
			assert.NotContains(t, tt.idTokenClaims, "injected-by-caller")
		})
	}
}

// TestResolveClaimsUpstreamSupplement pins the claim-source contract of
// resolveClaims on the embedded-auth-server path: the pinned provider's access
// token wins, its id_token supplies the claims the access token omits (bar the
// token-describing ones), and the ToolHive-issued token is not a claim source at all.
//
// The email-filling case is the #5916 reproducer — an upstream IdP whose access
// token is a well-formed JWT carrying no `email` (the provider asserts it in the
// id_token only), which used to make every `claim_email` policy deny.
func TestResolveClaimsUpstreamSupplement(t *testing.T) {
	t.Parallel()

	const providerName = "hub"

	// What the embedded auth server mirrors into the token it issues. In a
	// multi-upstream chain these values come from the FIRST configured upstream,
	// which need not be the pinned provider, so they must never reach Cedar on
	// this path. Distinctive values make a leak obvious.
	asIssuedClaims := map[string]any{
		"sub":       "7f3c1e64-9b2a-4d51-8e77-1c0a5f3b9d42",
		"email":     "leaked-from-as-token@example.com",
		"name":      "Leaked From AS Token",
		"client_id": "vscode",
		// The id_token is a source of group claims; the issued token is not, so
		// this group must never appear in any resolved claim set below —
		// including the cases where the id_token does supply groups.
		"groups": []interface{}{"leaked-from-as-token"},
	}

	tests := []struct {
		name          string
		provider      string
		requestClaims map[string]any
		upstreamToken string
		idToken       string
		wantClaims    jwt.MapClaims
	}{
		{
			name:     "access_token_without_email_falls_back_to_id_token_email",
			provider: providerName,
			upstreamToken: makeUnsignedJWT(jwt.MapClaims{
				"sub": "hub|alice",
				"iss": "https://hub.example.com",
				// No email: the provider asserts it in the id_token only.
			}),
			idToken: makeUnsignedJWT(jwt.MapClaims{
				"sub":   "hub|alice",
				"email": "alice@example.com",
				"name":  "Alice",
				"aud":   "toolhive-as-client",
				"nonce": "n-abc",
			}),
			requestClaims: asIssuedClaims,
			wantClaims: jwt.MapClaims{
				"sub":   "hub|alice",
				"iss":   "https://hub.example.com",
				"email": "alice@example.com",
				"name":  "Alice",
				// The id_token's own aud/nonce are absent: they describe that
				// token, not the user.
			},
		},
		{
			// The #6049 shape: the pinned upstream asserts group membership in its
			// id_token only, so the access token alone carries no `groups` key and
			// every THVGroup policy would deny. `hd` and custom namespaced claims
			// ride the same rule.
			name:     "access_token_without_groups_falls_back_to_id_token_groups",
			provider: providerName,
			upstreamToken: makeUnsignedJWT(jwt.MapClaims{
				"sub": "hub|alice",
				"iss": "https://hub.example.com",
			}),
			idToken: makeUnsignedJWT(jwt.MapClaims{
				"sub":                        "hub|alice",
				"groups":                     []interface{}{"platform-eng"},
				"hd":                         "example.com",
				"https://hub.example.com/ou": "infra",
				// Token-describing claims are withheld even though the id_token is
				// a general claim source, and so is the delegated grant.
				"aud":   "toolhive-as-client",
				"sid":   "sess-abc",
				"scope": "tools:write",
				"scp":   []interface{}{"Mail.ReadWrite"},
			}),
			requestClaims: asIssuedClaims,
			wantClaims: jwt.MapClaims{
				"sub":                        "hub|alice",
				"iss":                        "https://hub.example.com",
				"groups":                     []interface{}{"platform-eng"},
				"hd":                         "example.com",
				"https://hub.example.com/ou": "infra",
			},
		},
		{
			name:     "access_token_claims_win_over_id_token_claims",
			provider: providerName,
			upstreamToken: makeUnsignedJWT(jwt.MapClaims{
				"sub":    "hub|alice",
				"email":  "alice@access-token.example",
				"groups": []interface{}{"engineering"},
			}),
			idToken: makeUnsignedJWT(jwt.MapClaims{
				"sub":    "hub|alice",
				"email":  "alice@id-token.example",
				"groups": []interface{}{"admins"},
			}),
			requestClaims: asIssuedClaims,
			wantClaims: jwt.MapClaims{
				"sub":    "hub|alice",
				"email":  "alice@access-token.example",
				"groups": []interface{}{"engineering"},
			},
		},
		{
			// The multi-upstream misattribution guard. With no id_token stored for
			// the pinned provider, `email` stays absent and the policy denies — the
			// ToolHive-issued token's mirrored email must NOT stand in, because in a
			// chain it belongs to the first configured upstream, not this one.
			name:     "no_id_token_leaves_profile_claims_absent",
			provider: providerName,
			upstreamToken: makeUnsignedJWT(jwt.MapClaims{
				"sub": "hub|alice",
				"iss": "https://hub.example.com",
			}),
			idToken:       "",
			requestClaims: asIssuedClaims,
			wantClaims: jwt.MapClaims{
				"sub": "hub|alice",
				"iss": "https://hub.example.com",
			},
		},
		{
			// An id_token is read as a record of what the upstream asserted at
			// login, not presented as a credential, so `exp` is deliberately not
			// enforced. Enforcing it would make a policy permit early in a session
			// and silently deny later, since sessions outlive id_tokens by days.
			// This covers group membership too, which is why resolveClaims
			// documents it as a login-time fact.
			name:     "expired_id_token_is_still_used",
			provider: providerName,
			upstreamToken: makeUnsignedJWT(jwt.MapClaims{
				"sub": "hub|alice",
			}),
			idToken: makeUnsignedJWT(jwt.MapClaims{
				"sub":    "hub|alice",
				"email":  "alice@example.com",
				"groups": []interface{}{"platform-eng"},
				"exp":    1000000000, // long past
			}),
			requestClaims: asIssuedClaims,
			wantClaims: jwt.MapClaims{
				"sub":    "hub|alice",
				"email":  "alice@example.com",
				"groups": []interface{}{"platform-eng"},
			},
		},
		{
			// A malformed id_token must not fail the request: the access token
			// parsed, so policies referencing only its claims keep working.
			name:     "unparsable_id_token_degrades_to_no_supplement",
			provider: providerName,
			upstreamToken: makeUnsignedJWT(jwt.MapClaims{
				"sub": "hub|alice",
			}),
			idToken:       "not-base64.not-base64.not-base64",
			requestClaims: asIssuedClaims,
			wantClaims:    jwt.MapClaims{"sub": "hub|alice"},
		},
		{
			name:          "no_provider_configured_uses_request_claims_verbatim",
			provider:      "",
			requestClaims: map[string]any{"sub": "7f3c1e64-uuid", "email": "alice@thv.example"},
			// Present but irrelevant: without a configured provider neither upstream
			// token is consulted.
			upstreamToken: makeUnsignedJWT(jwt.MapClaims{"sub": "hub|alice"}),
			idToken:       makeUnsignedJWT(jwt.MapClaims{"sub": "hub|alice"}),
			wantClaims:    jwt.MapClaims{"sub": "7f3c1e64-uuid", "email": "alice@thv.example"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			authorizer, err := NewCedarAuthorizer(ConfigOptions{
				Policies:                []string{`permit(principal, action, resource);`},
				EntitiesJSON:            `[]`,
				PrimaryUpstreamProvider: tt.provider,
			}, "")
			require.NoError(t, err)

			identity := &auth.Identity{
				PrincipalInfo:  auth.PrincipalInfo{Subject: "7f3c1e64-uuid", Claims: tt.requestClaims},
				UpstreamTokens: map[string]string{providerName: tt.upstreamToken},
			}
			if tt.idToken != "" {
				identity.UpstreamIDTokens = map[string]string{providerName: tt.idToken}
			}
			claimsBefore := maps.Clone(tt.requestClaims)

			resolved, _, err := authorizer.(*Authorizer).resolveClaims(identity)
			require.NoError(t, err)

			assert.Equal(t, tt.wantClaims, resolved)
			// Identity MUST NOT be modified after it is placed in the request
			// context, since it is read concurrently.
			assert.Equal(t, claimsBefore, tt.requestClaims, "identity claims must not be mutated")
		})
	}
}

// TestResolveClaimsOpaqueUpstreamToken pins the claim-source contract when the
// pinned provider's access token is opaque (Google's ya29.*, GitHub's gho_*) and
// therefore carries no claims of its own: the SAME provider's id_token stands in,
// supplying the principal `sub` plus every claim the JWT branch's deny-list
// admits, and the ToolHive-issued token is not a claim source (#6048). Before that
// fix this branch evaluated the ToolHive-issued token, making the principal an
// internal user UUID and attributing the first configured upstream's profile to
// the pinned provider.
//
// The one exception is a provider with no stored id_token — a pure OAuth 2.0
// upstream never asked for `openid` — which has no upstream claim source at all
// and still evaluates the ToolHive-issued token's claims. A stored id_token that
// does not parse is an error rather than that fallback.
func TestResolveClaimsOpaqueUpstreamToken(t *testing.T) {
	t.Parallel()

	const (
		providerName = "google"
		// Opaque: two dots would make looksLikeJWT true, which is a different case.
		opaqueToken = "ya29.opaque-google-style-token"
	)

	// The ToolHive-issued token's claims, in the shape AdmissionPolicy.Identity produces:
	// the internal user ID, the profile the auth server mirrored, and the
	// `client_id` it embeds per RFC 9068 (session.New). Every value is a sentinel,
	// so any of them appearing in a resolved claim set is a leak, not a coincidence.
	asIssuedClaims := map[string]any{
		"sub":       "7f3c1e64-9b2a-4d51-8e77-1c0a5f3b9d42",
		"email":     "leaked-from-as-token@wrong-provider.example",
		"name":      "Leaked From AS Token",
		"client_id": "leaked-from-as-token-vscode",
	}

	tests := []struct {
		name string
		// idTokens is the identity's UpstreamIDTokens map, verbatim.
		idTokens map[string]string
		// requestClaims, when set, replaces asIssuedClaims as the claims of the
		// token the client presented.
		requestClaims map[string]any
		wantClaims    jwt.MapClaims
		wantSource    string
		wantErr       string
	}{
		{
			// The principal becomes the upstream subject, and the profile claims
			// come from the provider that actually asserted them.
			name: "id_token_supplies_principal_and_profile_claims",
			idTokens: map[string]string{providerName: makeUnsignedJWT(jwt.MapClaims{
				"sub":   "google|alice",
				"email": "alice@example.com",
				"name":  "Alice",
			})},
			wantClaims: jwt.MapClaims{
				"sub":   "google|alice",
				"email": "alice@example.com",
				"name":  "Alice",
			},
			wantSource: "upstream:" + providerName,
		},
		{
			// #6048's provenance case: a multi-upstream chain [okta, google] pinned
			// to google. The auth server mirrors the FIRST upstream's profile into
			// its own token, so the request token carries okta's email, and okta's
			// id_token is stored beside google's. Only the pinned provider's
			// id_token may be read, so the principal and email are google's.
			name: "pinned_providers_id_token_wins_in_a_multi_upstream_chain",
			idTokens: map[string]string{
				"okta": makeUnsignedJWT(jwt.MapClaims{
					"sub":   "okta|alice",
					"email": "alice@corp.example",
				}),
				providerName: makeUnsignedJWT(jwt.MapClaims{
					"sub":   "google|alice",
					"email": "alice@gmail.example",
				}),
			},
			requestClaims: map[string]any{
				"sub":       "7f3c1e64-9b2a-4d51-8e77-1c0a5f3b9d42",
				"email":     "alice@corp.example",
				"client_id": "leaked-from-as-token-vscode",
			},
			wantClaims: jwt.MapClaims{
				"sub":   "google|alice",
				"email": "alice@gmail.example",
			},
			wantSource: "upstream:" + providerName,
		},
		{
			// The deny-list boundary, shared with the JWT branch's supplement.
			// `iss`, `aud`, `nonce` and `exp` describe the id_token rather than the
			// user, and `scope` is a grant only the access token can carry, so none
			// is admitted. Everything else is — including `groups` (#6049) and a
			// provider-specific claim such as Google's `hd`.
			name: "deny_listed_claims_are_not_admitted",
			idTokens: map[string]string{providerName: makeUnsignedJWT(jwt.MapClaims{
				"sub":    "google|alice",
				"email":  "alice@example.com",
				"iss":    "https://accounts.google.example",
				"aud":    "toolhive-as-client",
				"nonce":  "n-abc",
				"exp":    4102444800,
				"scope":  "openid email admin",
				"hd":     "example.com",
				"groups": []interface{}{"platform-eng"},
			})},
			wantClaims: jwt.MapClaims{
				"sub":    "google|alice",
				"email":  "alice@example.com",
				"hd":     "example.com",
				"groups": []interface{}{"platform-eng"},
			},
			wantSource: "upstream:" + providerName,
		},
		{
			// A behaviour change worth pinning: `client_id` is the one claim the
			// ToolHive-issued token contributed on this branch before #6048, so a
			// policy gating on `claim_client_id` used to match here. It no longer
			// does — which is the state the JWT branch was always in, since the
			// auth server's client_id appears in neither upstream token. The value
			// an upstream id_token may carry under that name is its own OAuth
			// client registration, not the calling MCP client, so the deny-list
			// keeps it out too.
			name: "client_id_is_admitted_from_neither_token",
			idTokens: map[string]string{providerName: makeUnsignedJWT(jwt.MapClaims{
				"sub":       "google|alice",
				"email":     "alice@example.com",
				"client_id": "toolhive-as-client-at-google",
			})},
			wantClaims: jwt.MapClaims{
				"sub":   "google|alice",
				"email": "alice@example.com",
			},
			wantSource: "upstream:" + providerName,
		},
		{
			// Same rationale as the JWT branch: the id_token records what the
			// upstream asserted at login, so enforcing `exp` would flip a policy
			// from permit to deny mid-session.
			name: "expired_id_token_is_still_used",
			idTokens: map[string]string{providerName: makeUnsignedJWT(jwt.MapClaims{
				"sub":   "google|alice",
				"email": "alice@example.com",
				"exp":   1000000000, // long past
			})},
			wantClaims: jwt.MapClaims{
				"sub":   "google|alice",
				"email": "alice@example.com",
			},
			wantSource: "upstream:" + providerName,
		},
		{
			// An id_token violating OIDC Core 1.0 §2 by omitting `sub` leaves the
			// principal unresolvable. It is NOT taken from the ToolHive-issued
			// token; AuthorizeWithJWTClaims fails closed with ErrMissingPrincipal.
			name:       "id_token_without_sub_leaves_the_principal_absent",
			idTokens:   map[string]string{providerName: makeUnsignedJWT(jwt.MapClaims{"email": "alice@example.com"})},
			wantClaims: jwt.MapClaims{"email": "alice@example.com"},
			wantSource: "upstream:" + providerName,
		},
		{
			// A pure OAuth 2.0 upstream: no `openid` scope was requested, so no
			// id_token was ever captured and there is no upstream claim source.
			// Denying every request instead would leave the operator no
			// configuration that recovers, so the pre-#6048 behaviour stands.
			name:       "no_id_token_falls_back_to_the_toolhive_issued_claims",
			idTokens:   nil,
			wantClaims: jwt.MapClaims(asIssuedClaims),
			wantSource: claimSourceUpstreamOpaque,
		},
		{
			// Another provider's id_token is not this provider's: the keys of the
			// two upstream maps denote provider and session, so it is never read.
			name:       "other_providers_id_token_falls_back_to_the_toolhive_issued_claims",
			idTokens:   map[string]string{"okta": makeUnsignedJWT(jwt.MapClaims{"sub": "okta|alice"})},
			wantClaims: jwt.MapClaims(asIssuedClaims),
			wantSource: claimSourceUpstreamOpaque,
		},
		{
			// A stored id_token that does not parse is NOT the no-id_token case.
			// Falling back would switch the principal to ToolHive's internal user
			// ID, so a forbid keyed on the upstream subject would stop matching —
			// the same reason a JWT-shaped access token that fails to parse denies.
			name:     "unparsable_id_token_is_an_error",
			idTokens: map[string]string{providerName: "not-base64.not-base64.not-base64"},
			wantErr:  `failed to parse upstream ID token for provider "google"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			authorizer, err := NewCedarAuthorizer(ConfigOptions{
				Policies:                []string{`permit(principal, action, resource);`},
				EntitiesJSON:            `[]`,
				PrimaryUpstreamProvider: providerName,
			}, "")
			require.NoError(t, err)

			requestClaims := tt.requestClaims
			if requestClaims == nil {
				requestClaims = asIssuedClaims
			}
			identity := &auth.Identity{
				PrincipalInfo:    auth.PrincipalInfo{Subject: "7f3c1e64-uuid", Claims: requestClaims},
				UpstreamTokens:   map[string]string{providerName: opaqueToken},
				UpstreamIDTokens: tt.idTokens,
			}
			claimsBefore := maps.Clone(requestClaims)

			resolved, source, err := authorizer.(*Authorizer).resolveClaims(identity)
			// Identity MUST NOT be modified after it is placed in the request
			// context, since it is read concurrently.
			assert.Equal(t, claimsBefore, requestClaims, "identity claims must not be mutated")
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Nil(t, resolved)
				assert.Empty(t, source)
				return
			}
			require.NoError(t, err)

			assert.Equal(t, tt.wantClaims, resolved)
			assert.Equal(t, tt.wantSource, source)
		})
	}
}

// TestAuthorizeWithJWTClaims_UpstreamJWTMissingIdentityClaim is the end-to-end
// authorizer-level reproducer for #5916: the exact policy shape from the report
// (a defensively-authored `has`-guarded domain gate plus a tool permit) evaluated
// against an upstream access token that is a well-formed JWT without `email`.
// Before the fix this denied every request for every user.
func TestAuthorizeWithJWTClaims_UpstreamJWTMissingIdentityClaim(t *testing.T) {
	t.Parallel()

	const providerName = "hub"

	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies: []string{
			`forbid(principal, action, resource)
			 unless { principal has claim_email && principal.claim_email like "*@example.com" };`,
			`permit(principal, action == Action::"call_tool", resource);`,
		},
		EntitiesJSON:            `[]`,
		PrimaryUpstreamProvider: providerName,
	}, "")
	require.NoError(t, err)

	// A JWT-shaped upstream access token that parses cleanly but carries no
	// identity claims beyond `sub`. looksLikeJWT is true here, so the #5147
	// opaque-token fallback does not apply — the id_token supplement is what
	// recovers `email`.
	upstreamToken := makeUnsignedJWT(jwt.MapClaims{
		"sub": "hub|alice",
		"iss": "https://hub.example.com",
	})

	// The ToolHive-issued token mirrors an email too, but it must never be the
	// source on this path; it is outside the gated domain so a leak would show up
	// as an unexpected deny in the permitting cases.
	asIssuedClaims := map[string]any{
		"sub":   "7f3c1e64-9b2a-4d51-8e77-1c0a5f3b9d42",
		"email": "leaked-from-as-token@wrong-provider.example",
	}

	tests := []struct {
		name          string
		idTokenClaims jwt.MapClaims
		wantAuthorize bool
	}{
		{
			// The upstream asserts the email in its id_token, so the domain gate
			// can be satisfied even though the access token omits it.
			name:          "id_token_email_in_gated_domain_permits",
			idTokenClaims: jwt.MapClaims{"sub": "hub|alice", "email": "alice@example.com"},
			wantAuthorize: true,
		},
		{
			// The supplement supplies the claim; it does not weaken the gate.
			name:          "id_token_email_outside_gated_domain_denies",
			idTokenClaims: jwt.MapClaims{"sub": "hub|alice", "email": "alice@evil.example"},
			wantAuthorize: false,
		},
		{
			// Neither upstream token carries `email`: the `has` guard fails and the
			// forbid applies. The supplement never fabricates a claim, and the
			// ToolHive-issued token's mirrored email does not stand in.
			name:          "email_absent_from_both_upstream_tokens_denies",
			idTokenClaims: jwt.MapClaims{"sub": "hub|alice"},
			wantAuthorize: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			identity := &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "7f3c1e64-9b2a-4d51-8e77-1c0a5f3b9d42",
					Claims:  asIssuedClaims,
				},
				UpstreamTokens:   map[string]string{providerName: upstreamToken},
				UpstreamIDTokens: map[string]string{providerName: makeUnsignedJWT(tt.idTokenClaims)},
			}
			ctx := auth.WithIdentity(context.Background(), identity)

			authorized, err := authorizer.AuthorizeWithJWTClaims(
				ctx,
				authorizers.MCPFeatureTool,
				authorizers.MCPOperationCall,
				"deploy",
				nil,
			)
			require.NoError(t, err)
			assert.Equal(t, tt.wantAuthorize, authorized)
		})
	}
}

// TestAuthorizeWithJWTClaims_ScopeStaysAccessTokenSourced pins the one claim
// category #6049 deliberately did NOT open up. Group and role claims are facts
// about the user, so either of the provider's tokens may report them; `scope`/`scp`
// assert the authority a token carries, and only the presented access token's
// authority is at issue. A provider that emits `scope` in an id_token (non-standard)
// may be echoing what the client REQUESTED rather than what the user granted —
// granular consent makes requested-minus-granted routine — so supplementing it
// would let a scope gate match authority the access token does not carry.
//
// This is the sharpest available shape: an exact-element `claimset_scp` gate, which
// is what the MultiValuedClaims documentation steers scope policies towards.
func TestAuthorizeWithJWTClaims_ScopeStaysAccessTokenSourced(t *testing.T) {
	t.Parallel()

	const providerName = "hub"

	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies: []string{
			`permit(principal, action == Action::"call_tool", resource)
			 when { context has claimset_scp && context.claimset_scp.contains("Mail.ReadWrite") };`,
		},
		EntitiesJSON:            `[]`,
		PrimaryUpstreamProvider: providerName,
		MultiValuedClaims:       []string{"scp"},
	}, "")
	require.NoError(t, err)

	tests := []struct {
		name              string
		accessTokenClaims jwt.MapClaims
		idTokenClaims     jwt.MapClaims
		wantAuthorize     bool
	}{
		{
			// The access token carries the scope, so the gate matches. This is the
			// only source that can ever satisfy it.
			name: "access_token_scope_permits",
			accessTokenClaims: jwt.MapClaims{
				"sub": "hub|alice", "scp": []interface{}{"Mail.ReadWrite"},
			},
			idTokenClaims: jwt.MapClaims{"sub": "hub|alice"},
			wantAuthorize: true,
		},
		{
			// The guard. The access token asserts no scope at all and the id_token
			// asserts the gated one; the request must still be denied rather than
			// borrowing authority from the wrong token.
			name:              "id_token_scope_does_not_permit",
			accessTokenClaims: jwt.MapClaims{"sub": "hub|alice"},
			idTokenClaims: jwt.MapClaims{
				"sub": "hub|alice", "scp": []interface{}{"Mail.ReadWrite"},
			},
			wantAuthorize: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			identity := &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					// The issued token names the gated scope too, and must likewise
					// grant nothing.
					Claims: map[string]any{
						"sub": "thv-user",
						"scp": []interface{}{"Mail.ReadWrite"},
					},
				},
				UpstreamTokens: map[string]string{
					providerName: makeUnsignedJWT(tt.accessTokenClaims),
				},
				UpstreamIDTokens: map[string]string{
					providerName: makeUnsignedJWT(tt.idTokenClaims),
				},
			}
			ctx := auth.WithIdentity(context.Background(), identity)

			authorized, err := authorizer.AuthorizeWithJWTClaims(
				ctx,
				authorizers.MCPFeatureTool,
				authorizers.MCPOperationCall,
				"deploy",
				nil,
			)
			require.NoError(t, err)
			assert.Equal(t, tt.wantAuthorize, authorized)
		})
	}
}

// TestAuthorizeWithJWTClaims_PrincipalStaysUpstreamSourced pins the property that
// keeps `sub` in idTokenClaimsNeverSupplemented: the Cedar principal entity ID is
// derived from the upstream subject, never from the AS-issued token's internal
// user ID. Unlike an attribute, the principal has no `has`-style guard available
// in Cedar, so a supplemented subject would silently retarget every principal-keyed
// rule instead of failing closed.
func TestAuthorizeWithJWTClaims_PrincipalStaysUpstreamSourced(t *testing.T) {
	t.Parallel()

	const providerName = "hub"

	// A banned-user rule keyed on the upstream subject, plus a broad permit that
	// would otherwise let the request through. If the principal were ever built
	// from the AS-issued subject, the forbid would stop matching and the permit
	// would apply — the exact silent-widening this guards against.
	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies: []string{
			`forbid(principal == Client::"hub|banned-alice", action, resource);`,
			`permit(principal, action == Action::"call_tool", resource);`,
		},
		EntitiesJSON:            `[]`,
		PrimaryUpstreamProvider: providerName,
	}, "")
	require.NoError(t, err)

	// The AS-issued subject: a UserResolver UUID, unrelated to the upstream one.
	const asSubject = "7f3c1e64-9b2a-4d51-8e77-1c0a5f3b9d42"

	tests := []struct {
		name           string
		upstreamClaims jwt.MapClaims
		wantAuthorize  bool
		wantErr        bool
	}{
		{
			name:           "banned_upstream_subject_is_forbidden",
			upstreamClaims: jwt.MapClaims{"sub": "hub|banned-alice"},
			wantAuthorize:  false,
		},
		{
			name:           "other_upstream_subject_is_permitted",
			upstreamClaims: jwt.MapClaims{"sub": "hub|bob"},
			wantAuthorize:  true,
		},
		{
			// The sharp case. If `sub` left idTokenClaimsNeverSupplemented, the
			// AS subject would stand in, the principal would become
			// Client::"7f3c1e64-..." and the broad permit would apply — the
			// request would be ALLOWED instead of erroring. Fail closed instead.
			name:           "missing_upstream_subject_fails_closed_not_to_the_as_subject",
			upstreamClaims: jwt.MapClaims{"iss": "https://hub.example.com"},
			wantErr:        true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			identity := &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: asSubject,
					Claims:  map[string]any{"sub": asSubject, "email": "alice@example.com"},
				},
				UpstreamTokens: map[string]string{
					providerName: makeUnsignedJWT(tt.upstreamClaims),
				},
				// The id_token carries a subject too. It is the correct upstream
				// subject, but `sub` is still excluded from the supplement so a
				// missing access-token `sub` fails closed rather than having a
				// principal chosen for it.
				UpstreamIDTokens: map[string]string{
					providerName: makeUnsignedJWT(jwt.MapClaims{
						"sub":   "hub|from-id-token",
						"email": "alice@example.com",
					}),
				},
			}
			ctx := auth.WithIdentity(context.Background(), identity)

			authorized, err := authorizer.AuthorizeWithJWTClaims(
				ctx,
				authorizers.MCPFeatureTool,
				authorizers.MCPOperationCall,
				"deploy",
				nil,
			)

			if tt.wantErr {
				require.ErrorIs(t, err, ErrMissingPrincipal)
				assert.False(t, authorized)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantAuthorize, authorized)
		})
	}
}

// TestAuthorizeWithJWTClaims_OpaqueUpstreamTokenPrincipal is the end-to-end
// consequence of #6048: with an opaque upstream access token, a rule keyed on the
// upstream subject must match, and a domain gate must be satisfied by the pinned
// provider's own email rather than by the one the ToolHive-issued token mirrors.
// Before the fix the principal was ToolHive's internal user UUID, so
// principal-keyed rules silently stopped matching.
func TestAuthorizeWithJWTClaims_OpaqueUpstreamTokenPrincipal(t *testing.T) {
	t.Parallel()

	const (
		providerName = "google"
		opaqueToken  = "ya29.opaque-google-style-token"
		asSubject    = "7f3c1e64-9b2a-4d51-8e77-1c0a5f3b9d42"
	)

	// A banned-user rule keyed on the upstream subject, plus a domain-gated permit.
	// A principal built from asSubject stops matching the forbid; an email read from
	// the ToolHive-issued token fails the gate, since the sentinel is off-domain.
	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies: []string{
			`forbid(principal == Client::"google|banned-alice", action, resource);`,
			`permit(principal, action == Action::"call_tool", resource)
			 when { principal has claim_email && principal.claim_email like "*@example.com" };`,
		},
		EntitiesJSON:            `[]`,
		PrimaryUpstreamProvider: providerName,
	}, "")
	require.NoError(t, err)

	// The claims of the token the client presented. The email is deliberately
	// off-domain so any leak shows up as an unexpected permit/deny rather than
	// agreeing with the id_token by coincidence.
	asIssuedClaims := map[string]any{
		"sub":   asSubject,
		"email": "leaked-from-as-token@wrong-provider.example",
		"name":  "Leaked From AS Token",
	}

	tests := []struct {
		name          string
		idTokenClaims jwt.MapClaims
		// rawIDToken, when set, is stored verbatim instead of idTokenClaims.
		rawIDToken    string
		noIDToken     bool
		wantAuthorize bool
		wantErr       string
	}{
		{
			// The principal is the upstream subject, so the forbid matches.
			name:          "banned_upstream_subject_from_id_token_is_forbidden",
			idTokenClaims: jwt.MapClaims{"sub": "google|banned-alice", "email": "alice@example.com"},
			wantAuthorize: false,
		},
		{
			name:          "other_upstream_subject_with_gated_email_is_permitted",
			idTokenClaims: jwt.MapClaims{"sub": "google|bob", "email": "bob@example.com"},
			wantAuthorize: true,
		},
		{
			// The leak detector. The id_token asserts no email, so the gate must
			// fail — the ToolHive-issued token's sentinel email must not stand in.
			name:          "id_token_without_email_denies_rather_than_using_the_toolhive_token",
			idTokenClaims: jwt.MapClaims{"sub": "google|bob"},
			wantAuthorize: false,
		},
		{
			// No principal is derivable, and the ToolHive-issued subject does not
			// stand in, so this fails closed instead of reaching the permit.
			name:          "id_token_without_sub_fails_closed",
			idTokenClaims: jwt.MapClaims{"email": "bob@example.com"},
			wantErr:       ErrMissingPrincipal.Error(),
		},
		{
			// A present but empty `sub` names no one, so it is no principal either.
			name:          "id_token_with_empty_sub_fails_closed",
			idTokenClaims: jwt.MapClaims{"sub": "", "email": "bob@example.com"},
			wantErr:       ErrMissingPrincipal.Error(),
		},
		{
			// OIDC Core 1.0 §2 makes `sub` a string. A numeric one is rejected
			// rather than stringified into a principal.
			name:          "id_token_with_non_string_sub_fails_closed",
			idTokenClaims: jwt.MapClaims{"sub": 12345, "email": "bob@example.com"},
			wantErr:       ErrMissingPrincipal.Error(),
		},
		{
			// A stored id_token that does not parse denies outright. Falling back
			// to the ToolHive-issued token instead would make the principal
			// asSubject, so the forbid on the upstream subject could never match.
			name:       "unparsable_id_token_fails_closed",
			rawIDToken: "not-base64.not-base64.not-base64",
			wantErr:    "failed to parse upstream ID token",
		},
		{
			// Pure OAuth 2.0 upstream: no id_token exists, so the ToolHive-issued
			// token's claims are the documented last resort. Its email is off-domain,
			// so the gate denies — which is also what pins that this configuration
			// reads that token and nothing else.
			name:          "no_id_token_falls_back_to_the_toolhive_issued_claims",
			noIDToken:     true,
			wantAuthorize: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			identity := &auth.Identity{
				PrincipalInfo:  auth.PrincipalInfo{Subject: asSubject, Claims: asIssuedClaims},
				UpstreamTokens: map[string]string{providerName: opaqueToken},
			}
			if !tt.noIDToken {
				idToken := tt.rawIDToken
				if idToken == "" {
					idToken = makeUnsignedJWT(tt.idTokenClaims)
				}
				identity.UpstreamIDTokens = map[string]string{providerName: idToken}
			}
			ctx := auth.WithIdentity(context.Background(), identity)

			authorized, err := authorizer.AuthorizeWithJWTClaims(
				ctx,
				authorizers.MCPFeatureTool,
				authorizers.MCPOperationCall,
				"deploy",
				nil,
			)

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.False(t, authorized)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantAuthorize, authorized)
		})
	}
}

// TestAuthorizeWithJWTClaims_OpaqueIDTokenPathDropsRequestOnlyClaims pins an
// accepted trade-off, documented in resolveClaims and in the "Upgrading: opaque
// upstream access tokens" notes of docs/authz.md and the vMCP operator guide,
// and the migration path for it.
//
// When an opaque access token's provider has an id_token, that id_token is the
// whole claim source, so the claims only the ToolHive-issued token carries
// (`client_id`, `scp`, its internal-user-ID `sub`, and others) are no longer
// visible as claim_* — as on the JWT branch, which never had them. A forbid
// keyed on them therefore STOPS FIRING: a request it denied before #6048 is now
// permitted. The no-id_token cases show the same forbid still firing on the
// fallback path.
//
// The same forbid rewritten against thv_client_id or thv_scopes, which carry the
// presented token's values on every path, denies on all three branches. On the
// JWT branch the upstream access token carries its own, different `client_id`,
// so claim_client_id is present there but names the auth server's registration
// at the upstream, not the MCP client: the forbid keyed on it still does not
// fire.
func TestAuthorizeWithJWTClaims_OpaqueIDTokenPathDropsRequestOnlyClaims(t *testing.T) {
	t.Parallel()

	const (
		providerName = "google"
		internalUser = "7f3c1e64-9b2a-4d51-8e77-1c0a5f3b9d42"
	)

	asIssuedClaims := map[string]any{
		"sub":       internalUser,
		"email":     "alice@example.com",
		"client_id": "banned-client",
		"scp":       []any{"openid", "mcp:admin"},
	}
	idToken := makeUnsignedJWT(jwt.MapClaims{"sub": "google|alice", "email": "alice@example.com"})
	upstreamJWT := makeUnsignedJWT(jwt.MapClaims{
		"sub":       "google|alice",
		"client_id": "thv-auth-server-at-google",
	})

	forbidClientID := `forbid(principal, action, resource)
		when { principal has claim_client_id && principal.claim_client_id == "banned-client" };`
	forbidInternalUser := `forbid(principal == Client::"` + internalUser + `", action, resource);`
	forbidPresentedClientID := `forbid(principal, action, resource)
		when { principal has thv_client_id && principal.thv_client_id == "banned-client" };`
	forbidPresentedScope := `forbid(principal, action, resource)
		when { principal has thv_scopes && principal.thv_scopes.contains("mcp:admin") };`

	// upstream shapes the pinned provider's credentials.
	const (
		opaqueWithIDToken = "opaque_with_id_token"
		opaqueNoIDToken   = "opaque_no_id_token"
		jwtAccessToken    = "jwt_access_token"
	)

	tests := []struct {
		name          string
		forbid        string
		upstream      string
		wantAuthorize bool
	}{
		{
			name:          "client_id_forbid_does_not_fire_when_the_id_token_is_the_source",
			forbid:        forbidClientID,
			upstream:      opaqueWithIDToken,
			wantAuthorize: true,
		},
		{
			name:          "client_id_forbid_still_fires_on_the_no_id_token_fallback",
			forbid:        forbidClientID,
			upstream:      opaqueNoIDToken,
			wantAuthorize: false,
		},
		{
			name:          "client_id_forbid_sees_the_upstream_registration_on_the_jwt_branch",
			forbid:        forbidClientID,
			upstream:      jwtAccessToken,
			wantAuthorize: true,
		},
		{
			name:          "internal_user_forbid_does_not_fire_when_the_id_token_is_the_source",
			forbid:        forbidInternalUser,
			upstream:      opaqueWithIDToken,
			wantAuthorize: true,
		},
		{
			name:          "internal_user_forbid_still_fires_on_the_no_id_token_fallback",
			forbid:        forbidInternalUser,
			upstream:      opaqueNoIDToken,
			wantAuthorize: false,
		},
		{
			name:          "presented_client_id_forbid_fires_when_the_id_token_is_the_source",
			forbid:        forbidPresentedClientID,
			upstream:      opaqueWithIDToken,
			wantAuthorize: false,
		},
		{
			name:          "presented_client_id_forbid_fires_on_the_no_id_token_fallback",
			forbid:        forbidPresentedClientID,
			upstream:      opaqueNoIDToken,
			wantAuthorize: false,
		},
		{
			name:          "presented_client_id_forbid_fires_on_the_jwt_branch",
			forbid:        forbidPresentedClientID,
			upstream:      jwtAccessToken,
			wantAuthorize: false,
		},
		{
			name:          "presented_scope_forbid_fires_when_the_id_token_is_the_source",
			forbid:        forbidPresentedScope,
			upstream:      opaqueWithIDToken,
			wantAuthorize: false,
		},
		{
			name:          "presented_scope_forbid_fires_on_the_jwt_branch",
			forbid:        forbidPresentedScope,
			upstream:      jwtAccessToken,
			wantAuthorize: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			authorizer, err := NewCedarAuthorizer(ConfigOptions{
				Policies: []string{
					`permit(principal, action == Action::"call_tool", resource);`,
					tt.forbid,
				},
				EntitiesJSON:            `[]`,
				PrimaryUpstreamProvider: providerName,
			}, "")
			require.NoError(t, err)

			identity := &auth.Identity{
				PrincipalInfo:  auth.PrincipalInfo{Subject: internalUser, Claims: asIssuedClaims},
				UpstreamTokens: map[string]string{providerName: "ya29.opaque-google-style-token"},
			}
			switch tt.upstream {
			case opaqueWithIDToken:
				identity.UpstreamIDTokens = map[string]string{providerName: idToken}
			case jwtAccessToken:
				identity.UpstreamTokens = map[string]string{providerName: upstreamJWT}
				identity.UpstreamIDTokens = map[string]string{providerName: idToken}
			}

			authorized, err := authorizer.AuthorizeWithJWTClaims(
				auth.WithIdentity(context.Background(), identity),
				authorizers.MCPFeatureTool, authorizers.MCPOperationCall, "deploy", nil,
			)
			require.NoError(t, err)
			assert.Equal(t, tt.wantAuthorize, authorized)
		})
	}
}

// TestAuthorizeWithJWTClaims_GroupMembership verifies that Cedar policies using
// "principal in THVGroup::..." are enforced when groups are present in the claims.
func TestAuthorizeWithJWTClaims_GroupMembership(t *testing.T) {
	t.Parallel()

	// Policy: only members of "engineering" may call the deploy tool.
	policy := `
		permit(
			principal in THVGroup::"engineering",
			action == Action::"call_tool",
			resource == Tool::"deploy"
		);
	`

	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies:       []string{policy},
		EntitiesJSON:   `[]`,
		GroupClaimName: "groups",
	}, "")
	require.NoError(t, err)

	tests := []struct {
		name          string
		claims        jwt.MapClaims
		wantAuthorize bool
	}{
		{
			name: "member_of_engineering_is_authorized",
			claims: jwt.MapClaims{
				"sub":    "user1",
				"groups": []interface{}{"engineering", "platform"},
			},
			wantAuthorize: true,
		},
		{
			name: "non_member_is_denied",
			claims: jwt.MapClaims{
				"sub":    "user2",
				"groups": []interface{}{"marketing"},
			},
			wantAuthorize: false,
		},
		{
			name: "no_groups_claim_is_denied",
			claims: jwt.MapClaims{
				"sub": "user3",
			},
			wantAuthorize: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			identity := &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: tt.claims["sub"].(string),
					Claims:  map[string]any(tt.claims),
				},
			}
			ctx := auth.WithIdentity(context.Background(), identity)

			authorized, err := authorizer.AuthorizeWithJWTClaims(
				ctx,
				authorizers.MCPFeatureTool,
				authorizers.MCPOperationCall,
				"deploy",
				nil,
			)
			require.NoError(t, err)
			assert.Equal(t, tt.wantAuthorize, authorized)
		})
	}
}

// TestAuthorizeWithJWTClaims_TransitiveHierarchyPreserved is a regression test
// for the merge-order hazard fixed in 40119c8e. When entities_json defines a
// THVGroup with a THVRole parent, the transitive policy "principal in THVRole"
// must still evaluate correctly after the request entity merge in IsAuthorized.
// Before the fix, CreateEntitiesForRequest inserted bare THVGroup entities that
// overwrote the static ones (which carry THVRole parents), severing the hierarchy.
func TestAuthorizeWithJWTClaims_TransitiveHierarchyPreserved(t *testing.T) {
	t.Parallel()

	// Policy: only members of THVRole::"developer" may call the deploy tool.
	// The user is in THVGroup::"engineering" which is a child of THVRole::"developer"
	// in entities_json — so this requires transitive "in" evaluation.
	policy := `
		permit(
			principal in THVRole::"developer",
			action == Action::"call_tool",
			resource == Tool::"deploy"
		);
	`

	// Static entities: THVGroup::"engineering" → THVRole::"developer".
	entitiesJSON := `[
		{
			"uid": {"type": "THVGroup", "id": "engineering"},
			"attrs": {},
			"parents": [{"type": "THVRole", "id": "developer"}]
		},
		{
			"uid": {"type": "THVRole", "id": "developer"},
			"attrs": {},
			"parents": []
		}
	]`

	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies:       []string{policy},
		EntitiesJSON:   entitiesJSON,
		GroupClaimName: "groups",
	}, "")
	require.NoError(t, err)

	// User belongs to "engineering" via JWT groups claim.
	identity := &auth.Identity{
		PrincipalInfo: auth.PrincipalInfo{
			Subject: "user1",
			Claims: map[string]any{
				"sub":    "user1",
				"groups": []interface{}{"engineering"},
			},
		},
	}
	ctx := auth.WithIdentity(context.Background(), identity)

	authorized, err := authorizer.AuthorizeWithJWTClaims(
		ctx,
		authorizers.MCPFeatureTool,
		authorizers.MCPOperationCall,
		"deploy",
		nil,
	)
	require.NoError(t, err)
	assert.True(t, authorized,
		"transitive hierarchy THVGroup→THVRole from entities_json must survive entity merge")
}

func TestAuthorizeWithJWTClaims_BackendHierarchyPreserved(t *testing.T) {
	t.Parallel()

	policy := `permit(
		principal,
		action == Action::"call_tool",
		resource in BackendGroup::"production-approved"
	);`
	entitiesJSON := `[
		{
			"uid": {"type": "Backend", "id": "github-mcp"},
			"attrs": {"environment": "production"},
			"parents": [{"type": "BackendGroup", "id": "production-approved"}]
		},
		{
			"uid": {"type": "BackendGroup", "id": "production-approved"},
			"attrs": {},
			"parents": []
		}
	]`

	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies:     []string{policy},
		EntitiesJSON: entitiesJSON,
	}, "main-vmcp")
	require.NoError(t, err)

	identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
		Subject: "user1",
		Claims:  map[string]any{"sub": "user1"},
	}}
	ctx := auth.WithIdentity(context.Background(), identity)
	ctx = authorizers.WithResourceMetadata(ctx, authorizers.ResourceMetadata{BackendID: "github-mcp"})

	authorized, err := authorizer.AuthorizeWithJWTClaims(
		ctx,
		authorizers.MCPFeatureTool,
		authorizers.MCPOperationCall,
		"renamed-search",
		nil,
	)
	require.NoError(t, err)
	assert.True(t, authorized,
		"the Tool parent UID must traverse the configured Backend hierarchy")
}

// TestAuthorizeWithJWTClaims_DoesNotMutateIdentity verifies that
// AuthorizeWithJWTClaims does not mutate the Identity stored in context.
// The Identity contract (see auth.Identity) requires that the struct MUST NOT
// be modified after it is placed in the request context to avoid concurrent
// write races with other middleware reading the same pointer.
func TestAuthorizeWithJWTClaims_DoesNotMutateIdentity(t *testing.T) {
	t.Parallel()

	policy := `permit(principal, action, resource);`

	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies:       []string{policy},
		EntitiesJSON:   `[]`,
		GroupClaimName: "groups",
	}, "")
	require.NoError(t, err)

	identity := &auth.Identity{
		PrincipalInfo: auth.PrincipalInfo{
			Subject: "user1",
			Claims: map[string]any{
				"sub":    "user1",
				"groups": []interface{}{"devs", "ops"},
			},
		},
	}
	// Record pre-call state.
	originalGroups := identity.Groups // nil before the call

	ctx := auth.WithIdentity(context.Background(), identity)

	_, err = authorizer.AuthorizeWithJWTClaims(
		ctx,
		authorizers.MCPFeatureTool,
		authorizers.MCPOperationCall,
		"any-tool",
		nil,
	)
	require.NoError(t, err)

	// Identity.Groups must NOT have been written by the authorizer.
	assert.Equal(t, originalGroups, identity.Groups,
		"authorizer must not mutate Identity after it is placed in context")
}

// TestAuthorizeWithJWTClaims_CustomGroupClaimName tests that GroupClaimName
// is respected when resolving group membership.
func TestAuthorizeWithJWTClaims_CustomGroupClaimName(t *testing.T) {
	t.Parallel()

	policy := `
		permit(
			principal in THVGroup::"platform",
			action == Action::"call_tool",
			resource
		);
	`

	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies:       []string{policy},
		EntitiesJSON:   `[]`,
		GroupClaimName: "https://example.com/groups",
	}, "")
	require.NoError(t, err)

	// The custom claim holds "platform"; the well-known "groups" key holds other groups.
	identity := &auth.Identity{
		PrincipalInfo: auth.PrincipalInfo{
			Subject: "user1",
			Claims: map[string]any{
				"sub":                        "user1",
				"https://example.com/groups": []interface{}{"platform"},
				"groups":                     []interface{}{"other"},
			},
		},
	}
	ctx := auth.WithIdentity(context.Background(), identity)

	authorized, err := authorizer.AuthorizeWithJWTClaims(
		ctx,
		authorizers.MCPFeatureTool,
		authorizers.MCPOperationCall,
		"some-tool",
		nil,
	)
	require.NoError(t, err)
	assert.True(t, authorized, "expected authorization via custom group claim")
}

// TestAuthorizeWithJWTClaims_UpstreamProviderWithGroups verifies the end-to-end
// path where PrimaryUpstreamProvider is set AND the Cedar policy uses group-based
// authorization (principal in THVGroup::"..."). Groups must be extracted from the
// pinned provider's own tokens — its access token, or its id_token for the claims
// that access token omits (#6049) — and never from the ToolHive-issued token.
func TestAuthorizeWithJWTClaims_UpstreamProviderWithGroups(t *testing.T) {
	t.Parallel()

	const providerName = "github"

	// Policy: only members of "platform-eng" may call the deploy tool.
	policy := `
		permit(
			principal in THVGroup::"platform-eng",
			action == Action::"call_tool",
			resource == Tool::"deploy"
		);
	`

	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies:                []string{policy},
		EntitiesJSON:            `[]`,
		PrimaryUpstreamProvider: providerName,
		GroupClaimName:          "groups",
	}, "")
	require.NoError(t, err)

	tests := []struct {
		name          string
		identity      *auth.Identity
		wantAuthorize bool
		wantErr       bool
		errContains   string
	}{
		{
			name: "upstream_groups_authorize",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				UpstreamTokens: map[string]string{
					providerName: makeUnsignedJWT(jwt.MapClaims{
						"sub":    "upstream-user",
						"groups": []interface{}{"platform-eng", "devs"},
					}),
				},
			},
			wantAuthorize: true,
		},
		{
			name: "upstream_groups_deny_wrong_group",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				UpstreamTokens: map[string]string{
					providerName: makeUnsignedJWT(jwt.MapClaims{
						"sub":    "upstream-user",
						"groups": []interface{}{"marketing"},
					}),
				},
			},
			wantAuthorize: false,
		},
		{
			name: "upstream_no_groups_deny",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				UpstreamTokens: map[string]string{
					providerName: makeUnsignedJWT(jwt.MapClaims{
						"sub": "upstream-user",
					}),
				},
			},
			wantAuthorize: false,
		},
		{
			name: "toolhive_groups_ignored_when_upstream_configured",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					// ToolHive token has the right group, but it should be ignored.
					Claims: map[string]any{
						"sub":    "thv-user",
						"groups": []interface{}{"platform-eng"},
					},
				},
				UpstreamTokens: map[string]string{
					// Upstream token has no groups.
					providerName: makeUnsignedJWT(jwt.MapClaims{
						"sub": "upstream-user",
					}),
				},
			},
			wantAuthorize: false,
		},
		{
			// #6049: the upstream asserts group membership in its id_token only —
			// common where groups are a profile-scope claim. Reading the access token
			// alone would deny every user.
			name: "id_token_groups_authorize_when_the_access_token_omits_them",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				UpstreamTokens: map[string]string{
					providerName: makeUnsignedJWT(jwt.MapClaims{
						"sub": "upstream-user",
					}),
				},
				UpstreamIDTokens: map[string]string{
					providerName: makeUnsignedJWT(jwt.MapClaims{
						"sub":    "upstream-user",
						"groups": []interface{}{"platform-eng", "devs"},
					}),
				},
			},
			wantAuthorize: true,
		},
		{
			// Precedence: the access token's group list is used verbatim, so a
			// provider whose access token withholds the permitted group still denies
			// even though its id_token asserts it. Fill-only, never union.
			name: "access_token_groups_win_over_different_id_token_groups",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				UpstreamTokens: map[string]string{
					providerName: makeUnsignedJWT(jwt.MapClaims{
						"sub":    "upstream-user",
						"groups": []interface{}{"marketing"},
					}),
				},
				UpstreamIDTokens: map[string]string{
					providerName: makeUnsignedJWT(jwt.MapClaims{
						"sub":    "upstream-user",
						"groups": []interface{}{"platform-eng"},
					}),
				},
			},
			wantAuthorize: false,
		},
		{
			// The issued-token invariant, retested with the id_token path live:
			// reading the id_token as a group source does not make the
			// ToolHive-issued token one. The issued token names the permitted group,
			// the pinned upstream names none in either of its tokens, so this denies.
			name: "toolhive_groups_still_ignored_when_an_id_token_is_present",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims: map[string]any{
						"sub":    "thv-user",
						"groups": []interface{}{"platform-eng"},
					},
				},
				UpstreamTokens: map[string]string{
					providerName: makeUnsignedJWT(jwt.MapClaims{
						"sub": "upstream-user",
					}),
				},
				UpstreamIDTokens: map[string]string{
					providerName: makeUnsignedJWT(jwt.MapClaims{
						"sub":    "upstream-user",
						"groups": []interface{}{"marketing"},
					}),
				},
			},
			wantAuthorize: false,
		},
		{
			// Same invariant on the opaque-access-token branch, where the provider's
			// id_token is the claim source: a group on the ToolHive-issued token
			// still grants nothing.
			name: "toolhive_groups_ignored_when_upstream_token_is_opaque",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims: map[string]any{
						"sub":    "thv-user",
						"groups": []interface{}{"platform-eng"},
					},
				},
				UpstreamTokens: map[string]string{providerName: "gho_opaque-github-style-token"},
				UpstreamIDTokens: map[string]string{
					providerName: makeUnsignedJWT(jwt.MapClaims{"sub": "upstream-user"}),
				},
			},
			wantAuthorize: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := auth.WithIdentity(context.Background(), tt.identity)

			authorized, err := authorizer.AuthorizeWithJWTClaims(
				ctx,
				authorizers.MCPFeatureTool,
				authorizers.MCPOperationCall,
				"deploy",
				nil,
			)

			if tt.wantErr {
				require.Error(t, err)
				if tt.errContains != "" {
					assert.Contains(t, err.Error(), tt.errContains)
				}
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantAuthorize, authorized)
		})
	}
}

// TestAuthorizeWithJWTClaims_GroupClaimsFromOneToken pins that group and role
// claims come from one token: when the access token asserts any claim group
// extraction reads, the id_token fills none of them, so a decision never mixes
// the two tokens' answers or changes which default claim is selected.
func TestAuthorizeWithJWTClaims_GroupClaimsFromOneToken(t *testing.T) {
	t.Parallel()

	const providerName = "okta"

	policy := `
		permit(
			principal in THVGroup::"admin",
			action == Action::"call_tool",
			resource == Tool::"deploy"
		);
	`

	tests := []struct {
		name           string
		groupClaimName string
		roleClaimName  string
		accessToken    jwt.MapClaims
		idToken        jwt.MapClaims
		wantAuthorize  bool
	}{
		{
			// Filling `groups` here would win the first-match loop and hide the
			// access token's own `roles`.
			name:          "access_token_roles_are_not_displaced_by_id_token_groups",
			accessToken:   jwt.MapClaims{"sub": "upstream-user", "roles": []interface{}{"admin"}},
			idToken:       jwt.MapClaims{"sub": "upstream-user", "groups": []interface{}{"eng"}},
			wantAuthorize: true,
		},
		{
			name:          "id_token_groups_do_not_grant_over_access_token_roles",
			accessToken:   jwt.MapClaims{"sub": "upstream-user", "roles": []interface{}{"viewer"}},
			idToken:       jwt.MapClaims{"sub": "upstream-user", "groups": []interface{}{"admin"}},
			wantAuthorize: false,
		},
		{
			name:          "id_token_groups_fill_when_access_token_asserts_no_group_claim",
			accessToken:   jwt.MapClaims{"sub": "upstream-user"},
			idToken:       jwt.MapClaims{"sub": "upstream-user", "groups": []interface{}{"admin"}},
			wantAuthorize: true,
		},
		{
			// The #6049 case: the configured claim is in neither token's access
			// side, so the id_token supplies it.
			name:           "configured_group_claim_fills_when_access_token_asserts_no_group_claim",
			groupClaimName: "https://example.com/groups",
			accessToken:    jwt.MapClaims{"sub": "upstream-user"},
			idToken:        jwt.MapClaims{"sub": "upstream-user", "https://example.com/groups": []interface{}{"admin"}},
			wantAuthorize:  true,
		},
		{
			// A configured group claim does not let the id_token's list replace the
			// access token's `roles` as the group set.
			name:           "configured_group_claim_does_not_fill_over_access_token_roles",
			groupClaimName: "groups",
			accessToken:    jwt.MapClaims{"sub": "upstream-user", "roles": []interface{}{"viewer"}},
			idToken:        jwt.MapClaims{"sub": "upstream-user", "groups": []interface{}{"admin"}},
			wantAuthorize:  false,
		},
		{
			// The resource API's `groups` and the client's `roles` are never
			// combined in one decision.
			name:          "role_claim_does_not_fill_next_to_access_token_groups",
			roleClaimName: "roles",
			accessToken:   jwt.MapClaims{"sub": "upstream-user", "groups": []interface{}{"eng"}},
			idToken:       jwt.MapClaims{"sub": "upstream-user", "roles": []interface{}{"admin"}},
			wantAuthorize: false,
		},
		{
			// A nested role claim in the access token counts as an assertion, so
			// the id_token's `groups` stay out.
			name:          "nested_role_claim_in_access_token_blocks_id_token_groups",
			roleClaimName: "realm_access.roles",
			accessToken: jwt.MapClaims{"sub": "upstream-user",
				"realm_access": map[string]interface{}{"roles": []interface{}{"viewer"}}},
			idToken:       jwt.MapClaims{"sub": "upstream-user", "groups": []interface{}{"admin"}},
			wantAuthorize: false,
		},
		{
			// Extraction skips a scalar default, so it asserts nothing and the
			// id_token's list is filled and selected.
			name:          "scalar_access_token_default_does_not_block_id_token_groups",
			accessToken:   jwt.MapClaims{"sub": "upstream-user", "roles": "viewer"},
			idToken:       jwt.MapClaims{"sub": "upstream-user", "groups": []interface{}{"admin"}},
			wantAuthorize: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			authorizer, err := NewCedarAuthorizer(ConfigOptions{
				Policies:                []string{policy},
				EntitiesJSON:            `[]`,
				PrimaryUpstreamProvider: providerName,
				GroupClaimName:          tt.groupClaimName,
				RoleClaimName:           tt.roleClaimName,
			}, "")
			require.NoError(t, err)

			ctx := auth.WithIdentity(context.Background(), &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				UpstreamTokens:   map[string]string{providerName: makeUnsignedJWT(tt.accessToken)},
				UpstreamIDTokens: map[string]string{providerName: makeUnsignedJWT(tt.idToken)},
			})

			authorized, err := authorizer.AuthorizeWithJWTClaims(
				ctx, authorizers.MCPFeatureTool, authorizers.MCPOperationCall, "deploy", nil)
			require.NoError(t, err)
			assert.Equal(t, tt.wantAuthorize, authorized)
		})
	}
}

// TestGroupClaimsToWithhold pins the withhold rule against each claim-name
// configuration, so it stays in step with group extraction.
func TestGroupClaimsToWithhold(t *testing.T) {
	t.Parallel()

	defaults := []string{"groups", "roles", "cognito:groups"}

	tests := []struct {
		name           string
		groupClaimName string
		roleClaimName  string
		accessToken    jwt.MapClaims
		want           []string
	}{
		{
			name:        "no_group_claim_in_access_token_withholds_nothing",
			accessToken: jwt.MapClaims{"sub": "u"},
			want:        nil,
		},
		{
			name:        "access_token_groups_withholds_every_default",
			accessToken: jwt.MapClaims{"groups": []interface{}{"eng"}},
			want:        defaults,
		},
		{
			name:        "access_token_cognito_groups_withholds_every_default",
			accessToken: jwt.MapClaims{"cognito:groups": []interface{}{"admins"}},
			want:        defaults,
		},
		{
			// An empty list is still selected by extraction (it suppresses the
			// fallback), so it is an assertion.
			name:        "empty_list_withholds",
			accessToken: jwt.MapClaims{"roles": []interface{}{}},
			want:        defaults,
		},
		{
			// A list with no string elements decodes to an empty, non-nil slice,
			// which extraction selects just like an empty list.
			name:        "non_string_list_withholds",
			accessToken: jwt.MapClaims{"roles": []interface{}{1}},
			want:        defaults,
		},
		{
			// Extraction skips null, scalar and object values, so none of them is
			// an assertion.
			name:        "null_default_withholds_nothing",
			accessToken: jwt.MapClaims{"roles": nil},
			want:        nil,
		},
		{
			name:        "scalar_default_withholds_nothing",
			accessToken: jwt.MapClaims{"roles": "admin"},
			want:        nil,
		},
		{
			name:        "object_default_withholds_nothing",
			accessToken: jwt.MapClaims{"roles": map[string]interface{}{}},
			want:        nil,
		},
		{
			name:           "configured_claims_are_withheld_with_the_defaults",
			groupClaimName: "member_of",
			roleClaimName:  "app_roles",
			accessToken:    jwt.MapClaims{"roles": []interface{}{"admin"}},
			want:           append([]string{"member_of", "app_roles"}, defaults...),
		},
		{
			// The configured claim alone is an assertion, even with no default.
			name:           "configured_group_claim_in_access_token_withholds",
			groupClaimName: "member_of",
			accessToken:    jwt.MapClaims{"member_of": []interface{}{"eng"}},
			want:           append([]string{"member_of"}, defaults...),
		},
		{
			// A nested name withholds its top-level container too, since that is
			// the key a fill would supply.
			name:          "nested_role_claim_withholds_its_container",
			roleClaimName: "realm_access.roles",
			accessToken: jwt.MapClaims{
				"realm_access": map[string]interface{}{"roles": []interface{}{"viewer"}}},
			want: append(append([]string{"realm_access.roles"}, defaults...), "realm_access"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			authorizer, err := NewCedarAuthorizer(ConfigOptions{
				Policies:                []string{`permit(principal, action, resource);`},
				EntitiesJSON:            `[]`,
				PrimaryUpstreamProvider: "okta",
				GroupClaimName:          tt.groupClaimName,
				RoleClaimName:           tt.roleClaimName,
			}, "")
			require.NoError(t, err)

			got := authorizer.(*Authorizer).groupClaimsToWithhold(tt.accessToken)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, []string{"groups", "roles", "cognito:groups"}, defaultGroupClaimNames,
				"defaultGroupClaimNames must not be mutated")
		})
	}
}

// TestInjectUpstreamProvider tests the InjectUpstreamProvider helper.
func TestInjectUpstreamProvider(t *testing.T) {
	t.Parallel()

	baseCedarConfig := Config{
		Version: "1.0",
		Type:    ConfigType,
		Options: &ConfigOptions{
			Policies:     []string{`permit(principal, action, resource);`},
			EntitiesJSON: "[]",
		},
	}

	tests := []struct {
		name         string
		setup        func(t *testing.T) *authorizers.Config
		providerName string
		wantErr      bool
		checkResult  func(t *testing.T, result *authorizers.Config)
	}{
		{
			name: "injects_provider_name",
			setup: func(t *testing.T) *authorizers.Config {
				t.Helper()
				cfg, err := authorizers.NewConfig(baseCedarConfig)
				require.NoError(t, err)
				return cfg
			},
			providerName: "github",
			wantErr:      false,
			checkResult: func(t *testing.T, result *authorizers.Config) {
				t.Helper()
				extracted, err := ExtractConfig(result)
				require.NoError(t, err)
				assert.Equal(t, "github", extracted.Options.PrimaryUpstreamProvider)
				// Other options should be preserved.
				assert.NotEmpty(t, extracted.Options.Policies)
			},
		},
		{
			name: "empty_provider_name_returns_src_unchanged",
			setup: func(t *testing.T) *authorizers.Config {
				t.Helper()
				cfg, err := authorizers.NewConfig(baseCedarConfig)
				require.NoError(t, err)
				return cfg
			},
			providerName: "",
			wantErr:      false,
			checkResult: func(t *testing.T, result *authorizers.Config) {
				t.Helper()
				extracted, err := ExtractConfig(result)
				require.NoError(t, err)
				assert.Empty(t, extracted.Options.PrimaryUpstreamProvider)
			},
		},
		{
			name: "nil_src_returns_nil",
			setup: func(t *testing.T) *authorizers.Config {
				t.Helper()
				return nil
			},
			providerName: "github",
			wantErr:      false,
			checkResult: func(t *testing.T, result *authorizers.Config) {
				t.Helper()
				assert.Nil(t, result)
			},
		},
		{
			// GroupClaimName and RoleClaimName must survive the
			// serialise→deserialise round-trip that InjectUpstreamProvider
			// performs internally. A refactor that reconstructed ConfigOptions
			// from scratch (populating only known fields) would silently drop
			// these claim name fields without this test.
			name: "claim_names_preserved_after_inject",
			setup: func(t *testing.T) *authorizers.Config {
				t.Helper()
				cfg, err := authorizers.NewConfig(Config{
					Version: "1.0",
					Type:    ConfigType,
					Options: &ConfigOptions{
						Policies:       []string{`permit(principal, action, resource);`},
						EntitiesJSON:   "[]",
						GroupClaimName: "https://example.com/groups",
						RoleClaimName:  "https://example.com/roles",
					},
				})
				require.NoError(t, err)
				return cfg
			},
			providerName: "my-provider",
			wantErr:      false,
			checkResult: func(t *testing.T, result *authorizers.Config) {
				t.Helper()
				extracted, err := ExtractConfig(result)
				require.NoError(t, err)
				assert.Equal(t, "https://example.com/groups", extracted.Options.GroupClaimName,
					"GroupClaimName must be unchanged after InjectUpstreamProvider")
				assert.Equal(t, "https://example.com/roles", extracted.Options.RoleClaimName,
					"RoleClaimName must be unchanged after InjectUpstreamProvider")
				assert.Equal(t, "my-provider", extracted.Options.PrimaryUpstreamProvider,
					"PrimaryUpstreamProvider must be set by InjectUpstreamProvider")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			src := tt.setup(t)
			result, err := InjectUpstreamProvider(src, tt.providerName)

			if tt.wantErr {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			if tt.checkResult != nil {
				tt.checkResult(t, result)
			}
		})
	}
}

// TestInjectUpstreamProvider_NonCedarPassThrough verifies that a config whose
// authorizer type is not "cedarv1" is returned as the identical pointer.
// This is the key safety property that allows InjectUpstreamProvider to be
// called unconditionally without knowing the authorizer type in advance.
func TestInjectUpstreamProvider_NonCedarPassThrough(t *testing.T) {
	t.Parallel()

	src, err := authorizers.NewConfig(map[string]interface{}{
		"version": "1.0",
		"type":    "http", // deliberately not "cedarv1"
	})
	require.NoError(t, err)

	result, err := InjectUpstreamProvider(src, "github")
	require.NoError(t, err)
	assert.Same(t, src, result,
		"non-Cedar config must be returned as the same pointer — InjectUpstreamProvider must be a no-op for unknown types")
}

// TestResolveNestedClaim tests the resolveNestedClaim function.
func TestResolveNestedClaim(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		claims jwt.MapClaims
		path   string
		want   interface{}
	}{
		{
			name:   "exact_top_level_match",
			claims: jwt.MapClaims{"groups": []interface{}{"eng", "platform"}},
			path:   "groups",
			want:   []interface{}{"eng", "platform"},
		},
		{
			name: "dot_notation_traversal",
			claims: jwt.MapClaims{
				"realm_access": map[string]interface{}{
					"roles": []interface{}{"admin", "user"},
				},
			},
			path: "realm_access.roles",
			want: []interface{}{"admin", "user"},
		},
		{
			name: "auth0_url_claim_with_dots_matches_exact_first",
			claims: jwt.MapClaims{
				"https://myapp.example.com/roles": []interface{}{"editor"},
			},
			path: "https://myapp.example.com/roles",
			want: []interface{}{"editor"},
		},
		{
			name:   "missing_claim_returns_nil",
			claims: jwt.MapClaims{"sub": "user1"},
			path:   "nonexistent",
			want:   nil,
		},
		{
			name: "nested_traversal_hits_non_object",
			claims: jwt.MapClaims{
				"foo": "a-string-not-a-map",
			},
			path: "foo.bar",
			want: nil,
		},
		{
			name: "three_level_nesting",
			claims: jwt.MapClaims{
				"resource_access": map[string]interface{}{
					"my-app": map[string]interface{}{
						"roles": []interface{}{"viewer", "contributor"},
					},
				},
			},
			path: "resource_access.my-app.roles",
			want: []interface{}{"viewer", "contributor"},
		},
		{
			name:   "empty_path_returns_nil",
			claims: jwt.MapClaims{"groups": []interface{}{"eng"}},
			path:   "",
			want:   nil,
		},
		{
			name:   "empty_claims_returns_nil",
			claims: jwt.MapClaims{},
			path:   "groups",
			want:   nil,
		},
		{
			name: "partial_nested_path_missing_leaf",
			claims: jwt.MapClaims{
				"realm_access": map[string]interface{}{
					"other": "value",
				},
			},
			path: "realm_access.roles",
			want: nil,
		},
		{
			// Pathological path shapes. Each produces at least one empty
			// segment after Split, which the traversal loop treats as a
			// missing key. Pinned as tests so a future refactor that tries
			// to "normalize" paths by skipping empty segments cannot silently
			// change resolution behavior.
			name: "trailing_dot_returns_nil",
			claims: jwt.MapClaims{
				"realm_access": map[string]interface{}{
					"roles": []interface{}{"admin"},
				},
			},
			path: "realm_access.",
			want: nil,
		},
		{
			name: "leading_dot_returns_nil",
			claims: jwt.MapClaims{
				"roles": []interface{}{"admin"},
			},
			path: ".roles",
			want: nil,
		},
		{
			name: "consecutive_dots_return_nil",
			claims: jwt.MapClaims{
				"a": map[string]interface{}{
					"b": []interface{}{"x"},
				},
			},
			path: "a..b",
			want: nil,
		},
		{
			name: "exact_match_wins_over_dot_traversal",
			claims: jwt.MapClaims{
				"realm_access.roles": []interface{}{"literal-match"},
				"realm_access": map[string]interface{}{
					"roles": []interface{}{"nested-match"},
				},
			},
			path: "realm_access.roles",
			want: []interface{}{"literal-match"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := resolveNestedClaim(tt.claims, tt.path)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestExtractGroups tests the extractGroups function.
func TestExtractGroups(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		claims     jwt.MapClaims
		claimName  string
		wantGroups []string
	}{
		{
			name:       "flat_claim_string_slice",
			claims:     jwt.MapClaims{"groups": []string{"admin", "developers"}},
			claimName:  "groups",
			wantGroups: []string{"admin", "developers"},
		},
		{
			name:       "flat_claim_interface_slice",
			claims:     jwt.MapClaims{"groups": []interface{}{"reader", "writer"}},
			claimName:  "groups",
			wantGroups: []string{"reader", "writer"},
		},
		{
			name: "nested_keycloak_claim",
			claims: jwt.MapClaims{
				"realm_access": map[string]interface{}{
					"roles": []interface{}{"admin", "user"},
				},
			},
			claimName:  "realm_access.roles",
			wantGroups: []string{"admin", "user"},
		},
		{
			name:       "empty_claim_name_returns_nil",
			claims:     jwt.MapClaims{"groups": []interface{}{"eng"}},
			claimName:  "",
			wantGroups: nil,
		},
		{
			name:       "missing_claim_returns_nil",
			claims:     jwt.MapClaims{"sub": "user1"},
			claimName:  "groups",
			wantGroups: nil,
		},
		{
			name:       "non_array_claim_returns_nil",
			claims:     jwt.MapClaims{"groups": "not-a-slice"},
			claimName:  "groups",
			wantGroups: nil,
		},
		{
			name:       "non_string_elements_skipped",
			claims:     jwt.MapClaims{"groups": []interface{}{"valid", 42, true, "also-valid"}},
			claimName:  "groups",
			wantGroups: []string{"valid", "also-valid"},
		},
		{
			name:       "empty_array_returns_empty",
			claims:     jwt.MapClaims{"groups": []interface{}{}},
			claimName:  "groups",
			wantGroups: []string{},
		},
		{
			name: "auth0_url_claim_name",
			claims: jwt.MapClaims{
				"https://example.com/groups": []interface{}{"platform"},
			},
			claimName:  "https://example.com/groups",
			wantGroups: []string{"platform"},
		},
		{
			// A typed nil []string is indistinguishable from an absent claim
			// for fallback purposes: nil means "keep looking at well-known
			// claim names". Pinned because the strict decoder used by the
			// upstream filter rejects this shape instead.
			name:       "typed_nil_string_slice_returns_nil",
			claims:     jwt.MapClaims{"groups": []string(nil)},
			claimName:  "groups",
			wantGroups: nil,
		},
		{
			// A typed nil []any, by contrast, has always decoded to a non-nil
			// empty slice here and therefore suppresses fallback. The two nil
			// slice shapes are not interchangeable.
			name:       "typed_nil_interface_slice_returns_empty",
			claims:     jwt.MapClaims{"groups": []interface{}(nil)},
			claimName:  "groups",
			wantGroups: []string{},
		},
		{
			name:       "empty_typed_string_slice_returns_empty",
			claims:     jwt.MapClaims{"groups": []string{}},
			claimName:  "groups",
			wantGroups: []string{},
		},
		{
			// All elements dropped still means "the IdP asserted this claim",
			// so the result is empty rather than nil and fallback stays off.
			name:       "all_non_string_elements_returns_empty",
			claims:     jwt.MapClaims{"groups": []interface{}{42, true, nil}},
			claimName:  "groups",
			wantGroups: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := extractGroups(tt.claims, tt.claimName)
			assert.Equal(t, tt.wantGroups, got)
		})
	}
}

// TestExtractGroups_DoesNotAliasClaimValue pins that the returned slice is a
// copy of the claim value. authorizeWithClaims appends the role claim onto the
// slice returned for the group claim; if that slice aliased a []string claim
// with spare capacity, the append would write a role name into the token's own
// backing array.
func TestExtractGroups_DoesNotAliasClaimValue(t *testing.T) {
	t.Parallel()

	backing := make([]string, 2, 4)
	backing[0], backing[1] = "g1", "g2"
	claims := jwt.MapClaims{"groups": backing}

	got := extractGroups(claims, "groups")
	require.Equal(t, []string{"g1", "g2"}, got)

	// Mirrors authorizeWithClaims merging the role claim into the group slice.
	merged := append(got, "role-from-another-claim")
	require.Len(t, merged, 3)

	got[0] = "mutated"

	assert.Equal(t, []string{"g1", "g2"}, backing, "claim value must not be modified")
	assert.Equal(t, "", backing[:cap(backing)][2], "append must not write into the claim's backing array")
}

// TestDedup tests the dedup function.
func TestDedup(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input []string
		want  []string
	}{
		{
			name:  "nil_returns_nil",
			input: nil,
			want:  nil,
		},
		{
			name:  "empty_returns_empty",
			input: []string{},
			want:  []string{},
		},
		{
			name:  "no_duplicates",
			input: []string{"a", "b", "c"},
			want:  []string{"a", "b", "c"},
		},
		{
			name:  "with_duplicates_preserves_order",
			input: []string{"a", "b", "a", "c", "b"},
			want:  []string{"a", "b", "c"},
		},
		{
			name:  "all_duplicates",
			input: []string{"x", "x", "x"},
			want:  []string{"x"},
		},
		{
			name:  "single_element",
			input: []string{"only"},
			want:  []string{"only"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := dedup(tt.input)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestAuthorizeWithJWTClaims_DualClaim verifies that groups from both
// GroupClaimName and RoleClaimName are merged and deduplicated for Cedar
// evaluation. This is the core dual-claim extraction behavior from #4768.
func TestAuthorizeWithJWTClaims_DualClaim(t *testing.T) {
	t.Parallel()

	// Policy: only members of "platform" may call the deploy tool.
	policy := `
		permit(
			principal in THVGroup::"platform",
			action == Action::"call_tool",
			resource == Tool::"deploy"
		);
	`

	tests := []struct {
		name          string
		groupClaim    string
		roleClaim     string
		claims        jwt.MapClaims
		wantAuthorize bool
	}{
		{
			name:       "group_claim_only",
			groupClaim: "groups",
			claims: jwt.MapClaims{
				"sub":    "user1",
				"groups": []interface{}{"platform", "devs"},
			},
			wantAuthorize: true,
		},
		{
			name:      "role_claim_only",
			roleClaim: "roles",
			claims: jwt.MapClaims{
				"sub":   "user1",
				"roles": []interface{}{"platform"},
			},
			wantAuthorize: true,
		},
		{
			name:       "both_claims_merged",
			groupClaim: "groups",
			roleClaim:  "roles",
			claims: jwt.MapClaims{
				"sub":    "user1",
				"groups": []interface{}{"devs"},
				"roles":  []interface{}{"platform"},
			},
			wantAuthorize: true,
		},
		{
			name:       "duplicates_across_claims_are_deduplicated",
			groupClaim: "groups",
			roleClaim:  "roles",
			claims: jwt.MapClaims{
				"sub":    "user1",
				"groups": []interface{}{"platform", "devs"},
				"roles":  []interface{}{"platform", "ops"},
			},
			wantAuthorize: true,
		},
		{
			name:       "neither_claim_has_matching_group",
			groupClaim: "groups",
			roleClaim:  "roles",
			claims: jwt.MapClaims{
				"sub":    "user1",
				"groups": []interface{}{"marketing"},
				"roles":  []interface{}{"sales"},
			},
			wantAuthorize: false,
		},
		{
			name:       "both_claims_empty_falls_back_to_well_known",
			groupClaim: "",
			roleClaim:  "",
			claims: jwt.MapClaims{
				"sub":    "user1",
				"groups": []interface{}{"platform"},
			},
			wantAuthorize: true, // well-known "groups" claim is checked when GroupClaimName is empty
		},
		{
			name:       "custom_group_claim_absent_falls_back_to_well_known",
			groupClaim: "https://example.com/groups",
			roleClaim:  "",
			claims: jwt.MapClaims{
				"sub":    "user1",
				"groups": []interface{}{"platform"},
			},
			wantAuthorize: true, // custom claim missing, well-known "groups" used as fallback
		},
		{
			// Pins the "present but empty" semantic: if the configured custom
			// claim exists as an empty array, the IdP has explicitly said
			// "no groups" — fallback to well-known names MUST NOT fire. Without
			// this test, a refactor of extractGroups that returns nil on empty
			// arrays would silently flip the semantic and allow well-known
			// claims like "roles" to grant access.
			name:       "custom_group_claim_present_but_empty_does_not_fall_back",
			groupClaim: "https://example.com/groups",
			roleClaim:  "",
			claims: jwt.MapClaims{
				"sub":                        "user1",
				"https://example.com/groups": []interface{}{}, // present, empty
				"roles":                      []interface{}{"platform"},
			},
			wantAuthorize: false, // explicit empty suppresses fallback; "roles" is NOT consulted
		},
		{
			name:       "nested_role_claim_with_dot_notation",
			groupClaim: "groups",
			roleClaim:  "realm_access.roles",
			claims: jwt.MapClaims{
				"sub":    "user1",
				"groups": []interface{}{"devs"},
				"realm_access": map[string]interface{}{
					"roles": []interface{}{"platform"},
				},
			},
			wantAuthorize: true,
		},
		{
			name:       "same_claim_for_both_dedup",
			groupClaim: "groups",
			roleClaim:  "groups",
			claims: jwt.MapClaims{
				"sub":    "user1",
				"groups": []interface{}{"platform", "devs"},
			},
			wantAuthorize: true,
		},
		{
			name:       "group_claim_missing_from_jwt_role_claim_matches",
			groupClaim: "groups",
			roleClaim:  "roles",
			claims: jwt.MapClaims{
				"sub":   "user1",
				"roles": []interface{}{"platform"},
			},
			wantAuthorize: true,
		},
		{
			name:       "non_array_group_claim_role_claim_still_works",
			groupClaim: "groups",
			roleClaim:  "roles",
			claims: jwt.MapClaims{
				"sub":    "user1",
				"groups": "not-an-array",
				"roles":  []interface{}{"platform"},
			},
			wantAuthorize: true,
		},
		{
			name:       "both_claims_use_dot_notation",
			groupClaim: "custom.groups",
			roleClaim:  "custom.roles",
			claims: jwt.MapClaims{
				"sub": "user1",
				"custom": map[string]interface{}{
					"groups": []interface{}{"devs"},
					"roles":  []interface{}{"platform"},
				},
			},
			wantAuthorize: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			authorizer, err := NewCedarAuthorizer(ConfigOptions{
				Policies:       []string{policy},
				EntitiesJSON:   `[]`,
				GroupClaimName: tt.groupClaim,
				RoleClaimName:  tt.roleClaim,
			}, "")
			require.NoError(t, err)

			identity := &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: tt.claims["sub"].(string),
					Claims:  map[string]any(tt.claims),
				},
			}
			ctx := auth.WithIdentity(context.Background(), identity)

			authorized, err := authorizer.AuthorizeWithJWTClaims(
				ctx,
				authorizers.MCPFeatureTool,
				authorizers.MCPOperationCall,
				"deploy",
				nil,
			)
			require.NoError(t, err)
			assert.Equal(t, tt.wantAuthorize, authorized)
		})
	}
}

// TestAuthorizeWithJWTClaims_BackwardCompat verifies that when both GroupClaimName
// and RoleClaimName are empty (pre-dual-claim configuration), the well-known
// fallback claim names ("groups", "roles", "cognito:groups") are still checked.
// This prevents a behavior regression for existing configs that rely on implicit
// group extraction without setting GroupClaimName.
func TestAuthorizeWithJWTClaims_BackwardCompat(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		claimKey   string
		claimValue []interface{}
		wantAuth   bool
	}{
		{
			name:       "well-known groups claim extracted",
			claimKey:   "groups",
			claimValue: []interface{}{"eng"},
			wantAuth:   true,
		},
		{
			name:       "well-known roles claim extracted",
			claimKey:   "roles",
			claimValue: []interface{}{"eng"},
			wantAuth:   true,
		},
		{
			name:       "well-known cognito:groups claim extracted",
			claimKey:   "cognito:groups",
			claimValue: []interface{}{"eng"},
			wantAuth:   true,
		},
		{
			name:       "no well-known claim present denies",
			claimKey:   "custom_groups",
			claimValue: []interface{}{"eng"},
			wantAuth:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Group-based policy: only permits if the principal is in THVGroup::"eng".
			// This will fail unless groups are actually extracted from claims.
			policy := `permit(principal in THVGroup::"eng", action, resource);`

			authorizer, err := NewCedarAuthorizer(ConfigOptions{
				Policies:     []string{policy},
				EntitiesJSON: `[]`,
				// Both claim names empty — backward compatible mode.
			}, "")
			require.NoError(t, err)

			identity := &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "user1",
					Claims: map[string]any{
						"sub":       "user1",
						tt.claimKey: tt.claimValue,
					},
				},
			}
			ctx := auth.WithIdentity(context.Background(), identity)

			authorized, err := authorizer.AuthorizeWithJWTClaims(
				ctx,
				authorizers.MCPFeatureTool,
				authorizers.MCPOperationCall,
				"any-tool",
				nil,
			)
			require.NoError(t, err)
			assert.Equal(t, tt.wantAuth, authorized)
		})
	}
}

// TestAuthorizeWithJWTClaims_MultiValuedClaimSets is the end-to-end proof that
// both normalized surfaces work for both IdP shapes (array and space-delimited
// string): the "claimset_<name>" Cedar Set for exact-element `.contains`/
// `.containsAll` matching, and (in the containsAll subtest) that a missing
// token correctly denies. It also proves `.contains` is exact-element — a
// "Mail.ReadWrite" token does not satisfy a "Mail.Read" check.
func TestAuthorizeWithJWTClaims_MultiValuedClaimSets(t *testing.T) {
	t.Parallel()

	newAuthorizerCtx := func(t *testing.T, scp interface{}) context.Context {
		t.Helper()
		identity := &auth.Identity{
			PrincipalInfo: auth.PrincipalInfo{
				Subject: "user1",
				Claims: map[string]any{
					"sub": "user1",
					"scp": scp,
				},
			},
		}
		return auth.WithIdentity(context.Background(), identity)
	}

	t.Run("contains_exact_element_no_substring_bleed", func(t *testing.T) {
		t.Parallel()

		policy := `
			permit(principal, action, resource)
			when { context.claimset_scp.contains("Mail.Read") };
		`
		authorizer, err := NewCedarAuthorizer(ConfigOptions{
			Policies:          []string{policy},
			EntitiesJSON:      `[]`,
			MultiValuedClaims: []string{"scp"},
		}, "")
		require.NoError(t, err)

		tests := []struct {
			name     string
			scp      interface{}
			wantAuth bool
		}{
			{
				name:     "array_shaped_scp_permitted",
				scp:      []interface{}{"User.Read.All", "Mail.Read"},
				wantAuth: true,
			},
			{
				name:     "string_shaped_scp_permitted",
				scp:      "User.Read.All Mail.Read",
				wantAuth: true,
			},
			{
				name:     "substring_scope_not_matched",
				scp:      []interface{}{"Mail.ReadWrite"},
				wantAuth: false,
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				authorized, err := authorizer.AuthorizeWithJWTClaims(
					newAuthorizerCtx(t, tt.scp),
					authorizers.MCPFeatureTool,
					authorizers.MCPOperationCall,
					"any-tool",
					nil,
				)
				require.NoError(t, err)
				assert.Equal(t, tt.wantAuth, authorized)
			})
		}
	})

	t.Run("contains_all_tokens", func(t *testing.T) {
		t.Parallel()

		policy := `
			permit(principal, action, resource)
			when { context.claimset_scp.containsAll(["User.Read.All", "Mail.Read"]) };
		`
		authorizer, err := NewCedarAuthorizer(ConfigOptions{
			Policies:          []string{policy},
			EntitiesJSON:      `[]`,
			MultiValuedClaims: []string{"scp"},
		}, "")
		require.NoError(t, err)

		tests := []struct {
			name     string
			scp      interface{}
			wantAuth bool
		}{
			{
				name:     "array_shaped_scp_has_both_tokens_permitted",
				scp:      []interface{}{"User.Read.All", "Mail.Read", "Extra.Scope"},
				wantAuth: true,
			},
			{
				name:     "string_shaped_scp_has_both_tokens_permitted",
				scp:      "User.Read.All Mail.Read",
				wantAuth: true,
			},
			{
				name:     "missing_one_token_denied",
				scp:      []interface{}{"User.Read.All"},
				wantAuth: false,
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				authorized, err := authorizer.AuthorizeWithJWTClaims(
					newAuthorizerCtx(t, tt.scp),
					authorizers.MCPFeatureTool,
					authorizers.MCPOperationCall,
					"any-tool",
					nil,
				)
				require.NoError(t, err)
				assert.Equal(t, tt.wantAuth, authorized)
			})
		}
	})

	// principal_claimset_set proves the claimset_<name> Set also appears as a principal
	// entity attribute, not just in the context — mirroring how claim_<name>
	// is available on both surfaces.
	t.Run("principal_claimset_set", func(t *testing.T) {
		t.Parallel()

		policy := `
			permit(principal, action, resource)
			when { principal.claimset_scp.contains("Mail.Read") };
		`
		authorizer, err := NewCedarAuthorizer(ConfigOptions{
			Policies:          []string{policy},
			EntitiesJSON:      `[]`,
			MultiValuedClaims: []string{"scp"},
		}, "")
		require.NoError(t, err)

		authorized, err := authorizer.AuthorizeWithJWTClaims(
			newAuthorizerCtx(t, []interface{}{"User.Read.All", "Mail.Read"}),
			authorizers.MCPFeatureTool,
			authorizers.MCPOperationCall,
			"any-tool",
			nil,
		)
		require.NoError(t, err)
		assert.True(t, authorized)
	})
}

// TestAuthorizeWithJWTClaims_MultiValuedClaimsEmptyIsBackwardCompat verifies that
// when MultiValuedClaims is unset, a whole-string equality policy on the claim
// still matches — i.e. normalization is fully opt-in and byte-identical to the
// pre-#5828 behavior when no claim names are listed.
func TestAuthorizeWithJWTClaims_MultiValuedClaimsEmptyIsBackwardCompat(t *testing.T) {
	t.Parallel()

	policy := `
		permit(principal, action, resource)
		when { context.claim_scp == "User.Read.All Mail.Read" };
	`

	authorizer, err := NewCedarAuthorizer(ConfigOptions{
		Policies:     []string{policy},
		EntitiesJSON: `[]`,
		// MultiValuedClaims intentionally left unset.
	}, "")
	require.NoError(t, err)

	identity := &auth.Identity{
		PrincipalInfo: auth.PrincipalInfo{
			Subject: "user1",
			Claims: map[string]any{
				"sub": "user1",
				"scp": "User.Read.All Mail.Read",
			},
		},
	}
	ctx := auth.WithIdentity(context.Background(), identity)

	authorized, err := authorizer.AuthorizeWithJWTClaims(
		ctx,
		authorizers.MCPFeatureTool,
		authorizers.MCPOperationCall,
		"any-tool",
		nil,
	)
	require.NoError(t, err)
	assert.True(t, authorized, "unpadded whole-string equality must still match when MultiValuedClaims is unset")
}

// TestParseCedarEntityID tests the parseCedarEntityID helper function.
func TestParseCedarEntityID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		input    string
		wantType string
		wantID   string
		wantErr  bool
	}{
		{
			name:     "valid_client",
			input:    "Client::user123",
			wantType: "Client",
			wantID:   "user123",
		},
		{
			name:     "valid_action",
			input:    "Action::call_tool",
			wantType: "Action",
			wantID:   "call_tool",
		},
		{
			name:     "valid_thvgroup",
			input:    "THVGroup::engineering",
			wantType: "THVGroup",
			wantID:   "engineering",
		},
		{
			name:     "id_contains_double_colon",
			input:    "A::B::C",
			wantType: "A",
			wantID:   "B::C",
		},
		{
			name:    "no_separator",
			input:   "nodoublecolon",
			wantErr: true,
		},
		{
			name:    "empty_string",
			input:   "",
			wantErr: true,
		},
		{
			name:     "empty_type",
			input:    "::id",
			wantType: "",
			wantID:   "id",
		},
		{
			name:     "empty_id",
			input:    "Type::",
			wantType: "Type",
			wantID:   "",
		},
		{
			name:    "single_colon_no_match",
			input:   "Type:ID",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			gotType, gotID, err := parseCedarEntityID(tt.input)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantType, gotType)
			assert.Equal(t, tt.wantID, gotID)
		})
	}
}

// TestAuthorizeResourceReadEntityIDsCollisionFree verifies that resource URIs
// become Cedar entity IDs verbatim. Distinct URIs that a lossy sanitization
// would map onto the same entity ID must stay distinct, so a policy grant on
// one URI never authorizes a colliding URI.
func TestAuthorizeResourceReadEntityIDsCollisionFree(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		grantedURI   string
		collidingURI string
	}{
		{
			name:         "file_uri_colon_and_slash_run",
			grantedURI:   "file:///etc/passwd",
			collidingURI: "file://_etc/passwd",
		},
		{
			name:         "mcp_uri_colon_vs_slash",
			grantedURI:   "mcp://srv/config:admin",
			collidingURI: "mcp://srv/config/admin",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			authorizer, err := NewCedarAuthorizer(ConfigOptions{
				Policies: []string{
					fmt.Sprintf(`permit(principal, action == Action::"read_resource", resource == Resource::"%s");`, tt.grantedURI),
				},
				EntitiesJSON: `[]`,
			}, "")
			require.NoError(t, err, "Failed to create Cedar authorizer")

			identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
				Subject: "test-user",
				Claims:  jwt.MapClaims{"sub": "user123"},
			}}
			claimsCtx := auth.WithIdentity(context.Background(), identity)

			// The exact URI named in the policy is authorized.
			authorized, err := authorizer.AuthorizeWithJWTClaims(
				claimsCtx, authorizers.MCPFeatureResource, authorizers.MCPOperationRead, tt.grantedURI, nil)
			require.NoError(t, err)
			assert.True(t, authorized, "exact URI named in the policy should be authorized")

			// The colliding URI, which mapped to the same entity ID under the
			// previous lossy sanitization, must not be authorized.
			authorized, err = authorizer.AuthorizeWithJWTClaims(
				claimsCtx, authorizers.MCPFeatureResource, authorizers.MCPOperationRead, tt.collidingURI, nil)
			require.NoError(t, err)
			assert.False(t, authorized,
				"colliding URI %q must not be authorized by a grant on %q", tt.collidingURI, tt.grantedURI)
		})
	}
}

// TestExtractClientIDFromClaims tests the extractClientIDFromClaims helper.
func TestExtractClientIDFromClaims(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		claims jwt.MapClaims
		wantID string
		wantOK bool
	}{
		{
			name:   "valid_sub",
			claims: jwt.MapClaims{"sub": "user123"},
			wantID: "user123",
			wantOK: true,
		},
		{
			name:   "empty_sub",
			claims: jwt.MapClaims{"sub": ""},
			wantID: "",
			wantOK: false,
		},
		{
			name:   "missing_sub",
			claims: jwt.MapClaims{"name": "John"},
			wantID: "",
			wantOK: false,
		},
		{
			name:   "empty_claims",
			claims: jwt.MapClaims{},
			wantID: "",
			wantOK: false,
		},
		{
			name:   "non_string_sub",
			claims: jwt.MapClaims{"sub": 42},
			wantID: "",
			wantOK: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			id, ok := extractClientIDFromClaims(tt.claims)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.wantID, id)
		})
	}
}

// TestPreprocessClaims tests the preprocessClaims helper.
func TestPreprocessClaims(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		claims jwt.MapClaims
		want   map[string]interface{}
	}{
		{
			name:   "standard_claims_get_prefix",
			claims: jwt.MapClaims{"sub": "user1", "role": "admin"},
			want:   map[string]interface{}{"claim_sub": "user1", "claim_role": "admin"},
		},
		{
			name:   "empty_map",
			claims: jwt.MapClaims{},
			want:   map[string]interface{}{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := preprocessClaims(tt.claims)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestNormalizeMultiValuedClaims tests the normalizeMultiValuedClaims helper,
// which rewrites listed claims to a canonical unpadded space-delimited string
// so a single Cedar `like`/`==` policy matches regardless of whether the IdP
// emitted the claim as a space-delimited string or a JSON array.
func TestNormalizeMultiValuedClaims(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		claims jwt.MapClaims
		names  []string
		want   jwt.MapClaims
	}{
		{
			name:   "array_of_strings_joined_unpadded",
			claims: jwt.MapClaims{"scp": []interface{}{"a", "b"}},
			names:  []string{"scp"},
			want:   jwt.MapClaims{"scp": "a b"},
		},
		{
			name:   "string_array_joined_unpadded",
			claims: jwt.MapClaims{"scp": []string{"a", "b"}},
			names:  []string{"scp"},
			want:   jwt.MapClaims{"scp": "a b"},
		},
		{
			name:   "single_element_array_unpadded",
			claims: jwt.MapClaims{"scp": []interface{}{"a"}},
			names:  []string{"scp"},
			want:   jwt.MapClaims{"scp": "a"},
		},
		{
			name:   "string_passthrough_unchanged",
			claims: jwt.MapClaims{"scp": "a b"},
			names:  []string{"scp"},
			want:   jwt.MapClaims{"scp": "a b"},
		},
		{
			name:   "string_with_edge_and_internal_spaces_unchanged",
			claims: jwt.MapClaims{"scp": "  a  b  "},
			names:  []string{"scp"},
			want:   jwt.MapClaims{"scp": "  a  b  "},
		},
		{
			name:   "empty_array_becomes_empty_string",
			claims: jwt.MapClaims{"scp": []interface{}{}},
			names:  []string{"scp"},
			want:   jwt.MapClaims{"scp": ""},
		},
		{
			name:   "absent_claim_stays_absent",
			claims: jwt.MapClaims{"sub": "user1"},
			names:  []string{"scp"},
			want:   jwt.MapClaims{"sub": "user1"},
		},
		{
			name:   "claim_not_in_names_untouched",
			claims: jwt.MapClaims{"scp": []interface{}{"a", "b"}, "sub": "user1"},
			names:  []string{"scope"},
			want:   jwt.MapClaims{"scp": []interface{}{"a", "b"}, "sub": "user1"},
		},
		{
			name:   "non_string_elements_skipped",
			claims: jwt.MapClaims{"scp": []interface{}{"a", 1, true}},
			names:  []string{"scp"},
			want:   jwt.MapClaims{"scp": "a"},
		},
		{
			name:   "nested_element_skipped",
			claims: jwt.MapClaims{"scp": []interface{}{"a", []interface{}{"nested"}}},
			names:  []string{"scp"},
			want:   jwt.MapClaims{"scp": "a"},
		},
		{
			name:   "empty_names_list_leaves_contents_identical",
			claims: jwt.MapClaims{"scp": []interface{}{"a", "b"}, "sub": "user1"},
			names:  nil,
			want:   jwt.MapClaims{"scp": []interface{}{"a", "b"}, "sub": "user1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := normalizeMultiValuedClaims(tt.claims, tt.names)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestAddMultiValuedClaimSets tests the addMultiValuedClaimSets helper, which
// injects a bare "claimset_<name>" key holding the claim's elements as a []string
// (converted to a Cedar Set downstream) — the companion to
// normalizeMultiValuedClaims's "claim_<name>" string form.
func TestAddMultiValuedClaimSets(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		processed map[string]interface{}
		raw       jwt.MapClaims
		names     []string
		want      map[string]interface{}
	}{
		{
			name:      "array_claim_becomes_set",
			processed: map[string]interface{}{"claim_scp": "a b"},
			raw:       jwt.MapClaims{"scp": []interface{}{"a", "b"}},
			names:     []string{"scp"},
			want:      map[string]interface{}{"claim_scp": "a b", "claimset_scp": []string{"a", "b"}},
		},
		{
			name:      "string_claim_split_into_set",
			processed: map[string]interface{}{"claim_scp": "a b"},
			raw:       jwt.MapClaims{"scp": "a b"},
			names:     []string{"scp"},
			want:      map[string]interface{}{"claim_scp": "a b", "claimset_scp": []string{"a", "b"}},
		},
		{
			// Companion to normalizeMultiValuedClaims's verbatim passthrough:
			// claim_scp keeps irregular spacing untouched, while claimset_scp
			// collapses it via strings.Fields into exact elements.
			name:      "multi_space_string_collapsed_into_set",
			processed: map[string]interface{}{"claim_scp": "  a  b  "},
			raw:       jwt.MapClaims{"scp": "  a  b  "},
			names:     []string{"scp"},
			want:      map[string]interface{}{"claim_scp": "  a  b  ", "claimset_scp": []string{"a", "b"}},
		},
		{
			name:      "empty_array_becomes_empty_set",
			processed: map[string]interface{}{"claim_scp": ""},
			raw:       jwt.MapClaims{"scp": []interface{}{}},
			names:     []string{"scp"},
			want:      map[string]interface{}{"claim_scp": "", "claimset_scp": []string{}},
		},
		{
			name:      "empty_string_becomes_empty_set",
			processed: map[string]interface{}{"claim_scp": ""},
			raw:       jwt.MapClaims{"scp": ""},
			names:     []string{"scp"},
			want:      map[string]interface{}{"claim_scp": "", "claimset_scp": []string{}},
		},
		{
			name:      "absent_claim_no_key_added",
			processed: map[string]interface{}{"claim_sub": "user1"},
			raw:       jwt.MapClaims{"sub": "user1"},
			names:     []string{"scp"},
			want:      map[string]interface{}{"claim_sub": "user1"},
		},
		{
			name:      "claim_not_in_names_no_key_added",
			processed: map[string]interface{}{"claim_scp": "a b"},
			raw:       jwt.MapClaims{"scp": []interface{}{"a", "b"}},
			names:     []string{"scope"},
			want:      map[string]interface{}{"claim_scp": "a b"},
		},
		{
			name:      "non_string_elements_skipped",
			processed: map[string]interface{}{"claim_scp": "a"},
			raw:       jwt.MapClaims{"scp": []interface{}{"a", 1, true}},
			names:     []string{"scp"},
			want:      map[string]interface{}{"claim_scp": "a", "claimset_scp": []string{"a"}},
		},
		{
			name:      "nested_element_skipped",
			processed: map[string]interface{}{"claim_scp": "a"},
			raw:       jwt.MapClaims{"scp": []interface{}{"a", []interface{}{"nested"}}},
			names:     []string{"scp"},
			want:      map[string]interface{}{"claim_scp": "a", "claimset_scp": []string{"a"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			addMultiValuedClaimSets(tt.processed, tt.raw, tt.names)
			assert.Equal(t, tt.want, tt.processed)

			// The injected key must be bare "claimset_<name>", never
			// "claim_claimset_<name>" — it must not be reachable via the
			// claim_-prefix path.
			for _, name := range tt.names {
				_, hadRaw := tt.raw[name]
				if !hadRaw {
					continue
				}
				_, hasBareKey := tt.processed["claimset_"+name]
				_, hasWrongKey := tt.processed["claim_claimset_"+name]
				assert.True(t, hasBareKey, "expected bare claimset_%s key", name)
				assert.False(t, hasWrongKey, "must not add claim_claimset_%s", name)
			}
		})
	}
}

// TestPreprocessArguments tests the preprocessArguments helper.
func TestPreprocessArguments(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args map[string]interface{}
		want map[string]interface{}
	}{
		{
			name: "simple_types_get_prefix",
			args: map[string]interface{}{"name": "test", "count": 5, "flag": true},
			want: map[string]interface{}{"arg_name": "test", "arg_count": 5, "arg_flag": true},
		},
		{
			name: "object_only_sets_present_flag",
			args: map[string]interface{}{"data": map[string]interface{}{"nested": true}},
			want: map[string]interface{}{"arg_data_present": true},
		},
		{
			name: "array_only_sets_present_flag",
			args: map[string]interface{}{"data": []interface{}{1.0}},
			want: map[string]interface{}{"arg_data_present": true},
		},
		{
			name: "null_only_sets_present_flag",
			args: map[string]interface{}{"data": nil},
			want: map[string]interface{}{"arg_data_present": true},
		},
		{
			name: "nil_input_returns_nil",
			args: nil,
			want: nil,
		},
		{
			name: "float_preserved",
			args: map[string]interface{}{"score": float64(9.5)},
			want: map[string]interface{}{"arg_score": float64(9.5)},
		},
		{
			name: "int64_preserved",
			args: map[string]interface{}{"id": int64(42)},
			want: map[string]interface{}{"arg_id": int64(42)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := preprocessArguments(tt.args)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestMergeContexts tests the mergeContexts helper.
func TestMergeContexts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		maps []map[string]interface{}
		want map[string]interface{}
	}{
		{
			name: "non_overlapping_merge",
			maps: []map[string]interface{}{
				{"a": 1},
				{"b": 2},
			},
			want: map[string]interface{}{"a": 1, "b": 2},
		},
		{
			name: "overlapping_later_wins",
			maps: []map[string]interface{}{
				{"a": 1, "b": 2},
				{"b": 3, "c": 4},
			},
			want: map[string]interface{}{"a": 1, "b": 3, "c": 4},
		},
		{
			name: "nil_maps_skipped",
			maps: []map[string]interface{}{
				{"a": 1},
				nil,
				{"b": 2},
			},
			want: map[string]interface{}{"a": 1, "b": 2},
		},
		{
			name: "all_nil_returns_empty",
			maps: []map[string]interface{}{nil, nil},
			want: map[string]interface{}{},
		},
		{
			name: "single_map",
			maps: []map[string]interface{}{{"a": 1}},
			want: map[string]interface{}{"a": 1},
		},
		{
			name: "no_maps",
			maps: []map[string]interface{}{},
			want: map[string]interface{}{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := mergeContexts(tt.maps...)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestAuthorizeWithJWTClaims_EntitiesJSONMerge verifies how an entity declared
// in entities_json combines with the entity the request builds for the same UID
// (the principal from the token, the action, and the tool resource): parents are
// unioned, a configured attribute wins over a request-derived one, and a
// request-derived attribute is added only when entities_json does not define it.
// Cases call the tool unless they set operation.
func TestAuthorizeWithJWTClaims_EntitiesJSONMerge(t *testing.T) {
	t.Parallel()

	const permitAll = `permit(principal, action == Action::"call_tool", resource);`
	const readToolOwnerPermit = `permit(principal, action == Action::"read_tool", resource)
		when { resource has owner && resource.owner == principal.claim_sub };`
	const weatherOwnedByUser123 = `[
		{"uid": {"type": "Tool", "id": "weather"}, "attrs": {"owner": "user123"}, "parents": []}
	]`

	tests := []struct {
		name         string
		policies     []string
		entitiesJSON string
		sub          string
		claims       map[string]any
		operation    authorizers.MCPOperation
		tool         string
		arguments    map[string]interface{}
		metadata     authorizers.ResourceMetadata
		want         bool
	}{
		{
			name: "has-guarded forbid on a configured attribute denies a non-owner",
			policies: []string{
				permitAll,
				`forbid(principal, action == Action::"call_tool", resource)
				 when { resource has owner && resource.owner != principal.claim_sub };`,
			},
			entitiesJSON: weatherOwnedByUser123,
			sub:          "intruder",
			tool:         "weather",
			want:         false,
		},
		{
			name: "unguarded forbid on a configured attribute denies a non-owner without error",
			policies: []string{
				permitAll,
				`forbid(principal, action == Action::"call_tool", resource == Tool::"weather")
				 when { resource.owner != principal.claim_sub };`,
			},
			entitiesJSON: weatherOwnedByUser123,
			sub:          "intruder",
			tool:         "weather",
			want:         false,
		},
		{
			name: "forbid on a configured attribute lets the owner through",
			policies: []string{
				permitAll,
				`forbid(principal, action == Action::"call_tool", resource == Tool::"weather")
				 when { resource.owner != principal.claim_sub };`,
			},
			entitiesJSON: weatherOwnedByUser123,
			sub:          "user123",
			tool:         "weather",
			want:         true,
		},
		{
			name: "documented owner permit allows the owner",
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource)
				 when { resource has owner && resource.owner == principal.claim_sub };`,
			},
			entitiesJSON: weatherOwnedByUser123,
			sub:          "user123",
			tool:         "weather",
			want:         true,
		},
		{
			name: "documented owner permit denies another user",
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource)
				 when { resource has owner && resource.owner == principal.claim_sub };`,
			},
			entitiesJSON: weatherOwnedByUser123,
			sub:          "user456",
			tool:         "weather",
			want:         false,
		},
		{
			name:         "owner permit on read_tool lists the tool for the owner",
			policies:     []string{readToolOwnerPermit},
			entitiesJSON: weatherOwnedByUser123,
			sub:          "user123",
			operation:    authorizers.MCPOperationRead,
			tool:         "weather",
			want:         true,
		},
		{
			name:         "owner permit on read_tool hides the tool from another user",
			policies:     []string{readToolOwnerPermit},
			entitiesJSON: weatherOwnedByUser123,
			sub:          "user456",
			operation:    authorizers.MCPOperationRead,
			tool:         "weather",
			want:         false,
		},
		{
			name: "request-built attributes are still visible on a configured entity",
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource)
				 when { resource.owner == principal.claim_sub && resource.name == "weather" &&
				        resource.arg_city == "Sofia" && principal.claim_sub == "user123" };`,
			},
			entitiesJSON: weatherOwnedByUser123,
			sub:          "user123",
			tool:         "weather",
			arguments:    map[string]interface{}{"city": "Sofia"},
			want:         true,
		},
		{
			name:     "token claim cannot override a configured principal attribute",
			policies: []string{`permit(principal, action == Action::"call_tool", resource) when { principal.claim_tier == "premium" };`},
			entitiesJSON: `[
				{"uid": {"type": "Client", "id": "alice"}, "attrs": {"claim_tier": "basic"}, "parents": []}
			]`,
			sub:    "alice",
			claims: map[string]any{"tier": "premium"},
			tool:   "weather",
			want:   false,
		},
		{
			name:     "tool argument cannot override a configured resource attribute",
			policies: []string{`permit(principal, action == Action::"call_tool", resource) when { resource.arg_scope == "write" };`},
			entitiesJSON: `[
				{"uid": {"type": "Tool", "id": "query"}, "attrs": {"arg_scope": "read"}, "parents": []}
			]`,
			sub:       "alice",
			tool:      "query",
			arguments: map[string]interface{}{"scope": "write"},
			want:      false,
		},
		{
			name:     "server-reported annotation cannot override a configured resource attribute",
			policies: []string{`permit(principal, action == Action::"call_tool", resource) when { resource.readOnlyHint == true };`},
			entitiesJSON: `[
				{"uid": {"type": "Tool", "id": "delete_repo"}, "attrs": {"readOnlyHint": false}, "parents": []}
			]`,
			sub:      "alice",
			tool:     "delete_repo",
			metadata: authorizers.ResourceMetadata{Annotations: &authorizers.ToolAnnotations{ReadOnlyHint: testBoolPtr(true)}},
			want:     false,
		},
		{
			name: "resource parents from entities_json and the request are unioned",
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource in ToolGroup::"approved")
				 when { resource in MCP::"github" && resource in Backend::"github-mcp" };`,
			},
			entitiesJSON: `[
				{"uid": {"type": "Tool", "id": "search"}, "attrs": {}, "parents": [{"type": "ToolGroup", "id": "approved"}]}
			]`,
			sub:      "alice",
			tool:     "search",
			metadata: authorizers.ResourceMetadata{BackendID: "github-mcp"},
			want:     true,
		},
		{
			name: "principal parents from entities_json and group claims are unioned",
			policies: []string{
				`permit(principal in THVGroup::"admins", action == Action::"call_tool", resource)
				 when { principal in THVGroup::"engineering" };`,
			},
			entitiesJSON: `[
				{"uid": {"type": "Client", "id": "alice"}, "attrs": {}, "parents": [{"type": "THVGroup", "id": "admins"}]}
			]`,
			sub:    "alice",
			claims: map[string]any{"groups": []interface{}{"engineering"}},
			tool:   "weather",
			want:   true,
		},
		{
			name: "action parents from entities_json are kept",
			policies: []string{
				permitAll,
				`forbid(principal, action in Action::"writes", resource);`,
			},
			entitiesJSON: `[
				{"uid": {"type": "Action", "id": "call_tool"}, "attrs": {}, "parents": [{"type": "Action", "id": "writes"}]}
			]`,
			sub:  "alice",
			tool: "weather",
			want: false,
		},
		{
			name: "entity only in entities_json is used as declared",
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource)
				 when { Tool::"weather".owner == principal.claim_sub };`,
			},
			entitiesJSON: weatherOwnedByUser123,
			sub:          "user123",
			tool:         "forecast",
			want:         true,
		},
		{
			name:         "entity only in the request is used as built",
			policies:     []string{`permit(principal, action == Action::"call_tool", resource) when { resource.name == "forecast" };`},
			entitiesJSON: weatherOwnedByUser123,
			sub:          "user123",
			tool:         "forecast",
			want:         true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			authorizer, err := NewCedarAuthorizer(ConfigOptions{
				Policies:       tt.policies,
				EntitiesJSON:   tt.entitiesJSON,
				GroupClaimName: "groups",
			}, "github")
			require.NoError(t, err)

			claims := map[string]any{"sub": tt.sub}
			maps.Copy(claims, tt.claims)
			ctx := auth.WithIdentity(context.Background(), &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{Subject: tt.sub, Claims: claims},
			})
			ctx = authorizers.WithResourceMetadata(ctx, tt.metadata)

			got, err := authorizer.AuthorizeWithJWTClaims(ctx, authorizers.MCPFeatureTool,
				cmp.Or(tt.operation, authorizers.MCPOperationCall), tt.tool, tt.arguments)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestExampleConfigWithEntities loads examples/authz-config-with-entities.json
// the way a workload does and checks that its owner example permits the owner
// of the weather tool and no one else.
func TestExampleConfigWithEntities(t *testing.T) {
	t.Parallel()

	// LoadConfig rejects a path containing "..", so resolve it first.
	path, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "examples", "authz-config-with-entities.json"))
	require.NoError(t, err)
	config, err := authorizers.LoadConfig(path)
	require.NoError(t, err)
	authorizer, err := (&Factory{}).CreateAuthorizer(config.RawConfig(), "weather-server")
	require.NoError(t, err)

	for sub, want := range map[string]bool{"user123": true, "user456": false} {
		ctx := auth.WithIdentity(context.Background(), &auth.Identity{
			PrincipalInfo: auth.PrincipalInfo{Subject: sub, Claims: map[string]any{"sub": sub}},
		})
		got, err := authorizer.AuthorizeWithJWTClaims(
			ctx, authorizers.MCPFeatureTool, authorizers.MCPOperationCall, "weather", nil)
		require.NoError(t, err)
		assert.Equal(t, want, got, "sub %s", sub)
	}
}

// TestConfigOptionsRoleClaimNameJSON verifies JSON marshal/unmarshal of the
// RoleClaimName field, including backward compatibility when the field is absent.
func TestConfigOptionsRoleClaimNameJSON(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		jsonInput     string
		wantRole      string
		wantOmitOnMar bool // when true, marshal output must NOT contain "role_claim_name"
	}{
		{
			name:          "present",
			jsonInput:     `{"policies":["permit(principal,action,resource);"],"role_claim_name":"roles"}`,
			wantRole:      "roles",
			wantOmitOnMar: false,
		},
		{
			name:          "absent_gives_empty_string",
			jsonInput:     `{"policies":["permit(principal,action,resource);"]}`,
			wantRole:      "",
			wantOmitOnMar: true,
		},
		{
			name:          "uri_style_claim",
			jsonInput:     `{"policies":["permit(principal,action,resource);"],"role_claim_name":"https://example.com/roles"}`,
			wantRole:      "https://example.com/roles",
			wantOmitOnMar: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var opts ConfigOptions
			err := json.Unmarshal([]byte(tt.jsonInput), &opts)
			require.NoError(t, err)
			assert.Equal(t, tt.wantRole, opts.RoleClaimName)

			marshalled, err := json.Marshal(opts)
			require.NoError(t, err)
			if tt.wantOmitOnMar {
				assert.NotContains(t, string(marshalled), "role_claim_name",
					"empty RoleClaimName must be omitted from JSON output")
			} else {
				assert.Contains(t, string(marshalled), "role_claim_name")
			}
		})
	}
}

// TestConfigOptionsMultiValuedClaimsJSON verifies JSON marshal/unmarshal of the
// MultiValuedClaims field, including backward compatibility when the field is absent.
func TestConfigOptionsMultiValuedClaimsJSON(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		jsonInput     string
		want          []string
		wantOmitOnMar bool // when true, marshal output must NOT contain "multi_valued_claims"
	}{
		{
			name:      "present",
			jsonInput: `{"policies":["permit(principal,action,resource);"],"multi_valued_claims":["scp","scope"]}`,
			want:      []string{"scp", "scope"},
		},
		{
			name:          "absent_gives_nil",
			jsonInput:     `{"policies":["permit(principal,action,resource);"]}`,
			want:          nil,
			wantOmitOnMar: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var opts ConfigOptions
			err := json.Unmarshal([]byte(tt.jsonInput), &opts)
			require.NoError(t, err)
			assert.Equal(t, tt.want, opts.MultiValuedClaims)

			marshalled, err := json.Marshal(opts)
			require.NoError(t, err)
			if tt.wantOmitOnMar {
				assert.NotContains(t, string(marshalled), "multi_valued_claims",
					"empty MultiValuedClaims must be omitted from JSON output")
			} else {
				assert.Contains(t, string(marshalled), "multi_valued_claims")
			}
		})
	}
}

// TestValidateGroupEntityType exercises the private validateGroupEntityType helper
// directly. Each case names an input, states whether it should succeed, and — for
// error cases — a substring that the error message must contain so operators can
// diagnose misconfiguration from a single log line.
//
// Only our package's contract is tested here:
//  1. Empty string short-circuits to nil.
//  2. Inputs containing "::" are rejected with our project-specific error.
//  3. Valid Cedar identifiers pass through (smoke test of the cedar-go delegation path).
//  4. Invalid Cedar identifiers surface the cedar-go rejection wrapped with our message.
//  5. __cedarFoo is accepted — the Cedar spec only reserves the bare "__cedar" token,
//     not the entire prefix namespace. This intentional behavioral difference vs older
//     hand-rolled validators would be the most surprising case for a future reader.
//
// Exhaustive grammar testing (hyphens, leading digits, whitespace, reserved words, …)
// belongs in cedar-go's own test suite, not here.
func TestValidateGroupEntityType(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		input       string
		wantErr     bool
		errContains string // substring the error message must contain (ignored when wantErr=false)
	}{
		{
			// Empty string triggers the short-circuit: our function returns nil immediately
			// without consulting cedar-go's parser.
			name:    "empty string accepted (short-circuit, means use default)",
			input:   "",
			wantErr: false,
		},
		{
			// Smoke test: a plain valid identifier must pass the cedar-go delegation path.
			name:    "valid Cedar identifier accepted",
			input:   "OrgRole",
			wantErr: false,
		},
		{
			// Our project rule: "::" always means a namespaced type which is never a
			// valid bare entity-type name. We reject before delegating to cedar-go.
			name:        "namespaced type rejected with project-specific message",
			input:       "Foo::Bar",
			wantErr:     true,
			errContains: "::",
		},
		{
			// Smoke test: an invalid Cedar identifier must produce an error containing
			// our wrapper text, proving the cedar-go rejection bubbles up correctly.
			// One representative case is sufficient; the grammar details are cedar-go's domain.
			name:        "invalid Cedar identifier rejected with wrapper message",
			input:       "Org-Role",
			wantErr:     true,
			errContains: "not a valid Cedar identifier",
		},
		{
			// The Cedar spec reserves the literal "__cedar" token. "__cedarFoo" (with a
			// suffix) is accepted because the reservation does NOT extend to the whole
			// prefix namespace. This is intentionally different from older hand-rolled
			// validators that rejected the entire "__cedar" prefix — keep this case so a
			// future refactor cannot silently regress to the stricter behavior.
			name:    "__cedarFoo accepted (Cedar spec only reserves bare __cedar)",
			input:   "__cedarFoo",
			wantErr: false,
		},
		{
			// Sanity check that cedar-go's reserved-word rejection surfaces through our
			// wrapper. One reserved word is enough to prove the path works.
			name:        "reserved word 'in' rejected",
			input:       "in",
			wantErr:     true,
			errContains: "not a valid Cedar identifier",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := validateGroupEntityType(tc.input)

			if tc.wantErr {
				require.Error(t, err, "expected an error for input %q", tc.input)
				assert.Contains(t, err.Error(), tc.errContains,
					"error for %q should mention %q", tc.input, tc.errContains)
			} else {
				require.NoError(t, err, "unexpected error for input %q", tc.input)
			}
		})
	}
}

// TestAuthorizeWithJWTClaims_CustomGroupEntityType proves that GroupEntityType
// actually flows through Cedar evaluation, not just through entity construction.
// Case A: GroupEntityType "OrgRole" with policy "principal in OrgRole::..." → Permit.
// Case B: same policy, default GroupEntityType "" (resolves to THVGroup) → Deny,
// because the parent UIDs are typed THVGroup::"engineering" which is not in OrgRole.
// The two cases are adjacent so the contrast is visible to reviewers.
func TestAuthorizeWithJWTClaims_CustomGroupEntityType(t *testing.T) {
	t.Parallel()

	// Policy references OrgRole — only a factory configured with GroupEntityType "OrgRole"
	// will synthesise parent UIDs that match this policy.
	policy := `
		permit(
			principal in OrgRole::"engineering",
			action == Action::"call_tool",
			resource == Tool::"deploy"
		);
	`

	identity := &auth.Identity{
		PrincipalInfo: auth.PrincipalInfo{
			Subject: "user1",
			Claims: map[string]any{
				"sub":    "user1",
				"groups": []interface{}{"engineering"},
			},
		},
	}

	tests := []struct {
		name            string
		groupEntityType string
		wantAuthorize   bool
	}{
		{
			// GroupEntityType "OrgRole" makes the factory emit OrgRole::"engineering"
			// as the principal's parent UID. Cedar's `in` resolves to true → Permit.
			name:            "custom_type_OrgRole_permits",
			groupEntityType: "OrgRole",
			wantAuthorize:   true,
		},
		{
			// Default GroupEntityType "" resolves to THVGroup. The factory emits
			// THVGroup::"engineering" instead of OrgRole::"engineering". Cedar's `in`
			// for OrgRole::"engineering" evaluates to false → Deny by default.
			name:            "default_type_THVGroup_denies",
			groupEntityType: "",
			wantAuthorize:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			authorizer, err := NewCedarAuthorizer(ConfigOptions{
				Policies:        []string{policy},
				EntitiesJSON:    `[]`,
				GroupClaimName:  "groups",
				GroupEntityType: tt.groupEntityType,
			}, "")
			require.NoError(t, err)

			ctx := auth.WithIdentity(context.Background(), identity)

			authorized, err := authorizer.AuthorizeWithJWTClaims(
				ctx,
				authorizers.MCPFeatureTool,
				authorizers.MCPOperationCall,
				"deploy",
				nil,
			)
			require.NoError(t, err)
			assert.Equal(t, tt.wantAuthorize, authorized,
				"GroupEntityType=%q: expected allow=%v", tt.groupEntityType, tt.wantAuthorize)
		})
	}
}

// TestNewCedarAuthorizerGroupEntityTypeValidation is a thin wiring proof
// that NewCedarAuthorizer actually invokes validateGroupEntityType. The
// exhaustive rejection coverage lives in TestValidateGroupEntityType — this
// test only confirms one valid input passes through and one invalid input
// produces the validator's error at the constructor boundary.
func TestNewCedarAuthorizerGroupEntityTypeValidation(t *testing.T) {
	t.Parallel()

	validPolicy := []string{`permit(principal, action, resource);`}

	testCases := []struct {
		name            string
		groupEntityType string
		wantErr         bool
		errContains     string
	}{
		{name: "empty string succeeds", groupEntityType: "", wantErr: false},
		{name: "namespaced type fails", groupEntityType: "Foo::Bar", wantErr: true, errContains: "::"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := NewCedarAuthorizer(ConfigOptions{
				Policies:        validPolicy,
				GroupEntityType: tc.groupEntityType,
			}, "")

			if tc.wantErr {
				require.Error(t, err, "expected construction error for GroupEntityType=%q", tc.groupEntityType)
				assert.Contains(t, err.Error(), tc.errContains,
					"validator error must bubble up unchanged to the constructor boundary")
			} else {
				require.NoError(t, err, "unexpected error for GroupEntityType=%q", tc.groupEntityType)
			}
		})
	}
}

// syncBuffer is a concurrency-safe io.Writer over a bytes.Buffer.
//
// captureSlogWarn needs one because slog.SetDefault is process-global: while the
// capturing handler is installed, ANY goroutine in the test binary can emit a
// record into it. Keeping the capturing test itself non-parallel does not prevent
// that — other tests already running in parallel still log — so the buffer must
// be safe on its own. A plain bytes.Buffer here is a data race that only shows up
// once some concurrently-reachable code path starts logging.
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

// captureSlogWarn redirects slog's default logger to a buffer for the duration of
// f, then restores the original default, and returns the captured output.
//
// Because slog.SetDefault is process-global, the returned output may also contain
// records emitted by other tests running concurrently. Callers must therefore
// assert on the specific record they expect (or its specific absence) and never
// on the output being empty overall.
func captureSlogWarn(t *testing.T, f func()) string {
	t.Helper()

	var buf syncBuffer
	handler := slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})
	orig := slog.Default()
	slog.SetDefault(slog.New(handler))
	t.Cleanup(func() { slog.SetDefault(orig) })

	f()

	return buf.String()
}

// TestStaleTHVGroupWarning verifies that NewCedarAuthorizer emits a WARN log
// when entities_json contains entities of type "THVGroup" while GroupEntityType
// is configured to a different value. The mismatch causes Cedar's `in` operator
// to evaluate to false for those entities — a silent deny that is hard to debug
// without this diagnostic.
//
// Subtests use slog.SetDefault (process-global), so they must NOT run in
// parallel with other tests. The parent is still parallel-safe because it does
// not touch global state itself.
//
//nolint:paralleltest,tparallel // Subtests redirect slog.Default, which is process-global state
func TestStaleTHVGroupWarning(t *testing.T) {
	t.Parallel()

	const thvGroupEntity = `[{"uid":{"type":"THVGroup","id":"engineering"},"attrs":{},"parents":[]}]`
	validPolicy := []string{`permit(principal, action, resource);`}

	tests := []struct {
		name            string
		groupEntityType string
		entitiesJSON    string
		wantWarn        bool
		wantContains    []string // when wantWarn=true, log must contain each of these
	}{
		{
			name:            "warns when stale THVGroup present and GroupEntityType differs",
			groupEntityType: "OrgRole",
			entitiesJSON:    thvGroupEntity,
			wantWarn:        true,
			wantContains:    []string{"GroupEntityType", "OrgRole", "THVGroup"},
		},
		{
			// Most common path: GroupEntityType is empty (uses THVGroup default), so no
			// conflict is possible. One negative is sufficient to prove the guard works.
			name:            "no warning when GroupEntityType is empty (uses THVGroup default)",
			groupEntityType: "",
			entitiesJSON:    thvGroupEntity,
			wantWarn:        false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Cannot be parallel: subtests redirect slog.Default.
			output := captureSlogWarn(t, func() {
				_, err := NewCedarAuthorizer(ConfigOptions{
					Policies:        validPolicy,
					EntitiesJSON:    tt.entitiesJSON,
					GroupEntityType: tt.groupEntityType,
				}, "")
				require.NoError(t, err)
			})

			// Keyed on this specific warning rather than on the buffer being
			// empty: slog.Default is process-global, so concurrently-running
			// tests can also land records in the captured output.
			const staleWarn = "Cedar entities_json contains THVGroup entities"

			if tt.wantWarn {
				require.Contains(t, output, staleWarn, "expected the stale-THVGroup warn log")
				for _, want := range tt.wantContains {
					assert.Contains(t, output, want,
						"warn log must mention %q", want)
				}
			} else {
				assert.NotContains(t, output, staleWarn, "no stale-THVGroup warning expected")
			}
		})
	}
}

// TestFactory_ConfigKeyMatchesStructTag locks in the contract between
// Factory.ConfigKey() and the Config struct's json tag. A future rename of
// either string without updating the other would silently produce JSON the
// backend's own Unmarshal could not parse. Building an envelope around
// ConfigKey() and asserting it deserialises into Config.Options is the
// cheapest way to make that drift impossible.
func TestFactory_ConfigKeyMatchesStructTag(t *testing.T) {
	t.Parallel()

	envelope := []byte(`{"version":"1.0","type":"cedarv1","` + (&Factory{}).ConfigKey() +
		`":{"policies":["permit(principal, action, resource);"],"entities_json":"[]"}}`)

	var cfg Config
	require.NoError(t, json.Unmarshal(envelope, &cfg),
		"envelope built around Factory.ConfigKey() must parse into Config")
	require.NotNil(t, cfg.Options,
		"Config.Options must be set after Unmarshal — if nil, Factory.ConfigKey() and the Options struct tag have drifted apart")
}

// TestAuthorizeWithJWTClaims_ClaimSourceAttribute pins the value of the
// thv_claim_source attribute on every path that reaches policy evaluation.
// Cedar cannot return an attribute, so each case carries a policy keyed on the
// exact value it expects: a permit proves the label, and the mismatch cases
// prove the labels are distinct rather than collapsed.
func TestAuthorizeWithJWTClaims_ClaimSourceAttribute(t *testing.T) {
	t.Parallel()

	const providerName = "github"

	policyFor := func(source string) string {
		return fmt.Sprintf(`
			permit(
				principal,
				action == Action::"call_tool",
				resource == Tool::"deploy"
			)
			when { principal.thv_claim_source == %q };
		`, source)
	}

	upstreamJWT := makeUnsignedJWT(jwt.MapClaims{
		"sub": "upstream-user",
		"iss": "https://idp.example.com",
	})

	tests := []struct {
		name          string
		policySource  string
		provider      string
		identity      *auth.Identity
		wantAuthorize bool
	}{
		{
			name:         "no_provider_pinned_is_request",
			policySource: claimSourceRequest,
			provider:     "",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
			},
			wantAuthorize: true,
		},
		{
			name:         "upstream_jwt_names_the_provider",
			policySource: claimSourceUpstreamPrefix + providerName,
			provider:     providerName,
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				UpstreamTokens: map[string]string{providerName: upstreamJWT},
			},
			wantAuthorize: true,
		},
		{
			name:         "jwt_bearer_marker_is_no_upstream_session",
			policySource: claimSourceNoUpstreamSession,
			provider:     providerName,
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "machine-user",
					Claims: map[string]any{
						"sub":                           "machine-user",
						claimnames.NoUpstreamSessionKey: true,
					},
				},
				SessionlessGrant: true,
			},
			wantAuthorize: true,
		},
		{
			name:         "opaque_upstream_token_is_upstream_opaque",
			policySource: claimSourceUpstreamOpaque,
			provider:     providerName,
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				// GitHub-style opaque token with no stored id_token: a credential
				// exists but its claims cannot be read, so evaluation silently
				// degrades to request claims. This label is the only way a policy
				// can see that.
				UpstreamTokens: map[string]string{providerName: "gho_opaque_access_token"},
			},
			wantAuthorize: true,
		},
		{
			// With the same provider's id_token stored, an opaque access token is
			// no degradation: the id_token is the claim source, and the upstream
			// is the trust root.
			name:         "opaque_upstream_token_with_id_token_names_the_provider",
			policySource: claimSourceUpstreamPrefix + providerName,
			provider:     providerName,
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				UpstreamTokens: map[string]string{providerName: "gho_opaque_access_token"},
				UpstreamIDTokens: map[string]string{
					providerName: makeUnsignedJWT(jwt.MapClaims{"sub": "upstream-user"}),
				},
			},
			wantAuthorize: true,
		},
		{
			name: "opaque_fallback_does_not_pass_as_upstream",
			// The degraded path must not satisfy a policy demanding the real
			// upstream label, or the whole attribute is decorative.
			policySource: claimSourceUpstreamPrefix + providerName,
			provider:     providerName,
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "thv-user",
					Claims:  map[string]any{"sub": "thv-user"},
				},
				UpstreamTokens: map[string]string{providerName: "gho_opaque_access_token"},
			},
			wantAuthorize: false,
		},
		{
			name: "token_cannot_spoof_its_own_provenance",
			// A claim literally named thv_claim_source is emitted as
			// claim_thv_claim_source by preprocessClaims, so it cannot reach
			// the attribute the policy reads.
			policySource: claimSourceUpstreamPrefix + providerName,
			provider:     providerName,
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{
					Subject: "machine-user",
					Claims: map[string]any{
						"sub":                           "machine-user",
						claimSourceAttr:                 claimSourceUpstreamPrefix + providerName,
						claimnames.NoUpstreamSessionKey: true,
					},
				},
				SessionlessGrant: true,
			},
			wantAuthorize: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			authorizer, err := NewCedarAuthorizer(ConfigOptions{
				Policies:                []string{policyFor(tt.policySource)},
				EntitiesJSON:            `[]`,
				PrimaryUpstreamProvider: tt.provider,
			}, "")
			require.NoError(t, err)

			ctx := auth.WithIdentity(context.Background(), tt.identity)
			authorized, err := authorizer.AuthorizeWithJWTClaims(
				ctx,
				authorizers.MCPFeatureTool,
				authorizers.MCPOperationCall,
				"deploy",
				nil,
			)
			require.NoError(t, err)
			assert.Equal(t, tt.wantAuthorize, authorized)
		})
	}
}

// TestAuthorizeWithJWTClaims_PresentedTokenAttributes pins thv_client_id and
// thv_scopes on every path that reaches policy evaluation: they carry the
// presented token's `client_id` and granted scopes whichever token claim_*
// came from, cannot be set by a claim of either token, and are absent when the
// presented token does not carry them. Cedar cannot return an attribute, so
// each case carries a policy that permits only on the exact expected shape,
// read from both the principal and the context.
func TestAuthorizeWithJWTClaims_PresentedTokenAttributes(t *testing.T) {
	t.Parallel()

	const (
		providerName = "google"
		mcpClient    = "mcp-client"
	)

	// thv_scopes is compared as a Set, so element order does not matter, and
	// thv_client_id as a String, so a type mismatch denies.
	presentPolicy := `permit(principal, action == Action::"call_tool", resource) when {
		principal.thv_client_id == "mcp-client" &&
		context.thv_client_id == "mcp-client" &&
		principal.thv_scopes == ["mcp:tools", "openid"] &&
		context.thv_scopes == ["mcp:tools", "openid"]
	};`
	absentPolicy := `permit(principal, action == Action::"call_tool", resource) when {
		!(principal has thv_client_id) && !(context has thv_client_id) &&
		!(principal has thv_scopes) && !(context has thv_scopes)
	};`
	// The upstream access token's own client_id lands in claim_client_id on the
	// JWT branch; thv_client_id must still be the presented token's.
	jwtBranchPolicy := `permit(principal, action == Action::"call_tool", resource) when {
		principal.claim_client_id == "thv-auth-server-at-google" &&
		principal.thv_client_id == "mcp-client"
	};`
	// A claim named like the attribute is prefixed like every other claim.
	spoofLandsPolicy := `permit(principal, action == Action::"call_tool", resource) when {
		principal.claim_thv_client_id == "mcp-client" &&
		principal.claim_thv_scopes == "mcp:tools openid"
	};`

	presented := func(extra map[string]any) map[string]any {
		claims := map[string]any{"sub": "thv-user"}
		for k, v := range extra {
			claims[k] = v
		}
		return claims
	}
	withClientAndScopes := presented(map[string]any{
		"client_id": mcpClient,
		"scp":       []any{"openid", "mcp:tools"},
	})

	idToken := makeUnsignedJWT(jwt.MapClaims{"sub": "google|alice"})
	upstreamJWT := makeUnsignedJWT(jwt.MapClaims{
		"sub":       "google|alice",
		"client_id": "thv-auth-server-at-google",
		"scp":       []any{"https://www.googleapis.com/auth/drive"},
	})
	spoofingUpstreamJWT := makeUnsignedJWT(jwt.MapClaims{
		"sub":           "google|alice",
		"thv_client_id": mcpClient,
		"thv_scopes":    "mcp:tools openid",
	})

	tests := []struct {
		name          string
		provider      string
		identity      *auth.Identity
		policy        string
		wantAuthorize bool
	}{
		{
			name:          "default_path",
			identity:      &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "thv-user", Claims: withClientAndScopes}},
			policy:        presentPolicy,
			wantAuthorize: true,
		},
		{
			name:     "pinned_jwt_access_token",
			provider: providerName,
			identity: &auth.Identity{
				PrincipalInfo:    auth.PrincipalInfo{Subject: "thv-user", Claims: withClientAndScopes},
				UpstreamTokens:   map[string]string{providerName: upstreamJWT},
				UpstreamIDTokens: map[string]string{providerName: idToken},
			},
			policy:        presentPolicy,
			wantAuthorize: true,
		},
		{
			name:     "pinned_jwt_access_token_keeps_upstream_client_id_separate",
			provider: providerName,
			identity: &auth.Identity{
				PrincipalInfo:  auth.PrincipalInfo{Subject: "thv-user", Claims: withClientAndScopes},
				UpstreamTokens: map[string]string{providerName: upstreamJWT},
			},
			policy:        jwtBranchPolicy,
			wantAuthorize: true,
		},
		{
			name:     "pinned_opaque_access_token_with_id_token",
			provider: providerName,
			identity: &auth.Identity{
				PrincipalInfo:    auth.PrincipalInfo{Subject: "thv-user", Claims: withClientAndScopes},
				UpstreamTokens:   map[string]string{providerName: "ya29.opaque"},
				UpstreamIDTokens: map[string]string{providerName: idToken},
			},
			policy:        presentPolicy,
			wantAuthorize: true,
		},
		{
			name:     "pinned_opaque_access_token_without_id_token",
			provider: providerName,
			identity: &auth.Identity{
				PrincipalInfo:  auth.PrincipalInfo{Subject: "thv-user", Claims: withClientAndScopes},
				UpstreamTokens: map[string]string{providerName: "ya29.opaque"},
			},
			policy:        presentPolicy,
			wantAuthorize: true,
		},
		{
			// RFC 8693/9068 tokens carry `scope` as a space-delimited string.
			name:     "session_less_grant_with_scope_string",
			provider: providerName,
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{Subject: "machine-user", Claims: map[string]any{
					"sub":                           "machine-user",
					"client_id":                     mcpClient,
					"scope":                         "openid mcp:tools",
					claimnames.NoUpstreamSessionKey: true,
				}},
				SessionlessGrant: true,
			},
			policy:        presentPolicy,
			wantAuthorize: true,
		},
		{
			name:     "presented_token_claims_cannot_set_the_attributes",
			provider: providerName,
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{Subject: "thv-user", Claims: presented(map[string]any{
					"thv_client_id": mcpClient,
					"thv_scopes":    "mcp:tools openid",
				})},
				UpstreamTokens:   map[string]string{providerName: "ya29.opaque"},
				UpstreamIDTokens: map[string]string{providerName: idToken},
			},
			policy:        absentPolicy,
			wantAuthorize: true,
		},
		{
			name: "presented_token_spoof_claims_land_under_claim_prefix",
			identity: &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "thv-user", Claims: presented(map[string]any{
				"thv_client_id": mcpClient,
				"thv_scopes":    "mcp:tools openid",
			})}},
			policy:        spoofLandsPolicy,
			wantAuthorize: true,
		},
		{
			name:     "upstream_token_claims_cannot_set_the_attributes",
			provider: providerName,
			identity: &auth.Identity{
				PrincipalInfo:  auth.PrincipalInfo{Subject: "thv-user", Claims: presented(nil)},
				UpstreamTokens: map[string]string{providerName: spoofingUpstreamJWT},
			},
			policy:        absentPolicy,
			wantAuthorize: true,
		},
		{
			name:     "upstream_spoof_claims_land_under_claim_prefix",
			provider: providerName,
			identity: &auth.Identity{
				PrincipalInfo:  auth.PrincipalInfo{Subject: "thv-user", Claims: presented(nil)},
				UpstreamTokens: map[string]string{providerName: spoofingUpstreamJWT},
			},
			policy:        spoofLandsPolicy,
			wantAuthorize: true,
		},
		{
			name: "absent_when_presented_token_has_neither",
			identity: &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{Subject: "thv-user", Claims: presented(nil)},
			},
			policy:        absentPolicy,
			wantAuthorize: true,
		},
		{
			name: "absent_when_client_id_is_not_a_string_and_scopes_unrecognized",
			identity: &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "thv-user", Claims: presented(map[string]any{
				"client_id": float64(42),
				"scp":       map[string]any{"mcp": "tools"},
			})}},
			policy:        absentPolicy,
			wantAuthorize: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			authorizer, err := NewCedarAuthorizer(ConfigOptions{
				Policies:                []string{tt.policy},
				EntitiesJSON:            `[]`,
				PrimaryUpstreamProvider: tt.provider,
			}, "")
			require.NoError(t, err)

			before := maps.Clone(tt.identity.Claims)
			authorized, err := authorizer.AuthorizeWithJWTClaims(
				auth.WithIdentity(context.Background(), tt.identity),
				authorizers.MCPFeatureTool, authorizers.MCPOperationCall, "deploy", nil,
			)
			require.NoError(t, err)
			assert.Equal(t, tt.wantAuthorize, authorized)
			assert.Equal(t, before, tt.identity.Claims,
				"authorizer must not mutate Identity.Claims")
		})
	}
}

// TestAddPresentedTokenAttrs pins the Go values addPresentedTokenAttrs adds —
// a string for thv_client_id, a []string (a Cedar Set) for thv_scopes — and
// the precedence between `scope` and `scp`.
func TestAddPresentedTokenAttrs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		presented map[string]any
		want      map[string]interface{}
	}{
		{
			name:      "nil_claims_add_nothing",
			presented: nil,
			want:      map[string]interface{}{},
		},
		{
			name:      "client_id_string",
			presented: map[string]any{"client_id": "mcp-client"},
			want:      map[string]interface{}{presentedClientIDAttr: "mcp-client"},
		},
		{
			name:      "empty_client_id_is_absent",
			presented: map[string]any{"client_id": ""},
			want:      map[string]interface{}{},
		},
		{
			name:      "non_string_client_id_is_absent",
			presented: map[string]any{"client_id": []any{"mcp-client"}},
			want:      map[string]interface{}{},
		},
		{
			name:      "scp_array_skips_non_string_elements",
			presented: map[string]any{"scp": []any{"openid", 7.0, "mcp:tools"}},
			want:      map[string]interface{}{presentedScopesAttr: []string{"openid", "mcp:tools"}},
		},
		{
			name:      "scope_string_is_split",
			presented: map[string]any{"scope": " openid  mcp:tools "},
			want:      map[string]interface{}{presentedScopesAttr: []string{"openid", "mcp:tools"}},
		},
		{
			name: "scope_wins_over_scp",
			presented: map[string]any{
				"scope": "openid",
				"scp":   []any{"openid", "mcp:admin"},
			},
			want: map[string]interface{}{presentedScopesAttr: []string{"openid"}},
		},
		{
			name: "empty_scope_does_not_fall_through_to_scp",
			presented: map[string]any{
				"scope": "",
				"scp":   []any{"mcp:admin"},
			},
			want: map[string]interface{}{presentedScopesAttr: []string{}},
		},
		{
			name: "unrecognized_scope_falls_through_to_scp",
			presented: map[string]any{
				"scope": 42.0,
				"scp":   []string{"mcp:tools"},
			},
			want: map[string]interface{}{presentedScopesAttr: []string{"mcp:tools"}},
		},
		{
			name:      "unrecognized_scp_is_absent",
			presented: map[string]any{"scp": true},
			want:      map[string]interface{}{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			before := maps.Clone(tt.presented)
			processed := map[string]interface{}{}
			addPresentedTokenAttrs(processed, tt.presented)
			assert.Equal(t, tt.want, processed)
			assert.Equal(t, before, tt.presented, "presented claims must not be mutated")
		})
	}
}

// authorizeWithClaims runs one request through AuthorizeWithJWTClaims with the
// given policies and claims.
func authorizeWithClaims(
	t *testing.T,
	policies []string,
	claims jwt.MapClaims,
	feature authorizers.MCPFeature,
	operation authorizers.MCPOperation,
	resourceID string,
	args map[string]interface{},
) (bool, error) {
	t.Helper()

	authorizer, err := NewCedarAuthorizer(ConfigOptions{Policies: policies, EntitiesJSON: `[]`}, "")
	require.NoError(t, err)

	if claims == nil {
		claims = jwt.MapClaims{"sub": "test-user"}
	}
	identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "test-user", Claims: claims}}
	ctx := auth.WithIdentity(context.Background(), identity)
	return authorizer.AuthorizeWithJWTClaims(ctx, feature, operation, resourceID, args)
}

// TestAuthorizeNumericValuesNeverDropped checks that numbers a Cedar decimal
// cannot hold exactly, and over-deep claim values, reach the policy as a marker
// instead of being dropped, so rules that read them deny. Numeric inputs are
// float64 literals on purpose: a Go int would become a Cedar Long.
func TestAuthorizeNumericValuesNeverDropped(t *testing.T) {
	t.Parallel()

	const (
		permitAll  = `permit(principal, action, resource);`
		guardedCap = `forbid(principal, action, resource) when {
			context has arg_a && context.arg_a.greaterThan(decimal("1000.0")) };`
		unguardCap = `forbid(principal, action, resource) when {
			context.arg_a.greaterThan(decimal("1000.0")) };`
		resourceCap = `forbid(principal, action, resource) when {
			resource has arg_a && resource.arg_a.greaterThan(decimal("1000.0")) };`
		promptCap = `forbid(principal, action == Action::"get_prompt", resource) when {
			context has arg_a && context.arg_a.greaterThan(decimal("1000.0")) };`
		allowList = `permit(principal, action, resource) when {
			context.arg_a.lessThanOrEqual(decimal("1000.0")) };`
		lowerForbid = `forbid(principal, action, resource) when {
			context.arg_a.lessThan(decimal("-1000.0")) };`
		claimGuard = `forbid(principal, action, resource) when {
			context has claim_lvl && context.claim_lvl.greaterThan(decimal("10.0")) };`
		principalLv = `forbid(principal, action, resource) when {
			principal has claim_lvl && principal.claim_lvl.greaterThan(decimal("1000.0")) };`
		geoPermit   = `permit(principal, action == Action::"call_tool", resource == Tool::"geo");`
		eqStringArg = `permit(principal, action, resource) when { context.arg_id == "100000000000000000000" };`
		likeArg     = `permit(principal, action, resource) when { context.arg_id like "1*" };`
		hasOnly     = `permit(principal, action, resource) when { context has arg_a };`
		hasProbe    = `permit(principal, action, resource) when { !(context.arg_a has thv_unrepresentable) };`
		neDecimal   = `permit(principal, action, resource) when { context.arg_a != decimal("0.0") };`
		eqClaim     = `permit(principal, action, resource) when {
			context.arg_account == principal.claim_account_id };`
		claimsNe = `forbid(principal, action, resource) when {
			principal has claim_a && principal has claim_b && principal.claim_a != principal.claim_b };`
		rolesPermit = `permit(principal, action, resource) when {
			principal.claim_roles.containsAny(["admin"]) };`
	)
	// Reads through the nested "nested" keys down to the too-deep marker.
	deepForbid := fmt.Sprintf(`forbid(principal, action, resource) when {
		principal has claim_deep &&
		principal.claim_deep%s.greaterThan(decimal("1.0")) };`,
		strings.Repeat(".nested", maxClaimNestingDepth+1))

	const typeErr = "type error"
	a := func(v interface{}) map[string]interface{} { return map[string]interface{}{"a": v} }

	testCases := []struct {
		name     string
		policies []string
		feature  authorizers.MCPFeature
		op       authorizers.MCPOperation
		resource string
		args     map[string]interface{}
		claims   jwt.MapClaims
		allowed  bool
		wantErr  string // substring of the error; empty means no error
	}{
		{name: "guarded forbid: small allowed", policies: []string{permitAll, guardedCap}, args: a(5.0), allowed: true},
		{name: "guarded forbid: large denied", policies: []string{permitAll, guardedCap}, args: a(5000.0)},
		{name: "guarded forbid: above range", policies: []string{permitAll, guardedCap}, args: a(922337203685478.0), wantErr: typeErr},
		{name: "guarded forbid: 1e15", policies: []string{permitAll, guardedCap}, args: a(1e15), wantErr: typeErr},
		{name: "guarded forbid: -1e15", policies: []string{permitAll, guardedCap}, args: a(-1e15), wantErr: typeErr},
		{name: "guarded forbid: long fraction", policies: []string{permitAll, guardedCap}, args: a(1000.00001), wantErr: typeErr},
		{name: "unguarded forbid: wrap boundary", policies: []string{permitAll, unguardCap}, args: a(922337203685477.6), wantErr: typeErr},
		{name: "unguarded forbid: long fraction", policies: []string{permitAll, unguardCap}, args: a(1000.00001), wantErr: typeErr},
		{name: "allow-list: small allowed", policies: []string{allowList}, args: a(5.0), allowed: true},
		{name: "allow-list: wrap boundary", policies: []string{allowList}, args: a(922337203685477.6), wantErr: typeErr},
		{name: "allow-list: negative wrap boundary", policies: []string{allowList}, args: a(-922337203685477.6), wantErr: typeErr},
		{name: "allow-list: 1e15", policies: []string{allowList}, args: a(1e15), wantErr: typeErr},
		{name: "allow-list: long fraction", policies: []string{allowList}, args: a(1000.00001), wantErr: typeErr},
		{name: "matching permit plus erroring policy denies", policies: []string{permitAll, allowList}, args: a(1e15), wantErr: typeErr},
		{name: "negative long fraction under lessThan forbid", policies: []string{permitAll, lowerForbid}, args: a(-1000.00001), wantErr: typeErr},
		{name: "number cannot equal a string", policies: []string{eqStringArg}, args: map[string]interface{}{"id": 1e20}},
		{name: "number cannot match like", policies: []string{likeArg}, args: map[string]interface{}{"id": 1e20}, wantErr: typeErr},
		{name: "out-of-range number satisfies has arg_a", policies: []string{hasOnly}, args: a(1e15), allowed: true},
		{name: "out-of-range number differs from a decimal", policies: []string{neDecimal}, args: a(1e15), allowed: true},
		{name: "has on a plain decimal is an error, so markers cannot be probed", policies: []string{hasProbe}, args: a(5.0), wantErr: typeErr},
		{
			name:     "numbers that round to the same float64 never match ==",
			policies: []string{eqClaim},
			args:     map[string]interface{}{"account": 1234567890123456790.0},
			claims:   jwt.MapClaims{"sub": "u", "account_id": 1234567890123456789.0},
		},
		{
			name:     "an identical large number in argument and claim never matches ==",
			policies: []string{eqClaim},
			args:     map[string]interface{}{"account": 1234567890123456789.0},
			claims:   jwt.MapClaims{"sub": "u", "account_id": 1234567890123456789.0},
		},
		{name: "resource attribute above range", policies: []string{permitAll, resourceCap}, args: a(1e15), wantErr: typeErr},
		{
			name:     "prompt argument above range",
			policies: []string{permitAll, promptCap},
			feature:  authorizers.MCPFeaturePrompt,
			op:       authorizers.MCPOperationGet,
			resource: "greet",
			args:     a(1e15),
			wantErr:  typeErr,
		},
		{
			name:     "policy that ignores the arguments is unaffected",
			policies: []string{geoPermit},
			resource: "geo",
			args:     map[string]interface{}{"lat": 52.520008, "id": 1e15},
			allowed:  true,
		},
		{name: "claim above range", policies: []string{permitAll, claimGuard}, claims: jwt.MapClaims{"sub": "u", "lvl": 1e15}, wantErr: typeErr},
		{name: "principal-side claim above range", policies: []string{permitAll, principalLv}, claims: jwt.MapClaims{"sub": "u", "lvl": 1e15}, wantErr: typeErr},
		{name: "claim in range", policies: []string{permitAll, claimGuard}, claims: jwt.MapClaims{"sub": "u", "lvl": 5.0}, allowed: true},
		{
			name:     "claim set holding a marker still matches a permit",
			policies: []string{rolesPermit},
			claims:   jwt.MapClaims{"sub": "u", "roles": []interface{}{nil, 1e15, "admin"}},
			allowed:  true,
		},
		{
			name:     "too-deep claim denies when a rule reads through it",
			policies: []string{permitAll, deepForbid},
			claims:   jwt.MapClaims{"sub": "u", "deep": buildNestedMap(maxClaimNestingDepth+2, 5.0)},
			wantErr:  typeErr,
		},
		{
			name:     "different too-deep claims are not equal",
			policies: []string{permitAll, claimsNe},
			claims: jwt.MapClaims{
				"sub": "u",
				"a":   buildNestedMap(maxClaimNestingDepth+2, "x"),
				"b":   buildNestedMap(maxClaimNestingDepth+2, "y"),
			},
		},
		{
			name:     "identical too-deep claims are equal",
			policies: []string{permitAll, claimsNe},
			claims: jwt.MapClaims{
				"sub": "u",
				"a":   buildNestedMap(maxClaimNestingDepth+2, "x"),
				"b":   buildNestedMap(maxClaimNestingDepth+2, "x"),
			},
			allowed: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			feature, op, resource := tc.feature, tc.op, tc.resource
			if feature == "" {
				feature, op = authorizers.MCPFeatureTool, authorizers.MCPOperationCall
			}
			if resource == "" {
				resource = "calc"
			}
			authorized, err := authorizeWithClaims(t, tc.policies, tc.claims, feature, op, resource, tc.args)
			assert.Equal(t, tc.allowed, authorized)
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// TestAuthorizeNonScalarArguments pins how array, object and null arguments
// reach policies: only arg_<k>_present is set, and arg_<k> stays absent.
func TestAuthorizeNonScalarArguments(t *testing.T) {
	t.Parallel()

	const (
		permitAll  = `permit(principal, action, resource);`
		guardedCap = `forbid(principal, action, resource) when {
			context has arg_a && context.arg_a.greaterThan(decimal("1000.0")) };`
		hasOnly     = `permit(principal, action, resource) when { context has arg_a };`
		presentRule = `forbid(principal, action, resource) when { context has arg_a_present };`
	)

	testCases := []struct {
		name     string
		policies []string
		args     map[string]interface{}
		allowed  bool
	}{
		{name: "array under guarded forbid is skipped", policies: []string{permitAll, guardedCap}, args: map[string]interface{}{"a": []interface{}{5000.0}}, allowed: true},
		{name: "object under guarded forbid is skipped", policies: []string{permitAll, guardedCap}, args: map[string]interface{}{"a": map[string]interface{}{"v": 5000.0}}, allowed: true},
		{name: "null under guarded forbid is skipped", policies: []string{permitAll, guardedCap}, args: map[string]interface{}{"a": nil}, allowed: true},
		{name: "array does not satisfy has arg_a", policies: []string{hasOnly}, args: map[string]interface{}{"a": []interface{}{5000.0}}},
		{name: "array is caught by a has arg_a_present forbid", policies: []string{permitAll, presentRule}, args: map[string]interface{}{"a": []interface{}{5000.0}}},
		{name: "scalar does not set arg_a_present", policies: []string{permitAll, presentRule}, args: map[string]interface{}{"a": 5.0}, allowed: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			authorized, err := authorizeWithClaims(t, tc.policies, nil,
				authorizers.MCPFeatureTool, authorizers.MCPOperationCall, "calc", tc.args)
			require.NoError(t, err)
			assert.Equal(t, tc.allowed, authorized)
		})
	}

}

func TestAuthorizer_ToolReadWithoutIdentityErrors(t *testing.T) {
	t.Parallel()

	a, err := NewCedarAuthorizer(ConfigOptions{
		Policies:     []string{"permit(principal, action, resource);"},
		EntitiesJSON: "[]",
	}, "")
	require.NoError(t, err)

	// No identity is attached: tool:read needs the principal, so it fails closed.
	ok, err := a.AuthorizeWithJWTClaims(
		context.Background(), authorizers.MCPFeatureTool, authorizers.MCPOperationRead, "weather", nil)

	require.ErrorIs(t, err, ErrMissingPrincipal)
	assert.False(t, ok)
}
