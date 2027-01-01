// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/permissions"
	regtypes "github.com/stacklok/toolhive-core/registry/types"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/tokenexchange"
	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authz"
	appconfig "github.com/stacklok/toolhive/pkg/config"
	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/telemetry"
	"github.com/stacklok/toolhive/pkg/transport/types"
	"github.com/stacklok/toolhive/pkg/webhook"
)

func TestRunConfigBuilder_Build_WithPermissionProfile(t *testing.T) {
	t.Parallel()

	// Create a mock environment variable validator
	mockValidator := &mockEnvVarValidator{}

	invalidJSON := `{
		"read": ["file:///tmp/test-read"],
		"write": ["file:///tmp/test-write"],
		"network": "invalid-network-format"
	}`

	imageMetadata := &regtypes.ImageMetadata{
		BaseServerMetadata: regtypes.BaseServerMetadata{
			Name: "test-image",
		},
		Permissions: &permissions.Profile{
			Network: &permissions.NetworkPermissions{
				Outbound: &permissions.OutboundNetworkPermissions{
					InsecureAllowAll: true,
				},
			},
			Read:  []permissions.MountDeclaration{permissions.MountDeclaration("/test/read")},
			Write: []permissions.MountDeclaration{permissions.MountDeclaration("/test/write")},
		},
	}

	customProfile := &permissions.Profile{
		Network: &permissions.NetworkPermissions{
			Outbound: &permissions.OutboundNetworkPermissions{
				InsecureAllowAll: false,
				AllowHost:        []string{"localhost"},
				AllowPort:        []int{8080},
			},
		},
		Read:  []permissions.MountDeclaration{permissions.MountDeclaration("file:///tmp/test-read")},
		Write: []permissions.MountDeclaration{permissions.MountDeclaration("file:///tmp/test-write")},
	}

	curstomProfileJSON, err := json.Marshal(customProfile)
	require.NoError(t, err, "Failed to marshal custom profile to JSON")

	testCases := []struct {
		name                      string
		builderOptions            []RunConfigBuilderOption
		profileContent            string // The JSON content for the profile file
		needsTempFile             bool   // Whether this test case needs a temp file
		expectedPermissionProfile *permissions.Profile
		imageMetadata             *regtypes.ImageMetadata
		expectError               bool
	}{
		{
			name: "Direct permission profile",
			builderOptions: []RunConfigBuilderOption{
				WithPermissionProfile(permissions.BuiltinNetworkProfile()),
			},
			imageMetadata:             imageMetadata,
			expectedPermissionProfile: permissions.BuiltinNetworkProfile(),
		},
		{
			name: "Network profile by name",
			builderOptions: []RunConfigBuilderOption{
				WithPermissionProfileNameOrPath(permissions.ProfileNetwork),
			},
			imageMetadata:             imageMetadata,
			expectedPermissionProfile: permissions.BuiltinNetworkProfile(),
		},
		{
			name: "None profile by name",
			builderOptions: []RunConfigBuilderOption{
				WithPermissionProfileNameOrPath(permissions.ProfileNone),
			},
			imageMetadata:             nil,
			expectedPermissionProfile: permissions.BuiltinNoneProfile(),
		},
		{
			name: "Stdio profile by name",
			builderOptions: []RunConfigBuilderOption{
				WithPermissionProfileNameOrPath("stdio"),
			},
			imageMetadata:             nil,
			expectedPermissionProfile: permissions.BuiltinNoneProfile(),
		},
		{
			name:                      "Custom profile from file",
			builderOptions:            []RunConfigBuilderOption{},
			profileContent:            string(curstomProfileJSON),
			needsTempFile:             true,
			imageMetadata:             nil,
			expectedPermissionProfile: customProfile,
		},
		{
			name: "Profile name overrides direct profile",
			builderOptions: []RunConfigBuilderOption{
				WithPermissionProfile(permissions.BuiltinNoneProfile()),
				WithPermissionProfileNameOrPath(permissions.ProfileNetwork),
			},
			imageMetadata:             imageMetadata,
			expectedPermissionProfile: permissions.BuiltinNetworkProfile(),
		},
		{
			name: "Direct profile overrides profile name",
			builderOptions: []RunConfigBuilderOption{
				WithPermissionProfileNameOrPath(permissions.ProfileNetwork),
				WithPermissionProfile(permissions.BuiltinNoneProfile()),
			},
			imageMetadata:             imageMetadata,
			expectedPermissionProfile: permissions.BuiltinNoneProfile(),
		},
		{
			name: "Permissions from image metadata",
			builderOptions: []RunConfigBuilderOption{
				WithName("test-container"),
			},
			imageMetadata: imageMetadata,
			expectedPermissionProfile: &permissions.Profile{
				Network: &permissions.NetworkPermissions{
					Outbound: &permissions.OutboundNetworkPermissions{
						InsecureAllowAll: true,
					},
				},
				Read:  []permissions.MountDeclaration{permissions.MountDeclaration("/test/read")},
				Write: []permissions.MountDeclaration{permissions.MountDeclaration("/test/write")},
			},
		},
		{
			name: "Defaults to network profile",
			builderOptions: []RunConfigBuilderOption{
				WithPermissionProfileNameOrPath(permissions.ProfileNetwork),
			},
			imageMetadata:             nil,
			expectedPermissionProfile: permissions.BuiltinNetworkProfile(),
		},
		{
			name: "Non-existent profile file",
			builderOptions: []RunConfigBuilderOption{
				WithPermissionProfileNameOrPath("/non/existent/file.json"),
			},
			imageMetadata: nil,
			expectError:   true,
		},
		{
			name:           "Invalid JSON in profile file",
			builderOptions: []RunConfigBuilderOption{},
			profileContent: invalidJSON,
			needsTempFile:  true,
			imageMetadata:  nil,
			expectError:    true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			opts := tc.builderOptions

			// Create a temporary profile file if needed
			if tc.needsTempFile {
				tempFilePath, cleanup := createTempProfileFile(t, tc.profileContent)
				defer cleanup()
				opts = append(opts, WithPermissionProfileNameOrPath(tempFilePath))
			}

			ctx := context.Background()
			config, err := NewRunConfigBuilder(
				ctx,
				tc.imageMetadata,
				nil,
				mockValidator,
				opts...,
			)

			if tc.expectError {
				assert.Error(t, err, "Build should return an error")
				return
			}

			require.NoError(t, err, "Build should not return an error")
			require.NotNil(t, config, "Built config should not be nil")
			require.NotNil(t, config.PermissionProfile, "Built config's PermissionProfile should not be nil")

			// Check network outbound settings
			assert.Equal(t, tc.expectedPermissionProfile.Network.Outbound.InsecureAllowAll,
				config.PermissionProfile.Network.Outbound.InsecureAllowAll,
				"Network outbound setting allow all should match in built config")

			if tc.name == "None profile by name" || tc.name == "Stdio profile by name" {
				assert.False(t, config.PermissionProfile.Network.Outbound.InsecureAllowAll,
					"None/Stdio profile should not allow all outbound network connections")
			}

			if tc.expectedPermissionProfile.Network.Outbound.AllowHost != nil {
				assert.Equal(t, tc.expectedPermissionProfile.Network.Outbound.AllowHost,
					config.PermissionProfile.Network.Outbound.AllowHost,
					"Network outbound allowed hosts should match in built config")
			}

			if tc.expectedPermissionProfile.Network.Outbound.AllowPort != nil {
				assert.Equal(t, tc.expectedPermissionProfile.Network.Outbound.AllowPort,
					config.PermissionProfile.Network.Outbound.AllowPort,
					"Network outbound allowed ports should match in built config")
			}

			// Check read/write mounts
			assert.Equal(t, len(tc.expectedPermissionProfile.Read), len(config.PermissionProfile.Read),
				"Number of read permissions should match in built config")
			assert.Equal(t, len(tc.expectedPermissionProfile.Write), len(config.PermissionProfile.Write),
				"Number of write permissions should match in built config")
		})
	}
}

func TestRunConfigBuilder_Build_WithVolumeMounts(t *testing.T) {
	t.Parallel()

	// Create a mock environment variable validator
	mockValidator := &mockEnvVarValidator{}

	// Create real temp directories for volume source paths
	hostDir := t.TempDir()
	hostDir1 := t.TempDir()
	hostDir2 := t.TempDir()
	hostDir3 := t.TempDir()

	testCases := []struct {
		name                string
		builderOptions      []RunConfigBuilderOption
		expectError         bool
		expectedReadMounts  int
		expectedWriteMounts int
	}{
		{
			name: "No volumes",
			builderOptions: []RunConfigBuilderOption{
				WithVolumes([]string{}),
			},
			expectError:         false,
			expectedReadMounts:  0,
			expectedWriteMounts: 0,
		},
		{
			name: "Volumes without permission profile but with profile name",
			builderOptions: []RunConfigBuilderOption{
				WithVolumes([]string{hostDir + ":/container"}),
				WithPermissionProfileNameOrPath(permissions.ProfileNone),
			},
			expectError:         false,
			expectedReadMounts:  0,
			expectedWriteMounts: 1,
		},
		{
			name: "Read-only volume with existing profile",
			builderOptions: []RunConfigBuilderOption{
				WithVolumes([]string{hostDir + ":/container:ro"}),
				WithPermissionProfile(permissions.BuiltinNoneProfile()),
			},
			expectError:         false,
			expectedReadMounts:  1,
			expectedWriteMounts: 0,
		},
		{
			name: "Read-write volume with existing profile",
			builderOptions: []RunConfigBuilderOption{
				WithVolumes([]string{hostDir + ":/container"}),
				WithPermissionProfile(permissions.BuiltinNoneProfile()),
			},
			expectError:         false,
			expectedReadMounts:  0,
			expectedWriteMounts: 1,
		},
		{
			name: "Multiple volumes with existing profile",
			builderOptions: []RunConfigBuilderOption{
				WithVolumes([]string{
					hostDir1 + ":/container1:ro",
					hostDir2 + ":/container2",
					hostDir3 + ":/container3:ro",
				}),
				WithPermissionProfile(permissions.BuiltinNoneProfile()),
			},
			expectError:         false,
			expectedReadMounts:  2,
			expectedWriteMounts: 1,
		},
		{
			name: "Invalid volume format",
			builderOptions: []RunConfigBuilderOption{
				WithVolumes([]string{"invalid:format:with:too:many:colons"}),
				WithPermissionProfile(permissions.BuiltinNoneProfile()),
			},
			expectError: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			config, err := NewRunConfigBuilder(
				ctx,
				nil,
				nil,
				mockValidator,
				tc.builderOptions...,
			)

			if tc.expectError {
				assert.Nil(t, config, "Builder should be nil")
				assert.Error(t, err, "Build should return an error for invalid volume mounts")
			} else {
				assert.NoError(t, err, "Build should not return an error")
				require.NotNil(t, config, "Built config should not be nil")

				// For the "No volumes" case, we still need to check the PermissionProfile
				// because it's required by Build to succeed
				if config.PermissionProfile != nil {
					// Check read mounts
					assert.Equal(t, tc.expectedReadMounts, len(config.PermissionProfile.Read),
						"Number of read mounts should match expected")

					// Check write mounts
					assert.Equal(t, tc.expectedWriteMounts, len(config.PermissionProfile.Write),
						"Number of write mounts should match expected")
				}
			}
		})
	}
}

func TestRunConfigBuilder_Build_IsolatesImageMetadataPermissionProfile(t *testing.T) {
	t.Parallel()

	baseRead := permissions.MountDeclaration(t.TempDir() + ":/base-read")
	baseWrite := permissions.MountDeclaration(t.TempDir() + ":/base-write")
	profile := &permissions.Profile{
		Name:  "shared-profile",
		Read:  append(make([]permissions.MountDeclaration, 0, 2), baseRead),
		Write: append(make([]permissions.MountDeclaration, 0, 2), baseWrite),
		Network: &permissions.NetworkPermissions{
			Mode: "none",
			Outbound: &permissions.OutboundNetworkPermissions{
				AllowHost: []string{"registry.example.com"},
				AllowPort: []int{443},
			},
			Inbound: &permissions.InboundNetworkPermissions{
				AllowHost: []string{"127.0.0.1"},
			},
		},
	}
	imageMetadata := &regtypes.ImageMetadata{
		BaseServerMetadata: regtypes.BaseServerMetadata{Name: "shared-image"},
		Permissions:        profile,
	}
	expectedCallerProfile := &permissions.Profile{
		Name:  "shared-profile",
		Read:  []permissions.MountDeclaration{baseRead},
		Write: []permissions.MountDeclaration{baseWrite},
		Network: &permissions.NetworkPermissions{
			Mode: "none",
			Outbound: &permissions.OutboundNetworkPermissions{
				AllowHost: []string{"registry.example.com"},
				AllowPort: []int{443},
			},
			Inbound: &permissions.InboundNetworkPermissions{
				AllowHost: []string{"127.0.0.1"},
			},
		},
	}

	firstRead := permissions.MountDeclaration(t.TempDir() + ":/first-read")
	firstWrite := permissions.MountDeclaration(t.TempDir() + ":/first-write")
	secondRead := permissions.MountDeclaration(t.TempDir() + ":/second-read")
	secondWrite := permissions.MountDeclaration(t.TempDir() + ":/second-write")

	build := func(t *testing.T, mode string, read, write permissions.MountDeclaration) *RunConfig {
		t.Helper()

		config, err := NewRunConfigBuilder(
			context.Background(),
			imageMetadata,
			nil,
			&mockEnvVarValidator{},
			WithNetworkMode(mode),
			WithVolumes([]string{string(read) + ":ro", string(write)}),
		)
		require.NoError(t, err)
		require.NotNil(t, config.PermissionProfile)
		return config
	}

	first := build(t, "host", firstRead, firstWrite)
	second := build(t, "bridge", secondRead, secondWrite)

	assert.Equal(t, expectedCallerProfile, profile, "building configs must not mutate the metadata-owned profile")
	assert.Equal(t, []permissions.MountDeclaration{baseRead, firstRead}, first.PermissionProfile.Read)
	assert.Equal(t, []permissions.MountDeclaration{baseWrite, firstWrite}, first.PermissionProfile.Write)
	assert.Equal(t, "host", first.PermissionProfile.Network.Mode)
	assert.Equal(t, []permissions.MountDeclaration{baseRead, secondRead}, second.PermissionProfile.Read)
	assert.Equal(t, []permissions.MountDeclaration{baseWrite, secondWrite}, second.PermissionProfile.Write)
	assert.Equal(t, "bridge", second.PermissionProfile.Network.Mode)

	first.PermissionProfile.Read[0] = permissions.MountDeclaration("/mutated:/read")
	first.PermissionProfile.Write[0] = permissions.MountDeclaration("/mutated:/write")
	first.PermissionProfile.Network.Mode = "mutated"
	first.PermissionProfile.Network.Outbound.AllowHost[0] = "mutated.example.com"
	first.PermissionProfile.Network.Outbound.AllowPort[0] = 8443
	first.PermissionProfile.Network.Inbound.AllowHost[0] = "0.0.0.0"

	assert.Equal(t, expectedCallerProfile, profile, "returned profiles must not share storage with the metadata-owned profile")
	assert.Equal(t, baseRead, second.PermissionProfile.Read[0], "returned read slices must not share backing storage")
	assert.Equal(t, baseWrite, second.PermissionProfile.Write[0], "returned write slices must not share backing storage")
	assert.Equal(t, "bridge", second.PermissionProfile.Network.Mode, "returned network profiles must not alias")
	assert.Equal(t, []string{"registry.example.com"}, second.PermissionProfile.Network.Outbound.AllowHost)
	assert.Equal(t, []int{443}, second.PermissionProfile.Network.Outbound.AllowPort)
	assert.Equal(t, []string{"127.0.0.1"}, second.PermissionProfile.Network.Inbound.AllowHost)
}

// createTempProfileFile creates a temporary JSON profile file with the provided content
// and returns its path. The caller is responsible for removing the file using the
// returned cleanup function.
func createTempProfileFile(t *testing.T, content string) (string, func()) {
	t.Helper()

	tempFile, err := os.CreateTemp("", "profile-*.json")
	require.NoError(t, err, "Failed to create temporary file")

	_, err = tempFile.WriteString(content)
	require.NoError(t, err, "Failed to write to temporary file")
	tempFile.Close()

	cleanup := func() {
		os.Remove(tempFile.Name())
	}

	return tempFile.Name(), cleanup
}

// TestAddCoreMiddlewares_TokenExchangeIntegration verifies token-exchange middleware integration and parameter propagation.
func TestAddCoreMiddlewares_TokenExchangeIntegration(t *testing.T) {
	t.Parallel()

	t.Run("token-exchange NOT added when config is nil", func(t *testing.T) {
		t.Parallel()

		var mws []types.MiddlewareConfig
		// OIDC config can be empty for this unit test since we're only testing token-exchange behavior.
		mws = addCoreMiddlewares(mws, &auth.TokenValidatorConfig{}, nil, "", false)

		// Expect only auth + mcp parser when token-exchange config == nil
		assert.Equal(t, auth.MiddlewareType, mws[0].Type, "first middleware should be auth")
		assert.Equal(t, mcp.ParserMiddlewareType, mws[1].Type, "second middleware should be MCP parser")

		// Ensure token-exchange type is not present in any middleware slot.
		for i, mw := range mws {
			assert.NotEqual(t, tokenexchange.MiddlewareType, mw.Type, "middleware[%d] should not be token-exchange", i)
		}
	})

	t.Run("token-exchange IS added, correctly ordered and parameters populated when config provided", func(t *testing.T) {
		t.Parallel()

		var mws []types.MiddlewareConfig
		// Provide a realistic config to ensure full parameter serialization and propagation.
		teCfg := &tokenexchange.Config{
			TokenURL:     "https://example.com/token",
			ClientID:     "test-client-id",
			ClientSecret: "test-client-secret",
			Audience:     "test-audience",
			Scopes:       []string{"scope1", "scope2"},
			// SubjectTokenType: "", // default is access_token if empty
			HeaderStrategy: tokenexchange.HeaderStrategyReplace, // default behavior
			// ExternalTokenHeaderName not required for replace strategy
		}

		mws = addCoreMiddlewares(mws, &auth.TokenValidatorConfig{}, teCfg, "", false)

		// Expect auth, token-exchange, then mcp parser — verify correct order and count.
		assert.Equal(t, auth.MiddlewareType, mws[0].Type, "first middleware should be auth")
		assert.Equal(t, tokenexchange.MiddlewareType, mws[1].Type, "second middleware should be token-exchange")
		assert.Equal(t, mcp.ParserMiddlewareType, mws[2].Type, "third middleware should be MCP parser")

		// Verify the token-exchange middleware parameters are serialized and populated.
		require.NotNil(t, mws[1].Parameters, "token-exchange middleware Parameters should not be nil")
		require.NotZero(t, len(mws[1].Parameters), "token-exchange middleware Parameters should not be empty")

		// Deserialize middleware parameters and validate field propagation.
		var mwParams tokenexchange.MiddlewareParams
		err := json.Unmarshal(mws[1].Parameters, &mwParams)
		require.NoError(t, err, "unmarshal of middleware Parameters should not fail")

		require.NotNil(t, mwParams.TokenExchangeConfig, "TokenExchangeConfig in middleware params should not be nil")
		assert.Equal(t, teCfg.TokenURL, mwParams.TokenExchangeConfig.TokenURL, "TokenURL should propagate into middleware params")
		assert.Equal(t, teCfg.ClientID, mwParams.TokenExchangeConfig.ClientID, "ClientID should propagate into middleware params")
		assert.Equal(t, teCfg.ClientSecret, mwParams.TokenExchangeConfig.ClientSecret, "ClientSecret should propagate into middleware params")
		assert.Equal(t, teCfg.Audience, mwParams.TokenExchangeConfig.Audience, "Audience should propagate into middleware params")
		assert.Equal(t, teCfg.Scopes, mwParams.TokenExchangeConfig.Scopes, "Scopes should propagate into middleware params")
		assert.Equal(t, teCfg.HeaderStrategy, mwParams.TokenExchangeConfig.HeaderStrategy, "HeaderStrategy should propagate into middleware params")
	})
}

func TestWithMiddlewareFromFlags_BindsEmbeddedAuthServerIssuer(t *testing.T) {
	t.Parallel()

	builder := &runConfigBuilder{config: NewRunConfig()}
	require.NoError(t, WithEmbeddedAuthServerConfig(&authserver.RunConfig{
		Issuer: "https://auth.toolhive.example.com",
	})(builder))
	require.NoError(t, WithMiddlewareFromFlags(
		nil,   // oidcConfig
		nil,   // tokenExchangeConfig
		nil,   // toolsFilter
		nil,   // toolsOverride
		nil,   // telemetryConfig
		"",    // authzConfigPath
		false, // enableAudit
		"",    // auditConfigPath
		"",    // serverName
		"",    // transportType
		true,  // disableUsageMetrics
	)(builder))

	var authConfig types.MiddlewareConfig
	for _, config := range builder.config.MiddlewareConfigs {
		if config.Type == auth.MiddlewareType {
			authConfig = config
			break
		}
	}
	require.NotEmpty(t, authConfig.Parameters, "auth middleware must be present")

	var authParams auth.MiddlewareParams
	require.NoError(t, json.Unmarshal(authConfig.Parameters, &authParams))
	assert.Equal(t, "https://auth.toolhive.example.com", authParams.EmbeddedAuthServerIssuer)
}

func TestRunConfigBuilder_WithToolOverride(t *testing.T) {
	t.Parallel()

	// Create a mock environment variable validator
	mockValidator := &mockEnvVarValidator{}

	testCases := []struct {
		name           string
		toolOverride   map[string]ToolOverride
		expectedResult map[string]ToolOverride
		expectError    bool
	}{
		{
			name: "Valid tool override with name",
			toolOverride: map[string]ToolOverride{
				"test-tool": {
					Name: "renamed-tool",
				},
			},
			expectedResult: map[string]ToolOverride{
				"test-tool": {
					Name: "renamed-tool",
				},
			},
			expectError: false,
		},
		{
			name: "Valid tool override with description",
			toolOverride: map[string]ToolOverride{
				"test-tool": {
					Description: "New description",
				},
			},
			expectedResult: map[string]ToolOverride{
				"test-tool": {
					Description: "New description",
				},
			},
			expectError: false,
		},
		{
			name: "Valid tool override with both name and description",
			toolOverride: map[string]ToolOverride{
				"test-tool": {
					Name:        "renamed-tool",
					Description: "New description",
				},
			},
			expectedResult: map[string]ToolOverride{
				"test-tool": {
					Name:        "renamed-tool",
					Description: "New description",
				},
			},
			expectError: false,
		},
		{
			name: "Multiple tool overrides",
			toolOverride: map[string]ToolOverride{
				"tool1": {
					Name: "renamed-tool1",
				},
				"tool2": {
					Description: "New description for tool2",
				},
			},
			expectedResult: map[string]ToolOverride{
				"tool1": {
					Name: "renamed-tool1",
				},
				"tool2": {
					Description: "New description for tool2",
				},
			},
			expectError: false,
		},
		{
			name:           "Empty tool override map",
			toolOverride:   map[string]ToolOverride{},
			expectedResult: map[string]ToolOverride{},
			expectError:    false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			config, err := NewRunConfigBuilder(
				context.Background(),
				nil,
				nil,
				mockValidator,
				WithToolsOverride(tc.toolOverride),
			)

			if tc.expectError {
				assert.Nil(t, config, "Builder should be nil")
				assert.Error(t, err, "Builder should return an error")
			} else {
				assert.NotNil(t, config, "Builder should not be nil")
				assert.NoError(t, err, "Builder should not return an error")
				assert.Equal(t, tc.expectedResult, config.ToolsOverride, "Tool override should match expected")
			}
		})
	}
}

func TestRunConfigBuilder_WithWebhookConfigs(t *testing.T) {
	t.Parallel()

	validating := []webhook.Config{
		{
			Name:          "validate-a",
			URL:           "http://localhost/validate-a",
			Timeout:       webhook.DefaultTimeout,
			FailurePolicy: webhook.FailurePolicyIgnore,
			TLSConfig:     &webhook.TLSConfig{InsecureSkipVerify: true},
		},
	}
	mutating := []webhook.Config{
		{
			Name:          "mutate-a",
			URL:           "http://localhost/mutate-a",
			Timeout:       3 * time.Second,
			FailurePolicy: webhook.FailurePolicyIgnore,
			TLSConfig:     &webhook.TLSConfig{InsecureSkipVerify: true},
		},
	}

	builder := &runConfigBuilder{
		config: &RunConfig{},
	}

	require.NoError(t, WithValidatingWebhooks(validating)(builder))
	require.NoError(t, WithMutatingWebhooks(mutating)(builder))
	require.Len(t, builder.config.ValidatingWebhooks, 1)
	require.Len(t, builder.config.MutatingWebhooks, 1)
	assert.Equal(t, validating, builder.config.ValidatingWebhooks)
	assert.Equal(t, mutating, builder.config.MutatingWebhooks)
}

func TestRunConfigBuilder_ToolOverrideMutualExclusivity(t *testing.T) {
	t.Parallel()

	// Create a mock environment variable validator
	mockValidator := &mockEnvVarValidator{}

	imageMetadata := &regtypes.ImageMetadata{
		BaseServerMetadata: regtypes.BaseServerMetadata{
			Name:  "test-image",
			Tools: []string{"tool1", "tool2", "tool3"},
		},
	}

	testCases := []struct {
		name           string
		builderOptions []RunConfigBuilderOption
		expectError    bool
		errorContains  string
	}{
		{
			name: "Tool override map with invalid override - should error",
			builderOptions: []RunConfigBuilderOption{
				WithToolsOverride(map[string]ToolOverride{
					"tool1": {}, // Empty override (no name or description)
				}),
			},
			expectError:   true,
			errorContains: "tool override for tool1 must have either Name or Description set",
		},
		{
			name: "Valid tool override map only",
			builderOptions: []RunConfigBuilderOption{
				WithToolsOverride(map[string]ToolOverride{
					"tool1": {Name: "renamed-tool1"},
					"tool2": {Description: "New description"},
					"tool3": {Annotations: &mcp.ToolAnnotationsOverride{OpenWorldHint: new(false)}},
				}),
			},
			expectError: false,
		},
		{
			name: "Neither tool override map nor file set",
			builderOptions: []RunConfigBuilderOption{
				WithName("test-server"),
				WithImage("test-image"),
			},
			expectError: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			config, err := NewRunConfigBuilder(
				ctx,
				imageMetadata,
				nil,
				mockValidator,
				tc.builderOptions...,
			)

			if tc.expectError {
				assert.Nil(t, config, "Builder should be nil")
				assert.Error(t, err, "Build should return an error")
				if tc.errorContains != "" {
					assert.Contains(t, err.Error(), tc.errorContains, "Error should contain expected message")
				}
			} else {
				assert.NotNil(t, config, "Builder should not be nil")
				assert.NoError(t, err, "Builder should not return an error")
			}
		})
	}
}

func TestRunConfigBuilder_ToolOverrideWithToolsFilter(t *testing.T) {
	t.Parallel()

	// Create a mock environment variable validator
	mockValidator := &mockEnvVarValidator{}

	imageMetadata := &regtypes.ImageMetadata{
		BaseServerMetadata: regtypes.BaseServerMetadata{
			Name:  "test-image",
			Tools: []string{"tool1", "tool2", "tool3"},
		},
	}

	testCases := []struct {
		name           string
		builderOptions []RunConfigBuilderOption
		expectError    bool
	}{
		{
			name: "Tool override with valid tools filter",
			builderOptions: []RunConfigBuilderOption{
				WithToolsOverride(map[string]ToolOverride{
					"tool1": {Name: "renamed-tool1"},
				}),
				WithToolsFilter([]string{"tool1", "tool2"}),
			},
			expectError: false,
		},
		{
			name: "Tool override with invalid tools filter",
			builderOptions: []RunConfigBuilderOption{
				WithToolsOverride(map[string]ToolOverride{
					"tool1": {Name: "renamed-tool1"},
				}),
				WithToolsFilter([]string{"tool1", "nonexistent-tool"}),
			},
			expectError: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			config, err := NewRunConfigBuilder(
				ctx,
				imageMetadata,
				nil,
				mockValidator,
				tc.builderOptions...,
			)

			if tc.expectError {
				assert.Nil(t, config, "Builder should be nil")
				assert.Error(t, err, "Build should return an error")
			} else {
				assert.NotNil(t, config, "Builder should not be nil")
				assert.NoError(t, err, "Build should not return an error")
			}
		})
	}
}

// TestNewOperatorRunConfigBuilder tests the NewOperatorRunConfigBuilder function
func TestNewOperatorRunConfigBuilder(t *testing.T) {
	t.Parallel()

	// Create a mock environment variable validator
	mockValidator := &mockEnvVarValidator{}
	imageMetadata := &regtypes.ImageMetadata{
		BaseServerMetadata: regtypes.BaseServerMetadata{
			Name:  "test-image",
			Tools: []string{"tool1", "tool2", "tool3"},
		},
	}

	config, err := NewOperatorRunConfigBuilder(context.Background(), imageMetadata, nil, mockValidator)
	require.NoError(t, err)
	assert.NotNil(t, config, "Builder config should be initialized")
	assert.NotNil(t, config.EnvVars, "EnvVars should be initialized")
	assert.NotNil(t, config.ContainerLabels, "ContainerLabels should be initialized")
}

// TestWithEnvVars tests the WithEnvVars method
func TestWithEnvVars(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		envVars  map[string]string
		expected map[string]string
	}{
		{
			name:    "Empty env vars",
			envVars: map[string]string{},
			expected: map[string]string{
				"MCP_TRANSPORT": "stdio",
			},
		},
		{
			name: "Single env var",
			envVars: map[string]string{
				"TEST_VAR": "test_value",
			},
			expected: map[string]string{
				"MCP_TRANSPORT": "stdio",
				"TEST_VAR":      "test_value",
			},
		},
		{
			name: "Multiple env vars",
			envVars: map[string]string{
				"VAR1": "value1",
				"VAR2": "value2",
				"VAR3": "value3",
			},
			expected: map[string]string{
				"MCP_TRANSPORT": "stdio",
				"VAR1":          "value1",
				"VAR2":          "value2",
				"VAR3":          "value3",
			},
		},
		{
			name:    "Nil env vars",
			envVars: nil,
			expected: map[string]string{
				"MCP_TRANSPORT": "stdio",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Create a mock environment variable validator
			mockValidator := &mockEnvVarValidator{}
			imageMetadata := &regtypes.ImageMetadata{
				BaseServerMetadata: regtypes.BaseServerMetadata{
					Name:  "test-image",
					Tools: []string{"tool1", "tool2", "tool3"},
				},
			}

			config, err := NewRunConfigBuilder(
				context.Background(),
				imageMetadata,
				nil,
				mockValidator,
				WithEnvVars(tc.envVars),
			)
			require.NoError(t, err)
			require.NotNil(t, config)

			assert.Equal(t, tc.expected, config.EnvVars, "Environment variables should match expected")
		})
	}
}

// TestWithEnvVarsOverwrite tests that WithEnvVars can overwrite existing env vars
func TestWithEnvVarsOverwrite(t *testing.T) {
	t.Parallel()

	// Create a mock environment variable validator
	mockValidator := &mockEnvVarValidator{}
	imageMetadata := &regtypes.ImageMetadata{
		BaseServerMetadata: regtypes.BaseServerMetadata{
			Name:  "test-image",
			Tools: []string{"tool1", "tool2", "tool3"},
		},
	}

	// Add initial env vars
	initialEnvVars := map[string]string{
		"EXISTING_VAR": "old_value",
		"OTHER_VAR":    "other_value",
	}

	// Add new env vars that overwrite some existing ones
	newEnvVars := map[string]string{
		"EXISTING_VAR": "new_value",
		"NEW_VAR":      "new_value",
	}

	config, err := NewRunConfigBuilder(
		context.Background(),
		imageMetadata,
		nil,
		mockValidator,
		WithEnvVars(initialEnvVars),
		WithEnvVars(newEnvVars),
	)
	require.NoError(t, err)
	require.NotNil(t, config)

	expected := map[string]string{
		"EXISTING_VAR":  "new_value",   // Should be overwritten
		"OTHER_VAR":     "other_value", // Should remain unchanged
		"NEW_VAR":       "new_value",   // Should be added
		"MCP_TRANSPORT": "stdio",
	}
	assert.Equal(t, expected, config.EnvVars, "Environment variables should be merged correctly")
}

// TestBuildForOperator tests the BuildForOperator method
func TestBuildForOperator(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name           string
		builderOptions []RunConfigBuilderOption
		expectError    bool
	}{
		{
			name: "Valid operator config with all fields",
			builderOptions: []RunConfigBuilderOption{
				WithName("test-server"),
				WithImage("test-image:latest"),
				WithTransportAndPorts("stdio", 8080, 8080),
			},
			expectError: false,
		},
		{
			name: "Valid operator config with minimal fields",
			builderOptions: []RunConfigBuilderOption{
				WithName("test-server"),
				WithImage("test-image:latest"),
			},
			expectError: false,
		},
		{
			name: "Valid operator config with env vars",
			builderOptions: []RunConfigBuilderOption{
				WithName("test-server"),
				WithImage("test-image:latest"),
				WithEnvVars(map[string]string{"TEST_VAR": "test_value"}),
			},
			expectError: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Create a mock environment variable validator
			mockValidator := &mockEnvVarValidator{}
			imageMetadata := &regtypes.ImageMetadata{
				BaseServerMetadata: regtypes.BaseServerMetadata{
					Name:  "test-image",
					Tools: []string{"tool1", "tool2", "tool3"},
				},
			}

			config, err := NewOperatorRunConfigBuilder(
				context.Background(),
				imageMetadata,
				nil,
				mockValidator,
				tc.builderOptions...,
			)
			require.NoError(t, err)
			require.NotNil(t, config)

			if tc.expectError {
				require.Error(t, err, "BuildForOperator should return an error")
				assert.Nil(t, config, "Config should be nil on error")
			} else {
				require.NoError(t, err, "BuildForOperator should not return an error")
				assert.NotNil(t, config, "Config should not be nil on success")
			}
		})
	}
}

func TestWithEnvFileDir(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		envFileDir  string
		expectedDir string
	}{
		{
			name:        "absolute path",
			envFileDir:  "/vault/secrets",
			expectedDir: "/vault/secrets",
		},
		{
			name:        "relative path",
			envFileDir:  "./secrets",
			expectedDir: "./secrets",
		},
		{
			name:        "empty string",
			envFileDir:  "",
			expectedDir: "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mockValidator := &mockEnvVarValidator{}

			config, err := NewOperatorRunConfigBuilder(
				context.Background(),
				nil,
				nil,
				mockValidator,
				WithName("test-server"),
				WithImage("test-image:latest"),
			)

			require.NoError(t, err, "Builder should not fail")
			require.NotNil(t, config, "Config should not be nil")
		})
	}
}

func TestRunConfigBuilder_WithIndividualTransportOptions(t *testing.T) {
	t.Parallel()

	mockValidator := &mockEnvVarValidator{}

	tests := []struct {
		name               string
		opts               []RunConfigBuilderOption
		expectedTransport  string
		checkPort          bool
		expectedPort       int
		checkTargetPort    bool
		expectedTargetPort int
	}{}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			envVars := make(map[string]string)

			opts := append([]RunConfigBuilderOption{
				WithImage("test-image"),
				WithName("test-name"),
			}, tt.opts...)

			config, err := NewRunConfigBuilder(ctx, nil, envVars, mockValidator, opts...)
			require.NoError(t, err, "Creating RunConfig should not fail")
			require.NotNil(t, config, "RunConfig should not be nil")

			assert.Equal(t, tt.expectedTransport, string(config.Transport), "Transport should match expected value")

			if tt.checkPort {
				assert.Equal(t, tt.expectedPort, config.Port, "Port should match expected value")
			}

			if tt.checkTargetPort {
				assert.Equal(t, tt.expectedTargetPort, config.TargetPort, "TargetPort should match expected value")
			}
		})
	}
}

//nolint:paralleltest // This test uses dynamically selected ports and must run serially to avoid port races.
func TestRunConfigBuilder_WithRegistryProxyPort(t *testing.T) {
	mockValidator := &mockEnvVarValidator{}

	// Find available ports dynamically to avoid flaky failures when a
	// hardcoded port happens to be in use on the CI runner.
	registryPort := networking.FindAvailable()
	require.NotZero(t, registryPort, "should find an available port for registry proxy")

	cliOverridePort := networking.FindAvailable()
	require.NotZero(t, cliOverridePort, "should find an available port for CLI override")

	tests := []struct {
		name              string
		imageMetadata     *regtypes.ImageMetadata
		cliProxyPort      int
		expectedProxyPort int
	}{
		{
			name: "uses registry proxy_port when CLI not specified",
			imageMetadata: &regtypes.ImageMetadata{
				BaseServerMetadata: regtypes.BaseServerMetadata{
					Name:      "test-server",
					Transport: "streamable-http",
				},
				Image:      "test-image:latest",
				ProxyPort:  registryPort,
				TargetPort: registryPort,
			},
			cliProxyPort:      0,
			expectedProxyPort: registryPort,
		},
		{
			name: "CLI proxy_port overrides registry",
			imageMetadata: &regtypes.ImageMetadata{
				BaseServerMetadata: regtypes.BaseServerMetadata{
					Name:      "test-server",
					Transport: "streamable-http",
				},
				Image:      "test-image:latest",
				ProxyPort:  registryPort,
				TargetPort: registryPort,
			},
			cliProxyPort:      cliOverridePort,
			expectedProxyPort: cliOverridePort,
		},
		{
			name: "random port when neither CLI nor registry specified",
			imageMetadata: &regtypes.ImageMetadata{
				BaseServerMetadata: regtypes.BaseServerMetadata{
					Name:      "test-server",
					Transport: "streamable-http",
				},
				Image: "test-image:latest",
			},
			cliProxyPort:      0,
			expectedProxyPort: 0, // Will be assigned randomly
		},
	}

	for _, tt := range tests {
		tt := tt
		//nolint:paralleltest // Keep the subtests serial for stable port validation.
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			envVars := make(map[string]string)

			opts := []RunConfigBuilderOption{
				WithImage("test-image"),
				WithName("test-name"),
				WithTransportAndPorts("streamable-http", tt.cliProxyPort, 0),
			}

			config, err := NewRunConfigBuilder(ctx, tt.imageMetadata, envVars, mockValidator, opts...)
			require.NoError(t, err, "Creating RunConfig should not fail")
			require.NotNil(t, config, "RunConfig should not be nil")

			if tt.expectedProxyPort > 0 {
				assert.Equal(t, tt.expectedProxyPort, config.Port, "ProxyPort should match expected value")
			}
		})
	}
}

func TestRunConfigBuilder_CanonicalizesOIDCMiddlewareConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		operator  bool
		options   []RunConfigBuilderOption
		assertion func(t *testing.T, config *RunConfig)
	}{
		{
			name: "canonicalizes production CLI option ordering after embedded scope derivation",
			options: []RunConfigBuilderOption{
				WithMiddlewareFromFlags(nil, nil, nil, nil, nil, "", false, "", "", "", true),
				WithOIDCConfig(
					"https://issuer.example.com", "api://toolhive", "https://issuer.example.com/keys", "",
					"client", "", "/certs/ca.pem", "/secrets/jwks-token", "https://resource.example.com", true, true, nil,
				),
				WithEmbeddedAuthServerConfig(&authserver.RunConfig{ScopesSupported: []string{"openid", "offline_access"}}),
			},
			assertion: func(t *testing.T, config *RunConfig) {
				t.Helper()
				want := &auth.TokenValidatorConfig{
					Issuer: "https://issuer.example.com", Audience: "api://toolhive", JWKSURL: "https://issuer.example.com/keys",
					ClientID: "client", CACertPath: "/certs/ca.pem", AuthTokenFile: "/secrets/jwks-token",
					ResourceURL: "https://resource.example.com", AllowPrivateIP: true, InsecureAllowHTTP: true,
					Scopes: []string{"openid", "offline_access"},
				}
				assert.Equal(t, want, config.OIDCConfig)
				for _, middlewareConfig := range config.MiddlewareConfigs {
					if middlewareConfig.Type != auth.MiddlewareType {
						continue
					}
					var params auth.MiddlewareParams
					require.NoError(t, json.Unmarshal(middlewareConfig.Parameters, &params))
					assert.Equal(t, want, params.OIDCConfig)
					return
				}
				t.Fatal("authentication middleware configuration not found")
			},
		},
		{
			name:     "allows deferred operator middleware assembly",
			operator: true,
			options: []RunConfigBuilderOption{
				WithTokenValidatorConfig(&auth.TokenValidatorConfig{Issuer: "https://issuer.example.com"}),
			},
			assertion: func(t *testing.T, config *RunConfig) {
				t.Helper()
				assert.Empty(t, config.MiddlewareConfigs)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			build := NewRunConfigBuilder
			if tt.operator {
				build = NewOperatorRunConfigBuilder
			}
			config, err := build(context.Background(), nil, nil, &mockEnvVarValidator{}, tt.options...)
			require.NoError(t, err)
			tt.assertion(t, config)
		})
	}
}

// TestEmbeddedAuthServerScopePropagation verifies that the builder propagates
// EmbeddedAuthServerConfig.ScopesSupported to OIDCConfig.Scopes when no
// explicit PRM scopes are configured, and that explicit scopes are preserved.
func TestEmbeddedAuthServerScopePropagation(t *testing.T) {
	t.Parallel()

	mockValidator := &mockEnvVarValidator{}

	t.Run("propagates AS scopes to empty OIDCConfig.Scopes", func(t *testing.T) {
		t.Parallel()

		asScopes := []string{"openid", "profile", "email", "offline_access"}

		config, err := NewRunConfigBuilder(
			context.Background(),
			nil,
			nil,
			mockValidator,
			WithName("test-server"),
			WithOIDCConfig(
				"https://issuer.example.com", // issuer
				"",                           // audience
				"",                           // jwksURL
				"",                           // introspectionURL
				"",                           // clientID
				"",                           // clientSecret
				"",                           // caBundle
				"",                           // jwksAuthTokenFile
				"",                           // resourceURL
				false,                        // jwksAllowPrivateIP
				false,                        // insecureAllowHTTP
				nil,                          // scopes (empty -> should be propagated)
			),
			WithEmbeddedAuthServerConfig(&authserver.RunConfig{
				ScopesSupported: asScopes,
			}),
		)

		require.NoError(t, err, "NewRunConfigBuilder should not return an error")
		require.NotNil(t, config, "RunConfig should not be nil")
		require.NotNil(t, config.OIDCConfig, "OIDCConfig should not be nil")
		assert.Equal(t, asScopes, config.OIDCConfig.Scopes,
			"OIDCConfig.Scopes should be propagated from EmbeddedAuthServerConfig.ScopesSupported")
	})

	t.Run("does not overwrite explicit OIDCConfig.Scopes", func(t *testing.T) {
		t.Parallel()

		explicitScopes := []string{"openid", "custom-scope"}
		asScopes := []string{"openid", "profile", "email", "offline_access"}

		config, err := NewRunConfigBuilder(
			context.Background(),
			nil,
			nil,
			mockValidator,
			WithName("test-server"),
			WithOIDCConfig(
				"https://issuer.example.com", // issuer
				"",                           // audience
				"",                           // jwksURL
				"",                           // introspectionURL
				"",                           // clientID
				"",                           // clientSecret
				"",                           // caBundle
				"",                           // jwksAuthTokenFile
				"",                           // resourceURL
				false,                        // jwksAllowPrivateIP
				false,                        // insecureAllowHTTP
				explicitScopes,               // scopes (explicit -> should NOT be overwritten)
			),
			WithEmbeddedAuthServerConfig(&authserver.RunConfig{
				ScopesSupported: asScopes,
			}),
		)

		require.NoError(t, err, "NewRunConfigBuilder should not return an error")
		require.NotNil(t, config, "RunConfig should not be nil")
		require.NotNil(t, config.OIDCConfig, "OIDCConfig should not be nil")
		assert.Equal(t, explicitScopes, config.OIDCConfig.Scopes,
			"OIDCConfig.Scopes should NOT be overwritten when explicitly set")
	})

	t.Run("uses AS default scopes when EmbeddedAuthServerConfig has no ScopesSupported", func(t *testing.T) {
		t.Parallel()

		config, err := NewRunConfigBuilder(
			context.Background(),
			nil,
			nil,
			mockValidator,
			WithName("test-server"),
			WithOIDCConfig(
				"https://issuer.example.com", // issuer
				"",                           // audience
				"",                           // jwksURL
				"",                           // introspectionURL
				"",                           // clientID
				"",                           // clientSecret
				"",                           // caBundle
				"",                           // jwksAuthTokenFile
				"",                           // resourceURL
				false,                        // jwksAllowPrivateIP
				false,                        // insecureAllowHTTP
				nil,                          // scopes (empty -> should get AS defaults)
			),
			WithEmbeddedAuthServerConfig(&authserver.RunConfig{
				// ScopesSupported intentionally empty — simulates the common case
				// where the user doesn't explicitly configure scopes on the AS.
			}),
		)

		require.NoError(t, err, "NewRunConfigBuilder should not return an error")
		require.NotNil(t, config, "RunConfig should not be nil")
		require.NotNil(t, config.OIDCConfig, "OIDCConfig should not be nil")
		assert.Equal(t, registration.DefaultScopes, config.OIDCConfig.Scopes,
			"OIDCConfig.Scopes should get AS default scopes when both are unconfigured")
	})

	t.Run("no propagation when EmbeddedAuthServerConfig is nil", func(t *testing.T) {
		t.Parallel()

		config, err := NewRunConfigBuilder(
			context.Background(),
			nil,
			nil,
			mockValidator,
			WithName("test-server"),
			WithOIDCConfig(
				"https://issuer.example.com", // issuer
				"",                           // audience
				"",                           // jwksURL
				"",                           // introspectionURL
				"",                           // clientID
				"",                           // clientSecret
				"",                           // caBundle
				"",                           // jwksAuthTokenFile
				"",                           // resourceURL
				false,                        // jwksAllowPrivateIP
				false,                        // insecureAllowHTTP
				nil,                          // scopes
			),
			// No WithEmbeddedAuthServerConfig
		)

		require.NoError(t, err, "NewRunConfigBuilder should not return an error")
		require.NotNil(t, config, "RunConfig should not be nil")
		require.NotNil(t, config.OIDCConfig, "OIDCConfig should not be nil")
		assert.Empty(t, config.OIDCConfig.Scopes,
			"OIDCConfig.Scopes should remain empty when no embedded AS is configured")
	})
}

func TestProcessVolumeMounts_SourcePathValidation(t *testing.T) {
	t.Parallel()

	// Create a real directory and file for valid-path tests
	existingDir := t.TempDir()
	resolved, err := filepath.EvalSymlinks(existingDir)
	require.NoError(t, err)

	existingFile := filepath.Join(resolved, "somefile.txt")
	require.NoError(t, os.WriteFile(existingFile, []byte("test"), 0o600))

	nonExistentPath := filepath.Join(resolved, "does-not-exist")

	testCases := []struct {
		name         string
		volumes      []string
		buildContext BuildContext
		expectError  bool
		errContains  string
	}{
		{
			name:         "valid directory path",
			volumes:      []string{resolved + ":/container/data"},
			buildContext: BuildContextCLI,
		},
		{
			name:         "valid file path",
			volumes:      []string{existingFile + ":/container/somefile.txt"},
			buildContext: BuildContextCLI,
		},
		{
			name:         "nonexistent source path in CLI context",
			volumes:      []string{nonExistentPath + ":/container/data"},
			buildContext: BuildContextCLI,
			expectError:  true,
			errContains:  "volume source path does not exist",
		},
		{
			name:         "nonexistent source path in operator context skips validation",
			volumes:      []string{nonExistentPath + ":/container/data"},
			buildContext: BuildContextOperator,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b := &runConfigBuilder{
				config: &RunConfig{
					Volumes:           tc.volumes,
					PermissionProfile: &permissions.Profile{},
				},
				buildContext: tc.buildContext,
			}

			err := b.processVolumeMounts()
			if tc.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.errContains)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestWithRegistrySourceURLs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                string
		apiURL              string
		registryURL         string
		expectedAPIURL      string
		expectedRegistryURL string
	}{
		{
			name:                "both URLs set",
			apiURL:              "https://api.example.com",
			registryURL:         "https://registry.example.com",
			expectedAPIURL:      "https://api.example.com",
			expectedRegistryURL: "https://registry.example.com",
		},
		{
			name:                "both empty",
			apiURL:              "",
			registryURL:         "",
			expectedAPIURL:      "",
			expectedRegistryURL: "",
		},
		{
			name:                "only apiURL set",
			apiURL:              "https://api.example.com",
			registryURL:         "",
			expectedAPIURL:      "https://api.example.com",
			expectedRegistryURL: "",
		},
		{
			name:                "only registryURL set",
			apiURL:              "",
			registryURL:         "https://registry.example.com",
			expectedAPIURL:      "",
			expectedRegistryURL: "https://registry.example.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			builder := &runConfigBuilder{config: NewRunConfig()}
			opt := WithRegistrySourceURLs(tt.apiURL, tt.registryURL)
			err := opt(builder)

			require.NoError(t, err)
			assert.Equal(t, tt.expectedAPIURL, builder.config.RegistryAPIURL)
			assert.Equal(t, tt.expectedRegistryURL, builder.config.RegistryURL)
		})
	}
}

func TestResolveRegistrySourceURLs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		serverMetadata regtypes.ServerMetadata
		appConfig      *appconfig.Config
		expectedAPI    string
		expectedReg    string
	}{
		{
			name:           "nil metadata returns empty strings",
			serverMetadata: nil,
			appConfig: &appconfig.Config{
				RegistryApiUrl: "https://api.example.com",
				RegistryUrl:    "https://registry.example.com",
			},
			expectedAPI: "",
			expectedReg: "",
		},
		{
			name:           "nil appConfig returns empty strings",
			serverMetadata: &regtypes.ImageMetadata{},
			appConfig:      nil,
			expectedAPI:    "",
			expectedReg:    "",
		},
		{
			name:           "non-nil metadata with both config URLs set",
			serverMetadata: &regtypes.ImageMetadata{},
			appConfig: &appconfig.Config{
				RegistryApiUrl: "https://api.example.com",
				RegistryUrl:    "https://registry.example.com",
			},
			expectedAPI: "https://api.example.com",
			expectedReg: "https://registry.example.com",
		},
		{
			name:           "non-nil metadata with only RegistryApiUrl set",
			serverMetadata: &regtypes.ImageMetadata{},
			appConfig: &appconfig.Config{
				RegistryApiUrl: "https://api.example.com",
				RegistryUrl:    "",
			},
			expectedAPI: "https://api.example.com",
			expectedReg: "",
		},
		{
			name:           "non-nil metadata with only RegistryUrl set",
			serverMetadata: &regtypes.ImageMetadata{},
			appConfig: &appconfig.Config{
				RegistryApiUrl: "",
				RegistryUrl:    "https://registry.example.com",
			},
			expectedAPI: "",
			expectedReg: "https://registry.example.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			apiURL, registryURL := ResolveRegistrySourceURLs(tt.serverMetadata, tt.appConfig)
			assert.Equal(t, tt.expectedAPI, apiURL)
			assert.Equal(t, tt.expectedReg, registryURL)
		})
	}
}

func TestWithRegistryServerName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "name set",
			input:    "my-server",
			expected: "my-server",
		},
		{
			name:     "empty name",
			input:    "",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			builder := &runConfigBuilder{config: NewRunConfig()}
			opt := WithRegistryServerName(tt.input)
			err := opt(builder)

			require.NoError(t, err)
			assert.Equal(t, tt.expected, builder.config.RegistryServerName)
		})
	}
}

func TestWithSessionTTL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		ttl         time.Duration
		expectErr   bool
		expectedTTL string
	}{
		{
			name:        "zero is accepted and serialized as empty (use transport default)",
			ttl:         0,
			expectErr:   false,
			expectedTTL: "",
		},
		{
			name:        "positive duration is stored as Go duration string",
			ttl:         45 * time.Minute,
			expectErr:   false,
			expectedTTL: "45m0s",
		},
		{
			name:        "large positive duration is stored as Go duration string",
			ttl:         24 * time.Hour,
			expectErr:   false,
			expectedTTL: "24h0m0s",
		},
		{
			name:      "negative duration returns an error",
			ttl:       -1 * time.Second,
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			builder := &runConfigBuilder{config: NewRunConfig()}
			err := WithSessionTTL(tt.ttl)(builder)

			if tt.expectErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expectedTTL, builder.config.SessionTTL)
		})
	}
}

func TestWithOIDCRequiredSubject(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		existing   *auth.TokenValidatorConfig
		subject    string
		prefix     string
		expectErr  bool
		wantConfig *auth.TokenValidatorConfig
	}{
		{
			name:       "sets exact subject on existing OIDC config",
			existing:   &auth.TokenValidatorConfig{Issuer: "https://issuer"},
			subject:    "system:serviceaccount:ns:sa",
			wantConfig: &auth.TokenValidatorConfig{Issuer: "https://issuer", RequiredSubject: "system:serviceaccount:ns:sa"},
		},
		{
			name:     "sets subject prefix on existing OIDC config",
			existing: &auth.TokenValidatorConfig{Issuer: "https://issuer"},
			prefix:   "system:serviceaccount:ns:",
			wantConfig: &auth.TokenValidatorConfig{
				Issuer: "https://issuer", RequiredSubjectPrefix: "system:serviceaccount:ns:",
			},
		},
		{
			name:       "empty restriction without OIDC config is a no-op",
			wantConfig: nil,
		},
		{
			name:      "restriction without OIDC config is an error",
			subject:   "system:serviceaccount:ns:sa",
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			builder := &runConfigBuilder{config: NewRunConfig()}
			builder.config.OIDCConfig = tt.existing
			err := WithOIDCRequiredSubject(tt.subject, tt.prefix)(builder)

			if tt.expectErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantConfig, builder.config.OIDCConfig)
		})
	}
}

func TestWithMaxRequestBodySize(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		maxBytes         int64
		expectErr        bool
		expectedMaxBytes int64
	}{
		{
			name:             "zero is accepted and uses the middleware default",
			maxBytes:         0,
			expectedMaxBytes: 0,
		},
		{
			name:             "positive size is stored",
			maxBytes:         16 << 20,
			expectedMaxBytes: 16 << 20,
		},
		{
			name:      "negative size returns an error",
			maxBytes:  -1,
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			builder := &runConfigBuilder{config: NewRunConfig()}
			err := WithMaxRequestBodySize(tt.maxBytes)(builder)

			if tt.expectErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "max-request-body-size must be non-negative")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expectedMaxBytes, builder.config.MaxRequestBodySize)
		})
	}
}

func TestWithProxyReadTimeout(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		value       time.Duration
		expectErr   bool
		expectedStr string
	}{
		{
			name:        "zero is serialized as empty to use the proxy default",
			value:       0,
			expectedStr: "",
		},
		{
			name:        "positive duration is stored as a Go duration string",
			value:       45 * time.Second,
			expectedStr: "45s",
		},
		{
			name:      "negative duration returns an error",
			value:     -1 * time.Second,
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			builder := &runConfigBuilder{config: NewRunConfig()}
			err := WithProxyReadTimeout(tt.value)(builder)

			if tt.expectErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expectedStr, builder.config.ProxyReadTimeout)
		})
	}
}

// TestWithStrictProtocolValidation verifies the builder option sets
// RunConfig.StrictProtocolValidation, mirroring WithTrustProxyHeaders's
// plumbing (see cmd/thv/app/run_flags.go's --strict-protocol-validation flag).
func TestWithStrictProtocolValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		strict bool
	}{
		{name: "enabled", strict: true},
		{name: "disabled (default)", strict: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			builder := &runConfigBuilder{config: NewRunConfig()}
			err := WithStrictProtocolValidation(tt.strict)(builder)

			require.NoError(t, err)
			assert.Equal(t, tt.strict, builder.config.StrictProtocolValidation)
		})
	}
}

func TestResolveRegistryServerName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		serverMetadata regtypes.ServerMetadata
		expected       string
	}{
		{
			name:           "nil metadata returns empty string",
			serverMetadata: nil,
			expected:       "",
		},
		{
			name: "metadata with name set",
			serverMetadata: &regtypes.ImageMetadata{
				BaseServerMetadata: regtypes.BaseServerMetadata{
					Name: "fetch",
				},
			},
			expected: "fetch",
		},
		{
			name: "metadata with empty name",
			serverMetadata: &regtypes.ImageMetadata{
				BaseServerMetadata: regtypes.BaseServerMetadata{
					Name: "",
				},
			},
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result := ResolveRegistryServerName(tt.serverMetadata)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// TestWithMiddlewareFromFlags_AuditWrapsChain pins the same audit-wraps-chain
// ordering invariant on the CLI flag path that
// TestPopulateMiddlewareConfigs_AuditWrapsChain pins on the operator path:
// audit is the first entry of the built slice (earlier entries wrap later
// ones at request time; runner.Run later prepends only body-limit/origin), so
// rejections from auth (401), webhooks, and authorization (403) all still
// produce audit events.
func TestWithMiddlewareFromFlags_AuditWrapsChain(t *testing.T) {
	t.Parallel()

	builder := &runConfigBuilder{config: NewRunConfig()}
	opt := WithMiddlewareFromFlags(
		nil,                     // oidcConfig
		nil,                     // tokenExchangeConfig
		nil,                     // toolsFilter
		nil,                     // toolsOverride
		nil,                     // telemetryConfig
		writeCedarConfigFile(t), // authzConfigPath
		true,                    // enableAudit
		"",                      // auditConfigPath
		"test-server",           // serverName
		"streamable-http",       // transportType
		true,                    // disableUsageMetrics
	)
	require.NoError(t, opt(builder))

	typeIndex := make(map[string]int, len(builder.config.MiddlewareConfigs))
	for i, mw := range builder.config.MiddlewareConfigs {
		typeIndex[mw.Type] = i
	}

	auditIdx, ok := typeIndex[audit.MiddlewareType]
	require.True(t, ok, "audit middleware must be present")
	authzIdx, ok := typeIndex[authz.MiddlewareType]
	require.True(t, ok, "authz middleware must be present")
	authIdx, ok := typeIndex[auth.MiddlewareType]
	require.True(t, ok, "auth middleware must be present")
	parserIdx, ok := typeIndex[mcp.ParserMiddlewareType]
	require.True(t, ok, "MCP parser middleware must be present")

	assert.Equal(t, 0, auditIdx,
		"audit must be the outermost built entry so every rejection is audited")
	assert.Less(t, auditIdx, authIdx,
		"audit must wrap auth so authentication failures (401) are audited")
	assert.Less(t, auditIdx, parserIdx,
		"audit wraps the parser; parsed MCP data flows back via mcp.ParsedRequestHolder")
	assert.Less(t, auditIdx, authzIdx,
		"audit must wrap authz so authorization denials (403) are audited")
}

// TestWithAdditionalMiddlewareConfigs verifies the generic injected-middleware
// builder option: it appends pre-built configs (across multiple calls and
// multiple arguments), preserves order, and skips nil entries. The option is
// OBO-agnostic, so the test uses synthetic middleware types.
func TestWithAdditionalMiddlewareConfigs(t *testing.T) {
	t.Parallel()

	mk := func(t *testing.T, mwType string) *types.MiddlewareConfig {
		t.Helper()
		mc, err := types.NewMiddlewareConfig(mwType, map[string]string{"marker": mwType})
		require.NoError(t, err)
		return mc
	}

	t.Run("appends a single config", func(t *testing.T) {
		t.Parallel()
		b := &runConfigBuilder{config: &RunConfig{}}
		require.NoError(t, WithAdditionalMiddlewareConfigs(mk(t, "type-a"))(b))
		require.Len(t, b.config.AdditionalMiddlewareConfigs, 1)
		assert.Equal(t, "type-a", b.config.AdditionalMiddlewareConfigs[0].Type)
	})

	t.Run("multiple args in one call preserve order", func(t *testing.T) {
		t.Parallel()
		b := &runConfigBuilder{config: &RunConfig{}}
		require.NoError(t, WithAdditionalMiddlewareConfigs(mk(t, "type-a"), mk(t, "type-b"))(b))
		require.Len(t, b.config.AdditionalMiddlewareConfigs, 2)
		assert.Equal(t, "type-a", b.config.AdditionalMiddlewareConfigs[0].Type)
		assert.Equal(t, "type-b", b.config.AdditionalMiddlewareConfigs[1].Type)
	})

	t.Run("multiple calls are additive", func(t *testing.T) {
		t.Parallel()
		b := &runConfigBuilder{config: &RunConfig{}}
		require.NoError(t, WithAdditionalMiddlewareConfigs(mk(t, "type-a"))(b))
		require.NoError(t, WithAdditionalMiddlewareConfigs(mk(t, "type-b"))(b))
		require.Len(t, b.config.AdditionalMiddlewareConfigs, 2)
		assert.Equal(t, "type-a", b.config.AdditionalMiddlewareConfigs[0].Type)
		assert.Equal(t, "type-b", b.config.AdditionalMiddlewareConfigs[1].Type)
	})

	t.Run("nil entries are skipped", func(t *testing.T) {
		t.Parallel()
		b := &runConfigBuilder{config: &RunConfig{}}
		require.NoError(t, WithAdditionalMiddlewareConfigs(nil, mk(t, "type-a"), nil)(b))
		require.Len(t, b.config.AdditionalMiddlewareConfigs, 1)
		assert.Equal(t, "type-a", b.config.AdditionalMiddlewareConfigs[0].Type)
	})

	t.Run("no args leaves the slice nil", func(t *testing.T) {
		t.Parallel()
		b := &runConfigBuilder{config: &RunConfig{}}
		require.NoError(t, WithAdditionalMiddlewareConfigs()(b))
		assert.Nil(t, b.config.AdditionalMiddlewareConfigs)
	})
}

// TestRunConfigBuilder_NetworkIsolationReconciliation verifies that network
// isolation is reconciled against the resolved network mode: enforced in bridge
// mode, dropped (with warn or error) for host, and dropped silently for none.
// See issue #5775.
func TestRunConfigBuilder_NetworkIsolationReconciliation(t *testing.T) {
	t.Parallel()

	mockValidator := &mockEnvVarValidator{}

	const (
		isolateDefaultTrue  = "default-true"  // isolation on, not explicitly requested
		isolateExplicitTrue = "explicit-true" // isolation on, explicitly requested
		isolateFalse        = "false"         // isolation off
	)

	tests := []struct {
		name            string
		networkMode     string
		isolate         string
		expectError     bool
		expectIsolation bool
	}{
		// Bridge modes: isolation left untouched.
		{"empty mode default isolate", "", isolateDefaultTrue, false, true},
		{"empty mode explicit isolate", "", isolateExplicitTrue, false, true},
		{"empty mode isolate off", "", isolateFalse, false, false},
		{"bridge mode default isolate", "bridge", isolateDefaultTrue, false, true},
		{"bridge mode explicit isolate", "bridge", isolateExplicitTrue, false, true},
		{"default mode default isolate", "default", isolateDefaultTrue, false, true},

		// Host mode: drop + warn when defaulted, error when explicit.
		{"host mode default isolate degrades", "host", isolateDefaultTrue, false, false},
		{"host mode explicit isolate errors", "host", isolateExplicitTrue, true, false},
		{"host mode isolate off untouched", "host", isolateFalse, false, false},

		// None mode: always drop silently, never error.
		{"none mode default isolate degrades", "none", isolateDefaultTrue, false, false},
		{"none mode explicit isolate degrades", "none", isolateExplicitTrue, false, false},
		{"none mode isolate off", "none", isolateFalse, false, false},

		// Custom (non-bridge, non-none) mode behaves like host.
		{"custom mode default isolate degrades", "container:foo", isolateDefaultTrue, false, false},
		{"custom mode explicit isolate errors", "container:foo", isolateExplicitTrue, true, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			opts := []RunConfigBuilderOption{
				WithImage("test-image"),
				WithName("test-name"),
				WithNetworkMode(tt.networkMode),
			}
			switch tt.isolate {
			case isolateDefaultTrue:
				opts = append(opts, WithNetworkIsolation(true))
			case isolateExplicitTrue:
				opts = append(opts, WithNetworkIsolation(true), WithNetworkIsolationExplicit(true))
			case isolateFalse:
				opts = append(opts, WithNetworkIsolation(false))
			}

			config, err := NewRunConfigBuilder(t.Context(), nil, map[string]string{}, mockValidator, opts...)

			if tt.expectError {
				require.Error(t, err, "expected build to fail fast")
				// The error must name the resolved mode (not assume it came from
				// --network, since it may have come from --permission-profile)
				// and both ways out.
				assert.Contains(t, err.Error(), `"`+tt.networkMode+`"`,
					"error should name the resolved network mode")
				assert.Contains(t, err.Error(), "pass --isolate-network=false",
					"error should offer disabling isolation")
				return
			}

			require.NoError(t, err)
			require.NotNil(t, config)
			assert.Equal(t, tt.expectIsolation, config.IsolateNetwork,
				"IsolateNetwork should reflect reconciled value")
		})
	}
}

func TestWithLabels_RejectsReservedAuxiliaryLabel(t *testing.T) {
	t.Parallel()

	b := &runConfigBuilder{config: &RunConfig{}}
	err := WithLabels([]string{"toolhive-auxiliary=true"})(b)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "toolhive-auxiliary")
}

func TestWithSampleUnsampledParents(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		telemetry *telemetry.Config
		value     bool
		want      *telemetry.Config
	}{
		{
			name:      "records true on the telemetry config",
			telemetry: &telemetry.Config{Endpoint: "collector:4318"},
			value:     true,
			want:      &telemetry.Config{Endpoint: "collector:4318", SampleUnsampledParents: true},
		},
		{
			name:      "records false on the telemetry config",
			telemetry: &telemetry.Config{Endpoint: "collector:4318", SampleUnsampledParents: true},
			value:     false,
			want:      &telemetry.Config{Endpoint: "collector:4318"},
		},
		{
			name:  "leaves disabled telemetry disabled",
			value: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b := &runConfigBuilder{config: &RunConfig{TelemetryConfig: tt.telemetry}}
			require.NoError(t, WithSampleUnsampledParents(tt.value)(b))
			assert.Equal(t, tt.want, b.config.TelemetryConfig)
		})
	}
}

// TestRunConfigBuilder_NetworkIsolation verifies network isolation is
// opt-in via WithNetworkIsolation: the exported builder default stays
// unchanged for external callers, and launch paths that want isolation
// (e.g. the TUI run-from-registry flow, see issue #7232) set it
// explicitly at the call site.
func TestRunConfigBuilder_NetworkIsolation(t *testing.T) {
	t.Parallel()

	mockValidator := &mockEnvVarValidator{}
	base := []RunConfigBuilderOption{WithImage("test-image"), WithName("test-name")}

	t.Run("omitted option leaves builder default unchanged", func(t *testing.T) {
		t.Parallel()
		config, err := NewRunConfigBuilder(t.Context(), nil, map[string]string{}, mockValidator, base...)
		require.NoError(t, err)
		assert.False(t, config.IsolateNetwork)
	})

	t.Run("explicit true isolates", func(t *testing.T) {
		t.Parallel()
		opts := append([]RunConfigBuilderOption{}, base...)
		opts = append(opts, WithNetworkIsolation(true))
		config, err := NewRunConfigBuilder(t.Context(), nil, map[string]string{}, mockValidator, opts...)
		require.NoError(t, err)
		assert.True(t, config.IsolateNetwork)
	})

	t.Run("explicit false opts out", func(t *testing.T) {
		t.Parallel()
		opts := append([]RunConfigBuilderOption{}, base...)
		opts = append(opts, WithNetworkIsolation(false))
		config, err := NewRunConfigBuilder(t.Context(), nil, map[string]string{}, mockValidator, opts...)
		require.NoError(t, err)
		assert.False(t, config.IsolateNetwork)
	})

	t.Run("explicit true with host mode degrades, not error", func(t *testing.T) {
		t.Parallel()
		opts := append([]RunConfigBuilderOption{}, base...)
		opts = append(opts, WithNetworkIsolation(true), WithNetworkMode("host"))
		config, err := NewRunConfigBuilder(t.Context(), nil, map[string]string{}, mockValidator, opts...)
		require.NoError(t, err)
		assert.False(t, config.IsolateNetwork)
	})

	t.Run("operator builder default unchanged", func(t *testing.T) {
		t.Parallel()
		config, err := NewOperatorRunConfigBuilder(t.Context(), nil, map[string]string{}, mockValidator, base...)
		require.NoError(t, err)
		assert.False(t, config.IsolateNetwork)
	})
}
