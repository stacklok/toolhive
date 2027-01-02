// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adrg/xdg"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/logging"
	regtypes "github.com/stacklok/toolhive-core/registry/types"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/config"
	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/mcp/instructions"
	"github.com/stacklok/toolhive/pkg/runner"
	"github.com/stacklok/toolhive/pkg/secrets"
	"github.com/stacklok/toolhive/pkg/telemetry"
	"github.com/stacklok/toolhive/pkg/webhook"
)

func boolPtr(b bool) *bool { return &b }

// createTestConfigProvider creates a config provider for testing with the provided configuration.
func createTestConfigProvider(t *testing.T, cfg *config.Config) (config.Provider, func()) {
	t.Helper()

	// Create a temporary directory for the test
	tempDir := t.TempDir()

	// Create the config directory structure
	configDir := filepath.Join(tempDir, "toolhive")
	err := os.MkdirAll(configDir, 0755)
	require.NoError(t, err)

	// Set up the config file path
	configPath := filepath.Join(configDir, "config.yaml")

	// Create a path-based config provider
	provider := config.NewPathProvider(configPath)

	// Write the config file if one is provided
	if cfg != nil {
		err = provider.UpdateConfig(func(c *config.Config) error { *c = *cfg; return nil })
		require.NoError(t, err)
	}

	return provider, func() {
		// Cleanup is handled by t.TempDir()
	}
}

//nolint:tparallel // The parent mutates process-wide environment and XDG state.
func TestGetRemoteAuthFromRemoteServerMetadataBearerTokenWithoutSecretSetup(t *testing.T) {
	t.Cleanup(xdg.Reload)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv(secrets.ProviderEnvVar, string(secrets.EnvironmentType))
	t.Setenv("TOOLHIVE_SECRET_TOKEN", "environment-bearer-token")
	xdg.Reload()

	metadata := &regtypes.RemoteServerMetadata{
		OAuthConfig: &regtypes.OAuthConfig{},
	}
	tests := []struct {
		name            string
		bearerToken     string
		want            string
		wantErr         error
		wantErrContains []string
	}{
		{
			name:        "existing reference does not require setup",
			bearerToken: "TOKEN,target=bearer_token",
			want:        "TOKEN,target=bearer_token",
		},
		{
			name:        "plaintext still requires setup",
			bearerToken: "plaintext-bearer-token",
			wantErr:     secrets.ErrSecretsNotSetup,
			wantErrContains: []string{
				"thv secret setup",
				"TOOLHIVE_SECRETS_PROVIDER=environment",
				"TOOLHIVE_SECRET_<NAME>",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			runFlags := &RunFlags{
				Name: "registry-remote",
				RemoteAuthFlags: RemoteAuthFlags{
					RemoteAuthBearerToken: tt.bearerToken,
				},
			}

			remoteConfig, err := getRemoteAuthFromRemoteServerMetadata(metadata, runFlags)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				for _, expected := range tt.wantErrContains {
					assert.ErrorContains(t, err, expected)
				}
				assert.Nil(t, remoteConfig)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, remoteConfig)
			assert.Equal(t, tt.want, remoteConfig.BearerToken)
		})
	}
}

func TestBuildRunnerConfig_TelemetryProcessing(t *testing.T) {
	t.Parallel()
	// Initialize logger to prevent nil pointer dereference
	slog.SetDefault(logging.New(logging.WithOutput(os.Stdout), logging.WithLevel(slog.LevelDebug), logging.WithFormat(logging.FormatText)))

	tests := []struct {
		name                                string
		setupFlags                          func(*cobra.Command)
		configOTEL                          config.OpenTelemetryConfig
		runFlags                            *RunFlags
		expectedEndpoint                    string
		expectedSamplingRate                float64
		expectedEnvironmentVariables        []string
		expectedInsecure                    bool
		expectedEnablePrometheusMetricsPath bool
		expectedUseLegacyAttributes         bool
		expectedTracingEnabled              bool
		expectedMetricsEnabled              bool
	}{
		{
			name: "CLI flags provided, taking precedence over config file",
			setupFlags: func(cmd *cobra.Command) {
				// Mark CLI flags as changed to simulate user providing them
				cmd.Flags().Set("otel-endpoint", "https://cli-endpoint.example.com")
				cmd.Flags().Set("otel-sampling-rate", "0.8")
				cmd.Flags().Set("otel-env-vars", "CLI_VAR1=value1")
				cmd.Flags().Set("otel-env-vars", "CLI_VAR2=value2")
				cmd.Flags().Set("otel-insecure", "true")
				cmd.Flags().Set("otel-enable-prometheus-metrics-path", "true")
				cmd.Flags().Set("otel-tracing-enabled", "true")
				cmd.Flags().Set("otel-metrics-enabled", "false")
			},
			configOTEL: config.OpenTelemetryConfig{
				Endpoint:                    "https://config-endpoint.example.com",
				SamplingRate:                0.2,
				EnvVars:                     []string{"CONFIG_VAR1=configvalue1", "CONFIG_VAR2=configvalue2"},
				Insecure:                    false,
				EnablePrometheusMetricsPath: false,
				TracingEnabled:              boolPtr(false),
				MetricsEnabled:              boolPtr(true),
			},
			runFlags: &RunFlags{
				OtelEndpoint:                    "https://cli-endpoint.example.com",
				OtelSamplingRate:                0.8,
				OtelEnvironmentVariables:        []string{"CLI_VAR1=value1", "CLI_VAR2=value2"},
				OtelInsecure:                    true,
				OtelEnablePrometheusMetricsPath: true,
				OtelTracingEnabled:              true,
				OtelMetricsEnabled:              false,
				// Set other required fields to avoid nil pointer errors
				Transport:         "sse",
				ProxyMode:         "sse",
				Host:              "localhost",
				PermissionProfile: "none",
			},
			expectedEndpoint:                    "https://cli-endpoint.example.com",
			expectedSamplingRate:                0.8,
			expectedEnvironmentVariables:        []string{"CLI_VAR1=value1", "CLI_VAR2=value2"},
			expectedInsecure:                    true,
			expectedEnablePrometheusMetricsPath: true,
			expectedUseLegacyAttributes:         false,
			expectedTracingEnabled:              true,
			expectedMetricsEnabled:              false,
		},
		{
			name: "No CLI flags provided, config takes precedence",
			setupFlags: func(_ *cobra.Command) {
				// Don't set any flags - they should remain unchanged/default
				// This simulates the case where user doesn't provide CLI flags
			},
			configOTEL: config.OpenTelemetryConfig{
				Endpoint:                    "https://config-endpoint.example.com",
				SamplingRate:                0.3,
				EnvVars:                     []string{"CONFIG_VAR1=configvalue1", "CONFIG_VAR2=configvalue2"},
				Insecure:                    true,
				EnablePrometheusMetricsPath: true,
				UseLegacyAttributes:         boolPtr(true),
				TracingEnabled:              boolPtr(false),
				MetricsEnabled:              boolPtr(false),
			},
			runFlags: &RunFlags{
				OtelEndpoint:                    "",
				OtelSamplingRate:                0.1,
				OtelEnvironmentVariables:        nil,
				OtelInsecure:                    false,
				OtelEnablePrometheusMetricsPath: false,
				OtelTracingEnabled:              true, // CLI default
				OtelMetricsEnabled:              true, // CLI default
				Transport:                       "sse",
				ProxyMode:                       "sse",
				Host:                            "localhost",
				PermissionProfile:               "none",
			},
			expectedEndpoint:                    "https://config-endpoint.example.com",
			expectedSamplingRate:                0.3,
			expectedEnvironmentVariables:        []string{"CONFIG_VAR1=configvalue1", "CONFIG_VAR2=configvalue2"},
			expectedInsecure:                    true,
			expectedEnablePrometheusMetricsPath: true,
			expectedUseLegacyAttributes:         true,
			expectedTracingEnabled:              false,
			expectedMetricsEnabled:              false,
		},
		{
			name: "Partial CLI flags provided, mix of CLI and config values",
			setupFlags: func(cmd *cobra.Command) {
				// Only set endpoint and insecure flags, leave others to use config values
				cmd.Flags().Set("otel-endpoint", "https://partial-cli-endpoint.example.com")
				cmd.Flags().Set("otel-insecure", "true")
			},
			configOTEL: config.OpenTelemetryConfig{
				Endpoint:                    "https://config-endpoint.example.com",
				SamplingRate:                0.5,
				EnvVars:                     []string{"CONFIG_VAR1=configvalue1"},
				Insecure:                    false,
				EnablePrometheusMetricsPath: true,
			},
			runFlags: &RunFlags{
				OtelEndpoint:                    "https://partial-cli-endpoint.example.com",
				OtelSamplingRate:                0.1,
				OtelEnvironmentVariables:        nil,
				OtelInsecure:                    true,
				OtelEnablePrometheusMetricsPath: false,
				OtelTracingEnabled:              true, // CLI default
				OtelMetricsEnabled:              true, // CLI default
				Transport:                       "sse",
				ProxyMode:                       "sse",
				Host:                            "localhost",
				PermissionProfile:               "none",
			},
			expectedEndpoint:                    "https://partial-cli-endpoint.example.com",
			expectedSamplingRate:                0.5,
			expectedEnvironmentVariables:        []string{"CONFIG_VAR1=configvalue1"},
			expectedInsecure:                    true,
			expectedEnablePrometheusMetricsPath: true,
			expectedTracingEnabled:              true, // CLI default (not changed, config nil)
			expectedMetricsEnabled:              true, // CLI default (not changed, config nil)
		},
		{
			name: "Empty config values, CLI flags should be used",
			setupFlags: func(cmd *cobra.Command) {
				cmd.Flags().Set("otel-endpoint", "https://cli-only-endpoint.example.com")
				cmd.Flags().Set("otel-sampling-rate", "0.9")
				cmd.Flags().Set("otel-insecure", "true")
			},
			configOTEL: config.OpenTelemetryConfig{
				Endpoint:     "",
				SamplingRate: 0.0,
				EnvVars:      nil,
			},
			runFlags: &RunFlags{
				OtelEndpoint:             "https://cli-only-endpoint.example.com",
				OtelSamplingRate:         0.9,
				OtelEnvironmentVariables: nil,
				OtelInsecure:             true,
				OtelTracingEnabled:       true, // CLI default
				OtelMetricsEnabled:       true, // CLI default
				Transport:                "sse",
				ProxyMode:                "sse",
				Host:                     "localhost",
				PermissionProfile:        "none",
			},
			expectedEndpoint:                    "https://cli-only-endpoint.example.com",
			expectedSamplingRate:                0.9,
			expectedEnvironmentVariables:        nil,
			expectedInsecure:                    true,
			expectedEnablePrometheusMetricsPath: false,
			expectedTracingEnabled:              true, // CLI flag set
			expectedMetricsEnabled:              true, // CLI default (not changed, config nil)
		},
		{
			name: "Config disables legacy attributes, CLI flag unchanged",
			setupFlags: func(_ *cobra.Command) {
				// Don't set any flags - config value should take effect
			},
			configOTEL: config.OpenTelemetryConfig{
				UseLegacyAttributes: boolPtr(false),
			},
			runFlags: &RunFlags{
				OtelUseLegacyAttributes: true, // CLI default
				OtelTracingEnabled:      true, // CLI default
				OtelMetricsEnabled:      true, // CLI default
				Transport:               "sse",
				ProxyMode:               "sse",
				Host:                    "localhost",
				PermissionProfile:       "none",
			},
			expectedUseLegacyAttributes: false,
			expectedTracingEnabled:      true, // CLI default (config nil)
			expectedMetricsEnabled:      true, // CLI default (config nil)
		},
		{
			name: "Config not set (nil), CLI default true should be used",
			setupFlags: func(_ *cobra.Command) {
				// Don't set any flags
			},
			configOTEL: config.OpenTelemetryConfig{
				// UseLegacyAttributes not set — remains nil
			},
			runFlags: &RunFlags{
				OtelUseLegacyAttributes: true, // CLI default
				OtelTracingEnabled:      true, // CLI default
				OtelMetricsEnabled:      true, // CLI default
				Transport:               "sse",
				ProxyMode:               "sse",
				Host:                    "localhost",
				PermissionProfile:       "none",
			},
			expectedUseLegacyAttributes: true,
			expectedTracingEnabled:      true, // CLI default (config nil)
			expectedMetricsEnabled:      true, // CLI default (config nil)
		},
		{
			name: "Config disables tracing and metrics, CLI flags unchanged",
			setupFlags: func(_ *cobra.Command) {
				// Don't set any flags - config values should take effect
			},
			configOTEL: config.OpenTelemetryConfig{
				Endpoint:       "https://config-endpoint.example.com",
				TracingEnabled: boolPtr(false),
				MetricsEnabled: boolPtr(false),
			},
			runFlags: &RunFlags{
				OtelTracingEnabled: true, // CLI default
				OtelMetricsEnabled: true, // CLI default
				Transport:          "sse",
				ProxyMode:          "sse",
				Host:               "localhost",
				PermissionProfile:  "none",
			},
			expectedEndpoint:       "https://config-endpoint.example.com",
			expectedTracingEnabled: false,
			expectedMetricsEnabled: false,
		},
		{
			name: "Config enables tracing and metrics explicitly",
			setupFlags: func(_ *cobra.Command) {
				// Don't set any flags
			},
			configOTEL: config.OpenTelemetryConfig{
				TracingEnabled: boolPtr(true),
				MetricsEnabled: boolPtr(true),
			},
			runFlags: &RunFlags{
				OtelTracingEnabled: true, // CLI default
				OtelMetricsEnabled: true, // CLI default
				Transport:          "sse",
				ProxyMode:          "sse",
				Host:               "localhost",
				PermissionProfile:  "none",
			},
			expectedTracingEnabled: true,
			expectedMetricsEnabled: true,
		},
		{
			name: "Config nil (never set), CLI defaults to enabled",
			setupFlags: func(_ *cobra.Command) {
				// Don't set any flags
			},
			configOTEL: config.OpenTelemetryConfig{
				// TracingEnabled and MetricsEnabled not set — remain nil
			},
			runFlags: &RunFlags{
				OtelTracingEnabled: true, // CLI default
				OtelMetricsEnabled: true, // CLI default
				Transport:          "sse",
				ProxyMode:          "sse",
				Host:               "localhost",
				PermissionProfile:  "none",
			},
			expectedTracingEnabled: true,
			expectedMetricsEnabled: true,
		},
		{
			name: "CLI flag overrides config for tracing/metrics",
			setupFlags: func(cmd *cobra.Command) {
				cmd.Flags().Set("otel-tracing-enabled", "true")
				cmd.Flags().Set("otel-metrics-enabled", "true")
			},
			configOTEL: config.OpenTelemetryConfig{
				TracingEnabled: boolPtr(false),
				MetricsEnabled: boolPtr(false),
			},
			runFlags: &RunFlags{
				OtelTracingEnabled: true,
				OtelMetricsEnabled: true,
				Transport:          "sse",
				ProxyMode:          "sse",
				Host:               "localhost",
				PermissionProfile:  "none",
			},
			expectedTracingEnabled: true,
			expectedMetricsEnabled: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd := &cobra.Command{}
			AddRunFlags(cmd, &RunFlags{})
			tt.setupFlags(cmd)
			configProvider, cleanup := createTestConfigProvider(t, &config.Config{
				OTEL: tt.configOTEL,
			})
			defer cleanup()
			configInstance := configProvider.GetConfig()
			finalTelemetry := getTelemetryFromFlags(
				cmd,
				configInstance,
				tt.runFlags.OtelEndpoint,
				tt.runFlags.OtelSamplingRate,
				tt.runFlags.OtelEnvironmentVariables,
				tt.runFlags.OtelInsecure,
				tt.runFlags.OtelEnablePrometheusMetricsPath,
				tt.runFlags.OtelUseLegacyAttributes,
				tt.runFlags.OtelTracingEnabled,
				tt.runFlags.OtelMetricsEnabled,
			)

			// Assert the results
			assert.Equal(t, tt.expectedEndpoint, finalTelemetry.OtelEndpoint, "OTEL endpoint should match expected value")
			assert.Equal(t, tt.expectedSamplingRate, finalTelemetry.OtelSamplingRate, "OTEL sampling rate should match expected value")
			assert.Equal(t, tt.expectedEnvironmentVariables, finalTelemetry.OtelEnvironmentVariables, "OTEL environment variables should match expected value")
			assert.Equal(t, tt.expectedInsecure, finalTelemetry.OtelInsecure, "OTEL insecure setting should match expected value")
			assert.Equal(t, tt.expectedEnablePrometheusMetricsPath, finalTelemetry.OtelEnablePrometheusMetricsPath, "OTEL enable Prometheus metrics path setting should match expected value")
			assert.Equal(t, tt.expectedUseLegacyAttributes, finalTelemetry.OtelUseLegacyAttributes, "OTEL use legacy attributes setting should match expected value")
			assert.Equal(t, tt.expectedTracingEnabled, finalTelemetry.OtelTracingEnabled, "OTEL tracing enabled should match expected value")
			assert.Equal(t, tt.expectedMetricsEnabled, finalTelemetry.OtelMetricsEnabled, "OTEL metrics enabled should match expected value")
		})
	}
}

func TestTelemetryMiddlewareParameterComputation(t *testing.T) {
	// This test validates the telemetry middleware parameter computation
	// by testing the logic that computes server name and transport type
	// before calling WithMiddlewareFromFlags
	t.Parallel()

	slog.SetDefault(logging.New(logging.WithOutput(os.Stdout), logging.WithLevel(slog.LevelDebug), logging.WithFormat(logging.FormatText)))

	tests := []struct {
		name              string
		runFlags          *RunFlags
		serverOrImage     string
		expectedServer    string
		expectedTransport string
	}{
		{
			name: "explicit name and transport should use provided values",
			runFlags: &RunFlags{
				Name:      "custom-server",
				Transport: "http",
			},
			serverOrImage:     "custom-server",
			expectedServer:    "custom-server",
			expectedTransport: "http",
		},
		{
			name: "empty name should be computed from image name",
			runFlags: &RunFlags{
				Transport: "sse",
			},
			serverOrImage:     "docker://registry.test/my-test-server:latest",
			expectedServer:    "my-test-server", // Extracted from image name
			expectedTransport: "sse",
		},
		{
			name: "empty transport should use default",
			runFlags: &RunFlags{
				Name: "named-server",
			},
			serverOrImage:     "named-server",
			expectedServer:    "named-server",
			expectedTransport: "streamable-http", // Default from constant
		},
		{
			name:              "both empty should compute name and use default transport",
			runFlags:          &RunFlags{},
			serverOrImage:     "docker://example.com/path/server-name:v1.0",
			expectedServer:    "server-name",     // Extracted from image
			expectedTransport: "streamable-http", // Default
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Test the server name computation logic that was fixed
			// This simulates the logic in BuildRunnerConfig before WithMiddlewareFromFlags

			// 1. Test transport type computation (this was already working)
			transportType := tt.runFlags.Transport
			if transportType == "" {
				transportType = defaultTransportType // "streamable-http"
			}
			assert.Equal(t, tt.expectedTransport, transportType, "Transport type should match expected")

			// 2. Test server name computation
			serverName := tt.runFlags.Name
			if serverName == "" {
				// This simulates the image metadata extraction logic
				if strings.HasPrefix(tt.serverOrImage, "docker://") {
					imagePath := strings.TrimPrefix(tt.serverOrImage, "docker://")
					parts := strings.Split(imagePath, "/")
					imageName := parts[len(parts)-1]
					if colonIndex := strings.Index(imageName, ":"); colonIndex != -1 {
						imageName = imageName[:colonIndex]
					}
					serverName = imageName
				} else {
					serverName = tt.serverOrImage
				}
			}
			assert.Equal(t, tt.expectedServer, serverName, "Server name should match expected")

			// 3. Verify both parameters are non-empty for proper middleware function
			assert.NotEmpty(t, serverName, "Server name should never be empty for middleware")
			assert.NotEmpty(t, transportType, "Transport type should never be empty for middleware")
		})
	}
}

func TestBuildRunnerConfig_TelemetryProcessing_Integration(t *testing.T) {
	t.Parallel()
	// This is a more complete integration test that tests telemetry processing
	// within the full BuildRunnerConfig function context
	slog.SetDefault(logging.New(logging.WithOutput(os.Stdout), logging.WithLevel(slog.LevelDebug), logging.WithFormat(logging.FormatText)))
	cmd := &cobra.Command{}
	runFlags := &RunFlags{
		Transport:         "sse",
		ProxyMode:         "sse",
		Host:              "localhost",
		PermissionProfile: "none",
		OtelEndpoint:      "https://integration-test.example.com",
		OtelSamplingRate:  0.7,
	}
	AddRunFlags(cmd, runFlags)
	err := cmd.Flags().Set("otel-endpoint", "https://integration-test.example.com")
	require.NoError(t, err)
	err = cmd.Flags().Set("otel-sampling-rate", "0.7")
	require.NoError(t, err)
	configProvider, cleanup := createTestConfigProvider(t, &config.Config{
		OTEL: config.OpenTelemetryConfig{
			Endpoint:     "https://config-fallback.example.com",
			SamplingRate: 0.2,
			EnvVars:      []string{"CONFIG_VAR=value"},
		},
	})
	defer cleanup()

	configInstance := configProvider.GetConfig()
	finalTelemetry := getTelemetryFromFlags(
		cmd,
		configInstance,
		runFlags.OtelEndpoint,
		runFlags.OtelSamplingRate,
		runFlags.OtelEnvironmentVariables,
		runFlags.OtelInsecure,
		runFlags.OtelEnablePrometheusMetricsPath,
		runFlags.OtelUseLegacyAttributes,
		runFlags.OtelTracingEnabled,
		runFlags.OtelMetricsEnabled,
	)

	// Verify that CLI values take precedence
	assert.Equal(t, "https://integration-test.example.com", finalTelemetry.OtelEndpoint, "CLI endpoint should take precedence over config")
	assert.Equal(t, 0.7, finalTelemetry.OtelSamplingRate, "CLI sampling rate should take precedence over config")
	assert.Equal(t, []string{"CONFIG_VAR=value"}, finalTelemetry.OtelEnvironmentVariables, "Environment variables should fall back to config when not set via CLI")
	assert.Equal(t, false, finalTelemetry.OtelInsecure, "Insecure setting should use runFlags value when not set via CLI")
	assert.Equal(t, true, finalTelemetry.OtelUseLegacyAttributes, "UseLegacyAttributes should default to true when not set via CLI or config")
	assert.Equal(t, false, finalTelemetry.OtelEnablePrometheusMetricsPath, "Enable Prometheus metrics path should use runFlags value when not set via CLI")
	assert.Equal(t, true, finalTelemetry.OtelTracingEnabled, "TracingEnabled should use CLI default when not set via CLI or config")
	assert.Equal(t, true, finalTelemetry.OtelMetricsEnabled, "MetricsEnabled should use CLI default when not set via CLI or config")
}

func TestCreateTelemetryConfig_DisabledSignals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                        string
		endpoint                    string
		tracingEnabled              bool
		metricsEnabled              bool
		enablePrometheusMetricsPath bool
		expectNil                   bool
	}{
		{
			name:           "both disabled with endpoint returns nil",
			endpoint:       "https://otel.example.com",
			tracingEnabled: false,
			metricsEnabled: false,
			expectNil:      true,
		},
		{
			name:           "tracing enabled returns config",
			endpoint:       "https://otel.example.com",
			tracingEnabled: true,
			metricsEnabled: false,
			expectNil:      false,
		},
		{
			name:           "metrics enabled returns config",
			endpoint:       "https://otel.example.com",
			tracingEnabled: false,
			metricsEnabled: true,
			expectNil:      false,
		},
		{
			name:                        "both disabled but prometheus enabled returns config",
			endpoint:                    "https://otel.example.com",
			tracingEnabled:              false,
			metricsEnabled:              false,
			enablePrometheusMetricsPath: true,
			expectNil:                   false,
		},
		{
			name:           "no endpoint and both disabled returns nil",
			endpoint:       "",
			tracingEnabled: false,
			metricsEnabled: false,
			expectNil:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result := createTelemetryConfig(
				tt.endpoint, tt.enablePrometheusMetricsPath,
				"test-service", tt.tracingEnabled, tt.metricsEnabled,
				1.0, nil, false, nil, "", true,
			)

			if tt.expectNil {
				assert.Nil(t, result, "expected nil telemetry config")
			} else {
				assert.NotNil(t, result, "expected non-nil telemetry config")
			}
		})
	}
}

func TestResolveTransportType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		runFlags       *RunFlags
		serverMetadata regtypes.ServerMetadata
		serverOrImage  string
		expected       string
	}{
		{
			name:           "explicit transport flag takes precedence",
			runFlags:       &RunFlags{Transport: "stdio"},
			serverMetadata: &regtypes.ImageMetadata{BaseServerMetadata: regtypes.BaseServerMetadata{Transport: "sse"}},
			expected:       "stdio",
		},
		{
			name:           "transport from metadata when flag is empty",
			runFlags:       &RunFlags{},
			serverMetadata: &regtypes.ImageMetadata{BaseServerMetadata: regtypes.BaseServerMetadata{Transport: "sse"}},
			expected:       "sse",
		},
		{
			name:           "nil interface returns default transport",
			runFlags:       &RunFlags{},
			serverMetadata: nil,
			expected:       defaultTransportType,
		},
		{
			name:           "typed nil pointer in interface returns default (protocol scheme case)",
			runFlags:       &RunFlags{},
			serverMetadata: regtypes.ServerMetadata((*regtypes.ImageMetadata)(nil)),
			expected:       defaultTransportType,
		},
		{
			name:           "metadata with empty transport returns default",
			runFlags:       &RunFlags{},
			serverMetadata: &regtypes.ImageMetadata{},
			expected:       defaultTransportType,
		},
		{
			name:           "remote metadata transport used when no flag",
			runFlags:       &RunFlags{},
			serverMetadata: &regtypes.RemoteServerMetadata{BaseServerMetadata: regtypes.BaseServerMetadata{Transport: "sse"}},
			expected:       "sse",
		},
		{
			name:           "remote metadata with empty transport returns default",
			runFlags:       &RunFlags{},
			serverMetadata: &regtypes.RemoteServerMetadata{},
			expected:       defaultTransportType,
		},
		{
			name:           "typed nil remote metadata returns default",
			runFlags:       &RunFlags{},
			serverMetadata: regtypes.ServerMetadata((*regtypes.RemoteServerMetadata)(nil)),
			expected:       defaultTransportType,
		},
		{
			name:           "explicit flag overrides even with nil metadata",
			runFlags:       &RunFlags{Transport: "streamable-http"},
			serverMetadata: nil,
			expected:       "streamable-http",
		},
		{
			name:           "uvx scheme without flag or metadata defaults to stdio",
			runFlags:       &RunFlags{},
			serverMetadata: regtypes.ServerMetadata((*regtypes.ImageMetadata)(nil)),
			serverOrImage:  "uvx://mcp-server-time",
			expected:       "stdio",
		},
		{
			name:           "explicit flag overrides uvx stdio default",
			runFlags:       &RunFlags{Transport: "streamable-http"},
			serverMetadata: nil,
			serverOrImage:  "uvx://mcp-server-time",
			expected:       "streamable-http",
		},
		{
			name:           "uvx scheme with --target-port keeps the default transport",
			runFlags:       &RunFlags{TargetPort: 8080},
			serverMetadata: regtypes.ServerMetadata((*regtypes.ImageMetadata)(nil)),
			serverOrImage:  "uvx://mcp-server-time",
			expected:       defaultTransportType,
		},
		{
			name:           "uvx scheme with --stateless keeps the default transport",
			runFlags:       &RunFlags{Stateless: true},
			serverMetadata: regtypes.ServerMetadata((*regtypes.ImageMetadata)(nil)),
			serverOrImage:  "uvx://mcp-server-time",
			expected:       defaultTransportType,
		},
		{
			name:           "explicit stdio with --target-port stays stdio",
			runFlags:       &RunFlags{Transport: "stdio", TargetPort: 8080},
			serverMetadata: nil,
			serverOrImage:  "uvx://mcp-server-time",
			expected:       "stdio",
		},
		{
			name:           "metadata transport overrides uvx stdio default",
			runFlags:       &RunFlags{},
			serverMetadata: &regtypes.ImageMetadata{BaseServerMetadata: regtypes.BaseServerMetadata{Transport: "sse"}},
			serverOrImage:  "uvx://mcp-server-time",
			expected:       "sse",
		},
		{
			name:           "npx scheme keeps the default transport",
			runFlags:       &RunFlags{},
			serverMetadata: regtypes.ServerMetadata((*regtypes.ImageMetadata)(nil)),
			serverOrImage:  "npx://@modelcontextprotocol/server-everything",
			expected:       defaultTransportType,
		},
		{
			name:           "image name containing uvx keeps the default transport",
			runFlags:       &RunFlags{},
			serverMetadata: nil,
			serverOrImage:  "ghcr.io/example/uvx-server:latest",
			expected:       defaultTransportType,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := resolveTransportType(tt.runFlags, tt.serverMetadata, tt.serverOrImage)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestSetupTelemetryConfiguration_LoadOrCreateConfigPath(t *testing.T) {
	// This test validates the bug fix: BuildRunnerConfig and configureMiddlewareAndOptions
	// must call provider.LoadOrCreateConfig() (not provider.GetConfig()) so that
	// enterprise providers can merge OTEL config from external sources (e.g. config-server).
	// LoadOrCreateConfig reads from the provider's backing store; GetConfig on
	// DefaultProvider reads only the cached global singleton, bypassing any registered
	// ProviderFactory.
	t.Parallel()
	slog.SetDefault(logging.New(logging.WithOutput(os.Stdout), logging.WithLevel(slog.LevelDebug), logging.WithFormat(logging.FormatText)))

	provider, cleanup := createTestConfigProvider(t, &config.Config{
		OTEL: config.OpenTelemetryConfig{
			Endpoint:     "https://provider-endpoint.example.com",
			SamplingRate: 0.42,
			EnvVars:      []string{"PROVIDER_VAR=provider_value"},
		},
	})
	defer cleanup()

	// Simulate the fixed code path: call LoadOrCreateConfig() on the provider.
	// The old buggy code called GetConfig() on DefaultProvider, which reads a
	// global singleton and bypasses factory-registered providers entirely.
	appConfig, err := provider.LoadOrCreateConfig()
	require.NoError(t, err)

	cmd := &cobra.Command{}
	AddRunFlags(cmd, &RunFlags{})

	result := getTelemetryFromFlags(
		cmd, appConfig,
		"", 0.0, nil, false, false, false, true, true,
	)

	assert.Equal(t, "https://provider-endpoint.example.com", result.OtelEndpoint,
		"OTEL endpoint from provider config should be applied when no CLI flag is set")
	assert.Equal(t, 0.42, result.OtelSamplingRate,
		"OTEL sampling rate from provider config should be applied when no CLI flag is set")
	assert.Equal(t, []string{"PROVIDER_VAR=provider_value"}, result.OtelEnvironmentVariables,
		"OTEL env vars from provider config should be applied when no CLI flag is set")
}

func TestResolveServerName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		runFlags       *RunFlags
		serverMetadata regtypes.ServerMetadata
		expected       string
	}{
		{
			name:           "explicit name flag takes precedence",
			runFlags:       &RunFlags{Name: "my-server"},
			serverMetadata: &regtypes.ImageMetadata{BaseServerMetadata: regtypes.BaseServerMetadata{Name: "registry-name"}},
			expected:       "my-server",
		},
		{
			name:           "name from metadata when flag is empty",
			runFlags:       &RunFlags{},
			serverMetadata: &regtypes.ImageMetadata{BaseServerMetadata: regtypes.BaseServerMetadata{Name: "registry-name"}},
			expected:       "registry-name",
		},
		{
			name:           "nil interface returns empty string",
			runFlags:       &RunFlags{},
			serverMetadata: nil,
			expected:       "",
		},
		{
			name:           "typed nil pointer in interface returns empty string (protocol scheme case)",
			runFlags:       &RunFlags{},
			serverMetadata: regtypes.ServerMetadata((*regtypes.ImageMetadata)(nil)),
			expected:       "",
		},
		{
			name:           "explicit flag overrides even with nil metadata",
			runFlags:       &RunFlags{Name: "explicit"},
			serverMetadata: nil,
			expected:       "explicit",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := resolveServerName(tt.runFlags, tt.serverMetadata)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestLoadAndMergeWebhookConfigs(t *testing.T) {
	t.Parallel()

	t.Run("merges files and applies default timeout", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()

		first := filepath.Join(dir, "first.yaml")
		second := filepath.Join(dir, "second.json")

		require.NoError(t, os.WriteFile(first, []byte(`
validating:
  - name: policy
    url: http://localhost/validate
    failure_policy: ignore
    tls_config:
      insecure_skip_verify: true
mutating:
  - name: mutate-a
    url: http://localhost/mutate-a
    timeout: 3s
    failure_policy: ignore
    tls_config:
      insecure_skip_verify: true
`), 0600))
		require.NoError(t, os.WriteFile(second, []byte(`{
  "validating": [
    {"name":"policy","url":"http://localhost/validate-v2","timeout":"5s","failure_policy":"ignore","tls_config":{"insecure_skip_verify":true}}
  ],
  "mutating": [
    {"name":"mutate-b","url":"http://localhost/mutate-b","failure_policy":"ignore","tls_config":{"insecure_skip_verify":true}}
  ]
}`), 0600))

		cfg, err := loadAndMergeWebhookConfigs([]string{first, second})
		require.NoError(t, err)

		require.Len(t, cfg.Validating, 1)
		assert.Equal(t, "http://localhost/validate-v2", cfg.Validating[0].URL)
		assert.Equal(t, 5*time.Second, cfg.Validating[0].Timeout)

		require.Len(t, cfg.Mutating, 2)
		assert.Equal(t, "mutate-a", cfg.Mutating[0].Name)
		assert.Equal(t, 3*time.Second, cfg.Mutating[0].Timeout)
		assert.Equal(t, "mutate-b", cfg.Mutating[1].Name)
		assert.Equal(t, webhook.DefaultTimeout, cfg.Mutating[1].Timeout)
	})

	t.Run("rejects invalid merged config", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		path := filepath.Join(dir, "invalid.yaml")

		require.NoError(t, os.WriteFile(path, []byte(`
validating:
  - name: bad
    url: https://example.com/validate
    timeout: 500ms
    failure_policy: fail
`), 0600))

		_, err := loadAndMergeWebhookConfigs([]string{path})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid webhook configuration")
	})
}

// TestBuildRunnerConfig_NetworkIsolationExplicitWiring guards against a regression
// where the cmd layer drops WithNetworkIsolationExplicit: it reproduces the exact
// cmd.Flags().Changed("isolate-network") computation from BuildRunnerConfig and
// threads the result through buildRunnerConfig (the closest unit-testable entry;
// BuildRunnerConfig itself needs a live Docker runtime and registry). It confirms
// an explicit --isolate-network with --network host fails fast, while a defaulted
// isolation with --network host degrades to IsolateNetwork=false. See #5775.
func TestBuildRunnerConfig_NetworkIsolationExplicitWiring(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		network         string
		setIsolate      string // "" means the flag is left defaulted (not changed)
		expectError     bool
		expectIsolation bool
	}{
		{"host with explicit isolate errors", "host", "true", true, false},
		{"host with defaulted isolate degrades", "host", "", false, false},
		{"bridge with explicit isolate keeps isolation", "", "true", false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			runFlags := &RunFlags{}
			cmd := &cobra.Command{}
			AddRunFlags(cmd, runFlags)

			require.NoError(t, cmd.Flags().Set("permission-profile", "none"))
			require.NoError(t, cmd.Flags().Set("transport", "stdio"))
			if tt.network != "" {
				require.NoError(t, cmd.Flags().Set("network", tt.network))
			}
			if tt.setIsolate != "" {
				require.NoError(t, cmd.Flags().Set("isolate-network", tt.setIsolate))
			}

			// Reproduce the exact explicitness computation from BuildRunnerConfig.
			isolateExplicit := cmd.Flags().Changed("isolate-network")

			cfg, err := buildRunnerConfig(
				t.Context(), runFlags, nil, false, "127.0.0.1", nil, "test:latest", "test:latest", nil,
				map[string]string{}, &runner.DetachedEnvVarValidator{}, nil, nil, &config.Config{},
				runner.WithNetworkIsolationExplicit(isolateExplicit),
			)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "network isolation cannot be enforced")
				return
			}
			require.NoError(t, err)
			require.NotNil(t, cfg)
			assert.Equal(t, tt.expectIsolation, cfg.IsolateNetwork)
		})
	}
}

// TestBuildRunnerConfig_MaxRequestBodySizeWiring guards the CLI-to-RunConfig
// handoff for --max-request-body-size. The builder tests cover validation in
// isolation; this test ensures the command layer does not drop the flag value.
func TestBuildRunnerConfig_MaxRequestBodySizeWiring(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		flagValue string
		want      int64
		wantErr   bool
	}{
		{name: "zero preserves default semantics", flagValue: "0", want: 0},
		{name: "positive value is wired", flagValue: "16777216", want: 16 << 20},
		{name: "negative value is rejected", flagValue: "-1", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			runFlags := &RunFlags{}
			cmd := &cobra.Command{}
			AddRunFlags(cmd, runFlags)

			require.NoError(t, cmd.Flags().Set("permission-profile", "none"))
			require.NoError(t, cmd.Flags().Set("transport", "stdio"))
			require.NoError(t, cmd.Flags().Set("max-request-body-size", tt.flagValue))

			cfg, err := buildRunnerConfig(
				t.Context(), runFlags, nil, false, "127.0.0.1", nil, "test:latest", "test:latest", nil,
				map[string]string{}, &runner.DetachedEnvVarValidator{}, nil, nil, &config.Config{},
			)

			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "max-request-body-size must be non-negative")
				return
			}
			require.NoError(t, err)
			require.NotNil(t, cfg)
			assert.Equal(t, tt.want, cfg.MaxRequestBodySize)
		})
	}
}

// TestSetupOIDCConfiguration_MiddlewareFlagWiring guards the JWKS/OIDC
// transport flags (--thv-ca-bundle, --jwks-auth-token-file,
// --jwks-allow-private-ip, --oidc-insecure-allow-http) from being dropped on
// the way into the auth middleware config. The runtime validator is built
// from the middleware config, not the deprecated top-level OIDCConfig, so a
// value that only reaches the latter is silently ignored. See #6522.
func TestSetupOIDCConfiguration_MiddlewareFlagWiring(t *testing.T) {
	t.Parallel()

	runFlags := &RunFlags{}
	cmd := &cobra.Command{}
	AddRunFlags(cmd, runFlags)
	AddOIDCFlags(cmd)

	for flag, value := range map[string]string{
		"permission-profile":       "none",
		"transport":                "stdio",
		"oidc-issuer":              "http://localhost:8099",
		"oidc-audience":            "test",
		"thv-ca-bundle":            "/path/to/ca.pem",
		"jwks-auth-token-file":     "/path/to/token",
		"jwks-allow-private-ip":    "true",
		"oidc-insecure-allow-http": "true",
	} {
		require.NoError(t, cmd.Flags().Set(flag, value))
	}

	oidcConfig, err := setupOIDCConfiguration(cmd, runFlags)
	require.NoError(t, err)
	require.NotNil(t, oidcConfig)

	cfg, err := buildRunnerConfig(
		t.Context(), runFlags, nil, false, "127.0.0.1", nil, "test:latest", "test:latest", nil,
		map[string]string{}, &runner.DetachedEnvVarValidator{}, oidcConfig, nil, &config.Config{},
	)
	require.NoError(t, err)

	var authParams auth.MiddlewareParams
	for _, mw := range cfg.MiddlewareConfigs {
		if mw.Type == auth.MiddlewareType {
			require.NoError(t, json.Unmarshal(mw.Parameters, &authParams))
			break
		}
	}
	got := authParams.OIDCConfig
	require.NotNil(t, got, "auth middleware must be present")

	assert.Equal(t, "http://localhost:8099", got.Issuer)
	assert.Equal(t, "/path/to/ca.pem", got.CACertPath)
	assert.Equal(t, "/path/to/token", got.AuthTokenFile)
	assert.True(t, got.AllowPrivateIP)
	assert.True(t, got.InsecureAllowHTTP)
}

// TestSetupTelemetryConfiguration_MiddlewareFlagWiring verifies that
// --otel-sample-unsampled-parents and --otel-omit-tool-call-content reach the
// telemetry middleware parameters, which the proxy builds its provider from, and
// the top-level TelemetryConfig.
func TestSetupTelemetryConfiguration_MiddlewareFlagWiring(t *testing.T) {
	t.Parallel()

	flagFields := []struct {
		flag  string
		field func(*telemetry.Config) bool
	}{
		{flag: "otel-sample-unsampled-parents", field: func(c *telemetry.Config) bool { return c.SampleUnsampledParents }},
		{flag: "otel-omit-tool-call-content", field: func(c *telemetry.Config) bool { return c.OmitToolCallContent }},
	}

	for _, ff := range flagFields {
		for _, enabled := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s=%t", ff.flag, enabled), func(t *testing.T) {
				t.Parallel()
				assertMiddlewareFlagWiring(t, ff.flag, enabled, ff.field)
			})
		}
	}
}

// assertMiddlewareFlagWiring sets flag to enabled on thv run and asserts that
// field reads enabled on both the middleware parameters and TelemetryConfig.
func assertMiddlewareFlagWiring(t *testing.T, flag string, enabled bool, field func(*telemetry.Config) bool) {
	t.Helper()

	runFlags := &RunFlags{}
	cmd := &cobra.Command{}
	AddRunFlags(cmd, runFlags)

	flags := map[string]string{
		"permission-profile": "none",
		"transport":          "stdio",
		"otel-endpoint":      "localhost:4318",
	}
	if enabled {
		flags[flag] = "true"
	}
	for name, value := range flags {
		require.NoError(t, cmd.Flags().Set(name, value))
	}

	telemetryConfig := setupTelemetryConfiguration(cmd, runFlags, &config.Config{})
	require.NotNil(t, telemetryConfig)

	cfg, err := buildRunnerConfig(
		t.Context(), runFlags, nil, false, "127.0.0.1", nil, "test:latest", "test:latest", nil,
		map[string]string{}, &runner.DetachedEnvVarValidator{}, nil, telemetryConfig, &config.Config{},
	)
	require.NoError(t, err)

	var params telemetry.FactoryMiddlewareParams
	for _, mw := range cfg.MiddlewareConfigs {
		if mw.Type == telemetry.MiddlewareType {
			require.NoError(t, json.Unmarshal(mw.Parameters, &params))
			break
		}
	}
	require.NotNil(t, params.Config, "telemetry middleware must be present")
	require.NotNil(t, cfg.TelemetryConfig)

	assert.Equal(t, enabled, field(params.Config))
	assert.Equal(t, enabled, field(cfg.TelemetryConfig))
}

func TestLoadInstructionsConfig(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.txt")
	require.NoError(t, os.WriteFile(policy, []byte("policy\n"), 0o600))
	empty := filepath.Join(dir, "empty.txt")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))

	tests := []struct {
		name    string
		path    string
		mode    string
		want    *instructions.Config
		wantErr string
	}{
		{name: "no flags", want: nil},
		{name: "file with default mode", path: policy, want: &instructions.Config{Value: "policy\n"}},
		{name: "file with mode", path: policy, mode: "replace", want: &instructions.Config{Mode: instructions.ModeReplace, Value: "policy\n"}},
		{name: "mode without file", mode: "replace", wantErr: "--instructions-mode requires --instructions-file"},
		{name: "unknown mode", path: policy, mode: "after", wantErr: "invalid instructions mode"},
		{name: "empty file", path: empty, wantErr: "must not be empty"},
		{name: "missing file", path: filepath.Join(dir, "missing.txt"), wantErr: "failed to read instructions file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := loadInstructionsConfig(tt.path, tt.mode)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestBuildRunnerConfig_InstructionsWiring(t *testing.T) {
	t.Parallel()

	policy := filepath.Join(t.TempDir(), "policy.txt")
	require.NoError(t, os.WriteFile(policy, []byte("policy"), 0o600))

	runFlags := &RunFlags{}
	cmd := &cobra.Command{}
	AddRunFlags(cmd, runFlags)
	require.NoError(t, cmd.Flags().Set("permission-profile", "none"))
	require.NoError(t, cmd.Flags().Set("transport", "stdio"))
	require.NoError(t, cmd.Flags().Set("instructions-file", policy))
	require.NoError(t, cmd.Flags().Set("instructions-mode", "prepend"))

	cfg, err := buildRunnerConfig(
		t.Context(), runFlags, nil, false, "127.0.0.1", nil, "test:latest", "test:latest", nil,
		map[string]string{}, &runner.DetachedEnvVarValidator{}, nil, nil, &config.Config{},
	)
	require.NoError(t, err)
	assert.Equal(t, &instructions.Config{Mode: instructions.ModePrepend, Value: "policy"}, cfg.Instructions)
	var mwTypes []string
	for _, mw := range cfg.MiddlewareConfigs {
		mwTypes = append(mwTypes, mw.Type)
	}
	assert.Contains(t, mwTypes, mcp.InstructionsMiddlewareType,
		"the flag middleware path must see the instructions set before it")
}
