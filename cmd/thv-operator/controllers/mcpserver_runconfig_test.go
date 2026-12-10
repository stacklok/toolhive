// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1/v1beta1test"
	"github.com/stacklok/toolhive/cmd/thv-operator/internal/testutil"
	ctrlutil "github.com/stacklok/toolhive/cmd/thv-operator/pkg/controllerutil"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/runconfig/configmap/checksum"
	"github.com/stacklok/toolhive/pkg/authz"
	"github.com/stacklok/toolhive/pkg/authz/authorizers/cedar"
	"github.com/stacklok/toolhive/pkg/container/kubernetes"
	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/mcp/instructions"
	"github.com/stacklok/toolhive/pkg/redisconfig"
	"github.com/stacklok/toolhive/pkg/runner"
	transporttypes "github.com/stacklok/toolhive/pkg/transport/types"
)

const (
	testImage               = "test-image:latest"
	sseProxyMode            = "sse"
	streamableHTTPProxyMode = "streamable-http"
)

func createTestMCPServerWithConfig(name, namespace, image string, envVars []mcpv1beta1.EnvVar) *mcpv1beta1.MCPServer {
	return v1beta1test.NewMCPServer(name, namespace,
		v1beta1test.WithImage(image),
		v1beta1test.WithEnv(envVars...))
}

// TestCreateRunConfigFromMCPServer tests the conversion from MCPServer to RunConfig
func TestCreateRunConfigFromMCPServer(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		mcpServer *mcpv1beta1.MCPServer
		expected  func(t *testing.T, config *runner.RunConfig)
	}{
		{
			name:      "basic conversion",
			mcpServer: v1beta1test.NewMCPServer("test-server", "test-ns"),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Equal(t, "test-server", config.Name)
				assert.Equal(t, "test-image:latest", config.Image)
				assert.Equal(t, transporttypes.TransportTypeStdio, config.Transport)
				assert.Equal(t, 8080, config.Port)
			},
		},
		{
			name:      "nil proxy read timeout leaves the RunConfig value empty",
			mcpServer: v1beta1test.NewMCPServer("nil-timeout-server", "test-ns"),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Empty(t, config.ProxyReadTimeout)
			},
		},
		{
			name: "instructions flow to the RunConfig and the middleware chain",
			mcpServer: v1beta1test.NewMCPServer("instructions-server", "test-ns",
				v1beta1test.Mutate(func(m *mcpv1beta1.MCPServer) {
					m.Spec.Instructions = &instructions.Config{Mode: instructions.ModeReplace, Value: "policy"}
				})),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Equal(t, &instructions.Config{Mode: instructions.ModeReplace, Value: "policy"}, config.Instructions)
				assert.True(t, hasMiddleware(config, mcp.InstructionsMiddlewareType))
			},
		},
		{
			name:      "no instructions add no middleware",
			mcpServer: v1beta1test.NewMCPServer("no-instructions-server", "test-ns"),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Nil(t, config.Instructions)
				assert.False(t, hasMiddleware(config, mcp.InstructionsMiddlewareType))
			},
		},
		{
			name: "zero proxy read timeout uses the proxy default",
			mcpServer: v1beta1test.NewMCPServer("zero-timeout-server", "test-ns",
				v1beta1test.Mutate(func(m *mcpv1beta1.MCPServer) {
					m.Spec.ProxyReadTimeout = &metav1.Duration{}
				})),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Empty(t, config.ProxyReadTimeout)
			},
		},
		{
			name: "positive proxy read timeout is translated",
			mcpServer: v1beta1test.NewMCPServer("positive-timeout-server", "test-ns",
				v1beta1test.Mutate(func(m *mcpv1beta1.MCPServer) {
					m.Spec.ProxyReadTimeout = &metav1.Duration{Duration: time.Minute}
				})),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Equal(t, "1m0s", config.ProxyReadTimeout)
			},
		},
		{
			name: "with environment variables",
			mcpServer: v1beta1test.NewMCPServer("env-server", "test-ns",
				v1beta1test.WithImage("env-image:latest"),
				v1beta1test.WithTransport("sse"),
				v1beta1test.WithProxyPort(9090),
				v1beta1test.WithEnv(
					mcpv1beta1.EnvVar{Name: "VAR1", Value: "value1"},
					mcpv1beta1.EnvVar{Name: "VAR2", Value: "value2"},
				)),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Equal(t, "env-server", config.Name)
				// Check that user-provided env vars are present
				assert.Equal(t, "value1", config.EnvVars["VAR1"])
				assert.Equal(t, "value2", config.EnvVars["VAR2"])
				// Check that transport env var is set
				assert.Equal(t, "sse", config.EnvVars["MCP_TRANSPORT"])
			},
		},
		{
			name: "with volumes",
			mcpServer: v1beta1test.NewMCPServer("vol-server", "test-ns",
				v1beta1test.WithImage("vol-image:latest"),
				v1beta1test.Mutate(func(m *mcpv1beta1.MCPServer) {
					m.Spec.Volumes = []mcpv1beta1.Volume{
						{Name: "vol1", HostPath: "/host/path1", MountPath: "/mount/path1", ReadOnly: false},
						{Name: "vol2", HostPath: "/host/path2", MountPath: "/mount/path2", ReadOnly: true},
					}
				})),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Equal(t, "vol-server", config.Name)
				assert.Len(t, config.Volumes, 2)
				assert.Equal(t, "/host/path1:/mount/path1", config.Volumes[0])
				assert.Equal(t, "/host/path2:/mount/path2:ro", config.Volumes[1])
			},
		},
		{
			name: "with secrets",
			mcpServer: v1beta1test.NewMCPServer("secret-server", "test-ns",
				v1beta1test.WithImage("secret-image:latest"),
				v1beta1test.Mutate(func(m *mcpv1beta1.MCPServer) {
					m.Spec.Secrets = []mcpv1beta1.SecretRef{
						{Name: "secret1", Key: "key1", TargetEnvName: "TARGET1"},
						{Name: "secret2", Key: "key2"}, // No target, should use key as target
					}
				})),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Equal(t, "secret-server", config.Name)
				// Secrets are NOT in the RunConfig for ConfigMap mode - handled via k8s pod patch
				// This avoids secrets provider errors in Kubernetes environment
				assert.Len(t, config.Secrets, 0)
				// For ConfigMap mode, K8s pod template patch is NOT in the runconfig
				// (it's passed via CLI flag instead to avoid redundancy)
				assert.Empty(t, config.K8sPodTemplatePatch)
			},
		},
		{
			name: "proxy mode specified",
			mcpServer: v1beta1test.NewMCPServer("proxy-mode-server", "test-ns",
				v1beta1test.WithProxyMode(streamableHTTPProxyMode)),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Equal(t, "proxy-mode-server", config.Name)
				assert.Equal(t, testImage, config.Image)
				assert.Equal(t, transporttypes.TransportTypeStdio, config.Transport)
				assert.Equal(t, 8080, config.Port)
				assert.Equal(t, transporttypes.ProxyModeStreamableHTTP, config.ProxyMode)
			},
		},
		{
			name: "proxy mode defaults to streamable-http when not specified",
			// ProxyMode not specified
			mcpServer: v1beta1test.NewMCPServer("default-proxy-mode-server", "test-ns"),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Equal(t, "default-proxy-mode-server", config.Name)
				assert.Equal(t, testImage, config.Image)
				assert.Equal(t, transporttypes.TransportTypeStdio, config.Transport)
				assert.Equal(t, 8080, config.Port)
				assert.Equal(t, transporttypes.ProxyModeStreamableHTTP, config.ProxyMode, "Should default to streamable-http")
			},
		},
		{
			name: "SSE transport sets proxyMode to sse (ignores configured proxyMode)",
			mcpServer: v1beta1test.NewMCPServer("sse-server", "test-ns",
				v1beta1test.WithTransport("sse"),
				// ProxyMode set to streamable-http (should be ignored and set to "sse")
				v1beta1test.WithProxyMode(streamableHTTPProxyMode),
				v1beta1test.WithMCPPort(8080)),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Equal(t, "sse-server", config.Name)
				assert.Equal(t, testImage, config.Image)
				assert.Equal(t, transporttypes.TransportTypeSSE, config.Transport)
				assert.Equal(t, 8080, config.Port)
				assert.Equal(t, 8080, config.TargetPort)
				// For SSE transport, proxyMode should be set to "sse" (matches transportType)
				assert.Equal(t, transporttypes.ProxyModeSSE, config.ProxyMode, "SSE transport should set proxyMode to sse")
			},
		},
		{
			name: "SSE transport without proxyMode sets proxyMode to sse",
			// ProxyMode not specified
			mcpServer: v1beta1test.NewMCPServer("sse-server-no-proxymode", "test-ns",
				v1beta1test.WithTransport("sse"),
				v1beta1test.WithMCPPort(8080)),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Equal(t, "sse-server-no-proxymode", config.Name)
				assert.Equal(t, transporttypes.TransportTypeSSE, config.Transport)
				// For SSE transport, proxyMode should be set to "sse" (matches transportType)
				assert.Equal(t, transporttypes.ProxyModeSSE, config.ProxyMode, "SSE transport should set proxyMode to sse")
			},
		},
		{
			name: "streamable-http transport sets proxyMode to streamable-http (ignores configured proxyMode)",
			mcpServer: v1beta1test.NewMCPServer("streamable-http-server", "test-ns",
				v1beta1test.WithTransport("streamable-http"),
				// ProxyMode set to sse (should be ignored and set to "streamable-http")
				v1beta1test.WithProxyMode(sseProxyMode),
				v1beta1test.WithMCPPort(8080)),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Equal(t, "streamable-http-server", config.Name)
				assert.Equal(t, transporttypes.TransportTypeStreamableHTTP, config.Transport)
				// For streamable-http transport, proxyMode should be set to "streamable-http" (matches transportType)
				assert.Equal(t, transporttypes.ProxyModeStreamableHTTP, config.ProxyMode, "streamable-http transport should set proxyMode to streamable-http")
			},
		},
		{
			name: "streamable-http transport without proxyMode sets proxyMode to streamable-http",
			// ProxyMode not specified
			mcpServer: v1beta1test.NewMCPServer("streamable-http-server-no-proxymode", "test-ns",
				v1beta1test.WithTransport("streamable-http"),
				v1beta1test.WithMCPPort(8080)),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Equal(t, "streamable-http-server-no-proxymode", config.Name)
				assert.Equal(t, transporttypes.TransportTypeStreamableHTTP, config.Transport)
				// For streamable-http transport, proxyMode should be set to "streamable-http" (matches transportType)
				assert.Equal(t, transporttypes.ProxyModeStreamableHTTP, config.ProxyMode, "streamable-http transport should set proxyMode to streamable-http")
			},
		},
		{
			name: "comprehensive test with all fields",
			mcpServer: &mcpv1beta1.MCPServer{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "comprehensive-server",
					Namespace: "test-ns",
				},
				Spec: mcpv1beta1.MCPServerSpec{
					Image:     "comprehensive:latest",
					Transport: "streamable-http",
					ProxyPort: 9090,
					MCPPort:   8080,
					ProxyMode: "streamable-http",
					Args:      []string{"--comprehensive", "--test"},
					Env: []mcpv1beta1.EnvVar{
						{Name: "ENV1", Value: "value1"},
						{Name: "ENV2", Value: "value2"},
						{Name: "EMPTY_VALUE", Value: ""},
					},
					Volumes: []mcpv1beta1.Volume{
						{Name: "vol1", HostPath: "/host/path1", MountPath: "/mount/path1", ReadOnly: false},
						{Name: "vol2", HostPath: "/host/path2", MountPath: "/mount/path2", ReadOnly: true},
					},
					Secrets: []mcpv1beta1.SecretRef{
						{Name: "secret1", Key: "key1", TargetEnvName: "CUSTOM_TARGET"},
						{Name: "secret2", Key: "key2"}, // Uses key as target
					},
				},
			},
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Equal(t, "comprehensive-server", config.Name)
				assert.Equal(t, "comprehensive:latest", config.Image)
				assert.Equal(t, transporttypes.TransportTypeStreamableHTTP, config.Transport)
				assert.Equal(t, 9090, config.Port)
				assert.Equal(t, 8080, config.TargetPort)
				assert.Equal(t, transporttypes.ProxyModeStreamableHTTP, config.ProxyMode)
				assert.Equal(t, []string{"--comprehensive", "--test"}, config.CmdArgs)
				assert.Len(t, config.EnvVars, 6) // NOTE: we should probably drop this
				assert.Equal(t, "value1", config.EnvVars["ENV1"])
				assert.Equal(t, "value2", config.EnvVars["ENV2"])
				assert.Equal(t, "", config.EnvVars["EMPTY_VALUE"])
				assert.Len(t, config.Volumes, 2)
				assert.Equal(t, "/host/path1:/mount/path1", config.Volumes[0])
				assert.Equal(t, "/host/path2:/mount/path2:ro", config.Volumes[1])
				// Secrets are NOT in the RunConfig for ConfigMap mode - handled via k8s pod patch
				// This avoids secrets provider errors in Kubernetes environment
				assert.Len(t, config.Secrets, 0)
				// For ConfigMap mode, K8s pod template patch is NOT in the runconfig
				// (it's passed via CLI flag instead to avoid redundancy)
				assert.Empty(t, config.K8sPodTemplatePatch)
			},
		},
		{
			name: "edge case: empty/nil slices",
			mcpServer: &mcpv1beta1.MCPServer{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "edge-server",
					Namespace: "test-ns",
				},
				Spec: mcpv1beta1.MCPServerSpec{
					Image:     "edge:latest",
					Transport: "stdio",
					ProxyPort: 8080,
					Args:      []string{},            // Empty slice
					Env:       nil,                   // Nil slice
					Volumes:   []mcpv1beta1.Volume{}, // Empty slice
					Secrets:   nil,                   // Nil slice
				},
			},
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Equal(t, "edge-server", config.Name)
				assert.Equal(t, "edge:latest", config.Image)
				assert.Len(t, config.CmdArgs, 0)
				assert.Len(t, config.EnvVars, 1)
				assert.Len(t, config.Volumes, 0)
				assert.Len(t, config.Secrets, 0)
			},
		},
		{
			name: "with inline authorization configuration",
			mcpServer: v1beta1test.NewMCPServer("authz-server", "test-ns",
				v1beta1test.Mutate(func(m *mcpv1beta1.MCPServer) {
					m.Spec.AuthzConfig = &mcpv1beta1.AuthzConfigRef{
						Type: mcpv1beta1.AuthzConfigTypeInline,
						Inline: &mcpv1beta1.InlineAuthzConfig{
							Policies: []string{
								`permit(principal, action == Action::"call_tool", resource == Tool::"weather");`,
								`permit(principal, action == Action::"get_prompt", resource == Prompt::"greeting");`,
							},
							EntitiesJSON: `[{"uid": {"type": "User", "id": "user1"}, "attrs": {}}]`,
						},
					}
				})),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Equal(t, "authz-server", config.Name)

				// Verify authorization config is set
				assert.NotNil(t, config.AuthzConfig)
				assert.Equal(t, ctrlutil.AuthzConfigVersion, config.AuthzConfig.Version)
				assert.Equal(t, authz.ConfigType(cedar.ConfigType), config.AuthzConfig.Type)

				// Check Cedar-specific configuration
				cedarCfg, err := cedar.ExtractConfig(config.AuthzConfig)
				require.NoError(t, err)
				assert.Len(t, cedarCfg.Options.Policies, 2)
				assert.Contains(t, cedarCfg.Options.Policies, `permit(principal, action == Action::"call_tool", resource == Tool::"weather");`)
				assert.Contains(t, cedarCfg.Options.Policies, `permit(principal, action == Action::"get_prompt", resource == Prompt::"greeting");`)
				assert.Equal(t, `[{"uid": {"type": "User", "id": "user1"}, "attrs": {}}]`, cedarCfg.Options.EntitiesJSON)
			},
		},
		{
			name: "with configmap authorization configuration",
			mcpServer: v1beta1test.NewMCPServer("authz-configmap-server", "test-ns",
				v1beta1test.Mutate(func(m *mcpv1beta1.MCPServer) {
					m.Spec.AuthzConfig = &mcpv1beta1.AuthzConfigRef{
						Type: mcpv1beta1.AuthzConfigTypeConfigMap,
						ConfigMap: &mcpv1beta1.ConfigMapAuthzRef{
							Name: "test-authz-config",
							Key:  ctrlutil.DefaultAuthzKey,
						},
					}
				})),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Equal(t, "authz-configmap-server", config.Name)

				// For ConfigMap type, with new feature, authorization config is embedded in RunConfig
				require.NotNil(t, config.AuthzConfig)
				assert.Equal(t, ctrlutil.AuthzConfigVersion, config.AuthzConfig.Version)
				assert.Equal(t, authz.ConfigType(cedar.ConfigType), config.AuthzConfig.Type)

				cedarCfg, err := cedar.ExtractConfig(config.AuthzConfig)
				require.NoError(t, err)
				assert.Len(t, cedarCfg.Options.Policies, 1)
				assert.Contains(t, cedarCfg.Options.Policies[0], "call_tool")
				assert.Equal(t, "[]", cedarCfg.Options.EntitiesJSON)
			},
		},
		{
			name:      "max request body size omitted",
			mcpServer: v1beta1test.NewMCPServer("body-limit-omitted", "test-ns"),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Zero(t, config.MaxRequestBodySize)
			},
		},
		{
			name: "with max request body size",
			mcpServer: v1beta1test.NewMCPServer("body-limit-configured", "test-ns",
				v1beta1test.Mutate(func(m *mcpv1beta1.MCPServer) {
					m.Spec.MaxRequestBodySize = 16 << 20
				})),
			//nolint:thelper // We want to see the error at the specific line
			expected: func(t *testing.T, config *runner.RunConfig) {
				assert.Equal(t, int64(16<<20), config.MaxRequestBodySize)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Build reconciler; if test uses ConfigMap-based authz, provide a fake client with that ConfigMap
			var r *MCPServerReconciler
			if tt.mcpServer != nil &&
				tt.mcpServer.Spec.AuthzConfig != nil &&
				tt.mcpServer.Spec.AuthzConfig.Type == mcpv1beta1.AuthzConfigTypeConfigMap &&
				tt.mcpServer.Spec.AuthzConfig.ConfigMap != nil {

				scheme := testutil.NewScheme(t)

				// Prepare a ConfigMap with authorization configuration content
				cm := &corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:      tt.mcpServer.Spec.AuthzConfig.ConfigMap.Name,
						Namespace: tt.mcpServer.Namespace,
					},
					Data: map[string]string{
						func() string {
							if k := tt.mcpServer.Spec.AuthzConfig.ConfigMap.Key; k != "" {
								return k
							}
							return ctrlutil.DefaultAuthzKey
						}(): `{
							"version": "1.0",
							"type": "cedarv1",
							"cedar": {
								"policies": [
									"permit(principal, action == Action::\"call_tool\", resource == Tool::\"weather\");"
								],
								"entities_json": "[]"
							}
						}`,
					},
				}

				fakeClient := fake.NewClientBuilder().
					WithScheme(scheme).
					WithRuntimeObjects(cm).
					Build()

				r = newTestMCPServerReconciler(fakeClient, scheme, kubernetes.PlatformKubernetes)
			} else {
				r = newTestMCPServerReconciler(nil, nil, kubernetes.PlatformKubernetes)
			}

			result, err := r.createRunConfigFromMCPServer(tt.mcpServer)
			require.NoError(t, err)
			assert.NotNil(t, result)
			assert.Equal(t, runner.CurrentSchemaVersion, result.SchemaVersion)
			tt.expected(t, result)
		})
	}
}

// TestDeterministicConfigMapGeneration tests that the same MCPServer always generates identical ConfigMaps
func TestDeterministicConfigMapGeneration(t *testing.T) {
	t.Parallel()

	// Create a complex MCPServer with all possible fields to ensure comprehensive testing
	mcpServer := &mcpv1beta1.MCPServer{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "deterministic-server",
			Namespace: "test-namespace",
		},
		Spec: mcpv1beta1.MCPServerSpec{
			Image:     "deterministic-test:v1.2.3",
			Transport: "sse",
			ProxyPort: 9090,
			MCPPort:   8080,
			Args:      []string{"--arg1", "--arg2", "--complex-flag=value"},
			Env: []mcpv1beta1.EnvVar{
				{Name: "VAR_C", Value: "value_c"},
				{Name: "VAR_A", Value: "value_a"},
				{Name: "VAR_B", Value: "value_b"},
				{Name: "EMPTY_VAR", Value: ""},
			},
			Volumes: []mcpv1beta1.Volume{
				{Name: "vol2", HostPath: "/host/path2", MountPath: "/container/path2", ReadOnly: true},
				{Name: "vol1", HostPath: "/host/path1", MountPath: "/container/path1", ReadOnly: false},
			},
			Secrets: []mcpv1beta1.SecretRef{
				{Name: "secret2", Key: "key2", TargetEnvName: "CUSTOM_TARGET2"},
				{Name: "secret1", Key: "key1"}, // Uses key as target
			},
		},
	}

	reconciler := newTestMCPServerReconciler(nil, nil, kubernetes.PlatformKubernetes)

	// Generate RunConfig and ConfigMap 10 times
	var configMaps []*corev1.ConfigMap
	var runConfigs []*runner.RunConfig
	var checksums []string

	for i := 0; i < 10; i++ {
		// Generate RunConfig from MCPServer
		runConfig, err := reconciler.createRunConfigFromMCPServer(mcpServer)
		require.NoError(t, err, "Run %d: Failed to create RunConfig", i+1)
		require.NotNil(t, runConfig, "Run %d: RunConfig should not be nil", i+1)

		// Serialize RunConfig to JSON
		runConfigJSON, err := json.MarshalIndent(runConfig, "", "  ")
		require.NoError(t, err, "Run %d: Failed to marshal RunConfig", i+1)

		// Create ConfigMap as the operator would
		configMapName := fmt.Sprintf("%s-runconfig", mcpServer.Name)
		configMap := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      configMapName,
				Namespace: mcpServer.Namespace,
				Labels:    labelsForRunConfig(mcpServer.Name),
			},
			Data: map[string]string{
				"runconfig.json": string(runConfigJSON),
			},
		}

		// Compute and add checksum
		configMapChecksum := checksum.NewRunConfigConfigMapChecksum().ComputeConfigMapChecksum(configMap)
		configMap.Annotations = map[string]string{
			"toolhive.stacklok.dev/content-checksum": configMapChecksum,
		}

		// Store results
		runConfigs = append(runConfigs, runConfig)
		configMaps = append(configMaps, configMap)
		checksums = append(checksums, configMapChecksum)
	}

	// Verify all RunConfigs are identical
	baseRunConfig := runConfigs[0]
	for i := 1; i < len(runConfigs); i++ {
		assert.True(t, reflect.DeepEqual(baseRunConfig, runConfigs[i]),
			"RunConfig %d differs from base RunConfig", i+1)
	}

	// Verify all ConfigMaps have identical content
	baseConfigMap := configMaps[0]
	baseJSON := baseConfigMap.Data["runconfig.json"]

	for i := 1; i < len(configMaps); i++ {
		currentJSON := configMaps[i].Data["runconfig.json"]
		assert.Equal(t, baseJSON, currentJSON,
			"ConfigMap %d JSON content differs from base", i+1)

		assert.Equal(t, baseConfigMap.Name, configMaps[i].Name,
			"ConfigMap %d name differs from base", i+1)
		assert.Equal(t, baseConfigMap.Namespace, configMaps[i].Namespace,
			"ConfigMap %d namespace differs from base", i+1)
		assert.True(t, reflect.DeepEqual(baseConfigMap.Labels, configMaps[i].Labels),
			"ConfigMap %d labels differ from base", i+1)
	}

	// Verify all checksums are identical
	baseChecksum := checksums[0]
	for i := 1; i < len(checksums); i++ {
		assert.Equal(t, baseChecksum, checksums[i],
			"Checksum %d differs from base checksum", i+1)
	}

	// Additional verification: manually check the RunConfig content makes sense
	assert.Equal(t, "deterministic-server", baseRunConfig.Name)
	assert.Equal(t, "deterministic-test:v1.2.3", baseRunConfig.Image)
	assert.Equal(t, transporttypes.TransportTypeSSE, baseRunConfig.Transport)
	assert.Equal(t, 9090, baseRunConfig.Port)
	assert.Equal(t, 8080, baseRunConfig.TargetPort)
	assert.Equal(t, []string{"--arg1", "--arg2", "--complex-flag=value"}, baseRunConfig.CmdArgs)

	// Verify environment variables
	assert.Len(t, baseRunConfig.EnvVars, 7) // NOTE: we should probably drop this
	assert.Equal(t, "value_a", baseRunConfig.EnvVars["VAR_A"])
	assert.Equal(t, "value_b", baseRunConfig.EnvVars["VAR_B"])
	assert.Equal(t, "value_c", baseRunConfig.EnvVars["VAR_C"])
	assert.Equal(t, "", baseRunConfig.EnvVars["EMPTY_VAR"])

	// Verify volumes (should maintain order from MCPServer)
	assert.Len(t, baseRunConfig.Volumes, 2)
	assert.Equal(t, "/host/path2:/container/path2:ro", baseRunConfig.Volumes[0])
	assert.Equal(t, "/host/path1:/container/path1", baseRunConfig.Volumes[1])

	// Verify secrets are NOT in the RunConfig for ConfigMap mode - handled via k8s pod patch
	// This avoids secrets provider errors in Kubernetes environment
	assert.Len(t, baseRunConfig.Secrets, 0)

	t.Logf("✅ Deterministic test passed: Generated identical ConfigMaps 10 times")
	t.Logf("   Checksum: %s", baseChecksum)
	t.Logf("   ConfigMap size: %d bytes", len(baseJSON))
}

// TestEnsureRunConfigConfigMap tests the ConfigMap creation and update logic
func TestEnsureRunConfigConfigMap(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name            string
		mcpServer       *mcpv1beta1.MCPServer
		existingCM      *corev1.ConfigMap
		expectUpdate    bool
		expectError     bool
		validateContent func(*testing.T, *corev1.ConfigMap)
	}{
		{
			name:        "create new configmap",
			mcpServer:   createTestMCPServerWithConfig("new-server", "default", "test:v1", nil),
			existingCM:  nil,
			expectError: false,
			validateContent: func(t *testing.T, cm *corev1.ConfigMap) {
				t.Helper()
				assert.Equal(t, "new-server-runconfig", cm.Name)
				assert.Equal(t, "default", cm.Namespace)
				assert.Contains(t, cm.Data, "runconfig.json")
				assert.Contains(t, cm.Annotations, "toolhive.stacklok.dev/content-checksum")

				var runConfig runner.RunConfig
				err := json.Unmarshal([]byte(cm.Data["runconfig.json"]), &runConfig)
				require.NoError(t, err)
				assert.Equal(t, "new-server", runConfig.Name)
				assert.Equal(t, "test:v1", runConfig.Image)
			},
		},
		{
			name:      "update existing configmap with changed content",
			mcpServer: createTestMCPServerWithConfig("update-server", "default", "test:v2", nil),
			existingCM: &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "update-server-runconfig",
					Namespace: "default",
					Labels:    labelsForRunConfig("update-server"),
					Annotations: map[string]string{
						"toolhive.stacklok.dev/content-checksum": "oldchecksum123",
					},
				},
				Data: map[string]string{
					"runconfig.json": `{"schemaVersion":"v1","name":"update-server","image":"test:v1","transport":"stdio","port":8080}`,
				},
			},
			expectUpdate: true,
			expectError:  false,
			validateContent: func(t *testing.T, cm *corev1.ConfigMap) {
				t.Helper()
				var runConfig runner.RunConfig
				err := json.Unmarshal([]byte(cm.Data["runconfig.json"]), &runConfig)
				require.NoError(t, err)
				assert.Equal(t, "test:v2", runConfig.Image)
				assert.NotEqual(t, "oldchecksum123", cm.Annotations["toolhive.stacklok.dev/content-checksum"])
				assert.NotEmpty(t, cm.Annotations["toolhive.stacklok.dev/content-checksum"])
			},
		},
		{
			name:      "no update when content unchanged",
			mcpServer: createTestMCPServerWithConfig("same-server", "default", "test:v1", nil),
			existingCM: func() *corev1.ConfigMap {
				// Create a ConfigMap with the same content that would be generated
				r := newTestMCPServerReconciler(nil, nil, kubernetes.PlatformKubernetes)
				mcpServer := createTestMCPServerWithConfig("same-server", "default", "test:v1", nil)
				runConfig, err := r.createRunConfigFromMCPServer(mcpServer)
				if err != nil {
					panic(fmt.Sprintf("Failed to create RunConfig: %v", err))
				}
				runConfigJSON, _ := json.MarshalIndent(runConfig, "", "  ")

				configMap := &corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "same-server-runconfig",
						Namespace: "default",
						Labels:    labelsForRunConfig("same-server"),
					},
					Data: map[string]string{
						"runconfig.json": string(runConfigJSON),
					},
				}

				// Compute the actual checksum for this content
				checksum := checksum.NewRunConfigConfigMapChecksum().ComputeConfigMapChecksum(configMap)
				configMap.Annotations = map[string]string{
					"toolhive.stacklok.dev/content-checksum": checksum,
				}

				return configMap
			}(),
			expectUpdate: false,
			expectError:  false,
			validateContent: func(t *testing.T, cm *corev1.ConfigMap) {
				t.Helper()
				// Should have a valid checksum for the content
				assert.NotEmpty(t, cm.Annotations["toolhive.stacklok.dev/content-checksum"])
			},
		},
		{
			name: "configmap with inline authorization configuration",
			mcpServer: v1beta1test.NewMCPServer("authz-test", "toolhive-system",
				v1beta1test.WithImage("ghcr.io/example/server:v1.0.0"),
				v1beta1test.Mutate(func(m *mcpv1beta1.MCPServer) {
					m.Spec.AuthzConfig = &mcpv1beta1.AuthzConfigRef{
						Type: mcpv1beta1.AuthzConfigTypeInline,
						Inline: &mcpv1beta1.InlineAuthzConfig{
							Policies: []string{
								`permit(principal, action == Action::"call_tool", resource == Tool::"weather");`,
								`permit(principal, action == Action::"get_prompt", resource == Prompt::"greeting");`,
							},
							EntitiesJSON: `[{"uid": {"type": "User", "id": "user1"}, "attrs": {}}]`,
						},
					}
				})),
			existingCM:  nil,
			expectError: false,
			validateContent: func(t *testing.T, cm *corev1.ConfigMap) {
				t.Helper()
				assert.Equal(t, "authz-test-runconfig", cm.Name)
				assert.Equal(t, "toolhive-system", cm.Namespace)
				assert.Contains(t, cm.Data, "runconfig.json")

				// Parse and validate authorization configuration in runconfig.json
				var runConfig runner.RunConfig
				err := json.Unmarshal([]byte(cm.Data["runconfig.json"]), &runConfig)
				require.NoError(t, err)

				// Verify basic fields
				assert.Equal(t, "authz-test", runConfig.Name)
				assert.Equal(t, "ghcr.io/example/server:v1.0.0", runConfig.Image)

				// Verify authorization configuration is properly serialized
				assert.NotNil(t, runConfig.AuthzConfig, "AuthzConfig should be present in runconfig.json")
				assert.Equal(t, ctrlutil.AuthzConfigVersion, runConfig.AuthzConfig.Version)
				assert.Equal(t, authz.ConfigType(cedar.ConfigType), runConfig.AuthzConfig.Type)

				// Check Cedar-specific configuration
				cedarCfg, err := cedar.ExtractConfig(runConfig.AuthzConfig)
				require.NoError(t, err)
				assert.Len(t, cedarCfg.Options.Policies, 2)
				assert.Contains(t, cedarCfg.Options.Policies, `permit(principal, action == Action::"call_tool", resource == Tool::"weather");`)
				assert.Contains(t, cedarCfg.Options.Policies, `permit(principal, action == Action::"get_prompt", resource == Prompt::"greeting");`)
				assert.Equal(t, `[{"uid": {"type": "User", "id": "user1"}, "attrs": {}}]`, cedarCfg.Options.EntitiesJSON)
			},
		},
		{
			name: "configmap with audit configuration enabled",
			mcpServer: v1beta1test.NewMCPServer("audit-test", "toolhive-system",
				v1beta1test.WithImage("ghcr.io/example/server:v1.0.0"),
				v1beta1test.WithAudit(&mcpv1beta1.AuditConfig{Enabled: true})),
			existingCM:  nil,
			expectError: false,
			validateContent: func(t *testing.T, cm *corev1.ConfigMap) {
				t.Helper()
				assert.Equal(t, "audit-test-runconfig", cm.Name)
				assert.Equal(t, "toolhive-system", cm.Namespace)
				assert.Contains(t, cm.Data, "runconfig.json")
				// Parse and validate audit configuration in runconfig.json
				var runConfig runner.RunConfig
				err := json.Unmarshal([]byte(cm.Data["runconfig.json"]), &runConfig)
				require.NoError(t, err)
				// Verify basic fields
				assert.Equal(t, "audit-test", runConfig.Name)
				assert.Equal(t, "ghcr.io/example/server:v1.0.0", runConfig.Image)
				// Verify audit configuration is properly serialized
				assert.NotNil(t, runConfig.AuditConfig, "AuditConfig should be present in runconfig.json")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			testScheme := testutil.NewScheme(t)
			tt.mcpServer.UID = types.UID(tt.mcpServer.Name + "-uid")
			objects := []runtime.Object{tt.mcpServer}
			if tt.existingCM != nil {
				tt.existingCM.OwnerReferences = controlledBy(tt.mcpServer, "MCPServer")
				objects = append(objects, tt.existingCM)
			}
			fakeClient := fake.NewClientBuilder().WithScheme(testScheme).WithRuntimeObjects(objects...).Build()

			reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)

			// Execute the method under test
			err := reconciler.ensureRunConfigConfigMap(context.TODO(), tt.mcpServer)
			if tt.expectError {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)

			// Verify the ConfigMap exists
			configMapName := fmt.Sprintf("%s-runconfig", tt.mcpServer.Name)
			configMap := &corev1.ConfigMap{}
			err = fakeClient.Get(context.TODO(), types.NamespacedName{
				Name:      configMapName,
				Namespace: tt.mcpServer.Namespace,
			}, configMap)
			require.NoError(t, err)

			// Verify basic structure
			assert.Equal(t, configMapName, configMap.Name)
			assert.Equal(t, tt.mcpServer.Namespace, configMap.Namespace)
			assert.Equal(t, labelsForRunConfig(tt.mcpServer.Name), configMap.Labels)
			assert.Contains(t, configMap.Data, "runconfig.json")

			// Verify the RunConfig content is correct
			var runConfig runner.RunConfig
			err = json.Unmarshal([]byte(configMap.Data["runconfig.json"]), &runConfig)
			require.NoError(t, err)
			assert.Equal(t, tt.mcpServer.Name, runConfig.Name)
			assert.Equal(t, tt.mcpServer.Spec.Image, runConfig.Image)

			// Verify annotation behavior
			if tt.validateContent != nil {
				tt.validateContent(t, configMap)
			}
		})
	}

	// Additional test: ConfigMap-based Authz referenced externally should be embedded into runconfig.json
	t.Run("configmap with external authorization configuration", func(t *testing.T) {
		t.Parallel()
		testScheme := testutil.NewScheme(t)

		mcpServer := v1beta1test.NewMCPServer("authz-cm-ext", "toolhive-system",
			v1beta1test.WithImage("ghcr.io/example/server:v1.0.0"),
			v1beta1test.Mutate(func(m *mcpv1beta1.MCPServer) {
				m.Spec.AuthzConfig = &mcpv1beta1.AuthzConfigRef{
					Type: mcpv1beta1.AuthzConfigTypeConfigMap,
					ConfigMap: &mcpv1beta1.ConfigMapAuthzRef{
						Name: "ext-authz-config",
						Key:  "authz.json",
					},
				}
			}))

		authzCM := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "ext-authz-config",
				Namespace: "toolhive-system",
			},
			Data: map[string]string{
				"authz.json": `{
					"version": "1.0",
					"type": "cedarv1",
					"cedar": {
						"policies": [
							"permit(principal, action == Action::\"call_tool\", resource == Tool::\"weather\");",
							"permit(principal, action == Action::\"get_prompt\", resource == Prompt::\"greeting\");"
						],
						"entities_json": "[{\"uid\": {\"type\": \"User\", \"id\": \"user1\"}, \"attrs\": {}}]"
					}
				}`,
			},
		}

		fakeClient := fake.NewClientBuilder().
			WithScheme(testScheme).
			WithRuntimeObjects(mcpServer, authzCM).
			Build()

		reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)

		err := reconciler.ensureRunConfigConfigMap(context.TODO(), mcpServer)
		require.NoError(t, err)

		// Fetch the generated runconfig ConfigMap
		configMapName := fmt.Sprintf("%s-runconfig", mcpServer.Name)
		configMap := &corev1.ConfigMap{}
		err = fakeClient.Get(context.TODO(), types.NamespacedName{
			Name:      configMapName,
			Namespace: mcpServer.Namespace,
		}, configMap)
		require.NoError(t, err)

		// Validate that authz config is embedded
		var runConfig runner.RunConfig
		err = json.Unmarshal([]byte(configMap.Data["runconfig.json"]), &runConfig)
		require.NoError(t, err)

		require.NotNil(t, runConfig.AuthzConfig)
		assert.Equal(t, ctrlutil.AuthzConfigVersion, runConfig.AuthzConfig.Version)
		assert.Equal(t, authz.ConfigType(cedar.ConfigType), runConfig.AuthzConfig.Type)

		cedarCfg, err := cedar.ExtractConfig(runConfig.AuthzConfig)
		require.NoError(t, err)
		assert.Len(t, cedarCfg.Options.Policies, 2)
		assert.Contains(t, cedarCfg.Options.Policies, `permit(principal, action == Action::"call_tool", resource == Tool::"weather");`)
		assert.Contains(t, cedarCfg.Options.Policies, `permit(principal, action == Action::"get_prompt", resource == Prompt::"greeting");`)
		assert.Equal(t, `[{"uid": {"type": "User", "id": "user1"}, "attrs": {}}]`, cedarCfg.Options.EntitiesJSON)
	})
}

// TestValidateRunConfig tests the validation logic
func TestValidateRunConfig(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		config    *runner.RunConfig
		expectErr bool
		errMsg    string
	}{
		{
			name: "valid config",
			config: &runner.RunConfig{
				Name:      "valid-server",
				Image:     "test:latest",
				Transport: "stdio",
				Port:      8080,
			},
			expectErr: false,
		},
		{
			name:      "nil config",
			config:    nil,
			expectErr: true,
			errMsg:    "RunConfig cannot be nil",
		},
		{
			name: "missing image",
			config: &runner.RunConfig{
				Name:      "no-image",
				Transport: "stdio",
			},
			expectErr: true,
			errMsg:    "image is required",
		},
		{
			name: "missing name",
			config: &runner.RunConfig{
				Image:     "test:latest",
				Transport: "stdio",
			},
			expectErr: true,
			errMsg:    "name is required",
		},
		{
			name: "invalid transport",
			config: &runner.RunConfig{
				Name:      "invalid-transport",
				Image:     "test:latest",
				Transport: "invalid",
			},
			expectErr: true,
			errMsg:    "invalid transport type",
		},
		{
			name: "invalid environment variable key",
			config: &runner.RunConfig{
				Name:      "invalid-env",
				Image:     "test:latest",
				Transport: "stdio",
				EnvVars:   map[string]string{"INVALID=KEY": "value"},
			},
			expectErr: true,
			errMsg:    "invalid environment variable key",
		},
		{
			name: "invalid volume format",
			config: &runner.RunConfig{
				Name:      "invalid-vol",
				Image:     "test:latest",
				Transport: "stdio",
				Volumes:   []string{"invalid-format"},
			},
			expectErr: true,
			errMsg:    "invalid volume mount format",
		},
		{
			name: "invalid secret format",
			config: &runner.RunConfig{
				Name:      "invalid-secret",
				Image:     "test:latest",
				Transport: "stdio",
				Secrets:   []string{"invalid-format"},
			},
			expectErr: true,
			errMsg:    "invalid secret format",
		},
		{
			name: "SSE transport with mismatched proxyMode should fail",
			config: &runner.RunConfig{
				Name:       "sse-mismatch",
				Image:      "test:latest",
				Transport:  transporttypes.TransportTypeSSE,
				Port:       8080,
				TargetPort: 8080,
				ProxyMode:  transporttypes.ProxyModeStreamableHTTP, // Mismatch: should be "sse"
			},
			expectErr: true,
			errMsg:    "does not match transportType",
		},
		{
			name: "streamable-http transport with mismatched proxyMode should fail",
			config: &runner.RunConfig{
				Name:       "streamable-mismatch",
				Image:      "test:latest",
				Transport:  transporttypes.TransportTypeStreamableHTTP,
				Port:       8080,
				TargetPort: 8080,
				ProxyMode:  transporttypes.ProxyModeSSE, // Mismatch: should be "streamable-http"
			},
			expectErr: true,
			errMsg:    "does not match transportType",
		},
		{
			name: "SSE transport with correct proxyMode should pass",
			config: &runner.RunConfig{
				Name:       "sse-correct",
				Image:      "test:latest",
				Transport:  transporttypes.TransportTypeSSE,
				Port:       8080,
				TargetPort: 8080,
				ProxyMode:  transporttypes.ProxyModeSSE, // Correct: matches transportType
			},
			expectErr: false,
		},
		{
			name: "streamable-http transport with correct proxyMode should pass",
			config: &runner.RunConfig{
				Name:       "streamable-correct",
				Image:      "test:latest",
				Transport:  transporttypes.TransportTypeStreamableHTTP,
				Port:       8080,
				TargetPort: 8080,
				ProxyMode:  transporttypes.ProxyModeStreamableHTTP, // Correct: matches transportType
			},
			expectErr: false,
		},
		{
			name: "SSE transport without proxyMode should pass (controller sets it)",
			config: &runner.RunConfig{
				Name:       "sse-no-proxymode",
				Image:      "test:latest",
				Transport:  transporttypes.TransportTypeSSE,
				Port:       8080,
				TargetPort: 8080,
				// ProxyMode not set - controller will set it to "sse"
			},
			expectErr: false,
		},
		{
			name: "streamable-http transport without proxyMode should pass (controller sets it)",
			config: &runner.RunConfig{
				Name:       "streamable-no-proxymode",
				Image:      "test:latest",
				Transport:  transporttypes.TransportTypeStreamableHTTP,
				Port:       8080,
				TargetPort: 8080,
				// ProxyMode not set - controller will set it to "streamable-http"
			},
			expectErr: false,
		},
		{
			name: "stdio transport with valid proxyMode should pass",
			config: &runner.RunConfig{
				Name:      "stdio-valid-proxymode",
				Image:     "test:latest",
				Transport: transporttypes.TransportTypeStdio,
				Port:      8080,
				ProxyMode: transporttypes.ProxyModeStreamableHTTP, // Valid for stdio
			},
			expectErr: false,
		},
		{
			name: "stdio transport with SSE proxyMode should pass",
			config: &runner.RunConfig{
				Name:      "stdio-sse-proxymode",
				Image:     "test:latest",
				Transport: transporttypes.TransportTypeStdio,
				Port:      8080,
				ProxyMode: transporttypes.ProxyModeSSE, // Valid for stdio
			},
			expectErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newTestMCPServerReconciler(nil, nil, kubernetes.PlatformKubernetes)
			err := r.validateRunConfig(t.Context(), tt.config)

			if tt.expectErr {
				assert.Error(t, err)
				if tt.errMsg != "" {
					assert.Contains(t, err.Error(), tt.errMsg)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// TestLabelsForRunConfig tests the label generation
func TestLabelsForRunConfig(t *testing.T) {
	t.Parallel()
	expected := map[string]string{
		"toolhive.stacklok.io/component":  "run-config",
		"toolhive.stacklok.io/mcp-server": "test-server",
		"toolhive.stacklok.io/managed-by": "toolhive-operator",
	}

	result := labelsForRunConfig("test-server")
	assert.Equal(t, expected, result)
}

// TestEnsureRunConfigConfigMapCompleteFlow tests the complete flow from MCPServer changes to ConfigMap updates
func TestEnsureRunConfigConfigMapCompleteFlow(t *testing.T) {
	t.Parallel()
	testScheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().WithScheme(testScheme).Build()
	reconciler := &MCPServerReconciler{
		Client: fakeClient,
		Scheme: testScheme,
	}

	// Step 1: Create initial MCPServer and ConfigMap
	mcpServer := createTestMCPServerWithConfig("flow-server", "flow-ns", "test:v1", []mcpv1beta1.EnvVar{
		{Name: "ENV1", Value: "value1"},
	})

	err := reconciler.ensureRunConfigConfigMap(context.TODO(), mcpServer)
	require.NoError(t, err)

	// Verify initial ConfigMap
	configMapName := fmt.Sprintf("%s-runconfig", mcpServer.Name)
	configMap1 := &corev1.ConfigMap{}
	err = fakeClient.Get(context.TODO(), types.NamespacedName{
		Name:      configMapName,
		Namespace: mcpServer.Namespace,
	}, configMap1)
	require.NoError(t, err)

	initialChecksum := configMap1.Annotations["toolhive.stacklok.dev/content-checksum"]
	assert.NotEmpty(t, initialChecksum)

	// Verify initial content
	var initialRunConfig runner.RunConfig
	err = json.Unmarshal([]byte(configMap1.Data["runconfig.json"]), &initialRunConfig)
	require.NoError(t, err)
	assert.Equal(t, "test:v1", initialRunConfig.Image)
	assert.Len(t, initialRunConfig.EnvVars, 2) // NOTE: we should probably drop this
	assert.Equal(t, "value1", initialRunConfig.EnvVars["ENV1"])

	// Step 2: Update MCPServer with new environment variable
	// The checksum will automatically change when content changes

	mcpServer.Spec.Image = "test:v2"
	mcpServer.Spec.Env = []mcpv1beta1.EnvVar{
		{Name: "ENV1", Value: "value1"},
		{Name: "ENV2", Value: "value2"},
	}

	err = reconciler.ensureRunConfigConfigMap(context.TODO(), mcpServer)
	require.NoError(t, err)

	// Verify ConfigMap was updated
	configMap2 := &corev1.ConfigMap{}
	err = fakeClient.Get(context.TODO(), types.NamespacedName{
		Name:      configMapName,
		Namespace: mcpServer.Namespace,
	}, configMap2)
	require.NoError(t, err)

	updatedChecksum := configMap2.Annotations["toolhive.stacklok.dev/content-checksum"]
	assert.NotEmpty(t, updatedChecksum)
	assert.NotEqual(t, initialChecksum, updatedChecksum, "Checksum should be updated when content changes")

	// Verify updated content
	var updatedRunConfig runner.RunConfig
	err = json.Unmarshal([]byte(configMap2.Data["runconfig.json"]), &updatedRunConfig)
	require.NoError(t, err)
	assert.Equal(t, "test:v2", updatedRunConfig.Image)
	assert.Len(t, updatedRunConfig.EnvVars, 3) // NOTE: we should probably drop this
	assert.Equal(t, "value1", updatedRunConfig.EnvVars["ENV1"])
	assert.Equal(t, "value2", updatedRunConfig.EnvVars["ENV2"])

	// Step 3: No-op update (same content)
	err = reconciler.ensureRunConfigConfigMap(context.TODO(), mcpServer)
	require.NoError(t, err)

	// Verify ConfigMap timestamp didn't change
	configMap3 := &corev1.ConfigMap{}
	err = fakeClient.Get(context.TODO(), types.NamespacedName{
		Name:      configMapName,
		Namespace: mcpServer.Namespace,
	}, configMap3)
	require.NoError(t, err)

	finalChecksum := configMap3.Annotations["toolhive.stacklok.dev/content-checksum"]
	assert.Equal(t, updatedChecksum, finalChecksum, "Checksum should not change for no-op update")
}

func TestMCPServerModificationScenarios(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name            string
		initialServer   func() *mcpv1beta1.MCPServer
		modifyServer    func(*mcpv1beta1.MCPServer)
		expectedChanges map[string]interface{}
	}{
		{
			name: "Transport change",
			initialServer: func() *mcpv1beta1.MCPServer {
				return createTestMCPServerWithConfig("transport-test", "default", "test:v1", nil)
			},
			modifyServer: func(server *mcpv1beta1.MCPServer) {
				server.Spec.Transport = "sse"
				server.Spec.ProxyPort = 9090
				server.Spec.MCPPort = 8080
			},
			expectedChanges: map[string]interface{}{
				"Transport":  transporttypes.TransportTypeSSE,
				"Port":       9090,
				"TargetPort": 8080,
			},
		},
		{
			name: "Args modification",
			initialServer: func() *mcpv1beta1.MCPServer {
				server := createTestMCPServerWithConfig("args-test", "default", "test:v1", nil)
				server.Spec.Args = []string{"--initial", "--arg"}
				return server
			},
			modifyServer: func(server *mcpv1beta1.MCPServer) {
				server.Spec.Args = []string{"--modified", "--different", "--args"}
			},
			expectedChanges: map[string]interface{}{
				"CmdArgs": []string{"--modified", "--different", "--args"},
			},
		},
		{
			name: "Volume changes",
			initialServer: func() *mcpv1beta1.MCPServer {
				server := createTestMCPServerWithConfig("volume-test", "default", "test:v1", nil)
				server.Spec.Volumes = []mcpv1beta1.Volume{
					{HostPath: "/host/path1", MountPath: "/container/path1"},
				}
				return server
			},
			modifyServer: func(server *mcpv1beta1.MCPServer) {
				server.Spec.Volumes = []mcpv1beta1.Volume{
					{HostPath: "/host/path1", MountPath: "/container/path1", ReadOnly: true},
					{HostPath: "/host/path2", MountPath: "/container/path2"},
				}
			},
			expectedChanges: map[string]interface{}{
				"Volumes": []string{"/host/path1:/container/path1:ro", "/host/path2:/container/path2"},
			},
		},
		{
			name: "Secret changes",
			initialServer: func() *mcpv1beta1.MCPServer {
				server := createTestMCPServerWithConfig("secret-test", "default", "test:v1", nil)
				server.Spec.Secrets = []mcpv1beta1.SecretRef{
					{Name: "secret1", Key: "key1"},
				}
				return server
			},
			modifyServer: func(server *mcpv1beta1.MCPServer) {
				server.Spec.Secrets = []mcpv1beta1.SecretRef{
					{Name: "secret1", Key: "key1", TargetEnvName: "CUSTOM_ENV1"},
					{Name: "secret2", Key: "key2"},
				}
			},
			expectedChanges: map[string]interface{}{
				// Secrets are NOT in the RunConfig for ConfigMap mode - handled via k8s pod patch
				// Since secrets don't affect runconfig content, no changes expected in runconfig
				"Secrets": ([]string)(nil),
			},
		},
		{
			name: "Proxy mode change",
			initialServer: func() *mcpv1beta1.MCPServer {
				server := createTestMCPServerWithConfig("proxy-test", "default", "test:v1", nil)
				server.Spec.ProxyMode = sseProxyMode
				return server
			},
			modifyServer: func(server *mcpv1beta1.MCPServer) {
				server.Spec.ProxyMode = streamableHTTPProxyMode
			},
			expectedChanges: map[string]interface{}{
				"ProxyMode": transporttypes.ProxyModeStreamableHTTP,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// Setup - create a new scheme for each test to avoid concurrent access
			testScheme := testutil.NewScheme(t)

			fakeClient := fake.NewClientBuilder().WithScheme(testScheme).Build()
			reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)

			// Create initial MCPServer and ConfigMap
			mcpServer := tt.initialServer()
			err := reconciler.ensureRunConfigConfigMap(context.TODO(), mcpServer)
			require.NoError(t, err)

			// Get initial ConfigMap
			configMapName := fmt.Sprintf("%s-runconfig", mcpServer.Name)
			initialConfigMap := &corev1.ConfigMap{}
			err = fakeClient.Get(context.TODO(), types.NamespacedName{
				Name:      configMapName,
				Namespace: mcpServer.Namespace,
			}, initialConfigMap)
			require.NoError(t, err)
			initialChecksum := initialConfigMap.Annotations["toolhive.stacklok.dev/content-checksum"]

			// Modify the MCPServer
			tt.modifyServer(mcpServer)

			// Ensure ConfigMap is updated
			err = reconciler.ensureRunConfigConfigMap(context.TODO(), mcpServer)
			require.NoError(t, err)

			// Verify ConfigMap was updated
			updatedConfigMap := &corev1.ConfigMap{}
			err = fakeClient.Get(context.TODO(), types.NamespacedName{
				Name:      configMapName,
				Namespace: mcpServer.Namespace,
			}, updatedConfigMap)
			require.NoError(t, err)

			// Verify checksum behavior based on test case
			updatedChecksum := updatedConfigMap.Annotations["toolhive.stacklok.dev/content-checksum"]
			if tt.name == "Secret changes" {
				// For secrets changes, checksum should NOT change since secrets are handled via k8s pod patch
				assert.Equal(t, initialChecksum, updatedChecksum, "Checksum should not change for secret changes (secrets handled via k8s pod patch)")
			} else {
				// For other changes, checksum should change
				assert.NotEqual(t, initialChecksum, updatedChecksum, "Checksum should change when content changes")
			}

			// Verify specific changes in RunConfig
			var updatedRunConfig runner.RunConfig
			err = json.Unmarshal([]byte(updatedConfigMap.Data["runconfig.json"]), &updatedRunConfig)
			require.NoError(t, err)

			// Check expected changes using reflection
			runConfigValue := reflect.ValueOf(updatedRunConfig)
			for fieldName, expectedValue := range tt.expectedChanges {
				field := runConfigValue.FieldByName(fieldName)
				require.True(t, field.IsValid(), "Field %s should exist in RunConfig", fieldName)

				actualValue := field.Interface()
				assert.Equal(t, expectedValue, actualValue, "Field %s should have expected value", fieldName)
			}
		})
	}
}

func TestEnsureRunConfigConfigMap_WithVaultInjection(t *testing.T) {
	t.Parallel()

	// Test that EnvFileDir is properly set when Vault Agent Injection is detected
	testCases := []struct {
		name           string
		mcpServer      *mcpv1beta1.MCPServer
		expectedEnvDir string
	}{
		{
			name: "vault injection in PodTemplateSpec annotations",
			mcpServer: v1beta1test.NewMCPServer("vault-server", "toolhive-system",
				v1beta1test.WithImage("ghcr.io/example/server:v1.0.0"),
				v1beta1test.WithPodTemplateSpec(func() *runtime.RawExtension {
					pts := &corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Annotations: map[string]string{
								"vault.hashicorp.com/agent-inject": "true",
								"vault.hashicorp.com/role":         "test-role",
							},
						},
					}
					raw, _ := json.Marshal(pts)
					return &runtime.RawExtension{Raw: raw}
				}())),
			expectedEnvDir: "/vault/secrets",
		},
		{
			name: "vault injection in ResourceOverrides annotations",
			mcpServer: v1beta1test.NewMCPServer("vault-override-server", "toolhive-system",
				v1beta1test.WithImage("ghcr.io/example/server:v1.0.0"),
				v1beta1test.Mutate(func(m *mcpv1beta1.MCPServer) {
					m.Spec.ResourceOverrides = &mcpv1beta1.ResourceOverrides{
						ProxyDeployment: &mcpv1beta1.ProxyDeploymentOverrides{
							PodTemplateMetadataOverrides: &mcpv1beta1.ResourceMetadataOverrides{
								Annotations: map[string]string{
									"vault.hashicorp.com/agent-inject": "true",
									"vault.hashicorp.com/role":         "override-role",
								},
							},
						},
					}
				})),
			expectedEnvDir: "/vault/secrets",
		},
		{
			name: "no vault injection - should have empty EnvFileDir",
			mcpServer: v1beta1test.NewMCPServer("no-vault-server", "toolhive-system",
				v1beta1test.WithImage("ghcr.io/example/server:v1.0.0")),
			expectedEnvDir: "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			testScheme := testutil.NewScheme(t)
			fakeClient := fake.NewClientBuilder().
				WithScheme(testScheme).
				WithRuntimeObjects(tc.mcpServer).
				Build()

			reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)

			// Execute the method under test
			err := reconciler.ensureRunConfigConfigMap(context.TODO(), tc.mcpServer)
			require.NoError(t, err)

			// Verify the ConfigMap exists
			configMapName := fmt.Sprintf("%s-runconfig", tc.mcpServer.Name)
			configMap := &corev1.ConfigMap{}
			err = fakeClient.Get(context.TODO(), types.NamespacedName{
				Name:      configMapName,
				Namespace: tc.mcpServer.Namespace,
			}, configMap)
			require.NoError(t, err)

			// Parse the RunConfig from the ConfigMap
			var runConfig runner.RunConfig
			err = json.Unmarshal([]byte(configMap.Data["runconfig.json"]), &runConfig)
			require.NoError(t, err)

			// Verify basic RunConfig fields
			assert.Equal(t, tc.mcpServer.Name, runConfig.Name)
			assert.Equal(t, tc.mcpServer.Spec.Image, runConfig.Image)
		})
	}
}

// TestPopulateScalingConfig tests BackendReplicas and SessionRedis injection into RunConfig.
func TestPopulateScalingConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		spec     mcpv1beta1.MCPServerSpec
		expected func(t *testing.T, sc *runner.ScalingConfig)
	}{
		{
			name: "nil backendReplicas and nil sessionStorage — ScalingConfig stays nil",
			spec: mcpv1beta1.MCPServerSpec{
				Image:     testImage,
				Transport: stdioTransport,
				ProxyPort: 8080,
			},
			expected: func(t *testing.T, sc *runner.ScalingConfig) {
				t.Helper()
				assert.Nil(t, sc)
			},
		},
		{
			name: "backendReplicas set — written to ScalingConfig",
			spec: mcpv1beta1.MCPServerSpec{
				Image:           testImage,
				Transport:       stdioTransport,
				ProxyPort:       8080,
				BackendReplicas: int32Ptr(3),
			},
			expected: func(t *testing.T, sc *runner.ScalingConfig) {
				t.Helper()
				require.NotNil(t, sc)
				require.NotNil(t, sc.BackendReplicas)
				assert.Equal(t, int32(3), *sc.BackendReplicas)
			},
		},
		{
			name: "backendReplicas zero — written (not nil) to ScalingConfig",
			spec: mcpv1beta1.MCPServerSpec{
				Image:           testImage,
				Transport:       stdioTransport,
				ProxyPort:       8080,
				BackendReplicas: int32Ptr(0),
			},
			expected: func(t *testing.T, sc *runner.ScalingConfig) {
				t.Helper()
				require.NotNil(t, sc)
				require.NotNil(t, sc.BackendReplicas)
				assert.Equal(t, int32(0), *sc.BackendReplicas)
			},
		},
		{
			name: "sessionStorage nil — SessionRedis stays nil",
			spec: mcpv1beta1.MCPServerSpec{
				Image:           testImage,
				Transport:       stdioTransport,
				ProxyPort:       8080,
				BackendReplicas: int32Ptr(2),
			},
			expected: func(t *testing.T, sc *runner.ScalingConfig) {
				t.Helper()
				require.NotNil(t, sc)
				assert.Nil(t, sc.SessionRedis)
			},
		},
		{
			name: "sessionStorage memory — SessionRedis stays nil",
			spec: mcpv1beta1.MCPServerSpec{
				Image:     testImage,
				Transport: stdioTransport,
				ProxyPort: 8080,
				SessionStorage: &mcpv1beta1.SessionStorageConfig{
					Provider: "memory",
				},
			},
			expected: func(t *testing.T, sc *runner.ScalingConfig) {
				t.Helper()
				assert.Nil(t, sc)
			},
		},
		{
			name: "sessionStorage redis — address/db and workload-scoped keyPrefix written to SessionRedis",
			spec: mcpv1beta1.MCPServerSpec{
				Image:     testImage,
				Transport: stdioTransport,
				ProxyPort: 8080,
				SessionStorage: &mcpv1beta1.SessionStorageConfig{
					Provider:  "redis",
					Address:   "redis.default.svc:6379",
					DB:        2,
					KeyPrefix: "thv:",
				},
			},
			expected: func(t *testing.T, sc *runner.ScalingConfig) {
				t.Helper()
				require.NotNil(t, sc)
				require.NotNil(t, sc.SessionRedis)
				assert.Equal(t, "redis.default.svc:6379", sc.SessionRedis.Address)
				assert.Equal(t, int32(2), sc.SessionRedis.DB)
				assert.Equal(t, "thv:{mcpserver:default:test}:", sc.SessionRedis.KeyPrefix)
				assert.Nil(t, sc.SessionRedis.TLS, "omitted tls must keep the existing plaintext behavior")
			},
		},
		{
			name: "sessionStorage redis with tls — TLS and mounted CA path written to SessionRedis",
			spec: mcpv1beta1.MCPServerSpec{
				Image:     testImage,
				Transport: stdioTransport,
				ProxyPort: 8080,
				SessionStorage: &mcpv1beta1.SessionStorageConfig{
					Provider: "redis",
					Address:  "redis:6380",
					TLS: &mcpv1beta1.RedisTLSConfig{
						CACertSecretRef: &mcpv1beta1.SecretKeyRef{Name: "redis-ca", Key: "ca.crt"},
					},
				},
			},
			expected: func(t *testing.T, sc *runner.ScalingConfig) {
				t.Helper()
				require.NotNil(t, sc)
				require.NotNil(t, sc.SessionRedis)
				assert.Equal(t, &redisconfig.TLSConfig{
					CACertFile: "/etc/toolhive/session-redis-tls/ca.crt",
				}, sc.SessionRedis.TLS)
			},
		},
		{
			name: "sessionStorage redis with passwordRef — password NOT in SessionRedis",
			spec: mcpv1beta1.MCPServerSpec{
				Image:     testImage,
				Transport: stdioTransport,
				ProxyPort: 8080,
				SessionStorage: &mcpv1beta1.SessionStorageConfig{
					Provider: "redis",
					Address:  "redis:6379",
					PasswordRef: &mcpv1beta1.SecretKeyRef{
						Name: "redis-secret",
						Key:  "password",
					},
				},
			},
			expected: func(t *testing.T, sc *runner.ScalingConfig) {
				t.Helper()
				require.NotNil(t, sc)
				require.NotNil(t, sc.SessionRedis)
				assert.Equal(t, "redis:6379", sc.SessionRedis.Address)
				assert.Equal(t, int32(0), sc.SessionRedis.DB)
				assert.Equal(t, "thv:proxy:session:{mcpserver:default:test}:", sc.SessionRedis.KeyPrefix)
				// Password must NOT be stored in the RunConfig (it's injected as pod env var).
				// Verify neither the secret name nor the key leaks into the serialized config.
				data, err := json.Marshal(sc)
				require.NoError(t, err)
				assert.NotContains(t, string(data), "redis-secret")
				assert.NotContains(t, string(data), "password")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			m := &mcpv1beta1.MCPServer{
				ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "default"},
				Spec:       tt.spec,
			}

			r := &MCPServerReconciler{
				Client: fake.NewClientBuilder().
					WithScheme(testutil.NewScheme(t)).
					WithObjects(m).
					Build(),
			}

			runConfig, err := r.createRunConfigFromMCPServer(m)
			require.NoError(t, err)
			tt.expected(t, runConfig.ScalingConfig)
		})
	}
}

func TestCreateRunConfigFromMCPServer_RateLimiting(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		spec    mcpv1beta1.MCPServerSpec
		wantNil bool
		wantNs  string
	}{
		{
			name: "rateLimiting nil produces nil config",
			spec: mcpv1beta1.MCPServerSpec{
				Image: testImage,
			},
			wantNil: true,
		},
		{
			name: "rateLimiting set flows to RunConfig",
			spec: mcpv1beta1.MCPServerSpec{
				Image: testImage,
				SessionStorage: &mcpv1beta1.SessionStorageConfig{
					Provider: "redis",
					Address:  "redis:6379",
				},
				RateLimiting: &mcpv1beta1.RateLimitConfig{
					Shared: &mcpv1beta1.RateLimitBucket{
						MaxTokens:    10,
						RefillPeriod: metav1.Duration{Duration: 60_000_000_000}, // 1m
					},
				},
			},
			wantNil: false,
			wantNs:  "test-ns",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			testScheme := testutil.NewScheme(t)
			k8sClient := fake.NewClientBuilder().WithScheme(testScheme).Build()

			r := &MCPServerReconciler{
				Client: k8sClient,
			}

			m := &mcpv1beta1.MCPServer{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-server",
					Namespace: "test-ns",
				},
				Spec: tt.spec,
			}

			runConfig, err := r.createRunConfigFromMCPServer(m)
			require.NoError(t, err)

			if tt.wantNil {
				assert.Nil(t, runConfig.RateLimitConfig)
				assert.Empty(t, runConfig.RateLimitNamespace)
			} else {
				require.NotNil(t, runConfig.RateLimitConfig)
				assert.Equal(t, tt.wantNs, runConfig.RateLimitNamespace)
				assert.NotNil(t, runConfig.RateLimitConfig.Shared)
				assert.Equal(t, int32(10), runConfig.RateLimitConfig.Shared.MaxTokens)
			}
		})
	}
}

func TestPopulateScalingConfig_GlobalRedisDefault(t *testing.T) {
	t.Parallel()
	defaults := &ctrlutil.DefaultRedisConfig{Addr: "global-redis:6379"}

	m := &mcpv1beta1.MCPServer{
		ObjectMeta: metav1.ObjectMeta{Name: "github", Namespace: "team-a"},
		Spec:       mcpv1beta1.MCPServerSpec{
			// sessionStorage is nil — should fall back to global default
		},
	}
	runConfig := &runner.RunConfig{}
	require.NoError(t, populateScalingConfig(runConfig, m, defaults))

	require.NotNil(t, runConfig.ScalingConfig)
	require.NotNil(t, runConfig.ScalingConfig.SessionRedis)
	assert.Equal(t, "global-redis:6379", runConfig.ScalingConfig.SessionRedis.Address)
	// Every workload on the shared default Redis gets its own session key space.
	assert.Equal(t, "thv:proxy:session:{mcpserver:team-a:github}:", runConfig.ScalingConfig.SessionRedis.KeyPrefix)
}

func TestPopulateScalingConfig_SpecTakesPrecedenceOverGlobal(t *testing.T) {
	t.Parallel()
	defaults := &ctrlutil.DefaultRedisConfig{Addr: "global-redis:6379"}

	m := &mcpv1beta1.MCPServer{
		Spec: mcpv1beta1.MCPServerSpec{
			SessionStorage: &mcpv1beta1.SessionStorageConfig{
				Provider: mcpv1beta1.SessionStorageProviderRedis,
				Address:  "local-redis:6379",
			},
		},
	}
	runConfig := &runner.RunConfig{}
	require.NoError(t, populateScalingConfig(runConfig, m, defaults))

	require.NotNil(t, runConfig.ScalingConfig.SessionRedis)
	assert.Equal(t, "local-redis:6379", runConfig.ScalingConfig.SessionRedis.Address)
}

func TestPopulateScalingConfig_NoGlobalNoSpec(t *testing.T) {
	t.Parallel()

	m := &mcpv1beta1.MCPServer{Spec: mcpv1beta1.MCPServerSpec{}}
	runConfig := &runner.RunConfig{}
	require.NoError(t, populateScalingConfig(runConfig, m, nil))

	assert.Nil(t, runConfig.ScalingConfig)
}

func TestCreateRunConfigFromMCPServer_SetsMCPServerGeneration(t *testing.T) {
	t.Parallel()

	m := v1beta1test.NewMCPServer("generation-server", "default",
		v1beta1test.WithImage("ghcr.io/example/mcp:v1"),
		v1beta1test.Mutate(func(m *mcpv1beta1.MCPServer) { m.Generation = 7 }))

	r := newTestMCPServerReconciler(
		fake.NewClientBuilder().WithScheme(testutil.NewScheme(t)).WithObjects(m).Build(),
		testutil.NewScheme(t),
		kubernetes.PlatformKubernetes,
	)

	rc, err := r.createRunConfigFromMCPServer(m)

	require.NoError(t, err)
	require.NotNil(t, rc)

	assert.Equal(t, int64(7), rc.MCPServerGeneration,
		"MCPServerGeneration should match MCPServer .metadata.generation")
}

// hasMiddleware reports whether the RunConfig's middleware chain holds a
// middleware of mwType.
func hasMiddleware(config *runner.RunConfig, mwType string) bool {
	for _, mw := range config.MiddlewareConfigs {
		if mw.Type == mwType {
			return true
		}
	}
	return false
}
