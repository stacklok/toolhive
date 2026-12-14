// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"go.yaml.in/yaml/v3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1/v1beta1test"
	"github.com/stacklok/toolhive/cmd/thv-operator/internal/testutil"
	ctrlutil "github.com/stacklok/toolhive/cmd/thv-operator/pkg/controllerutil"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/externalauthsupport"
	oidcmocks "github.com/stacklok/toolhive/cmd/thv-operator/pkg/oidc/mocks"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/runconfig/configmap/checksum"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/virtualmcpserverstatus"
	statusmocks "github.com/stacklok/toolhive/cmd/thv-operator/pkg/virtualmcpserverstatus/mocks"
	vmcpconfigconv "github.com/stacklok/toolhive/cmd/thv-operator/pkg/vmcpconfig"
	thvjson "github.com/stacklok/toolhive/pkg/json"
	"github.com/stacklok/toolhive/pkg/redisconfig"
	"github.com/stacklok/toolhive/pkg/vmcp"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	vmcpconfig "github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/workloads"
)

// newNoOpMockResolver creates a mock resolver that returns (nil, nil) for all calls.
// Use this in tests that don't care about OIDC configuration.
func newNoOpMockResolver(t *testing.T) *oidcmocks.MockResolver {
	t.Helper()
	ctrl := gomock.NewController(t)
	mockResolver := oidcmocks.NewMockResolver(ctrl)
	return mockResolver
}

// newTestConverter creates a Converter with the given resolver, failing the test if creation fails.
func newTestConverter(t *testing.T, resolver *oidcmocks.MockResolver, options ...vmcpconfigconv.ConverterOption) *vmcpconfigconv.Converter {
	t.Helper()
	scheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	converter, err := vmcpconfigconv.NewConverter(resolver, fakeClient, options...)
	require.NoError(t, err)
	return converter
}

func TestEnsureVmcpConfigConfigMap_ScopeAuthorization(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		resource    string
		header      string
		noPolicy    bool
		optimizer   bool
		wantFailure bool
	}{
		{name: "explicit gateway resource", resource: "https://gateway.example.com/mcp"},
		{name: "operator default resource rejected with policy", wantFailure: true},
		{name: "blank explicit resource", resource: " \t", wantFailure: true},
		{name: "explicit internal gateway resource", resource: "http://scope-vmcp.default.svc.cluster.local:8080/mcp"},
		{name: "legacy default resource without policy", noPolicy: true},
		{name: "custom header with policy", resource: "https://gateway.example.com/mcp", header: "Cf-Access-Jwt-Assertion", wantFailure: true},
		{name: "mixed case authorization header", resource: "https://gateway.example.com/mcp", header: "aUtHoRiZaTiOn"},
		{name: "custom header without policy", noPolicy: true, header: "Cf-Access-Jwt-Assertion"},
		{name: "invalid resolved gateway resource", resource: "ftp://gateway.example.com", wantFailure: true},
		{name: "materialized optimizer", resource: "https://gateway.example.com/mcp", optimizer: true, wantFailure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			server := v1beta1test.NewVirtualMCPServer("scope-vmcp", "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
					Type: "oidc",
					OIDCConfigRef: &mcpv1beta1.MCPOIDCConfigReference{
						Name: "test-oidc", Audience: "gateway", ResourceURL: tc.resource, TokenHeader: tc.header,
					},
					ScopeAuthorization: &vmcpconfig.ScopeAuthorizationConfig{
						ScopeAuthorizationConfig: vmcp.ScopeAuthorizationConfig{
							Tools: map[string]vmcp.OAuthScopeSet{"backend_write": {"write"}},
						},
						ResponseMode: "http",
					},
				}),
			)
			if tc.noPolicy {
				server.Spec.IncomingAuth.ScopeAuthorization = nil
			}
			server.Generation = 3
			objects := []client.Object{
				&mcpv1beta1.MCPGroup{ObjectMeta: metav1.ObjectMeta{Name: "test-group", Namespace: "default"}},
				&mcpv1beta1.MCPOIDCConfig{
					ObjectMeta: metav1.ObjectMeta{Name: "test-oidc", Namespace: "default"},
					Spec: mcpv1beta1.MCPOIDCConfigSpec{
						Type: mcpv1beta1.MCPOIDCConfigTypeInline,
						Inline: &mcpv1beta1.InlineOIDCSharedConfig{
							Issuer: "https://issuer.example.com",
						},
					},
				},
			}
			if tc.optimizer {
				server.Spec.EmbeddingServerRef = &mcpv1beta1.EmbeddingServerRef{Name: "embedding"}
				server.ApplyDefaults()
				objects = append(objects, v1beta1test.NewEmbeddingServer("embedding", "default",
					v1beta1test.WithEmbeddingStatus(mcpv1beta1.EmbeddingServerStatus{
						URL: "http://embedding.default.svc.cluster.local:8080",
					})))
			}
			scheme := testutil.NewScheme(t)
			fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()
			reconciler := &VirtualMCPServerReconciler{Client: fakeClient, Scheme: scheme}
			status := virtualmcpserverstatus.NewStatusManager(server)
			err := reconciler.ensureVmcpConfigConfigMap(ctx, server, nil, nil, status)
			configMap := &corev1.ConfigMap{}
			key := types.NamespacedName{Name: vmcpConfigMapName(server.Name), Namespace: server.Namespace}
			if tc.wantFailure {
				var specErr *SpecValidationError
				require.ErrorAs(t, err, &specErr)
				assert.Contains(t, specErr.Message, "invalid scope authorization configuration")
				status.UpdateStatus(ctx, &server.Status)
				assert.Equal(t, mcpv1beta1.VirtualMCPServerPhaseFailed, server.Status.Phase)
				assert.Equal(t, server.Generation, server.Status.ObservedGeneration)
				condition := meta.FindStatusCondition(server.Status.Conditions, mcpv1beta1.ConditionTypeAuthConfigured)
				require.NotNil(t, condition)
				assert.Equal(t, metav1.ConditionFalse, condition.Status)
				assert.Equal(t, mcpv1beta1.ConditionReasonAuthInvalid, condition.Reason)
				assert.True(t, apierrors.IsNotFound(fakeClient.Get(ctx, key, configMap)))
				return
			}
			require.NoError(t, err)
			require.NoError(t, fakeClient.Get(ctx, key, configMap))
			var config vmcpconfig.Config
			require.NoError(t, yaml.Unmarshal([]byte(configMap.Data["config.yaml"]), &config))
			assert.Equal(t, server.Spec.IncomingAuth.ScopeAuthorization, config.IncomingAuth.ScopeAuthorization)
			if tc.resource != "" {
				assert.Equal(t, tc.resource, config.IncomingAuth.OIDC.Resource)
			} else {
				assert.Contains(t, config.IncomingAuth.OIDC.Resource, "scope-vmcp.default.svc.cluster.local")
			}
			assert.NotEmpty(t, configMap.Annotations[checksum.ContentChecksumAnnotation])
		})
	}
}

// TestCreateVmcpConfigFromVirtualMCPServer tests vmcp config generation
func TestCreateVmcpConfigFromVirtualMCPServer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		vmcp             *mcpv1beta1.VirtualMCPServer
		expectedName     string
		expectedGroupRef string
	}{
		{
			name: "basic config",
			vmcp: v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
			),
			expectedName:     "test-vmcp",
			expectedGroupRef: "test-group",
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			converter := newTestConverter(t, newNoOpMockResolver(t))
			config, _, err := converter.Convert(context.Background(), tt.vmcp, nil)

			require.NoError(t, err)
			assert.NotNil(t, config)
			assert.Equal(t, tt.expectedName, config.Name)
			assert.Equal(t, tt.expectedGroupRef, config.Group)
		})
	}
}

// TestConvertOutgoingAuth tests outgoing auth configuration conversion
func TestConvertOutgoingAuth(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		outgoingAuth   *mcpv1beta1.OutgoingAuthConfig
		expectedSource string
		hasDefault     bool
		backendCount   int
		backendTypes   map[string]string
	}{
		{
			name: "discovered mode",
			outgoingAuth: &mcpv1beta1.OutgoingAuthConfig{
				Source: mcpv1beta1.BackendAuthTypeDiscovered,
			},
			expectedSource: mcpv1beta1.BackendAuthTypeDiscovered,
			hasDefault:     false,
			backendCount:   0,
		},
		{
			name: "with default auth",
			outgoingAuth: &mcpv1beta1.OutgoingAuthConfig{
				Source: "inline",
				Default: &mcpv1beta1.BackendAuthConfig{
					Type: mcpv1beta1.BackendAuthTypeDiscovered,
				},
			},
			expectedSource: "inline",
			hasDefault:     true,
			backendCount:   0,
		},
		{
			name: "with per-backend auth",
			outgoingAuth: &mcpv1beta1.OutgoingAuthConfig{
				Source: "discovered",
				Backends: map[string]mcpv1beta1.BackendAuthConfig{
					"backend-1": {
						Type: mcpv1beta1.BackendAuthTypeDiscovered,
					},
				},
			},
			expectedSource: "discovered",
			hasDefault:     false,
			backendCount:   1,
			// A per-backend "discovered" entry defers to the workload's auth: it
			// travels as a marker, never as an unauthenticated override.
			backendTypes: map[string]string{"backend-1": authtypes.StrategyTypeDiscovered},
		},
		{
			name: "per-backend discovered entry in inline mode",
			outgoingAuth: &mcpv1beta1.OutgoingAuthConfig{
				Source: "inline",
				Backends: map[string]mcpv1beta1.BackendAuthConfig{
					"backend-1": {
						Type: mcpv1beta1.BackendAuthTypeDiscovered,
					},
				},
			},
			// The reconciler embeds the workload's strategy in inline mode, so the
			// converter drops the entry instead of emitting a marker.
			expectedSource: "inline",
			hasDefault:     false,
			backendCount:   0,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			vmcpServer := v1beta1test.NewVirtualMCPServer("", "",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPOutgoingAuth(tt.outgoingAuth),
			)

			converter := newTestConverter(t, newNoOpMockResolver(t))
			config, _, err := converter.Convert(context.Background(), vmcpServer, nil)
			require.NoError(t, err)

			require.NotNil(t, config.OutgoingAuth)
			assert.Equal(t, tt.expectedSource, config.OutgoingAuth.Source)

			if tt.hasDefault {
				assert.NotNil(t, config.OutgoingAuth.Default)
			}

			assert.Len(t, config.OutgoingAuth.Backends, tt.backendCount)
			for name, wantType := range tt.backendTypes {
				require.Contains(t, config.OutgoingAuth.Backends, name)
				assert.Equal(t, wantType, config.OutgoingAuth.Backends[name].Type)
			}
		})
	}
}

// TestConvertBackendAuthConfig tests backend auth config conversion
func TestConvertBackendAuthConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		authConfig   *mcpv1beta1.BackendAuthConfig
		expectedType string
	}{
		{
			name: "discovered",
			authConfig: &mcpv1beta1.BackendAuthConfig{
				Type: mcpv1beta1.BackendAuthTypeDiscovered,
			},
			// "discovered" type is converted to "unauthenticated" by the converter
			expectedType: "unauthenticated",
		},
		{
			name: "external auth config ref",
			authConfig: &mcpv1beta1.BackendAuthConfig{
				Type: mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
				ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
					Name: "auth-config",
				},
			},
			// For externalAuthConfigRef, the type comes from the referenced MCPExternalAuthConfig
			expectedType: "unauthenticated",
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			vmcpServer := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
					Default: tt.authConfig,
				}),
			)

			// For externalAuthConfigRef test, create the referenced MCPExternalAuthConfig
			var converter *vmcpconfigconv.Converter
			if tt.authConfig.Type == mcpv1beta1.BackendAuthTypeExternalAuthConfigRef {
				// Create a fake MCPExternalAuthConfig
				externalAuthConfig := &mcpv1beta1.MCPExternalAuthConfig{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "auth-config",
						Namespace: "default",
					},
					Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
						Type: mcpv1beta1.ExternalAuthTypeUnauthenticated,
					},
				}

				// Create converter with fake client that has the external auth config
				scheme := testutil.NewScheme(t)
				fakeClient := fake.NewClientBuilder().
					WithScheme(scheme).
					WithObjects(externalAuthConfig).
					Build()
				var err error
				converter, err = vmcpconfigconv.NewConverter(newNoOpMockResolver(t), fakeClient)
				require.NoError(t, err)
			} else {
				converter = newTestConverter(t, newNoOpMockResolver(t))
			}

			config, _, err := converter.Convert(context.Background(), vmcpServer, nil)
			require.NoError(t, err)

			require.NotNil(t, config.OutgoingAuth)
			require.NotNil(t, config.OutgoingAuth.Default)
			strategy := config.OutgoingAuth.Default

			require.NotNil(t, strategy)
			assert.Equal(t, tt.expectedType, strategy.Type)

			// Note: HeaderInjection and TokenExchange are nil because the CRD's
			// BackendAuthConfig only stores type and reference information.
			// For externalAuthConfigRef, the actual auth config is resolved
			// at runtime from the referenced MCPExternalAuthConfig resource.
			assert.Nil(t, strategy.HeaderInjection)
			assert.Nil(t, strategy.TokenExchange)
		})
	}
}

// TestConvertAggregation tests aggregation config conversion
func TestConvertAggregation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                    string
		aggregation             *vmcpconfig.AggregationConfig
		expectedStrategy        vmcp.ConflictResolutionStrategy
		hasPrefixFormat         bool
		hasPriorityOrder        bool
		expectedToolConfigCount int
	}{
		{
			name: "prefix strategy",
			aggregation: &vmcpconfig.AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyPrefix,
				ConflictResolutionConfig: &vmcpconfig.ConflictResolutionConfig{
					PrefixFormat: "{workload}_",
				},
			},
			expectedStrategy: vmcp.ConflictStrategyPrefix,
			hasPrefixFormat:  true,
		},
		{
			name: "priority strategy",
			aggregation: &vmcpconfig.AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyPriority,
				ConflictResolutionConfig: &vmcpconfig.ConflictResolutionConfig{
					PriorityOrder: []string{"backend-1", "backend-2"},
				},
			},
			expectedStrategy: vmcp.ConflictStrategyPriority,
			hasPriorityOrder: true,
		},
		{
			name: "with tool configs",
			aggregation: &vmcpconfig.AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyPrefix,
				Tools: []*vmcpconfig.WorkloadToolConfig{
					{
						Workload: "backend-1",
						Filter:   []string{"tool1", "tool2"},
					},
					{
						Workload: "backend-2",
						Overrides: map[string]*vmcpconfig.ToolOverride{
							"tool3": {
								Name:        "renamed_tool3",
								Description: "Updated description",
							},
						},
					},
				},
			},
			expectedStrategy:        vmcp.ConflictStrategyPrefix,
			expectedToolConfigCount: 2,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			vmcpServer := v1beta1test.NewVirtualMCPServer("", "",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPConfig(vmcpconfig.Config{
					Aggregation: tt.aggregation,
				}),
			)

			converter := newTestConverter(t, newNoOpMockResolver(t))
			config, _, err := converter.Convert(context.Background(), vmcpServer, nil)
			require.NoError(t, err)

			require.NotNil(t, config.Aggregation)
			assert.Equal(t, tt.expectedStrategy, config.Aggregation.ConflictResolution)

			if tt.hasPrefixFormat {
				require.NotNil(t, config.Aggregation.ConflictResolutionConfig)
				assert.NotEmpty(t, config.Aggregation.ConflictResolutionConfig.PrefixFormat)
			}

			if tt.hasPriorityOrder {
				require.NotNil(t, config.Aggregation.ConflictResolutionConfig)
				assert.NotEmpty(t, config.Aggregation.ConflictResolutionConfig.PriorityOrder)
			}

			if tt.expectedToolConfigCount > 0 {
				assert.Len(t, config.Aggregation.Tools, tt.expectedToolConfigCount)
			}
		})
	}
}

// TestConvertCompositeTools tests that composite tools pass through during conversion
func TestConvertCompositeTools(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		compositeTools []vmcpconfig.CompositeToolConfig
		expectedCount  int
	}{
		{
			name: "single composite tool",
			compositeTools: []vmcpconfig.CompositeToolConfig{
				{
					Name:        "deploy_workflow",
					Description: "Deploy and verify",
					Timeout:     vmcpconfig.Duration(10 * time.Minute),
					Steps: []vmcpconfig.WorkflowStepConfig{
						{
							ID:   "deploy",
							Type: mcpv1beta1.WorkflowStepTypeToolCall,
							Tool: "kubectl.apply",
						},
					},
				},
			},
			expectedCount: 1,
		},
		{
			name: "multiple composite tools",
			compositeTools: []vmcpconfig.CompositeToolConfig{
				{
					Name:        "workflow1",
					Description: "Workflow 1",
					Steps: []vmcpconfig.WorkflowStepConfig{
						{
							ID:   "step1",
							Type: mcpv1beta1.WorkflowStepTypeToolCall,
						},
					},
				},
				{
					Name:        "workflow2",
					Description: "Workflow 2",
					Steps: []vmcpconfig.WorkflowStepConfig{
						{
							ID:   "step1",
							Type: mcpv1beta1.WorkflowStepTypeElicitation,
						},
					},
				},
			},
			expectedCount: 2,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			vmcpServer := v1beta1test.NewVirtualMCPServer("", "",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPConfig(vmcpconfig.Config{
					CompositeTools: tt.compositeTools,
				}),
			)

			converter := newTestConverter(t, newNoOpMockResolver(t))
			config, _, err := converter.Convert(context.Background(), vmcpServer, nil)
			require.NoError(t, err)

			tools := config.CompositeTools
			assert.Len(t, tools, tt.expectedCount)

			for i, tool := range tools {
				assert.Equal(t, tt.compositeTools[i].Name, tool.Name)
				assert.Equal(t, tt.compositeTools[i].Description, tool.Description)
				assert.Len(t, tool.Steps, len(tt.compositeTools[i].Steps))
			}
		})
	}
}

// TestEnsureVmcpConfigConfigMap tests ConfigMap creation
func TestEnsureVmcpConfigConfigMap(t *testing.T) {
	t.Parallel()

	testVmcp := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
	)

	// Create MCPGroup for workload discovery
	mcpGroup := &mcpv1beta1.MCPGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-group",
			Namespace: "default",
		},
		Spec: mcpv1beta1.MCPGroupSpec{},
	}

	scheme := testutil.NewScheme(t)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(testVmcp, mcpGroup).
		Build()

	r := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: scheme,
	}

	// Fetch workload names (matching production behavior)
	ctx := context.Background()
	workloadDiscoverer := workloads.NewK8SDiscovererWithClient(fakeClient, testVmcp.Namespace)
	workloadNames, err := workloadDiscoverer.ListWorkloadsInGroup(ctx, testVmcp.ResolveGroupName())
	require.NoError(t, err, "should successfully list workloads in group")

	// Create a status collector (we don't validate status in this test)
	statusCollector := virtualmcpserverstatus.NewStatusManager(testVmcp)

	err = r.ensureVmcpConfigConfigMap(ctx, testVmcp, workloadNames, nil, statusCollector)
	require.NoError(t, err)

	// Verify ConfigMap was created
	cm := &corev1.ConfigMap{}
	err = fakeClient.Get(context.Background(), types.NamespacedName{
		Name:      "test-vmcp-vmcp-config",
		Namespace: "default",
	}, cm)
	require.NoError(t, err)
	assert.Equal(t, "test-vmcp-vmcp-config", cm.Name)
	assert.Contains(t, cm.Data, "config.yaml")
	assert.NotEmpty(t, cm.Annotations["toolhive.stacklok.dev/content-checksum"])

	var cfg vmcpconfig.Config
	require.NoError(t, yaml.Unmarshal([]byte(cm.Data["config.yaml"]), &cfg))
	assert.Equal(t, "test-vmcp", cfg.Name)
	assert.Equal(t, "test-group", cfg.Group)
}

// TestSetAuthConfigConditions tests that auth config conditions reflect the current state
// for all three types of auth configs: default, backend-specific (inline), and discovered.
func TestSetAuthConfigConditions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                   string
		backendsWithAuthConfig []string // Only backends with ExternalAuthConfigRef
		inlineBackendNames     []string // Inline backends from OutgoingAuth.Backends
		hasValidDefaultAuth    bool     // Whether default auth is valid
		validInlineBackends    []string // Inline backends with valid auth
		allAuthErrors          []AuthConfigError
		validate               func(*testing.T, *statusmocks.MockStatusManager)
	}{
		{
			name:                   "discovered: backend with auth error sets False condition",
			backendsWithAuthConfig: []string{"backend-1"},
			inlineBackendNames:     []string{}, // No inline backends
			allAuthErrors: []AuthConfigError{
				{
					Context:     "discovered:backend-1",
					BackendName: "backend-1",
					Error:       fmt.Errorf("failed to get MCPExternalAuthConfig missing-config: not found"),
				},
			},
			validate: func(t *testing.T, mock *statusmocks.MockStatusManager) {
				t.Helper()
				mock.EXPECT().
					RemoveConditionsWithPrefix("DefaultAuthConfig", []string{}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("DiscoveredAuthConfig-", []string{"DiscoveredAuthConfig-backend-1"}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("BackendAuthConfig-", []string{}).
					Times(1)
				mock.EXPECT().
					SetAuthConfigCondition(
						"DiscoveredAuthConfig-backend-1",
						"ConversionFailed",
						gomock.Any(),
						metav1.ConditionFalse,
					).
					Times(1).
					Do(func(_, _, message string, _ metav1.ConditionStatus) {
						assert.Contains(t, message, "Failed to convert discovered auth config")
						assert.Contains(t, message, "missing-config")
					})
			},
		},
		{
			name:                   "backend with auth config but no error sets True condition",
			backendsWithAuthConfig: []string{"backend-1"},
			inlineBackendNames:     []string{}, // No inline backends
			allAuthErrors:          []AuthConfigError{},
			validate: func(t *testing.T, mock *statusmocks.MockStatusManager) {
				t.Helper()
				mock.EXPECT().
					RemoveConditionsWithPrefix("DefaultAuthConfig", []string{}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("DiscoveredAuthConfig-", []string{"DiscoveredAuthConfig-backend-1"}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("BackendAuthConfig-", []string{}).
					Times(1)
				mock.EXPECT().
					SetAuthConfigCondition(
						"DiscoveredAuthConfig-backend-1",
						"ConversionSucceeded",
						"Discovered auth config is valid",
						metav1.ConditionTrue,
					).
					Times(1)
			},
		},
		{
			name:                   "mixed: some backends with errors, some without",
			backendsWithAuthConfig: []string{"backend-1", "backend-2", "backend-3"},
			inlineBackendNames:     []string{}, // No inline backends
			allAuthErrors: []AuthConfigError{
				{
					Context:     "discovered:backend-1",
					BackendName: "backend-1",
					Error:       fmt.Errorf("auth error 1"),
				},
			},
			validate: func(t *testing.T, mock *statusmocks.MockStatusManager) {
				t.Helper()
				mock.EXPECT().
					RemoveConditionsWithPrefix("DefaultAuthConfig", []string{}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("DiscoveredAuthConfig-", []string{
						"DiscoveredAuthConfig-backend-1",
						"DiscoveredAuthConfig-backend-2",
						"DiscoveredAuthConfig-backend-3",
					}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("BackendAuthConfig-", []string{}).
					Times(1)
				// backend-1 has error - False condition
				mock.EXPECT().
					SetAuthConfigCondition(
						"DiscoveredAuthConfig-backend-1",
						"ConversionFailed",
						gomock.Any(),
						metav1.ConditionFalse,
					).
					Times(1)
				// backend-2 has no error - True condition
				mock.EXPECT().
					SetAuthConfigCondition(
						"DiscoveredAuthConfig-backend-2",
						"ConversionSucceeded",
						"Discovered auth config is valid",
						metav1.ConditionTrue,
					).
					Times(1)
				// backend-3 has no error - True condition
				mock.EXPECT().
					SetAuthConfigCondition(
						"DiscoveredAuthConfig-backend-3",
						"ConversionSucceeded",
						"Discovered auth config is valid",
						metav1.ConditionTrue,
					).
					Times(1)
			},
		},
		{
			name:                   "no backends with auth configs means no conditions",
			backendsWithAuthConfig: []string{},
			inlineBackendNames:     []string{}, // No inline backends
			allAuthErrors:          []AuthConfigError{},
			validate: func(t *testing.T, mock *statusmocks.MockStatusManager) {
				t.Helper()
				mock.EXPECT().
					RemoveConditionsWithPrefix("DefaultAuthConfig", []string{}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("DiscoveredAuthConfig-", []string{}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("BackendAuthConfig-", []string{}).
					Times(1)
				// No backends with auth configs = no conditions set
			},
		},
		{
			name:                   "default auth error sets DefaultAuthConfig condition",
			backendsWithAuthConfig: []string{},
			inlineBackendNames:     []string{}, // No inline backends
			allAuthErrors: []AuthConfigError{
				{
					Context:     "default",
					BackendName: "",
					Error:       fmt.Errorf("invalid OIDC config"),
				},
			},
			validate: func(t *testing.T, mock *statusmocks.MockStatusManager) {
				t.Helper()
				mock.EXPECT().
					RemoveConditionsWithPrefix("DiscoveredAuthConfig-", []string{}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("BackendAuthConfig-", []string{}).
					Times(1)
				mock.EXPECT().
					SetAuthConfigCondition(
						"DefaultAuthConfig",
						"ConversionFailed",
						gomock.Any(),
						metav1.ConditionFalse,
					).
					Times(1).
					Do(func(_, _, message string, _ metav1.ConditionStatus) {
						assert.Contains(t, message, "Failed to convert default auth config")
						assert.Contains(t, message, "invalid OIDC config")
					})
			},
		},
		{
			name:                   "backend-specific auth error sets BackendAuthConfig condition",
			backendsWithAuthConfig: []string{},
			inlineBackendNames:     []string{"api-backend"}, // Inline backend exists in spec
			allAuthErrors: []AuthConfigError{
				{
					Context:     "backend:api-backend",
					BackendName: "api-backend",
					Error:       fmt.Errorf("missing secret reference"),
				},
			},
			validate: func(t *testing.T, mock *statusmocks.MockStatusManager) {
				t.Helper()
				mock.EXPECT().
					RemoveConditionsWithPrefix("DefaultAuthConfig", []string{}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("DiscoveredAuthConfig-", []string{}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("BackendAuthConfig-", []string{"BackendAuthConfig-api-backend"}).
					Times(1)
				mock.EXPECT().
					SetAuthConfigCondition(
						"BackendAuthConfig-api-backend",
						"ConversionFailed",
						gomock.Any(),
						metav1.ConditionFalse,
					).
					Times(1).
					Do(func(_, _, message string, _ metav1.ConditionStatus) {
						assert.Contains(t, message, "Failed to convert backend auth config")
						assert.Contains(t, message, "missing secret reference")
					})
			},
		},
		{
			name:                   "all three auth types: default error, backend error, discovered success and error",
			backendsWithAuthConfig: []string{"discovered-1", "discovered-2"},
			inlineBackendNames:     []string{"inline-backend"}, // Inline backend exists in spec
			allAuthErrors: []AuthConfigError{
				{
					Context:     "default",
					BackendName: "",
					Error:       fmt.Errorf("default auth failed"),
				},
				{
					Context:     "backend:inline-backend",
					BackendName: "inline-backend",
					Error:       fmt.Errorf("inline backend auth failed"),
				},
				{
					Context:     "discovered:discovered-1",
					BackendName: "discovered-1",
					Error:       fmt.Errorf("discovered auth failed"),
				},
				// discovered-2 has no error (will get True condition)
			},
			validate: func(t *testing.T, mock *statusmocks.MockStatusManager) {
				t.Helper()
				mock.EXPECT().
					RemoveConditionsWithPrefix("DiscoveredAuthConfig-", []string{
						"DiscoveredAuthConfig-discovered-1",
						"DiscoveredAuthConfig-discovered-2",
					}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("BackendAuthConfig-", []string{"BackendAuthConfig-inline-backend"}).
					Times(1)
				// Default auth error
				mock.EXPECT().
					SetAuthConfigCondition(
						"DefaultAuthConfig",
						"ConversionFailed",
						gomock.Any(),
						metav1.ConditionFalse,
					).
					Times(1)
				// Backend-specific auth error
				mock.EXPECT().
					SetAuthConfigCondition(
						"BackendAuthConfig-inline-backend",
						"ConversionFailed",
						gomock.Any(),
						metav1.ConditionFalse,
					).
					Times(1)
				// Discovered auth error for discovered-1
				mock.EXPECT().
					SetAuthConfigCondition(
						"DiscoveredAuthConfig-discovered-1",
						"ConversionFailed",
						gomock.Any(),
						metav1.ConditionFalse,
					).
					Times(1)
				// Discovered auth success for discovered-2
				mock.EXPECT().
					SetAuthConfigCondition(
						"DiscoveredAuthConfig-discovered-2",
						"ConversionSucceeded",
						"Discovered auth config is valid",
						metav1.ConditionTrue,
					).
					Times(1)
			},
		},
		{
			name:                   "stale BackendAuthConfig conditions are removed when backend removed from spec",
			backendsWithAuthConfig: []string{},
			inlineBackendNames:     []string{"current-backend"}, // Only current-backend is in spec now
			allAuthErrors:          []AuthConfigError{},         // No errors
			validate: func(t *testing.T, mock *statusmocks.MockStatusManager) {
				t.Helper()
				// RemoveConditionsWithPrefix will remove any BackendAuthConfig-* conditions
				// that are NOT in the current list (e.g., BackendAuthConfig-removed-backend)
				mock.EXPECT().
					RemoveConditionsWithPrefix("DefaultAuthConfig", []string{}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("DiscoveredAuthConfig-", []string{}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("BackendAuthConfig-", []string{"BackendAuthConfig-current-backend"}).
					Times(1)
				// No new conditions are set because there are no errors
			},
		},
		{
			name:                   "valid default auth sets True condition",
			backendsWithAuthConfig: []string{},
			inlineBackendNames:     []string{},
			hasValidDefaultAuth:    true, // Valid default auth
			validInlineBackends:    []string{},
			allAuthErrors:          []AuthConfigError{}, // No errors
			validate: func(t *testing.T, mock *statusmocks.MockStatusManager) {
				t.Helper()
				mock.EXPECT().
					SetAuthConfigCondition(
						"DefaultAuthConfig",
						"ConversionSucceeded",
						"Default auth config is valid",
						metav1.ConditionTrue,
					).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("DiscoveredAuthConfig-", []string{}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("BackendAuthConfig-", []string{}).
					Times(1)
			},
		},
		{
			name:                   "valid inline backend auth sets True condition",
			backendsWithAuthConfig: []string{},
			inlineBackendNames:     []string{"api-backend"}, // Backend exists in spec
			hasValidDefaultAuth:    false,
			validInlineBackends:    []string{"api-backend"}, // Backend has valid auth
			allAuthErrors:          []AuthConfigError{},     // No errors
			validate: func(t *testing.T, mock *statusmocks.MockStatusManager) {
				t.Helper()
				mock.EXPECT().
					RemoveConditionsWithPrefix("DefaultAuthConfig", []string{}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("DiscoveredAuthConfig-", []string{}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("BackendAuthConfig-", []string{"BackendAuthConfig-api-backend"}).
					Times(1)
				mock.EXPECT().
					SetAuthConfigCondition(
						"BackendAuthConfig-api-backend",
						"ConversionSucceeded",
						"Backend auth config is valid",
						metav1.ConditionTrue,
					).
					Times(1)
			},
		},
		{
			name:                   "mixed valid and error auth configs: default valid, backend error",
			backendsWithAuthConfig: []string{},
			inlineBackendNames:     []string{"backend-1", "backend-2"},
			hasValidDefaultAuth:    true,                  // Valid default auth
			validInlineBackends:    []string{"backend-1"}, // backend-1 valid
			allAuthErrors: []AuthConfigError{
				{
					Context:     "backend:backend-2",
					BackendName: "backend-2",
					Error:       fmt.Errorf("backend-2 auth failed"),
				},
			},
			validate: func(t *testing.T, mock *statusmocks.MockStatusManager) {
				t.Helper()
				// Default auth True condition
				mock.EXPECT().
					SetAuthConfigCondition(
						"DefaultAuthConfig",
						"ConversionSucceeded",
						"Default auth config is valid",
						metav1.ConditionTrue,
					).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("DiscoveredAuthConfig-", []string{}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("BackendAuthConfig-", []string{
						"BackendAuthConfig-backend-1",
						"BackendAuthConfig-backend-2",
					}).
					Times(1)
				// backend-2 error - False condition
				mock.EXPECT().
					SetAuthConfigCondition(
						"BackendAuthConfig-backend-2",
						"ConversionFailed",
						gomock.Any(),
						metav1.ConditionFalse,
					).
					Times(1)
				// backend-1 valid - True condition
				mock.EXPECT().
					SetAuthConfigCondition(
						"BackendAuthConfig-backend-1",
						"ConversionSucceeded",
						"Backend auth config is valid",
						metav1.ConditionTrue,
					).
					Times(1)
			},
		},
		{
			// Mirror added for #5347: when an AuthConfigError carries a
			// non-empty Reason (set by buildOutgoingAuthConfig/
			// discoverExternalAuthConfigs when the referenced
			// MCPExternalAuthConfig surfaced Valid=False), the per-backend
			// condition must use that reason instead of the generic
			// ConversionFailed. Covers default + discovered + inline paths.
			name:                   "mirrored Reason propagates to default/discovered/inline conditions",
			backendsWithAuthConfig: []string{"discovered-backend"},
			inlineBackendNames:     []string{"inline-backend"},
			allAuthErrors: []AuthConfigError{
				{
					Context:     "default",
					BackendName: "",
					Error:       fmt.Errorf("%s", testSourceInvalidMessage),
					Reason:      testSourceInvalidReason,
				},
				{
					Context:     "discovered:discovered-backend",
					BackendName: "discovered-backend",
					Error:       fmt.Errorf("%s", testSourceInvalidMessage),
					Reason:      testSourceInvalidReason,
				},
				{
					Context:     "backend:inline-backend",
					BackendName: "inline-backend",
					Error:       fmt.Errorf("%s", testSourceInvalidMessage),
					Reason:      testSourceInvalidReason,
				},
			},
			validate: func(t *testing.T, mock *statusmocks.MockStatusManager) {
				t.Helper()
				mock.EXPECT().
					RemoveConditionsWithPrefix("DiscoveredAuthConfig-", []string{"DiscoveredAuthConfig-discovered-backend"}).
					Times(1)
				mock.EXPECT().
					RemoveConditionsWithPrefix("BackendAuthConfig-", []string{"BackendAuthConfig-inline-backend"}).
					Times(1)
				mock.EXPECT().
					SetAuthConfigCondition(
						"DefaultAuthConfig",
						testSourceInvalidReason,
						gomock.Any(),
						metav1.ConditionFalse,
					).
					Times(1)
				mock.EXPECT().
					SetAuthConfigCondition(
						"DiscoveredAuthConfig-discovered-backend",
						testSourceInvalidReason,
						gomock.Any(),
						metav1.ConditionFalse,
					).
					Times(1)
				mock.EXPECT().
					SetAuthConfigCondition(
						"BackendAuthConfig-inline-backend",
						testSourceInvalidReason,
						gomock.Any(),
						metav1.ConditionFalse,
					).
					Times(1)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockStatusManager := statusmocks.NewMockStatusManager(ctrl)

			// Set up expectations
			if tt.validate != nil {
				tt.validate(t, mockStatusManager)
			}

			// Call the function being tested
			setAuthConfigConditions(mockStatusManager, tt.backendsWithAuthConfig, tt.inlineBackendNames, tt.hasValidDefaultAuth, tt.validInlineBackends, tt.allAuthErrors)

			// gomock will verify expectations automatically
		})
	}
}

// TestValidateVmcpConfig tests config validation
func TestValidateVmcpConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		config      interface{}
		expectError bool
		errContains string
	}{
		{
			name:        "nil config",
			config:      nil,
			expectError: true,
			errContains: "cannot be nil",
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			validator := vmcpconfigconv.NewValidator()

			// Type assertion will fail for nil, which is expected
			if tt.config == nil {
				err := validator.Validate(context.Background(), nil)
				if tt.expectError {
					require.Error(t, err)
					if tt.errContains != "" {
						assert.Contains(t, err.Error(), tt.errContains)
					}
				}
			}
		})
	}
}

// TestLabelsForVmcpConfig tests label generation for ConfigMap
func TestLabelsForVmcpConfig(t *testing.T) {
	t.Parallel()

	vmcpName := "my-vmcp"
	labels := labelsForVmcpConfig(vmcpName)

	assert.Equal(t, "vmcp-config", labels["toolhive.stacklok.io/component"])
	assert.Equal(t, vmcpName, labels["toolhive.stacklok.io/virtual-mcp-server"])
	assert.Equal(t, "toolhive-operator", labels["toolhive.stacklok.io/managed-by"])
}

// TestYAMLMarshalingDeterminism tests that YAML marshaling produces deterministic output
// for vmcp config containing map fields, ensuring stable checksums for ConfigMap updates.
func TestYAMLMarshalingDeterminism(t *testing.T) {
	t.Parallel()

	// Create a VirtualMCPServer with multiple map fields to test determinism
	testVmcp := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPConfig(vmcpconfig.Config{
			// Aggregation with tool overrides (map)
			Aggregation: &vmcpconfig.AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyPrefix,
				Tools: []*vmcpconfig.WorkloadToolConfig{
					{
						Workload: "workload-1",
						Overrides: map[string]*vmcpconfig.ToolOverride{
							"tool-zebra": {
								Name:        "renamed-zebra",
								Description: "Zebra tool",
							},
							"tool-alpha": {
								Name:        "renamed-alpha",
								Description: "Alpha tool",
							},
							"tool-middle": {
								Name:        "renamed-middle",
								Description: "Middle tool",
							},
						},
					},
				},
			},
			// Operational with PerWorkload timeouts (map)
			Operational: &vmcpconfig.OperationalConfig{
				Timeouts: &vmcpconfig.TimeoutConfig{
					Default: vmcpconfig.Duration(30 * time.Second),
					PerWorkload: map[string]vmcpconfig.Duration{
						"workload-zebra":  vmcpconfig.Duration(60 * time.Second),
						"workload-alpha":  vmcpconfig.Duration(45 * time.Second),
						"workload-middle": vmcpconfig.Duration(50 * time.Second),
					},
				},
			},
		}),
		// OutgoingAuth with Backends map
		v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
			Source: "discovered",
			Backends: map[string]mcpv1beta1.BackendAuthConfig{
				"backend-zebra": {
					Type: mcpv1beta1.BackendAuthTypeDiscovered,
				},
				"backend-alpha": {
					Type: mcpv1beta1.BackendAuthTypeDiscovered,
				},
				"backend-middle": {
					Type: mcpv1beta1.BackendAuthTypeDiscovered,
				},
			},
		}),
	)

	converter := newTestConverter(t, newNoOpMockResolver(t))

	// Marshal the config 10 times to ensure deterministic output
	const iterations = 10
	results := make([]string, iterations)

	for i := 0; i < iterations; i++ {
		cfg, _, err := converter.Convert(context.Background(), testVmcp, nil)
		require.NoError(t, err)

		// Marshal the Config to YAML.
		yamlBytes, err := yaml.Marshal(cfg)
		require.NoError(t, err)

		results[i] = string(yamlBytes)
	}

	// Verify all results are identical
	for i := 1; i < len(results); i++ {
		assert.Equal(t, results[0], results[i],
			"YAML marshaling produced different output on iteration %d.\n"+
				"This indicates non-deterministic marshaling which will cause incorrect ConfigMap checksums.\n"+
				"Expected yaml.v3 to sort map keys alphabetically for deterministic output.", i)
	}

	// Additional verification: check that output contains sorted keys
	// (yaml.v3 should sort map keys alphabetically)
	firstResult := results[0]
	assert.Contains(t, firstResult, "name: test-vmcp")
	assert.Contains(t, firstResult, "groupRef: test-group")

	// Verify the YAML is valid and non-empty
	assert.NotEmpty(t, firstResult)
	assert.Greater(t, len(firstResult), 100, "YAML output should contain substantial content")

	t.Logf("All %d marshaling iterations produced identical output (%d bytes)",
		iterations, len(results[0]))
}

// TestVirtualMCPServerReconciler_CompositeToolRefs_EndToEnd tests the complete end-to-end flow
// of CompositeToolRefs resolution: creating a VirtualMCPCompositeToolDefinition, referencing it
// from a VirtualMCPServer, and verifying it's included in the generated ConfigMap.
func TestVirtualMCPServerReconciler_CompositeToolRefs_EndToEnd(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	testScheme := testutil.NewScheme(t)

	// Create a VirtualMCPCompositeToolDefinition
	compositeToolDef := &mcpv1beta1.VirtualMCPCompositeToolDefinition{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-composite-tool",
			Namespace: "default",
		},
		Spec: mcpv1beta1.VirtualMCPCompositeToolDefinitionSpec{
			CompositeToolConfig: vmcpconfig.CompositeToolConfig{
				Name:        "test-composite-tool",
				Description: "A test composite tool definition",
				Parameters: thvjson.NewMap(map[string]any{
					"type": "object",
					"properties": map[string]any{
						"message": map[string]any{"type": "string"},
					},
				}),
				Timeout: vmcpconfig.Duration(30 * time.Second),
				Steps: []vmcpconfig.WorkflowStepConfig{
					{
						ID:        "step1",
						Type:      "tool",
						Tool:      "backend.echo",
						Arguments: thvjson.NewMap(map[string]any{"input": "{{ .params.message }}"}),
					},
				},
			},
		},
	}

	// Create MCPGroup
	mcpGroup := &mcpv1beta1.MCPGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-group",
			Namespace: "default",
		},
		Spec: mcpv1beta1.MCPGroupSpec{},
		Status: mcpv1beta1.MCPGroupStatus{
			Phase: mcpv1beta1.MCPGroupPhaseReady,
		},
	}

	// Create VirtualMCPServer that references the composite tool
	vmcpServer := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPConfig(vmcpconfig.Config{
			CompositeToolRefs: []vmcpconfig.CompositeToolRef{
				{Name: "test-composite-tool"},
			},
		}),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
			Type: "anonymous",
		}),
	)

	// Create fake client with all resources
	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(vmcpServer, mcpGroup, compositeToolDef).
		Build()

	// Create reconciler
	reconciler := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: testScheme,
	}

	// Fetch workload names (matching production behavior)
	workloadDiscoverer := workloads.NewK8SDiscovererWithClient(fakeClient, vmcpServer.Namespace)
	workloadNames, err := workloadDiscoverer.ListWorkloadsInGroup(ctx, vmcpServer.ResolveGroupName())
	require.NoError(t, err, "should successfully list workloads in group")

	// Test the ensureVmcpConfigConfigMap function
	statusCollector := virtualmcpserverstatus.NewStatusManager(vmcpServer)
	err = reconciler.ensureVmcpConfigConfigMap(ctx, vmcpServer, workloadNames, nil, statusCollector)
	require.NoError(t, err, "should successfully create ConfigMap with referenced composite tool")

	// Verify ConfigMap was created
	configMap := &corev1.ConfigMap{}
	err = fakeClient.Get(ctx, types.NamespacedName{
		Name:      vmcpConfigMapName("test-vmcp"),
		Namespace: "default",
	}, configMap)
	require.NoError(t, err, "ConfigMap should exist")

	// Verify ConfigMap contains the config
	require.Contains(t, configMap.Data, "config.yaml", "ConfigMap should contain config.yaml")

	// Parse the YAML config
	var config vmcpconfig.Config
	err = yaml.Unmarshal([]byte(configMap.Data["config.yaml"]), &config)
	require.NoError(t, err, "should parse config YAML")

	// Verify the referenced composite tool is included
	require.Len(t, config.CompositeTools, 1, "should have one composite tool")
	assert.Equal(t, "test-composite-tool", config.CompositeTools[0].Name)
	assert.Equal(t, "A test composite tool definition", config.CompositeTools[0].Description)
	require.Len(t, config.CompositeTools[0].Steps, 1)
	assert.Equal(t, "step1", config.CompositeTools[0].Steps[0].ID)
	assert.Equal(t, "backend.echo", config.CompositeTools[0].Steps[0].Tool)
	assert.Equal(t, vmcpconfig.Duration(30*time.Second), config.CompositeTools[0].Timeout)

	// Verify parameters were converted
	require.NotNil(t, config.CompositeTools[0].Parameters)
	paramsMap, err := config.CompositeTools[0].Parameters.ToMap()
	require.NoError(t, err)
	assert.Equal(t, "object", paramsMap["type"])
}

// TestVirtualMCPServerReconciler_CompositeToolRefs_MergeInlineAndReferenced tests merging
// inline CompositeTools with referenced CompositeToolRefs.
func TestVirtualMCPServerReconciler_CompositeToolRefs_MergeInlineAndReferenced(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	testScheme := testutil.NewScheme(t)

	// Create a referenced VirtualMCPCompositeToolDefinition
	referencedTool := &mcpv1beta1.VirtualMCPCompositeToolDefinition{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "referenced-tool",
			Namespace: "default",
		},
		Spec: mcpv1beta1.VirtualMCPCompositeToolDefinitionSpec{
			CompositeToolConfig: vmcpconfig.CompositeToolConfig{
				Name:        "referenced-tool",
				Description: "A referenced composite tool",
				Steps: []vmcpconfig.WorkflowStepConfig{
					{
						ID:   "step1",
						Type: "tool",
						Tool: "backend.referenced",
					},
				},
			},
		},
	}

	// Create MCPGroup
	mcpGroup := &mcpv1beta1.MCPGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-group",
			Namespace: "default",
		},
		Spec: mcpv1beta1.MCPGroupSpec{},
		Status: mcpv1beta1.MCPGroupStatus{
			Phase: mcpv1beta1.MCPGroupPhaseReady,
		},
	}

	// Create VirtualMCPServer with both inline and referenced tools
	vmcpServer := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPConfig(vmcpconfig.Config{
			CompositeTools: []vmcpconfig.CompositeToolConfig{
				{
					Name:        "inline-tool",
					Description: "An inline composite tool",
					Steps: []vmcpconfig.WorkflowStepConfig{
						{
							ID:   "step1",
							Type: "tool",
							Tool: "backend.inline",
						},
					},
				},
			},
			CompositeToolRefs: []vmcpconfig.CompositeToolRef{
				{Name: "referenced-tool"},
			},
		}),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
			Type: "anonymous",
		}),
	)

	// Create fake client
	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(vmcpServer, mcpGroup, referencedTool).
		Build()

	// Create reconciler
	reconciler := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: testScheme,
	}

	// Fetch workload names (matching production behavior)
	workloadDiscoverer := workloads.NewK8SDiscovererWithClient(fakeClient, vmcpServer.Namespace)
	workloadNames, err := workloadDiscoverer.ListWorkloadsInGroup(ctx, vmcpServer.ResolveGroupName())
	require.NoError(t, err, "should successfully list workloads in group")

	// Test the ensureVmcpConfigConfigMap function
	statusCollector := virtualmcpserverstatus.NewStatusManager(vmcpServer)
	err = reconciler.ensureVmcpConfigConfigMap(ctx, vmcpServer, workloadNames, nil, statusCollector)
	require.NoError(t, err, "should successfully merge inline and referenced tools")

	// Verify ConfigMap was created
	configMap := &corev1.ConfigMap{}
	err = fakeClient.Get(ctx, types.NamespacedName{
		Name:      vmcpConfigMapName("test-vmcp"),
		Namespace: "default",
	}, configMap)
	require.NoError(t, err, "ConfigMap should exist")

	// Parse the YAML config
	var config vmcpconfig.Config
	err = yaml.Unmarshal([]byte(configMap.Data["config.yaml"]), &config)
	require.NoError(t, err, "should parse config YAML")

	// Verify both tools are present
	require.Len(t, config.CompositeTools, 2, "should have both inline and referenced tools")
	toolNames := make(map[string]bool)
	for _, tool := range config.CompositeTools {
		toolNames[tool.Name] = true
	}
	assert.True(t, toolNames["inline-tool"], "inline-tool should be present")
	assert.True(t, toolNames["referenced-tool"], "referenced-tool should be present")
}

// TestVirtualMCPServerReconciler_CompositeToolRefs_NotFound tests error handling
// when a referenced VirtualMCPCompositeToolDefinition doesn't exist.
func TestVirtualMCPServerReconciler_CompositeToolRefs_NotFound(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	testScheme := testutil.NewScheme(t)

	// Create MCPGroup
	mcpGroup := &mcpv1beta1.MCPGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-group",
			Namespace: "default",
		},
		Spec: mcpv1beta1.MCPGroupSpec{},
		Status: mcpv1beta1.MCPGroupStatus{
			Phase: mcpv1beta1.MCPGroupPhaseReady,
		},
	}

	// Create VirtualMCPServer that references a non-existent composite tool
	vmcpServer := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPConfig(vmcpconfig.Config{
			CompositeToolRefs: []vmcpconfig.CompositeToolRef{
				{Name: "non-existent-tool"},
			},
		}),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
			Type: "anonymous",
		}),
	)

	// Create fake client WITHOUT the referenced tool
	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(vmcpServer, mcpGroup).
		Build()

	// Create reconciler
	reconciler := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: testScheme,
	}

	// Fetch workload names (matching production behavior)
	workloadDiscoverer := workloads.NewK8SDiscovererWithClient(fakeClient, vmcpServer.Namespace)
	workloadNames, err := workloadDiscoverer.ListWorkloadsInGroup(ctx, vmcpServer.ResolveGroupName())
	require.NoError(t, err, "should successfully list workloads in group")

	// Test should fail with not found error
	statusCollector := virtualmcpserverstatus.NewStatusManager(vmcpServer)
	err = reconciler.ensureVmcpConfigConfigMap(ctx, vmcpServer, workloadNames, nil, statusCollector)
	require.Error(t, err, "should fail when referenced tool doesn't exist")
	assert.Contains(t, err.Error(), "not found", "error should mention not found")
}

// TestVirtualMCPServerReconciler_CompositeToolRefs_MalformedNestedOutput checks
// that a referenced definition whose nested output properties did not decode
// fails ref validation. Nothing else validates a referenced definition, and the
// decode error is lost once its spec is copied into the vMCP config.
func TestVirtualMCPServerReconciler_CompositeToolRefs_MalformedNestedOutput(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	testScheme := testutil.NewScheme(t)

	// The apiserver stores nested output properties without a schema, so it
	// can return JSON that no typed object can hold; serve it from Get.
	stored := []byte(`{
		"apiVersion": "toolhive.stacklok.dev/v1beta1",
		"kind": "VirtualMCPCompositeToolDefinition",
		"metadata": {"name": "nested-tool", "namespace": "default"},
		"spec": {
			"name": "nested-tool",
			"description": "d",
			"steps": [{"id": "s", "tool": "backend.echo"}],
			"output": {"properties": {"a": {"type": "object", "description": "a", "properties": {"b": "banana"}}}}
		}
	}`)

	vmcpServer := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPConfig(vmcpconfig.Config{
			CompositeToolRefs: []vmcpconfig.CompositeToolRef{{Name: "nested-tool"}},
		}),
	)
	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(vmcpServer).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if def, ok := obj.(*mcpv1beta1.VirtualMCPCompositeToolDefinition); ok && key.Name == "nested-tool" {
					return json.Unmarshal(stored, def)
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).
		Build()
	reconciler := &VirtualMCPServerReconciler{Client: fakeClient, Scheme: testScheme}

	statusManager := virtualmcpserverstatus.NewStatusManager(vmcpServer)
	err := reconciler.validateCompositeToolRefs(ctx, vmcpServer, statusManager)
	require.Error(t, err)

	statusManager.UpdateStatus(ctx, &vmcpServer.Status)
	cond := meta.FindStatusCondition(vmcpServer.Status.Conditions, mcpv1beta1.ConditionTypeCompositeToolRefsValidated)
	require.NotNil(t, cond)
	assert.Equal(t, metav1.ConditionFalse, cond.Status)
	assert.Equal(t, mcpv1beta1.ConditionReasonCompositeToolRefInvalid, cond.Reason)
	assert.Equal(t, "Referenced VirtualMCPCompositeToolDefinition nested-tool is invalid: "+
		`spec.output.properties.a.properties is invalid: property "b" must be a JSON object, not a string`, cond.Message)
}

// TestConfigMapContent_DynamicMode tests that in dynamic mode (discovered),
// the ConfigMap contains minimal content without backends
func TestConfigMapContent_DynamicMode(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	testScheme := testutil.NewScheme(t)

	// Create MCPGroup for workload discovery
	mcpGroup := &mcpv1beta1.MCPGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-group",
			Namespace: "default",
		},
		Spec: mcpv1beta1.MCPGroupSpec{},
		Status: mcpv1beta1.MCPGroupStatus{
			Phase: mcpv1beta1.MCPGroupPhaseReady,
		},
	}

	// Create VirtualMCPServer in dynamic mode (source: discovered)
	vmcpServer := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
			Type: "anonymous",
		}),
		v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
			Source: "discovered", // Dynamic mode
		}),
	)

	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(vmcpServer, mcpGroup).
		Build()

	reconciler := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: testScheme,
	}

	// Discover workloads
	workloadDiscoverer := workloads.NewK8SDiscovererWithClient(fakeClient, vmcpServer.Namespace)
	workloadNames, err := workloadDiscoverer.ListWorkloadsInGroup(ctx, vmcpServer.ResolveGroupName())
	require.NoError(t, err)

	// Create ConfigMap
	statusCollector := virtualmcpserverstatus.NewStatusManager(vmcpServer)
	err = reconciler.ensureVmcpConfigConfigMap(ctx, vmcpServer, workloadNames, nil, statusCollector)
	require.NoError(t, err)

	// Verify ConfigMap was created
	configMap := &corev1.ConfigMap{}
	err = fakeClient.Get(ctx, types.NamespacedName{
		Name:      vmcpConfigMapName("test-vmcp"),
		Namespace: "default",
	}, configMap)
	require.NoError(t, err)

	// Parse the YAML config
	var config vmcpconfig.Config
	err = yaml.Unmarshal([]byte(configMap.Data["config.yaml"]), &config)
	require.NoError(t, err)

	// In dynamic mode, ConfigMap should have minimal content:
	// - OutgoingAuth with source: discovered
	// - No auth backends in OutgoingAuth (vMCP discovers at runtime)
	// - No static backends in Backends (vMCP discovers at runtime)
	require.NotNil(t, config.OutgoingAuth)
	assert.Equal(t, "discovered", config.OutgoingAuth.Source, "source should be discovered")
	assert.Empty(t, config.OutgoingAuth.Backends, "auth backends should be empty in dynamic mode")
	assert.Empty(t, config.Backends, "static backends should be empty in dynamic mode")

	t.Log("Dynamic mode ConfigMap contains minimal content without backends")
}

// TestConfigMapContent_StaticMode_InlineOverrides tests that in static mode (inline),
// explicitly specified backends in the spec are preserved in the ConfigMap.
// This tests inline overrides, not discovery. See TestConfigMapContent_StaticModeWithDiscovery
// for testing actual backend discovery from MCPServers in the group.
func TestConfigMapContent_StaticMode_InlineOverrides(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	testScheme := testutil.NewScheme(t)

	// Create MCPGroup for workload discovery
	mcpGroup := &mcpv1beta1.MCPGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-group",
			Namespace: "default",
		},
		Spec: mcpv1beta1.MCPGroupSpec{},
		Status: mcpv1beta1.MCPGroupStatus{
			Phase: mcpv1beta1.MCPGroupPhaseReady,
		},
	}

	// Create MCPServer in the group so static mode has something to discover
	// This is needed because static mode validates that at least one backend exists
	mcpServer := v1beta1test.NewMCPServer("test-backend", "default",
		v1beta1test.WithMCPGroupRef("test-group"),
		v1beta1test.WithTransport("sse"), // Required for backend discovery
		v1beta1test.WithStatus(mcpv1beta1.MCPServerStatus{
			Phase: mcpv1beta1.MCPServerPhaseReady,
			URL:   "http://test-backend.default.svc.cluster.local:8080",
		}),
	)

	// Create VirtualMCPServer in static mode (source: inline)
	vmcpServer := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
			Type: "anonymous",
		}),
		v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
			Source: "inline", // Static mode
			Backends: map[string]mcpv1beta1.BackendAuthConfig{
				"test-backend": {
					Type: mcpv1beta1.BackendAuthTypeDiscovered,
				},
			},
		}),
	)

	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(vmcpServer, mcpGroup, mcpServer).
		WithStatusSubresource(mcpServer).
		Build()

	reconciler := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: testScheme,
	}

	// Discover workloads
	workloadDiscoverer := workloads.NewK8SDiscovererWithClient(fakeClient, vmcpServer.Namespace)
	workloadNames, err := workloadDiscoverer.ListWorkloadsInGroup(ctx, vmcpServer.ResolveGroupName())
	require.NoError(t, err)

	// Create ConfigMap
	statusCollector := virtualmcpserverstatus.NewStatusManager(vmcpServer)
	err = reconciler.ensureVmcpConfigConfigMap(ctx, vmcpServer, workloadNames, nil, statusCollector)
	require.NoError(t, err)

	// Verify ConfigMap was created
	configMap := &corev1.ConfigMap{}
	err = fakeClient.Get(ctx, types.NamespacedName{
		Name:      vmcpConfigMapName("test-vmcp"),
		Namespace: "default",
	}, configMap)
	require.NoError(t, err)

	// Parse the YAML config
	var config vmcpconfig.Config
	err = yaml.Unmarshal([]byte(configMap.Data["config.yaml"]), &config)
	require.NoError(t, err)

	// In static mode with inline backends, ConfigMap should preserve them:
	// - OutgoingAuth with source: inline
	// - Backends from spec.outgoingAuth.backends are included
	require.NotNil(t, config.OutgoingAuth)
	assert.Equal(t, "inline", config.OutgoingAuth.Source, "source should be inline")
	require.NotEmpty(t, config.OutgoingAuth.Backends, "backends should be present in static mode")

	// Verify the inline backend from spec is present. Its "discovered" entry
	// defers to the workload, which references no auth, so it resolves to
	// unauthenticated rather than an unrunnable "discovered" strategy.
	strategy, exists := config.OutgoingAuth.Backends["test-backend"]
	require.True(t, exists, "inline backend from spec should be present in ConfigMap")
	assert.Equal(t, authtypes.StrategyTypeUnauthenticated, strategy.Type)

	t.Log("Static mode ConfigMap preserves inline backend overrides from spec")
}

// TestConfigMapContent_StaticModeWithDiscovery tests that in static mode (inline),
// the ConfigMap contains discovered backend auth configs from MCPServer ExternalAuthConfigRefs
func TestConfigMapContent_StaticModeWithDiscovery(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	testScheme := testutil.NewScheme(t)

	// Create MCPGroup for workload discovery
	mcpGroup := &mcpv1beta1.MCPGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-group",
			Namespace: "default",
		},
		Spec: mcpv1beta1.MCPGroupSpec{},
		Status: mcpv1beta1.MCPGroupStatus{
			Phase: mcpv1beta1.MCPGroupPhaseReady,
		},
	}

	// Create MCPExternalAuthConfig that will be referenced by MCPServer
	externalAuthConfig := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-auth-config",
			Namespace: "default",
		},
		Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
			Type: mcpv1beta1.ExternalAuthTypeUnauthenticated,
		},
	}

	// Create MCPServer with ExternalAuthConfigRef and Status
	mcpServer := v1beta1test.NewMCPServer("discovered-backend", "default",
		v1beta1test.WithMCPGroupRef("test-group"),
		v1beta1test.WithTransport("sse"), // Required for static mode backend discovery
		v1beta1test.WithExternalAuthConfigRef("test-auth-config"),
		v1beta1test.WithStatus(mcpv1beta1.MCPServerStatus{
			Phase: mcpv1beta1.MCPServerPhaseReady,
			URL:   "http://discovered-backend.default.svc.cluster.local:8080",
		}),
	)

	// Create VirtualMCPServer in static mode (source: inline) WITHOUT inline backends
	vmcpServer := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
			Type: "anonymous",
		}),
		v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
			Source: "inline", // Static mode - should discover backends
		}),
	)

	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(vmcpServer, mcpGroup, mcpServer, externalAuthConfig).
		WithStatusSubresource(mcpServer).
		Build()

	reconciler := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: testScheme,
	}

	// Discover workloads
	workloadDiscoverer := workloads.NewK8SDiscovererWithClient(fakeClient, vmcpServer.Namespace)
	workloadNames, err := workloadDiscoverer.ListWorkloadsInGroup(ctx, vmcpServer.ResolveGroupName())
	require.NoError(t, err)
	require.NotEmpty(t, workloadNames, "should have discovered the MCPServer")

	// Create ConfigMap
	statusCollector := virtualmcpserverstatus.NewStatusManager(vmcpServer)
	err = reconciler.ensureVmcpConfigConfigMap(ctx, vmcpServer, workloadNames, nil, statusCollector)
	require.NoError(t, err)

	// Verify ConfigMap was created
	configMap := &corev1.ConfigMap{}
	err = fakeClient.Get(ctx, types.NamespacedName{
		Name:      vmcpConfigMapName("test-vmcp"),
		Namespace: "default",
	}, configMap)
	require.NoError(t, err)

	// Parse the YAML config
	var config vmcpconfig.Config
	err = yaml.Unmarshal([]byte(configMap.Data["config.yaml"]), &config)
	require.NoError(t, err)

	// In static mode with discovery, ConfigMap should have:
	// - OutgoingAuth with source: inline and auth configs
	// - Backends populated with URLs and transport types for zero-K8s-access mode
	require.NotNil(t, config.OutgoingAuth)
	assert.Equal(t, "inline", config.OutgoingAuth.Source, "source should be inline")
	require.NotEmpty(t, config.OutgoingAuth.Backends, "backends should be discovered in static mode")

	// Verify the discovered backend auth config is present
	discoveredBackend, exists := config.OutgoingAuth.Backends["discovered-backend"]
	require.True(t, exists, "discovered backend should be present in ConfigMap")
	require.NotNil(t, discoveredBackend, "discovered backend should have auth strategy")
	assert.Equal(t, "unauthenticated", discoveredBackend.Type, "backend should have correct auth type")

	// Verify static backend configurations (URLs + transport) are populated
	require.NotEmpty(t, config.Backends, "static backends with URLs should be populated in static mode")

	// Find the discovered backend in the static backend list
	var foundBackend *vmcpconfig.StaticBackendConfig
	for i := range config.Backends {
		if config.Backends[i].Name == "discovered-backend" {
			foundBackend = &config.Backends[i]
			break
		}
	}
	require.NotNil(t, foundBackend, "discovered backend should be in static backends list")
	assert.NotEmpty(t, foundBackend.URL, "backend should have URL populated")
	assert.NotEmpty(t, foundBackend.Transport, "backend should have transport type populated")

	// Verify metadata is preserved (group, tool_type, workload_type, namespace)
	require.NotNil(t, foundBackend.Metadata, "backend should have metadata")
	assert.Equal(t, "test-group", foundBackend.Metadata["group"], "backend should have group metadata")
	assert.Equal(t, "mcp", foundBackend.Metadata["tool_type"], "backend should have tool_type metadata")
	assert.Equal(t, "mcp_server", foundBackend.Metadata["workload_type"], "backend should have workload_type metadata")
	assert.Equal(t, "default", foundBackend.Metadata["namespace"], "backend should have namespace metadata")

	t.Log("Static mode ConfigMap contains both auth configs, backend URLs/transports, and metadata")
}

// TestConfigMapContent_StaticMode_BackendChanges distinguishes transient health
// changes from configuration changes that must still trigger gateway rollouts.
func TestConfigMapContent_StaticMode_BackendChanges(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	scheme := testutil.NewScheme(t)
	group := &mcpv1beta1.MCPGroup{ObjectMeta: metav1.ObjectMeta{Name: "test-group", Namespace: "default"}}
	server := v1beta1test.NewMCPServer("server", "default",
		v1beta1test.WithMCPGroupRef(group.Name),
		v1beta1test.WithTransport("sse"),
		v1beta1test.WithStatus(mcpv1beta1.MCPServerStatus{
			Phase: mcpv1beta1.MCPServerPhaseReady, URL: "http://server:8080/sse",
		}),
	)
	proxy := v1beta1test.NewMCPRemoteProxy("proxy", "default",
		v1beta1test.WithRemoteProxyGroupRef(group.Name),
		v1beta1test.WithRemoteProxyTransport("streamable-http"),
		v1beta1test.WithRemoteProxyStatus(mcpv1beta1.MCPRemoteProxyStatus{
			Phase: mcpv1beta1.MCPRemoteProxyPhaseReady, URL: "http://proxy:8080/mcp",
		}),
	)
	vmcpServer := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef(group.Name),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{Type: "anonymous"}),
		v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{Source: "inline"}),
	)
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(vmcpServer, group, server, proxy).
		WithStatusSubresource(server, proxy).Build()
	reconciler := &VirtualMCPServerReconciler{Client: fakeClient, Scheme: scheme}
	discoverer := workloads.NewK8SDiscovererWithClient(fakeClient, "default")

	generateConfig := func(t *testing.T, backendCount int) *corev1.ConfigMap {
		t.Helper()
		typedWorkloads, err := discoverer.ListWorkloadsInGroup(ctx, group.Name)
		require.NoError(t, err)
		require.NoError(t, reconciler.ensureVmcpConfigConfigMap(ctx, vmcpServer, typedWorkloads, nil,
			virtualmcpserverstatus.NewStatusManager(vmcpServer)))
		cm := &corev1.ConfigMap{}
		require.NoError(t, fakeClient.Get(ctx, client.ObjectKey{
			Name: vmcpConfigMapName(vmcpServer.Name), Namespace: vmcpServer.Namespace,
		}, cm))
		var config vmcpconfig.Config
		require.NoError(t, yaml.Unmarshal([]byte(cm.Data["config.yaml"]), &config))
		require.Len(t, config.Backends, backendCount)
		for _, backend := range config.Backends {
			assert.NotContains(t, backend.Metadata, "workload_status")
		}
		return cm
	}
	setServerStatus := func(t *testing.T, phase mcpv1beta1.MCPServerPhase, url string) {
		t.Helper()
		require.NoError(t, fakeClient.Get(ctx, client.ObjectKeyFromObject(server), server))
		require.NoError(t, ctrlutil.MutateAndPatchStatus(ctx, fakeClient, server, func(s *mcpv1beta1.MCPServer) {
			s.Status.Phase, s.Status.URL = phase, url
		}))
	}
	baseline := generateConfig(t, 2)
	baselineChecksum := baseline.Annotations[checksum.ContentChecksumAnnotation]
	require.NotEmpty(t, baselineChecksum)
	labels, annotations := reconciler.buildPodTemplateMetadata(
		labelsForVirtualMCPServer(vmcpServer.Name), vmcpServer, baselineChecksum, "")
	deployment := &appsv1.Deployment{Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{Labels: labels, Annotations: annotations},
	}}}

	for _, step := range []struct {
		name        string
		serverPhase mcpv1beta1.MCPServerPhase
		proxyPhase  mcpv1beta1.MCPRemoteProxyPhase
	}{
		{"server pending", mcpv1beta1.MCPServerPhasePending, mcpv1beta1.MCPRemoteProxyPhaseReady},
		{"server recovered", mcpv1beta1.MCPServerPhaseReady, mcpv1beta1.MCPRemoteProxyPhaseReady},
		{"proxy pending", mcpv1beta1.MCPServerPhaseReady, mcpv1beta1.MCPRemoteProxyPhasePending},
		{"proxy recovered", mcpv1beta1.MCPServerPhaseReady, mcpv1beta1.MCPRemoteProxyPhaseReady},
	} {
		t.Log(step.name)
		setServerStatus(t, step.serverPhase, server.Status.URL)
		require.NoError(t, fakeClient.Get(ctx, client.ObjectKeyFromObject(proxy), proxy))
		require.NoError(t, ctrlutil.MutateAndPatchStatus(ctx, fakeClient, proxy, func(p *mcpv1beta1.MCPRemoteProxy) {
			p.Status.Phase = step.proxyPhase
		}))
		current := generateConfig(t, 2)
		assert.Equal(t, baseline.Data, current.Data, "%s: phase-only changes must preserve static configuration", step.name)
		currentChecksum := current.Annotations[checksum.ContentChecksumAnnotation]
		assert.Equal(t, baselineChecksum, currentChecksum, step.name)
		assert.False(t, reconciler.podTemplateMetadataNeedsUpdate(deployment, vmcpServer, currentChecksum, ""), step.name)
	}

	extraServer := v1beta1test.NewMCPServer("extra", "default",
		v1beta1test.WithMCPGroupRef(group.Name), v1beta1test.WithTransport("sse"),
		v1beta1test.WithStatus(mcpv1beta1.MCPServerStatus{
			Phase: mcpv1beta1.MCPServerPhaseReady, URL: "http://extra:8080/sse",
		}),
	)
	previous := baseline
	for _, step := range []struct {
		name         string
		mutate       func(*testing.T)
		backendCount int
	}{
		{"endpoint changed", func(t *testing.T) {
			t.Helper()
			setServerStatus(t, mcpv1beta1.MCPServerPhaseReady, "http://replacement:8080/sse")
		}, 2},
		{"transport changed", func(t *testing.T) {
			t.Helper()
			require.NoError(t, fakeClient.Get(ctx, client.ObjectKeyFromObject(server), server))
			require.NoError(t, ctrlutil.MutateAndPatchSpec(ctx, fakeClient, server, func(s *mcpv1beta1.MCPServer) {
				s.Spec.Transport = "streamable-http"
			}))
		}, 2},
		{"member added", func(t *testing.T) {
			t.Helper()
			require.NoError(t, fakeClient.Create(ctx, extraServer))
		}, 3},
		{"member removed", func(t *testing.T) {
			t.Helper()
			require.NoError(t, fakeClient.Delete(ctx, extraServer))
		}, 2},
	} {
		t.Log(step.name)
		step.mutate(t)
		current := generateConfig(t, step.backendCount)
		assert.NotEqual(t, previous.Data, current.Data, "%s: real configuration changes must update static configuration", step.name)
		assert.NotEqual(t, previous.Annotations[checksum.ContentChecksumAnnotation],
			current.Annotations[checksum.ContentChecksumAnnotation], step.name)
		assert.True(t, reconciler.podTemplateMetadataNeedsUpdate(deployment, vmcpServer,
			current.Annotations[checksum.ContentChecksumAnnotation], ""), step.name)
		previous = current
	}
}

// TestConfigMapContent_StaticMode_ExcludesBackendWithFailedAuth is a regression test for the
// fail-open bug where a backend whose outgoing auth strategy failed to build (here, an xaa
// strategy with an empty SubjectProviderName made ambiguous by 2 configured upstreams) was
// correctly omitted from config.OutgoingAuth.Backends, but was still embedded in the static
// config.Backends list served to the vMCP runtime. Since OutgoingAuthConfig.ResolveForBackend
// falls through to Default for any backend absent from Backends, that backend would have been
// silently served with the Default (token_exchange) identity instead of being unroutable.
//
// This test exercises the full ensureVmcpConfigConfigMap pipeline (not just
// buildOutgoingAuthConfig in isolation) and asserts the failed backend is absent from BOTH
// config.OutgoingAuth.Backends and the served config.Backends list, while an unaffected
// backend relying on the same Default strategy is still served.
func TestConfigMapContent_StaticMode_ExcludesBackendWithFailedAuth(t *testing.T) {
	t.Parallel()

	const (
		issuer   = "https://auth.example.com"
		audience = "https://api.example.com"
	)

	ctx := context.Background()
	testScheme := testutil.NewScheme(t)

	mcpGroup := &mcpv1beta1.MCPGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "test-group", Namespace: "default"},
		Status:     mcpv1beta1.MCPGroupStatus{Phase: mcpv1beta1.MCPGroupPhaseReady},
	}

	// An embedded auth server requires OIDC incoming auth, and the two must agree on
	// issuer/audience (ValidateAuthServerIntegration) — this is plumbing required to
	// reach the xaa ambiguity check, not itself under test.
	oidcConfig := &mcpv1beta1.MCPOIDCConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-oidc", Namespace: "default"},
		Spec: mcpv1beta1.MCPOIDCConfigSpec{
			Type:   mcpv1beta1.MCPOIDCConfigTypeInline,
			Inline: &mcpv1beta1.InlineOIDCSharedConfig{Issuer: issuer},
		},
	}

	// b1's override strategy is xaa with an empty SubjectProviderName, which becomes
	// ambiguous once 2 upstream providers are configured on the embedded auth server below.
	xaaAuthConfig := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "xaa-auth", Namespace: "default"},
		Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
			Type: mcpv1beta1.ExternalAuthTypeXAA,
			XAA: &mcpv1beta1.XAASpec{
				IDPTokenURL:    "https://idp.example.com/token",
				TargetTokenURL: "https://target.example.com/token",
				TargetAudience: "https://target.example.com",
				// SubjectProviderName intentionally left empty.
			},
		},
	}

	// Default strategy is a valid token_exchange config, used by b2.
	tokenExchangeAuthConfig := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "te-auth", Namespace: "default"},
		Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
			Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
			TokenExchange: &mcpv1beta1.TokenExchangeConfig{
				TokenURL: "https://oauth.example.com/token",
			},
		},
	}

	b1 := v1beta1test.NewMCPServer("b1", "default",
		v1beta1test.WithMCPGroupRef("test-group"),
		v1beta1test.WithTransport("sse"),
		v1beta1test.WithStatus(mcpv1beta1.MCPServerStatus{
			Phase: mcpv1beta1.MCPServerPhaseReady,
			URL:   "http://b1.default.svc.cluster.local:8080",
		}),
	)
	b2 := v1beta1test.NewMCPServer("b2", "default",
		v1beta1test.WithMCPGroupRef("test-group"),
		v1beta1test.WithTransport("sse"),
		v1beta1test.WithStatus(mcpv1beta1.MCPServerStatus{
			Phase: mcpv1beta1.MCPServerPhaseReady,
			URL:   "http://b2.default.svc.cluster.local:8080",
		}),
	)

	vmcpServer := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
			Type: "oidc",
			OIDCConfigRef: &mcpv1beta1.MCPOIDCConfigReference{
				Name:        "test-oidc",
				Audience:    audience,
				ResourceURL: audience,
			},
		}),
		v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
			Source: "inline",
			Default: &mcpv1beta1.BackendAuthConfig{
				Type:                  mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
				ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{Name: "te-auth"},
			},
			Backends: map[string]mcpv1beta1.BackendAuthConfig{
				"b1": {
					Type:                  mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
					ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{Name: "xaa-auth"},
				},
			},
		}),
		// 2 upstreams makes b1's xaa override ambiguous.
		v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{
			Issuer: issuer,
			SigningKeySecretRefs: []mcpv1beta1.SecretKeyRef{
				{Name: "signing-key-secret", Key: "key.pem"},
			},
			UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
				{
					Name: "first",
					Type: mcpv1beta1.UpstreamProviderTypeOIDC,
					OIDCConfig: &mcpv1beta1.OIDCUpstreamConfig{
						IssuerURL: "https://first-idp.example.com",
						ClientID:  "first-client-id",
					},
				},
				{
					Name: "second",
					Type: mcpv1beta1.UpstreamProviderTypeOIDC,
					OIDCConfig: &mcpv1beta1.OIDCUpstreamConfig{
						IssuerURL: "https://second-idp.example.com",
						ClientID:  "second-client-id",
					},
				},
			},
		}),
	)

	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(vmcpServer, mcpGroup, b1, b2, xaaAuthConfig, tokenExchangeAuthConfig, oidcConfig).
		WithStatusSubresource(b1, b2).
		Build()

	reconciler := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: testScheme,
	}

	workloadDiscoverer := workloads.NewK8SDiscovererWithClient(fakeClient, vmcpServer.Namespace)
	workloadNames, err := workloadDiscoverer.ListWorkloadsInGroup(ctx, vmcpServer.ResolveGroupName())
	require.NoError(t, err)
	require.Len(t, workloadNames, 2, "should have discovered both backends")

	statusCollector := virtualmcpserverstatus.NewStatusManager(vmcpServer)
	err = reconciler.ensureVmcpConfigConfigMap(ctx, vmcpServer, workloadNames, nil, statusCollector)
	require.NoError(t, err, "reconciliation must succeed in degraded mode, not fail outright")

	configMap := &corev1.ConfigMap{}
	err = fakeClient.Get(ctx, types.NamespacedName{
		Name:      vmcpConfigMapName("test-vmcp"),
		Namespace: "default",
	}, configMap)
	require.NoError(t, err)

	var config vmcpconfig.Config
	err = yaml.Unmarshal([]byte(configMap.Data["config.yaml"]), &config)
	require.NoError(t, err)

	require.NotNil(t, config.OutgoingAuth)
	require.NotNil(t, config.OutgoingAuth.Default, "Default strategy must still build successfully")
	assert.Equal(t, "token_exchange", config.OutgoingAuth.Default.Type)
	assert.NotContains(t, config.OutgoingAuth.Backends, "b1",
		"b1's ambiguous xaa override must not be assigned")

	// The actual regression: b1 must be excluded from the served/routable backend set
	// entirely, not merely absent from OutgoingAuth.Backends while still reachable and
	// falling back to Default at runtime.
	servedNames := make([]string, 0, len(config.Backends))
	for _, backend := range config.Backends {
		servedNames = append(servedNames, backend.Name)
	}
	assert.NotContains(t, servedNames, "b1", "b1 must be excluded from the served backend set")
	assert.Contains(t, servedNames, "b2", "b2 must still be served via the valid Default strategy")
}

// TestConfigMapContent_StaticMode_KeepsBackendWithValidInlineOverrideDespiteDiscoveredError
// is a regression test for an over-exclusion bug introduced by the fix for
// TestConfigMapContent_StaticMode_ExcludesBackendWithFailedAuth: backendsWithFailedAuth
// excluded a backend from the served set whenever ANY AuthConfigError named it, even if
// that same backend also had a fully valid, resolved strategy from another source.
//
// b1 here has both: a discovered ExternalAuthConfigRef on its own MCPServer spec that
// mirrors a Valid=False condition (mirroredExternalAuthConfigInvalid), which makes
// discoverExternalAuthConfigs record an AuthConfigError for "b1" unconditionally, and a
// valid inline override in vmcp.Spec.OutgoingAuth.Backends["b1"], applied in a separate,
// unconditional pass that ends up correctly populated in authConfig.Backends.
// discoverExternalAuthConfigs records the mirrored-invalid error before it even checks
// whether an inline override exists, so both the error and the valid strategy coexist for
// the same backend name. b1 must still be served using its valid inline strategy.
//
// The Valid=False mirror check is unique to the operator's own discovery path
// (mirroredExternalAuthConfigInvalid) and is not replicated by the independent backend
// discovery in pkg/vmcp/workloads (converters.DiscoverAndResolveAuth), so this scenario
// does not also trip that unrelated fail-closed mechanism.
func TestConfigMapContent_StaticMode_KeepsBackendWithValidInlineOverrideDespiteDiscoveredError(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	testScheme := testutil.NewScheme(t)

	mcpGroup := &mcpv1beta1.MCPGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "test-group", Namespace: "default"},
		Status:     mcpv1beta1.MCPGroupStatus{Phase: mcpv1beta1.MCPGroupPhaseReady},
	}

	// The valid inline override strategy for b1.
	validAuthConfig := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "valid-auth", Namespace: "default"},
		Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
			Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
			TokenExchange: &mcpv1beta1.TokenExchangeConfig{
				TokenURL: "https://oauth.example.com/token",
			},
		},
	}

	// b1's own discovered ref exists and is otherwise convertible, but carries a
	// Valid=False condition (e.g. as set by a validating webhook/controller). This
	// makes discoverExternalAuthConfigs record an AuthConfigError for "b1" without
	// affecting the independent, condition-agnostic auth discovery used for backend
	// listing (converters.DiscoverAndResolveAuth), so b1 remains discoverable.
	invalidRefAuthConfig := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "invalid-ref-auth", Namespace: "default"},
		Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
			Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
			TokenExchange: &mcpv1beta1.TokenExchangeConfig{
				TokenURL: "https://broken.example.com/token",
			},
		},
		Status: mcpv1beta1.MCPExternalAuthConfigStatus{
			Conditions: []metav1.Condition{
				{
					Type:               mcpv1beta1.ConditionTypeValid,
					Status:             metav1.ConditionFalse,
					Reason:             "SomeValidationFailure",
					Message:            "this config is not valid",
					LastTransitionTime: metav1.Now(),
				},
			},
		},
	}

	b1 := v1beta1test.NewMCPServer("b1", "default",
		v1beta1test.WithMCPGroupRef("test-group"),
		v1beta1test.WithTransport("sse"),
		v1beta1test.WithExternalAuthConfigRef("invalid-ref-auth"),
		v1beta1test.WithStatus(mcpv1beta1.MCPServerStatus{
			Phase: mcpv1beta1.MCPServerPhaseReady,
			URL:   "http://b1.default.svc.cluster.local:8080",
		}),
	)

	vmcpServer := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
			Type: "anonymous",
		}),
		v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
			Source: "inline",
			Backends: map[string]mcpv1beta1.BackendAuthConfig{
				"b1": {
					Type:                  mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
					ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{Name: "valid-auth"},
				},
			},
		}),
	)

	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(vmcpServer, mcpGroup, b1, validAuthConfig, invalidRefAuthConfig).
		WithStatusSubresource(b1, invalidRefAuthConfig).
		Build()

	reconciler := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: testScheme,
	}

	workloadDiscoverer := workloads.NewK8SDiscovererWithClient(fakeClient, vmcpServer.Namespace)
	workloadNames, err := workloadDiscoverer.ListWorkloadsInGroup(ctx, vmcpServer.ResolveGroupName())
	require.NoError(t, err)
	require.Len(t, workloadNames, 1, "should have discovered b1")

	statusCollector := virtualmcpserverstatus.NewStatusManager(vmcpServer)
	err = reconciler.ensureVmcpConfigConfigMap(ctx, vmcpServer, workloadNames, nil, statusCollector)
	require.NoError(t, err, "reconciliation must succeed despite the discovered-path error")

	configMap := &corev1.ConfigMap{}
	err = fakeClient.Get(ctx, types.NamespacedName{
		Name:      vmcpConfigMapName("test-vmcp"),
		Namespace: "default",
	}, configMap)
	require.NoError(t, err)

	var config vmcpconfig.Config
	err = yaml.Unmarshal([]byte(configMap.Data["config.yaml"]), &config)
	require.NoError(t, err)

	require.NotNil(t, config.OutgoingAuth)
	b1Strategy, exists := config.OutgoingAuth.Backends["b1"]
	require.True(t, exists, "b1's valid inline override must still be assigned")
	require.NotNil(t, b1Strategy)
	assert.Equal(t, "token_exchange", b1Strategy.Type)

	// The actual regression: b1 must remain in the served/routable backend set because it
	// has a valid, resolved strategy, even though an AuthConfigError was also recorded for
	// it via the unrelated broken discovered ref.
	servedNames := make([]string, 0, len(config.Backends))
	for _, backend := range config.Backends {
		servedNames = append(servedNames, backend.Name)
	}
	assert.Contains(t, servedNames, "b1", "b1 must not be excluded when it has a valid resolved strategy")
}

// TestConvertBackendsToStaticBackends_SkipsInvalidBackends tests that backends
// without URL or transport are skipped with appropriate logging
func TestConvertBackendsToStaticBackends_SkipsInvalidBackends(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	backends := []vmcp.Backend{
		{
			Name:          "valid-backend",
			BaseURL:       "http://backend1:8080",
			TransportType: "sse",
			Metadata:      map[string]string{"key": "value"},
		},
		{
			Name:          "no-url-backend",
			BaseURL:       "", // Missing URL
			TransportType: "sse",
		},
		{
			Name:    "no-transport-backend",
			BaseURL: "http://backend2:8080",
			// Transport will be missing from map
		},
	}

	transportMap := map[string]string{
		"valid-backend":  "sse",
		"no-url-backend": "streamable-http",
		// "no-transport-backend" intentionally missing
	}

	result := convertBackendsToStaticBackends(ctx, backends, transportMap, nil, nil)

	// Should only include the valid backend
	assert.Len(t, result, 1, "should only include backends with URL and transport")
	assert.Equal(t, "valid-backend", result[0].Name)
	assert.Equal(t, "http://backend1:8080", result[0].URL)
	assert.Equal(t, "sse", result[0].Transport)
	assert.Equal(t, "value", result[0].Metadata["key"])
}

func TestConvertBackendsToStaticBackends_Metadata(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name     string
		metadata map[string]string
		expected map[string]string
	}{
		{name: "nil metadata"},
		{name: "stable metadata", metadata: map[string]string{"env": "prod"}, expected: map[string]string{"env": "prod"}},
		{
			name: "transient phase omitted",
			metadata: map[string]string{
				"workload_status": "Pending", "group": "test-group", "tool_type": "mcp",
				"workload_type": "mcp_server", "namespace": "default", "env": "prod",
			},
			expected: map[string]string{
				"group": "test-group", "tool_type": "mcp", "workload_type": "mcp_server",
				"namespace": "default", "env": "prod",
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			original := maps.Clone(tt.metadata)
			backends := []vmcp.Backend{{Name: "backend", BaseURL: "http://backend:8080", Metadata: tt.metadata}}
			result := convertBackendsToStaticBackends(context.Background(), backends,
				map[string]string{"backend": "sse"}, nil, nil)
			require.Len(t, result, 1)
			assert.Equal(t, tt.expected, result[0].Metadata)
			assert.Equal(t, original, backends[0].Metadata, "conversion must not mutate discovered metadata")
			if result[0].Metadata != nil {
				result[0].Metadata["env"] = "changed"
				assert.Equal(t, original, backends[0].Metadata, "static metadata must not alias discovered metadata")
			}
		})
	}
}

// TestConvertBackendsToStaticBackends_ExcludesFailedAuthBackends verifies that a backend
// named in excludedBackends is dropped from the served set even though it otherwise has a
// valid URL and transport. This is the fix for the fail-open bug where a backend whose
// outgoing auth strategy failed to build (e.g. an ambiguous XAA SubjectProviderName) would
// still be embedded in the static backend list and silently fall back to the Default auth
// strategy at runtime.
func TestConvertBackendsToStaticBackends_ExcludesFailedAuthBackends(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	backends := []vmcp.Backend{
		{Name: "healthy-backend", BaseURL: "http://backend1:8080", TransportType: "sse"},
		{Name: "failed-auth-backend", BaseURL: "http://backend2:8080", TransportType: "sse"},
	}
	transportMap := map[string]string{
		"healthy-backend":     "sse",
		"failed-auth-backend": "sse",
	}
	excludedBackends := map[string]struct{}{
		"failed-auth-backend": {},
	}

	result := convertBackendsToStaticBackends(ctx, backends, transportMap, nil, excludedBackends)

	require.Len(t, result, 1, "the excluded backend must not be served")
	assert.Equal(t, "healthy-backend", result[0].Name)
}

// TestStaticModeTransportConstants verifies that the transport constants match the CRD enum.
// This test ensures consistency between runtime validation and CRD schema validation.
func TestStaticModeTransportConstants(t *testing.T) {
	t.Parallel()

	// Define the expected transports that should be in the CRD enum.
	// If this test fails, it means the CRD enum in StaticBackendConfig.Transport
	// is out of sync with vmcpconfig.StaticModeAllowedTransports.
	expectedTransports := []string{vmcpconfig.TransportSSE, vmcpconfig.TransportStreamableHTTP}

	// Verify the slice matches exactly
	assert.ElementsMatch(t, expectedTransports, vmcpconfig.StaticModeAllowedTransports,
		"StaticModeAllowedTransports must match the transport constants")

	// Verify individual constants have expected values
	assert.Equal(t, "sse", vmcpconfig.TransportSSE, "TransportSSE constant value")
	assert.Equal(t, "streamable-http", vmcpconfig.TransportStreamableHTTP, "TransportStreamableHTTP constant value")

	// NOTE: When updating allowed transports:
	// 1. Update the constants in pkg/vmcp/config/config.go
	// 2. Update the CRD enum in StaticBackendConfig.Transport: +kubebuilder:validation:Enum=...
	// 3. Run: task operator-generate && task operator-manifests
	// 4. This test will verify the constants match the expected values
}

// TestOptimizerEmbeddingServiceURL tests that the optimizer's EmbeddingService
// field is populated with the full base URL (scheme + host + port) from the EmbeddingServer
// Status.URL. This ensures the optimizer can use it directly as an HTTP client endpoint.
func TestOptimizerEmbeddingServiceURL(t *testing.T) {
	t.Parallel()

	const (
		testNamespace       = "default"
		testGroup           = "test-group"
		customPort    int32 = 9090
	)

	tests := []struct {
		name        string
		vmcp        *mcpv1beta1.VirtualMCPServer
		esName      string
		esPort      int32
		expectedURL string
	}{
		{
			name: "referenced embedding server populates full URL",
			vmcp: v1beta1test.NewVirtualMCPServer("my-vmcp", testNamespace,
				v1beta1test.WithVMCPGroupRef(testGroup),
				v1beta1test.WithVMCPConfig(vmcpconfig.Config{
					Optimizer: &vmcpconfig.OptimizerConfig{},
				}),
				v1beta1test.WithVMCPEmbeddingServerRef("shared-embedding"),
			),
			esName:      "shared-embedding",
			esPort:      customPort,
			expectedURL: "http://shared-embedding.default.svc.cluster.local:9090",
		},
		{
			name: "ref without optimizer auto-populates optimizer with defaults",
			vmcp: v1beta1test.NewVirtualMCPServer("my-vmcp", testNamespace,
				v1beta1test.WithVMCPGroupRef(testGroup),
				// No Optimizer: the controller defaults it before validation when the ref is set.
				v1beta1test.WithVMCPEmbeddingServerRef("shared-embedding"),
			),
			esName:      "shared-embedding",
			esPort:      customPort,
			expectedURL: "http://shared-embedding.default.svc.cluster.local:9090",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			testScheme := testutil.NewScheme(t)

			mcpGroup := &mcpv1beta1.MCPGroup{
				ObjectMeta: metav1.ObjectMeta{
					Name:      testGroup,
					Namespace: testNamespace,
				},
				Spec:   mcpv1beta1.MCPGroupSpec{},
				Status: mcpv1beta1.MCPGroupStatus{Phase: mcpv1beta1.MCPGroupPhaseReady},
			}

			objects := []runtime.Object{tt.vmcp, mcpGroup}

			// Create the EmbeddingServer with Status.URL if one is expected
			if tt.esName != "" {
				es := v1beta1test.NewEmbeddingServer(tt.esName, testNamespace,
					v1beta1test.WithEmbeddingImage("ghcr.io/huggingface/text-embeddings-inference:cpu-1.5"),
					v1beta1test.WithEmbeddingModel("BAAI/bge-small-en-v1.5"),
					v1beta1test.WithEmbeddingPort(tt.esPort),
					v1beta1test.WithEmbeddingStatus(mcpv1beta1.EmbeddingServerStatus{
						Phase:         mcpv1beta1.EmbeddingServerPhaseReady,
						ReadyReplicas: 1,
						URL: fmt.Sprintf("http://%s.%s.svc.cluster.local:%d",
							tt.esName, testNamespace, tt.esPort),
					}),
				)
				objects = append(objects, es)
			}

			fakeClient := fake.NewClientBuilder().
				WithScheme(testScheme).
				WithRuntimeObjects(objects...).
				Build()

			reconciler := &VirtualMCPServerReconciler{
				Client: fakeClient,
				Scheme: testScheme,
			}

			workloadDiscoverer := workloads.NewK8SDiscovererWithClient(fakeClient, testNamespace)
			workloadNames, err := workloadDiscoverer.ListWorkloadsInGroup(ctx, testGroup)
			require.NoError(t, err)

			// Exercise controller-side defaulting and validation before generating the ConfigMap.
			statusManager := virtualmcpserverstatus.NewStatusManager(tt.vmcp)
			err = reconciler.validateSpec(ctx, tt.vmcp, statusManager)
			require.NoError(t, err)

			err = reconciler.ensureVmcpConfigConfigMap(ctx, tt.vmcp, workloadNames, nil, statusManager)
			require.NoError(t, err)

			// Read back the ConfigMap and parse the config
			configMap := &corev1.ConfigMap{}
			err = fakeClient.Get(ctx, types.NamespacedName{
				Name:      vmcpConfigMapName(tt.vmcp.Name),
				Namespace: testNamespace,
			}, configMap)
			require.NoError(t, err)

			var config vmcpconfig.Config
			err = yaml.Unmarshal([]byte(configMap.Data["config.yaml"]), &config)
			require.NoError(t, err)

			if tt.expectedURL != "" {
				require.NotNil(t, config.Optimizer, "Optimizer config should be present")
				assert.Equal(t, tt.expectedURL, config.Optimizer.EmbeddingService,
					"EmbeddingService should contain the full base URL from EmbeddingServer Status.URL")
			}
		})
	}
}

// TestConfigMapContent_SessionStorage tests that ensureVmcpConfigConfigMap correctly
// populates sessionStorage in ConfigMap YAML from the spec or injected global defaults.
func TestConfigMapContent_SessionStorage(t *testing.T) {
	t.Parallel()

	const (
		testNamespace = "default"
		testGroup     = "test-group"
	)

	tests := []struct {
		name            string
		sessionStorage  *mcpv1beta1.SessionStorageConfig
		defaultRedis    *ctrlutil.DefaultRedisConfig
		expectedStorage *vmcpconfig.SessionStorageConfig
		// noLeakStrings are substrings that must NOT appear in config.yaml (secret leakage check).
		noLeakStrings []string
	}{
		{
			name: "redis provider populates sessionStorage in ConfigMap YAML",
			sessionStorage: &mcpv1beta1.SessionStorageConfig{
				Provider:  mcpv1beta1.SessionStorageProviderRedis,
				Address:   "redis.default.svc:6379",
				DB:        1,
				KeyPrefix: "thv:",
			},
			expectedStorage: &vmcpconfig.SessionStorageConfig{
				Provider:  "redis",
				Address:   "redis.default.svc:6379",
				DB:        1,
				KeyPrefix: "thv:{virtualmcpserver:default:test-vmcp-session}:",
			},
		},
		{
			name:            "nil sessionStorage produces no sessionStorage section",
			sessionStorage:  nil,
			expectedStorage: nil,
		},
		{
			name:         "injected global Redis address reaches ConfigMap YAML",
			defaultRedis: &ctrlutil.DefaultRedisConfig{Addr: "global-redis.default.svc:6379"},
			expectedStorage: &vmcpconfig.SessionStorageConfig{
				Provider:  "redis",
				Address:   "global-redis.default.svc:6379",
				KeyPrefix: "thv:vmcp:session:{virtualmcpserver:default:test-vmcp-session}:",
			},
		},
		{
			name: "injected global Redis TLS reaches ConfigMap YAML without Secret references",
			defaultRedis: &ctrlutil.DefaultRedisConfig{
				Addr:       "global-redis.default.svc:6380",
				SecretName: "global-redis-password",
				SecretKey:  "password-value",
				TLS: &mcpv1beta1.RedisTLSConfig{
					CACertSecretRef: &mcpv1beta1.SecretKeyRef{Name: "global-redis-ca", Key: "bundle.pem"},
				},
			},
			expectedStorage: &vmcpconfig.SessionStorageConfig{
				Provider:  "redis",
				Address:   "global-redis.default.svc:6380",
				KeyPrefix: "thv:vmcp:session:{virtualmcpserver:default:test-vmcp-session}:",
				TLS:       &redisconfig.TLSConfig{CACertFile: "/etc/toolhive/session-redis-tls/ca.crt"},
			},
			noLeakStrings: []string{"global-redis-password", "password-value", "global-redis-ca", "bundle.pem"},
		},
		{
			name: "explicit plaintext Redis overrides injected global TLS in ConfigMap YAML",
			sessionStorage: &mcpv1beta1.SessionStorageConfig{
				Provider: mcpv1beta1.SessionStorageProviderRedis,
				Address:  "local-redis.default.svc:6379",
			},
			defaultRedis: &ctrlutil.DefaultRedisConfig{
				Addr: "global-redis.default.svc:6380",
				TLS: &mcpv1beta1.RedisTLSConfig{
					CACertSecretRef: &mcpv1beta1.SecretKeyRef{Name: "global-redis-ca", Key: "bundle.pem"},
				},
			},
			expectedStorage: &vmcpconfig.SessionStorageConfig{
				Provider:  "redis",
				Address:   "local-redis.default.svc:6379",
				KeyPrefix: "thv:vmcp:session:{virtualmcpserver:default:test-vmcp-session}:",
			},
			noLeakStrings: []string{"global-redis.default.svc", "global-redis-ca", "bundle.pem"},
		},
		{
			name:            "memory provider produces no sessionStorage section",
			sessionStorage:  &mcpv1beta1.SessionStorageConfig{Provider: "memory"},
			expectedStorage: nil,
		},
		{
			// Protects against secret leakage: when passwordRef is set the operator injects
			// the password via THV_SESSION_REDIS_PASSWORD env var; it must never appear in
			// the ConfigMap YAML where any reader of the ConfigMap could see it.
			name: "redis provider with passwordRef — secret name and key not in ConfigMap YAML",
			sessionStorage: &mcpv1beta1.SessionStorageConfig{
				Provider:  mcpv1beta1.SessionStorageProviderRedis,
				Address:   "redis.default.svc:6379",
				DB:        1,
				KeyPrefix: "thv:",
				PasswordRef: &mcpv1beta1.SecretKeyRef{
					Name: "redis-secret",
					Key:  "redis-password",
				},
			},
			expectedStorage: &vmcpconfig.SessionStorageConfig{
				Provider:  "redis",
				Address:   "redis.default.svc:6379",
				DB:        1,
				KeyPrefix: "thv:{virtualmcpserver:default:test-vmcp-session}:",
			},
			noLeakStrings: []string{"redis-secret", "redis-password"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			testScheme := testutil.NewScheme(t)

			mcpGroup := &mcpv1beta1.MCPGroup{
				ObjectMeta: metav1.ObjectMeta{Name: testGroup, Namespace: testNamespace},
				Spec:       mcpv1beta1.MCPGroupSpec{},
				Status:     mcpv1beta1.MCPGroupStatus{Phase: mcpv1beta1.MCPGroupPhaseReady},
			}

			vmcpServer := v1beta1test.NewVirtualMCPServer("test-vmcp-session", testNamespace,
				v1beta1test.WithVMCPGroupRef(testGroup),
				v1beta1test.WithVMCPSessionStorage(tt.sessionStorage),
			)

			fakeClient := fake.NewClientBuilder().
				WithScheme(testScheme).
				WithObjects(vmcpServer, mcpGroup).
				Build()

			reconciler := &VirtualMCPServerReconciler{
				Client:             fakeClient,
				Scheme:             testScheme,
				DefaultRedisConfig: tt.defaultRedis,
			}

			workloadDiscoverer := workloads.NewK8SDiscovererWithClient(fakeClient, testNamespace)
			workloadNames, err := workloadDiscoverer.ListWorkloadsInGroup(ctx, testGroup)
			require.NoError(t, err)

			statusManager := virtualmcpserverstatus.NewStatusManager(vmcpServer)
			err = reconciler.ensureVmcpConfigConfigMap(ctx, vmcpServer, workloadNames, nil, statusManager)
			require.NoError(t, err)

			configMap := &corev1.ConfigMap{}
			err = fakeClient.Get(ctx, types.NamespacedName{
				Name: vmcpConfigMapName(vmcpServer.Name), Namespace: testNamespace,
			}, configMap)
			require.NoError(t, err)

			var config vmcpconfig.Config
			err = yaml.Unmarshal([]byte(configMap.Data["config.yaml"]), &config)
			require.NoError(t, err)

			assert.Equal(t, tt.expectedStorage, config.SessionStorage)

			for _, forbidden := range tt.noLeakStrings {
				assert.NotContains(t, configMap.Data["config.yaml"], forbidden,
					"config.yaml must not contain %q (secret leakage)", forbidden)
			}
		})
	}
}

// TestEnsureVmcpConfigConfigMap_AuthServerIntegrationValidationError verifies that
// ensureVmcpConfigConfigMap returns a SpecValidationError and sets the correct status
// conditions when ValidateAuthServerIntegration fails.
//
// The test triggers the issuer-mismatch path: AuthServerConfig.Issuer differs from
// IncomingAuth.OIDC.Issuer, causing validateAuthServerIncomingAuthConsistency to fail.
func TestEnsureVmcpConfigConfigMap_AuthServerIntegrationValidationError(t *testing.T) {
	t.Parallel()

	const (
		incomingIssuer    = "https://incoming-auth.example.com"
		authServerIssuer  = "https://different-auth-server.example.com"
		audience          = "https://api.example.com"
		clientID          = "test-client-id"
		upstreamIssuerURL = "https://upstream-idp.example.com"
	)

	testVmcp := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
			Type:          "oidc",
			OIDCConfigRef: &mcpv1beta1.MCPOIDCConfigReference{Name: "test-oidc", Audience: audience},
		}),
		v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{
			Issuer: authServerIssuer,
			SigningKeySecretRefs: []mcpv1beta1.SecretKeyRef{
				{Name: "signing-key-secret", Key: "key.pem"},
			},
			UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
				{
					Name: "corporate-idp",
					Type: mcpv1beta1.UpstreamProviderTypeOIDC,
					OIDCConfig: &mcpv1beta1.OIDCUpstreamConfig{
						IssuerURL: upstreamIssuerURL,
						ClientID:  "upstream-client-id",
					},
				},
			},
		}),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Generation = 3
		}),
	)

	mcpGroup := &mcpv1beta1.MCPGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-group",
			Namespace: "default",
		},
		Spec: mcpv1beta1.MCPGroupSpec{},
	}

	oidcConfig := &mcpv1beta1.MCPOIDCConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-oidc", Namespace: "default"},
		Spec: mcpv1beta1.MCPOIDCConfigSpec{
			Type: mcpv1beta1.MCPOIDCConfigTypeInline,
			Inline: &mcpv1beta1.InlineOIDCSharedConfig{
				Issuer:   incomingIssuer,
				ClientID: clientID,
			},
		},
	}

	scheme := testutil.NewScheme(t)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(testVmcp, mcpGroup, oidcConfig).
		Build()

	r := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: scheme,
	}

	ctx := context.Background()
	workloadDiscoverer := workloads.NewK8SDiscovererWithClient(fakeClient, testVmcp.Namespace)
	workloadNames, err := workloadDiscoverer.ListWorkloadsInGroup(ctx, testVmcp.ResolveGroupName())
	require.NoError(t, err)

	// Use a mock StatusManager so we can verify the exact conditions set on failure.
	mockCtrl := gomock.NewController(t)
	mockStatus := statusmocks.NewMockStatusManager(mockCtrl)

	// processOutgoingAuth (discovered mode, no OutgoingAuth on CRD) cleans up stale conditions.
	mockStatus.EXPECT().RemoveConditionsWithPrefix("DefaultAuthConfig", []string{}).Times(1)
	mockStatus.EXPECT().RemoveConditionsWithPrefix("DiscoveredAuthConfig-", []string{}).Times(1)
	mockStatus.EXPECT().RemoveConditionsWithPrefix("BackendAuthConfig-", []string{}).Times(1)

	// ValidateAuthServerIntegration failure: issuer mismatch sets Failed phase and condition.
	mockStatus.EXPECT().SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed).Times(1)
	mockStatus.EXPECT().SetMessage(gomock.Any()).Times(1).Do(func(message string) {
		assert.Contains(t, message, "invalid auth server integration")
	})
	mockStatus.EXPECT().SetAuthServerConfigValidatedCondition(
		mcpv1beta1.ConditionReasonAuthServerConfigInvalid,
		gomock.Any(),
		metav1.ConditionFalse,
	).Times(1)
	mockStatus.EXPECT().SetObservedGeneration(testVmcp.Generation).Times(1)

	err = r.ensureVmcpConfigConfigMap(ctx, testVmcp, workloadNames, nil, mockStatus)

	// Verify the error is a SpecValidationError with the expected message.
	var specErr *SpecValidationError
	require.True(t, stderrors.As(err, &specErr), "expected a *SpecValidationError, got %T: %v", err, err)
	assert.Contains(t, specErr.Message, "invalid auth server integration")
}

// TestEnsureVmcpConfigConfigMap_InvalidOIDCFilePath verifies that a relative
// jwksAuthTokenPath from an inline MCPOIDCConfig is reported as a terminal spec
// error on the VirtualMCPServer status and never written to the ConfigMap.
func TestEnsureVmcpConfigConfigMap_InvalidOIDCFilePath(t *testing.T) {
	t.Parallel()

	testVmcp := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
			Type:          "oidc",
			OIDCConfigRef: &mcpv1beta1.MCPOIDCConfigReference{Name: "test-oidc", Audience: "vmcp"},
		}),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) { v.Generation = 4 }),
	)
	mcpGroup := &mcpv1beta1.MCPGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "test-group", Namespace: "default"},
	}
	oidcConfig := &mcpv1beta1.MCPOIDCConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-oidc", Namespace: "default"},
		Spec: mcpv1beta1.MCPOIDCConfigSpec{
			Type: mcpv1beta1.MCPOIDCConfigTypeInline,
			Inline: &mcpv1beta1.InlineOIDCSharedConfig{
				Issuer:            "https://issuer.example.com",
				JWKSAuthTokenPath: "token",
			},
		},
	}

	scheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(testVmcp, mcpGroup, oidcConfig).
		Build()
	r := &VirtualMCPServerReconciler{Client: fakeClient, Scheme: scheme}

	mockCtrl := gomock.NewController(t)
	mockStatus := statusmocks.NewMockStatusManager(mockCtrl)
	mockStatus.EXPECT().SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed).Times(1)
	mockStatus.EXPECT().SetMessage(gomock.Any()).Times(1).Do(func(message string) {
		assert.Contains(t, message, "jwksAuthTokenPath must be an absolute path")
	})
	mockStatus.EXPECT().SetAuthConfiguredCondition(
		mcpv1beta1.ConditionReasonAuthInvalid,
		gomock.Any(),
		metav1.ConditionFalse,
	).Times(1)
	mockStatus.EXPECT().SetObservedGeneration(testVmcp.Generation).Times(1)

	ctx := context.Background()
	err := r.ensureVmcpConfigConfigMap(ctx, testVmcp, nil, nil, mockStatus)

	var specErr *SpecValidationError
	require.True(t, stderrors.As(err, &specErr), "expected a *SpecValidationError, got %T: %v", err, err)
	assert.Contains(t, specErr.Message, "jwksAuthTokenPath must be an absolute path")

	configMap := &corev1.ConfigMap{}
	getErr := fakeClient.Get(ctx, types.NamespacedName{
		Name: vmcpConfigMapName(testVmcp.Name), Namespace: testVmcp.Namespace,
	}, configMap)
	require.Error(t, getErr, "ConfigMap must not be written for an invalid OIDC file path")
}

// TestEnsureVmcpConfigConfigMap_InvalidProxyTokenHeader verifies that a proxy
// token header listed in passthroughHeaders is reported as a terminal spec
// error on the VirtualMCPServer status and never written to the ConfigMap.
func TestEnsureVmcpConfigConfigMap_InvalidProxyTokenHeader(t *testing.T) {
	t.Parallel()

	testVmcp := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
			Type: "oidc",
			OIDCConfigRef: &mcpv1beta1.MCPOIDCConfigReference{
				Name:        "test-oidc",
				Audience:    "vmcp",
				TokenHeader: "Cf-Access-Jwt-Assertion",
			},
		}),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Generation = 4
			v.Spec.PassthroughHeaders = []string{"Cf-Access-Jwt-Assertion"}
		}),
	)
	mcpGroup := &mcpv1beta1.MCPGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "test-group", Namespace: "default"},
	}
	oidcConfig := &mcpv1beta1.MCPOIDCConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-oidc", Namespace: "default"},
		Spec: mcpv1beta1.MCPOIDCConfigSpec{
			Type: mcpv1beta1.MCPOIDCConfigTypeInline,
			Inline: &mcpv1beta1.InlineOIDCSharedConfig{
				Issuer: "https://issuer.example.com",
			},
		},
	}

	scheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(testVmcp, mcpGroup, oidcConfig).
		Build()
	r := &VirtualMCPServerReconciler{Client: fakeClient, Scheme: scheme}

	mockCtrl := gomock.NewController(t)
	mockStatus := statusmocks.NewMockStatusManager(mockCtrl)
	mockStatus.EXPECT().SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed).Times(1)
	mockStatus.EXPECT().SetMessage(gomock.Any()).Times(1).Do(func(message string) {
		assert.Contains(t, message, "cannot be forwarded")
	})
	mockStatus.EXPECT().SetAuthConfiguredCondition(
		mcpv1beta1.ConditionReasonAuthInvalid,
		gomock.Any(),
		metav1.ConditionFalse,
	).Times(1)
	mockStatus.EXPECT().SetObservedGeneration(testVmcp.Generation).Times(1)

	ctx := context.Background()
	err := r.ensureVmcpConfigConfigMap(ctx, testVmcp, nil, nil, mockStatus)

	var specErr *SpecValidationError
	require.True(t, stderrors.As(err, &specErr), "expected a *SpecValidationError, got %T: %v", err, err)
	assert.Contains(t, specErr.Message, "cannot be forwarded")

	configMap := &corev1.ConfigMap{}
	getErr := fakeClient.Get(ctx, types.NamespacedName{
		Name: vmcpConfigMapName(testVmcp.Name), Namespace: testVmcp.Namespace,
	}, configMap)
	require.Error(t, getErr, "ConfigMap must not be written for an unusable proxy token header")
}

func TestEnsureVmcpConfigConfigMap_DelegateClientValidationError(t *testing.T) {
	t.Parallel()

	const (
		audience          = "https://api.example.com"
		authServerIssuer  = "https://auth.example.com"
		upstreamIssuerURL = "https://upstream-idp.example.com"
	)
	testVmcp := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
			Type: "oidc", OIDCConfigRef: &mcpv1beta1.MCPOIDCConfigReference{
				Name: "test-oidc", Audience: audience, ResourceURL: audience,
			},
		}),
		v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{
			Issuer: authServerIssuer,
			DelegateClients: []mcpv1beta1.DelegateClientConfig{{
				ClientID:        "delegate-client",
				ClientSecretRef: &mcpv1beta1.SecretKeyRef{Name: "delegate-secret", Key: "credential"},
				Scopes:          []string{"openid"},
				Audiences:       []string{"https://not-allowed.example.com"},
			}},
			UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{{
				Name: "corporate-idp", Type: mcpv1beta1.UpstreamProviderTypeOIDC,
				OIDCConfig: &mcpv1beta1.OIDCUpstreamConfig{IssuerURL: upstreamIssuerURL, ClientID: "upstream-client-id"},
			}},
		}),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) { v.Generation = 3 }),
	)
	oidcConfig := &mcpv1beta1.MCPOIDCConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-oidc", Namespace: "default"},
		Spec: mcpv1beta1.MCPOIDCConfigSpec{Type: mcpv1beta1.MCPOIDCConfigTypeInline,
			Inline: &mcpv1beta1.InlineOIDCSharedConfig{Issuer: authServerIssuer}},
	}
	scheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(testVmcp, oidcConfig).Build()
	r := &VirtualMCPServerReconciler{Client: fakeClient, Scheme: scheme}

	mockCtrl := gomock.NewController(t)
	mockStatus := statusmocks.NewMockStatusManager(mockCtrl)
	mockStatus.EXPECT().SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed)
	mockStatus.EXPECT().SetMessage(gomock.Cond(func(message string) bool {
		return strings.Contains(message, "invalid delegate clients") && strings.Contains(message, "not-allowed.example.com")
	}))
	mockStatus.EXPECT().SetAuthServerConfigValidatedCondition(
		mcpv1beta1.ConditionReasonAuthServerConfigInvalid, gomock.Any(), metav1.ConditionFalse)
	mockStatus.EXPECT().SetReadyCondition(
		mcpv1beta1.ConditionReasonAuthServerConfigInvalid, gomock.Any(), metav1.ConditionFalse)
	mockStatus.EXPECT().SetObservedGeneration(testVmcp.Generation)

	err := r.ensureVmcpConfigConfigMap(context.Background(), testVmcp, nil, nil, mockStatus)
	var specErr *SpecValidationError
	require.ErrorAs(t, err, &specErr)
	assert.Contains(t, specErr.Message, "invalid delegate clients")
}

// TestEnsureVmcpConfigConfigMap_CallbackConfigError pins that an upstream
// provider whose redirect URI names a per-provider callback route followed by
// a slash is a terminal AuthServerConfigInvalid naming that provider, with
// Ready=False, with or without delegate clients (whose conversion error would
// otherwise wrap it).
func TestEnsureVmcpConfigConfigMap_CallbackConfigError(t *testing.T) {
	t.Parallel()

	const (
		audience         = "https://api.example.com"
		authServerIssuer = "https://auth.example.com"
	)
	for _, withDelegate := range []bool{false, true} {
		t.Run(fmt.Sprintf("delegate clients %v", withDelegate), func(t *testing.T) {
			t.Parallel()
			authServerConfig := &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer: authServerIssuer,
				UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
					{Name: "corp", Type: mcpv1beta1.UpstreamProviderTypeOIDC, OIDCConfig: &mcpv1beta1.OIDCUpstreamConfig{
						IssuerURL: "https://corp.example.com", ClientID: "corp-client",
						RedirectURI: audience + "/oauth/callback",
					}},
					{Name: "saas", Type: mcpv1beta1.UpstreamProviderTypeOAuth2, OAuth2Config: &mcpv1beta1.OAuth2UpstreamConfig{
						AuthorizationEndpoint: "https://saas.example.com/authorize",
						TokenEndpoint:         "https://saas.example.com/token",
						ClientID:              "saas-client",
						RedirectURI:           audience + "/oauth/callback/saas/",
					}},
				},
			}
			if withDelegate {
				authServerConfig.DelegateClients = []mcpv1beta1.DelegateClientConfig{{
					ClientID:        "delegate-client",
					ClientSecretRef: &mcpv1beta1.SecretKeyRef{Name: "delegate-secret", Key: "credential"},
					Scopes:          []string{"openid"},
					Audiences:       []string{audience},
				}}
			}
			testVmcp := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
					Type: "oidc", OIDCConfigRef: &mcpv1beta1.MCPOIDCConfigReference{
						Name: "test-oidc", Audience: audience, ResourceURL: audience,
					},
				}),
				v1beta1test.WithVMCPAuthServerConfig(authServerConfig),
				v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) { v.Generation = 3 }),
			)
			oidcConfig := &mcpv1beta1.MCPOIDCConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "test-oidc", Namespace: "default"},
				Spec: mcpv1beta1.MCPOIDCConfigSpec{Type: mcpv1beta1.MCPOIDCConfigTypeInline,
					Inline: &mcpv1beta1.InlineOIDCSharedConfig{Issuer: authServerIssuer}},
			}
			scheme := testutil.NewScheme(t)
			fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(testVmcp, oidcConfig).Build()
			r := &VirtualMCPServerReconciler{Client: fakeClient, Scheme: scheme}

			mentionsBoth := func(message string) bool {
				return strings.Contains(message, "invalid upstream provider callback settings") &&
					strings.Contains(message, `upstream "saas"`) && strings.Contains(message, "ends in a slash")
			}
			mockCtrl := gomock.NewController(t)
			mockStatus := statusmocks.NewMockStatusManager(mockCtrl)
			mockStatus.EXPECT().SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed)
			mockStatus.EXPECT().SetMessage(gomock.Cond(mentionsBoth))
			mockStatus.EXPECT().SetAuthServerConfigValidatedCondition(
				mcpv1beta1.ConditionReasonAuthServerConfigInvalid, gomock.Cond(mentionsBoth), metav1.ConditionFalse)
			mockStatus.EXPECT().SetReadyCondition(
				mcpv1beta1.ConditionReasonAuthServerConfigInvalid, gomock.Cond(mentionsBoth), metav1.ConditionFalse)
			mockStatus.EXPECT().SetObservedGeneration(testVmcp.Generation)

			err := r.ensureVmcpConfigConfigMap(context.Background(), testVmcp, nil, nil, mockStatus)
			var specErr *SpecValidationError
			require.ErrorAs(t, err, &specErr)
			assert.True(t, mentionsBoth(specErr.Message), specErr.Message)
		})
	}
}

// declaredOutgoingAuthFixtures returns the objects the unresolved-outgoing-auth
// tests share: a ready group, a token exchange config that vMCP supports, and a
// bearer token config that it does not. bearerToken is valid for MCPRemoteProxy
// but has no vMCP converter, so a VirtualMCPServer cannot use it for a backend.
func declaredOutgoingAuthFixtures() (*mcpv1beta1.MCPGroup, *mcpv1beta1.MCPExternalAuthConfig, *mcpv1beta1.MCPExternalAuthConfig) {
	mcpGroup := &mcpv1beta1.MCPGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "test-group", Namespace: "default"},
		Status:     mcpv1beta1.MCPGroupStatus{Phase: mcpv1beta1.MCPGroupPhaseReady},
	}
	supported := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "te-auth", Namespace: "default"},
		Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
			Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
			TokenExchange: &mcpv1beta1.TokenExchangeConfig{
				TokenURL: "https://oauth.example.com/token",
			},
		},
	}
	unsupported := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "bearer-auth", Namespace: "default"},
		Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
			Type: mcpv1beta1.ExternalAuthTypeBearerToken,
			BearerToken: &mcpv1beta1.BearerTokenConfig{
				TokenSecretRef: &mcpv1beta1.SecretKeyRef{Name: "token-secret", Key: "token"},
			},
		},
	}
	return mcpGroup, supported, unsupported
}

// externalAuthRef builds a BackendAuthConfig that references the named
// MCPExternalAuthConfig.
func externalAuthRef(name string) mcpv1beta1.BackendAuthConfig {
	return mcpv1beta1.BackendAuthConfig{
		Type:                  mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
		ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{Name: name},
	}
}

// TestEnsureVmcpConfigConfigMap_UnresolvedDeclaredOutgoingAuth covers the auth
// entries declared in spec.outgoingAuth (default and backends). When one of
// them cannot be resolved, no config may be published: a config written without
// the entry would let a backend that relies on it fall back to another
// credential, or to no auth at all. The failing entry must still be named in
// status, so the refusal is visible on the resource and not only in the
// operator log. When every failing entry references an unsupported type, the
// failure is terminal: the resource reports Failed with Ready=False and the
// reconcile is not retried. Any other failure is returned for a retry.
func TestEnsureVmcpConfigConfigMap_UnresolvedDeclaredOutgoingAuth(t *testing.T) {
	t.Parallel()

	const (
		defaultCondition = "DefaultAuthConfig"
		backendCondition = "BackendAuthConfig-b1"
	)
	defaultRef := func(name string) *mcpv1beta1.BackendAuthConfig {
		ref := externalAuthRef(name)
		return &ref
	}

	tests := []struct {
		name         string
		outgoingAuth *mcpv1beta1.OutgoingAuthConfig
		// wantFailed is the condition that must name the unresolved entry.
		wantFailed string
		wantReason string
		// wantValid lists the entries that did resolve. They are reported True
		// next to the failing one, so the status says exactly what is wrong.
		wantValid []string
		// wantTerminal is set when the failure can only heal through a spec or
		// referenced config change, and must be reported as a SpecValidationError.
		wantTerminal bool
	}{
		{
			name: "discovered mode, default of an unsupported type",
			outgoingAuth: &mcpv1beta1.OutgoingAuthConfig{
				Source:  "discovered",
				Default: defaultRef("bearer-auth"),
			},
			wantFailed:   defaultCondition,
			wantReason:   mcpv1beta1.ConditionReasonUnsupportedAuthType,
			wantTerminal: true,
		},
		{
			name: "discovered mode, declared backend of an unsupported type",
			outgoingAuth: &mcpv1beta1.OutgoingAuthConfig{
				Source:   "discovered",
				Default:  defaultRef("te-auth"),
				Backends: map[string]mcpv1beta1.BackendAuthConfig{"b1": externalAuthRef("bearer-auth")},
			},
			wantFailed:   backendCondition,
			wantReason:   mcpv1beta1.ConditionReasonUnsupportedAuthType,
			wantValid:    []string{defaultCondition},
			wantTerminal: true,
		},
		{
			name: "discovered mode, default references a missing config",
			outgoingAuth: &mcpv1beta1.OutgoingAuthConfig{
				Source:  "discovered",
				Default: defaultRef("does-not-exist"),
			},
			wantFailed: defaultCondition,
			wantReason: "ConversionFailed",
		},
		{
			name: "inline mode, default of an unsupported type",
			outgoingAuth: &mcpv1beta1.OutgoingAuthConfig{
				Source:  "inline",
				Default: defaultRef("bearer-auth"),
			},
			wantFailed:   defaultCondition,
			wantReason:   mcpv1beta1.ConditionReasonUnsupportedAuthType,
			wantTerminal: true,
		},
		{
			name: "inline mode, declared backend of an unsupported type",
			outgoingAuth: &mcpv1beta1.OutgoingAuthConfig{
				Source:   "inline",
				Default:  defaultRef("te-auth"),
				Backends: map[string]mcpv1beta1.BackendAuthConfig{"b1": externalAuthRef("bearer-auth")},
			},
			wantFailed:   backendCondition,
			wantReason:   mcpv1beta1.ConditionReasonUnsupportedAuthType,
			wantValid:    []string{defaultCondition},
			wantTerminal: true,
		},
		{
			// One unsupported entry next to one that may still appear: the
			// missing config can heal without a spec change, so keep retrying.
			name: "inline mode, unsupported default and a backend referencing a missing config",
			outgoingAuth: &mcpv1beta1.OutgoingAuthConfig{
				Source:   "inline",
				Default:  defaultRef("bearer-auth"),
				Backends: map[string]mcpv1beta1.BackendAuthConfig{"b1": externalAuthRef("does-not-exist")},
			},
			wantFailed: defaultCondition,
			wantReason: mcpv1beta1.ConditionReasonUnsupportedAuthType,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			testScheme := testutil.NewScheme(t)
			mcpGroup, supported, unsupported := declaredOutgoingAuthFixtures()
			vmcpServer := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{Type: "anonymous"}),
				v1beta1test.WithVMCPOutgoingAuth(tt.outgoingAuth),
				v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
					v.Generation = 2
				}),
			)
			fakeClient := fake.NewClientBuilder().
				WithScheme(testScheme).
				WithObjects(vmcpServer, mcpGroup, supported, unsupported).
				Build()
			reconciler := &VirtualMCPServerReconciler{Client: fakeClient, Scheme: testScheme}

			workloadDiscoverer := workloads.NewK8SDiscovererWithClient(fakeClient, vmcpServer.Namespace)
			workloadNames, err := workloadDiscoverer.ListWorkloadsInGroup(ctx, vmcpServer.ResolveGroupName())
			require.NoError(t, err)

			statusCollector := virtualmcpserverstatus.NewStatusManager(vmcpServer)
			err = reconciler.ensureVmcpConfigConfigMap(ctx, vmcpServer, workloadNames, nil, statusCollector)
			require.Error(t, err, "an unresolved declared entry must fail the config build")
			var specErr *SpecValidationError
			require.Equal(t, tt.wantTerminal, stderrors.As(err, &specErr),
				"terminal failures must be a SpecValidationError and others must not, got %T: %v", err, err)

			configMap := &corev1.ConfigMap{}
			err = fakeClient.Get(ctx, types.NamespacedName{
				Name:      vmcpConfigMapName("test-vmcp"),
				Namespace: "default",
			}, configMap)
			require.True(t, apierrors.IsNotFound(err),
				"no config may be published while a declared entry is unresolved, got: %v", err)

			_ = statusCollector.UpdateStatus(ctx, &vmcpServer.Status)
			failed := meta.FindStatusCondition(vmcpServer.Status.Conditions, tt.wantFailed)
			require.NotNil(t, failed, "the unresolved entry must be reported in status")
			assert.Equal(t, metav1.ConditionFalse, failed.Status)
			assert.Equal(t, tt.wantReason, failed.Reason)
			for _, conditionType := range tt.wantValid {
				valid := meta.FindStatusCondition(vmcpServer.Status.Conditions, conditionType)
				require.NotNil(t, valid, "%s resolved and must be reported", conditionType)
				assert.Equal(t, metav1.ConditionTrue, valid.Status)
			}

			ready := meta.FindStatusCondition(vmcpServer.Status.Conditions, mcpv1beta1.ConditionTypeVirtualMCPServerReady)
			if !tt.wantTerminal {
				assert.NotEqual(t, mcpv1beta1.VirtualMCPServerPhaseFailed, vmcpServer.Status.Phase,
					"a retryable failure must not be reported as terminal")
				return
			}
			assert.Equal(t, mcpv1beta1.VirtualMCPServerPhaseFailed, vmcpServer.Status.Phase)
			assert.Equal(t, specErr.Message, vmcpServer.Status.Message)
			assert.Contains(t, vmcpServer.Status.Message, "bearerToken")
			assert.Equal(t, int64(2), vmcpServer.Status.ObservedGeneration)
			require.NotNil(t, ready, "a terminal failure must be reflected in Ready")
			assert.Equal(t, metav1.ConditionFalse, ready.Status)
			assert.Equal(t, mcpv1beta1.ConditionReasonUnsupportedAuthType, ready.Reason)
		})
	}
}

// TestEnsureVmcpConfigConfigMap_UnresolvedDeclaredOutgoingAuthKeepsPublishedConfig
// covers the same refusal for a VirtualMCPServer that is already serving. When
// its declared default stops resolving, the published config must stay exactly
// as it was: rewriting it without the default would silently downgrade every
// backend that relies on it.
func TestEnsureVmcpConfigConfigMap_UnresolvedDeclaredOutgoingAuthKeepsPublishedConfig(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	testScheme := testutil.NewScheme(t)
	mcpGroup, supported, _ := declaredOutgoingAuthFixtures()
	defaultRef := externalAuthRef(supported.Name)
	vmcpServer := v1beta1test.NewVirtualMCPServer("test-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{Type: "anonymous"}),
		v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
			Source:  "discovered",
			Default: &defaultRef,
		}),
	)
	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(vmcpServer, mcpGroup, supported).
		Build()
	reconciler := &VirtualMCPServerReconciler{Client: fakeClient, Scheme: testScheme}

	workloadDiscoverer := workloads.NewK8SDiscovererWithClient(fakeClient, vmcpServer.Namespace)
	workloadNames, err := workloadDiscoverer.ListWorkloadsInGroup(ctx, vmcpServer.ResolveGroupName())
	require.NoError(t, err)
	configMapKey := types.NamespacedName{Name: vmcpConfigMapName("test-vmcp"), Namespace: "default"}

	// The default resolves: the config is published with it.
	require.NoError(t, reconciler.ensureVmcpConfigConfigMap(
		ctx, vmcpServer, workloadNames, nil, virtualmcpserverstatus.NewStatusManager(vmcpServer)))
	published := &corev1.ConfigMap{}
	require.NoError(t, fakeClient.Get(ctx, configMapKey, published))
	var publishedConfig vmcpconfig.Config
	require.NoError(t, yaml.Unmarshal([]byte(published.Data["config.yaml"]), &publishedConfig))
	require.NotNil(t, publishedConfig.OutgoingAuth)
	require.NotNil(t, publishedConfig.OutgoingAuth.Default)
	require.Equal(t, "token_exchange", publishedConfig.OutgoingAuth.Default.Type)

	// The referenced config is then edited to a type vMCP cannot use.
	edited := &mcpv1beta1.MCPExternalAuthConfig{}
	require.NoError(t, fakeClient.Get(ctx, client.ObjectKeyFromObject(supported), edited))
	edited.Spec = mcpv1beta1.MCPExternalAuthConfigSpec{
		Type: mcpv1beta1.ExternalAuthTypeBearerToken,
		BearerToken: &mcpv1beta1.BearerTokenConfig{
			TokenSecretRef: &mcpv1beta1.SecretKeyRef{Name: "token-secret", Key: "token"},
		},
	}
	require.NoError(t, fakeClient.Update(ctx, edited))

	statusCollector := virtualmcpserverstatus.NewStatusManager(vmcpServer)
	err = reconciler.ensureVmcpConfigConfigMap(ctx, vmcpServer, workloadNames, nil, statusCollector)
	var specErr *SpecValidationError
	require.ErrorAs(t, err, &specErr, "an unsupported default is terminal and must not be retried")

	current := &corev1.ConfigMap{}
	require.NoError(t, fakeClient.Get(ctx, configMapKey, current))
	assert.Equal(t, published.ResourceVersion, current.ResourceVersion,
		"the published config must not be rewritten")
	assert.Equal(t, published.Data, current.Data,
		"the published config must keep the default it was serving with")
	assert.Equal(t, published.Annotations[checksum.ContentChecksumAnnotation],
		current.Annotations[checksum.ContentChecksumAnnotation],
		"an unchanged checksum means no rollout is triggered")

	_ = statusCollector.UpdateStatus(ctx, &vmcpServer.Status)
	failed := meta.FindStatusCondition(vmcpServer.Status.Conditions, "DefaultAuthConfig")
	require.NotNil(t, failed, "the unresolved default must be reported in status")
	assert.Equal(t, metav1.ConditionFalse, failed.Status)
	assert.Equal(t, mcpv1beta1.ConditionReasonUnsupportedAuthType, failed.Reason)
	assert.Equal(t, mcpv1beta1.VirtualMCPServerPhaseFailed, vmcpServer.Status.Phase,
		"the resource must not claim to serve the new generation while the old config is published")
}

// TestUnsupportedDeclaredAuthMessage covers which outgoing auth failures make
// the config build terminal: only declared entries count, and every one of
// them must reference an unsupported type.
func TestUnsupportedDeclaredAuthMessage(t *testing.T) {
	t.Parallel()

	unsupported := func(authType mcpv1beta1.ExternalAuthType) error {
		return fmt.Errorf("failed to convert backend auth config: %w",
			&externalauthsupport.UnsupportedTypeError{
				Consumer: externalauthsupport.ConsumerVirtualMCPServer,
				AuthType: authType,
			})
	}
	defaultErr := func(err error) AuthConfigError {
		return AuthConfigError{Context: authContextDefault, Error: err}
	}
	backendErr := func(name string, err error) AuthConfigError {
		return AuthConfigError{Context: authContextBackendPrefix + name, BackendName: name, Error: err}
	}
	discoveredErr := func(name string, err error) AuthConfigError {
		return AuthConfigError{Context: authContextDiscoveredPrefix + name, BackendName: name, Error: err}
	}
	missing := stderrors.New("failed to get MCPExternalAuthConfig default/missing: not found")

	tests := []struct {
		name       string
		authErrors []AuthConfigError
		// wantEntries is empty when the failure is not terminal.
		wantEntries string
	}{
		{
			name: "no failures",
		},
		{
			name:        "unsupported default",
			authErrors:  []AuthConfigError{defaultErr(unsupported(mcpv1beta1.ExternalAuthTypeBearerToken))},
			wantEntries: "default (bearerToken)",
		},
		{
			name: "unsupported default and backends are listed in a stable order",
			authErrors: []AuthConfigError{
				defaultErr(unsupported(mcpv1beta1.ExternalAuthTypeBearerToken)),
				backendErr("zeta", unsupported(mcpv1beta1.ExternalAuthTypeBearerToken)),
				backendErr("alpha", unsupported(mcpv1beta1.ExternalAuthTypeEmbeddedAuthServer)),
			},
			wantEntries: "backends.alpha (embeddedAuthServer), backends.zeta (bearerToken), default (bearerToken)",
		},
		{
			name:       "declared failure with another cause",
			authErrors: []AuthConfigError{defaultErr(missing)},
		},
		{
			name: "unsupported entry next to a failure with another cause",
			authErrors: []AuthConfigError{
				defaultErr(unsupported(mcpv1beta1.ExternalAuthTypeBearerToken)),
				backendErr("b1", missing),
			},
		},
		{
			name:       "only discovered failures",
			authErrors: []AuthConfigError{discoveredErr("b1", unsupported(mcpv1beta1.ExternalAuthTypeBearerToken))},
		},
		{
			name: "discovered failure with another cause does not block a terminal declared one",
			authErrors: []AuthConfigError{
				backendErr("b1", unsupported(mcpv1beta1.ExternalAuthTypeBearerToken)),
				discoveredErr("b2", missing),
			},
			wantEntries: "backends.b1 (bearerToken)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			message := unsupportedDeclaredAuthMessage(tt.authErrors)
			if tt.wantEntries == "" {
				assert.Empty(t, message)
				return
			}
			assert.Contains(t, message, ": "+tt.wantEntries+";")
		})
	}
}

// TestConvertBackendsToStaticBackends_WithCABundlePathMap tests that CA bundle paths
// are correctly set on StaticBackendConfig when the caBundlePathMap is populated.
func TestConvertBackendsToStaticBackends_WithCABundlePathMap(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		backends         []vmcp.Backend
		transportMap     map[string]string
		caBundlePathMap  map[string]string
		expectedCount    int
		validateBackends func(t *testing.T, configs []vmcpconfig.StaticBackendConfig)
	}{
		{
			name: "backend with CA bundle path gets it set",
			backends: []vmcp.Backend{
				{Name: "entry-with-ca", BaseURL: "https://mcp.example.com"},
			},
			transportMap:    map[string]string{"entry-with-ca": "streamable-http"},
			caBundlePathMap: map[string]string{"entry-with-ca": "/etc/toolhive/ca-bundles/entry-with-ca/ca.crt"},
			expectedCount:   1,
			validateBackends: func(t *testing.T, configs []vmcpconfig.StaticBackendConfig) {
				t.Helper()
				assert.Equal(t, "/etc/toolhive/ca-bundles/entry-with-ca/ca.crt", configs[0].CABundlePath)
			},
		},
		{
			name: "backend without CA bundle path has empty CABundlePath",
			backends: []vmcp.Backend{
				{Name: "server1", BaseURL: "http://server1:8080"},
			},
			transportMap:    map[string]string{"server1": "streamable-http"},
			caBundlePathMap: map[string]string{},
			expectedCount:   1,
			validateBackends: func(t *testing.T, configs []vmcpconfig.StaticBackendConfig) {
				t.Helper()
				assert.Empty(t, configs[0].CABundlePath)
			},
		},
		{
			name: "mixed backends with and without CA bundles",
			backends: []vmcp.Backend{
				{Name: "entry-with-ca", BaseURL: "https://mcp.example.com"},
				{Name: "regular-server", BaseURL: "http://server:8080"},
				{Name: "another-entry", BaseURL: "https://mcp2.example.com"},
			},
			transportMap: map[string]string{
				"entry-with-ca":  "streamable-http",
				"regular-server": "streamable-http",
				"another-entry":  "sse",
			},
			caBundlePathMap: map[string]string{
				"entry-with-ca": "/etc/toolhive/ca-bundles/entry-with-ca/ca.crt",
			},
			expectedCount: 3,
			validateBackends: func(t *testing.T, configs []vmcpconfig.StaticBackendConfig) {
				t.Helper()
				for _, cfg := range configs {
					switch cfg.Name {
					case "entry-with-ca":
						assert.Equal(t, "/etc/toolhive/ca-bundles/entry-with-ca/ca.crt", cfg.CABundlePath)
					case "regular-server", "another-entry":
						assert.Empty(t, cfg.CABundlePath)
					}
				}
			},
		},
		{
			name: "backend without URL is skipped",
			backends: []vmcp.Backend{
				{Name: "no-url", BaseURL: ""},
				{Name: "has-url", BaseURL: "http://server:8080"},
			},
			transportMap:    map[string]string{"no-url": "streamable-http", "has-url": "streamable-http"},
			caBundlePathMap: map[string]string{},
			expectedCount:   1,
			validateBackends: func(t *testing.T, configs []vmcpconfig.StaticBackendConfig) {
				t.Helper()
				assert.Equal(t, "has-url", configs[0].Name)
			},
		},
		{
			name: "backend without transport is skipped",
			backends: []vmcp.Backend{
				{Name: "no-transport", BaseURL: "http://server:8080"},
				{Name: "has-transport", BaseURL: "http://server:8081"},
			},
			transportMap:    map[string]string{"has-transport": "streamable-http"},
			caBundlePathMap: map[string]string{},
			expectedCount:   1,
			validateBackends: func(t *testing.T, configs []vmcpconfig.StaticBackendConfig) {
				t.Helper()
				assert.Equal(t, "has-transport", configs[0].Name)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result := convertBackendsToStaticBackends(t.Context(), tt.backends, tt.transportMap, tt.caBundlePathMap, nil)
			assert.Len(t, result, tt.expectedCount)

			if tt.validateBackends != nil {
				tt.validateBackends(t, result)
			}
		})
	}
}

// TestBuildCABundlePathMap tests that the CA bundle path map is correctly built
// from MCPServerEntry workloads that have caBundleRef configured.
func TestBuildCABundlePathMap(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		entries        []mcpv1beta1.MCPServerEntry
		typedWorkloads []workloads.TypedWorkload
		expectedMap    map[string]string
	}{
		{
			name:    "no MCPServerEntry workloads yields empty map",
			entries: nil,
			typedWorkloads: []workloads.TypedWorkload{
				{Name: "server1", Type: workloads.WorkloadTypeMCPServer},
			},
			expectedMap: map[string]string{},
		},
		{
			name: "entry without caBundleRef is not in map",
			entries: []mcpv1beta1.MCPServerEntry{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "entry-no-ca", Namespace: "default"},
					Spec: mcpv1beta1.MCPServerEntrySpec{
						RemoteURL: "https://mcp.example.com",
						Transport: "streamable-http",
						GroupRef:  &mcpv1beta1.MCPGroupRef{Name: "test-group"},
					},
				},
			},
			typedWorkloads: []workloads.TypedWorkload{
				{Name: "entry-no-ca", Type: workloads.WorkloadTypeMCPServerEntry},
			},
			expectedMap: map[string]string{},
		},
		{
			name: "entry with caBundleRef using default key",
			entries: []mcpv1beta1.MCPServerEntry{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "entry-with-ca", Namespace: "default"},
					Spec: mcpv1beta1.MCPServerEntrySpec{
						RemoteURL: "https://mcp.example.com",
						Transport: "streamable-http",
						GroupRef:  &mcpv1beta1.MCPGroupRef{Name: "test-group"},
						CABundleRef: &mcpv1beta1.CABundleSource{
							ConfigMapRef: &corev1.ConfigMapKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{Name: "ca-cm"},
							},
						},
					},
				},
			},
			typedWorkloads: []workloads.TypedWorkload{
				{Name: "entry-with-ca", Type: workloads.WorkloadTypeMCPServerEntry},
			},
			expectedMap: map[string]string{
				"entry-with-ca": "/etc/toolhive/ca-bundles/entry-with-ca/ca.crt",
			},
		},
		{
			name: "entry with caBundleRef using custom key",
			entries: []mcpv1beta1.MCPServerEntry{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "custom-entry", Namespace: "default"},
					Spec: mcpv1beta1.MCPServerEntrySpec{
						RemoteURL: "https://mcp.example.com",
						Transport: "streamable-http",
						GroupRef:  &mcpv1beta1.MCPGroupRef{Name: "test-group"},
						CABundleRef: &mcpv1beta1.CABundleSource{
							ConfigMapRef: &corev1.ConfigMapKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{Name: "ca-cm"},
								Key:                  "custom-cert.pem",
							},
						},
					},
				},
			},
			typedWorkloads: []workloads.TypedWorkload{
				{Name: "custom-entry", Type: workloads.WorkloadTypeMCPServerEntry},
			},
			expectedMap: map[string]string{
				"custom-entry": "/etc/toolhive/ca-bundles/custom-entry/custom-cert.pem",
			},
		},
		{
			name: "mixed workloads only includes entries with caBundleRef",
			entries: []mcpv1beta1.MCPServerEntry{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "entry-with-ca", Namespace: "default"},
					Spec: mcpv1beta1.MCPServerEntrySpec{
						RemoteURL: "https://mcp.example.com",
						Transport: "streamable-http",
						GroupRef:  &mcpv1beta1.MCPGroupRef{Name: "test-group"},
						CABundleRef: &mcpv1beta1.CABundleSource{
							ConfigMapRef: &corev1.ConfigMapKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{Name: "ca-cm"},
							},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Name: "entry-no-ca", Namespace: "default"},
					Spec: mcpv1beta1.MCPServerEntrySpec{
						RemoteURL: "https://mcp2.example.com",
						Transport: "sse",
						GroupRef:  &mcpv1beta1.MCPGroupRef{Name: "test-group"},
					},
				},
			},
			typedWorkloads: []workloads.TypedWorkload{
				{Name: "server1", Type: workloads.WorkloadTypeMCPServer},
				{Name: "entry-with-ca", Type: workloads.WorkloadTypeMCPServerEntry},
				{Name: "entry-no-ca", Type: workloads.WorkloadTypeMCPServerEntry},
			},
			expectedMap: map[string]string{
				"entry-with-ca": "/etc/toolhive/ca-bundles/entry-with-ca/ca.crt",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)

			objs := make([]client.Object, 0, len(tt.entries))
			for i := range tt.entries {
				objs = append(objs, &tt.entries[i])
			}

			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(objs...).
				Build()

			r := &VirtualMCPServerReconciler{
				Client: fakeClient,
				Scheme: scheme,
			}

			result, err := r.buildCABundlePathMap(t.Context(), "default", tt.typedWorkloads)
			require.NoError(t, err)
			assert.Equal(t, tt.expectedMap, result)
		})
	}
}

// The ConfigMap is rebuilt on every reconcile, so embedding-service warnings
// must fire once per spec change rather than once per loop.
func TestEmbeddingServiceWarningsEmitOncePerGeneration(t *testing.T) {
	t.Parallel()

	const (
		namespace = "default"
		manualURL = "http://manual-embedding.default.svc.cluster.local:8080"
		refName   = "shared-embedding"
		refURL    = "http://shared-embedding.default.svc.cluster.local:9090"
	)

	drainEvents := func(recorder *events.FakeRecorder) []string {
		var emitted []string
		for {
			select {
			case event := <-recorder.Events:
				emitted = append(emitted, event)
			default:
				return emitted
			}
		}
	}

	tests := []struct {
		name    string
		vmcp    *mcpv1beta1.VirtualMCPServer
		objects []client.Object
		config  *vmcpconfig.Config
		reason  string
	}{
		{
			name: "manual embedding service without a ref",
			vmcp: v1beta1test.NewVirtualMCPServer("manual-embedding", namespace),
			config: &vmcpconfig.Config{
				Optimizer: &vmcpconfig.OptimizerConfig{EmbeddingService: manualURL},
			},
			reason: "EmbeddingServiceManual",
		},
		{
			name: "ref overrides a manual embedding service",
			vmcp: v1beta1test.NewVirtualMCPServer("ref-embedding", namespace,
				v1beta1test.WithVMCPEmbeddingServerRef(refName)),
			objects: []client.Object{
				v1beta1test.NewEmbeddingServer(refName, namespace,
					v1beta1test.WithEmbeddingStatus(mcpv1beta1.EmbeddingServerStatus{URL: refURL}),
				),
			},
			config: &vmcpconfig.Config{
				Optimizer: &vmcpconfig.OptimizerConfig{EmbeddingService: manualURL},
			},
			reason: "EmbeddingServiceOverridden",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// The spec changed since the last observed generation.
			tt.vmcp.Generation = 2
			tt.vmcp.Status.ObservedGeneration = 1

			recorder := events.NewFakeRecorder(10)
			r, _ := newTestVirtualMCPServerReconciler(t, tt.objects...)
			r.Recorder = recorder

			require.NoError(t, r.populateOptimizerEmbeddingService(t.Context(), tt.vmcp, tt.config))
			emitted := drainEvents(recorder)
			require.Len(t, emitted, 1, "a spec change should warn once")
			assert.Contains(t, emitted[0], tt.reason)

			// The reconcile applies status, so a rebuild of the same ConfigMap
			// at the same generation must stay silent.
			tt.vmcp.Status.ObservedGeneration = tt.vmcp.Generation
			require.NoError(t, r.populateOptimizerEmbeddingService(t.Context(), tt.vmcp, tt.config))
			assert.Empty(t, drainEvents(recorder), "an unchanged spec must not warn again")

			// A later spec change bumps the generation, so the warning is news
			// again.
			tt.vmcp.Generation++
			require.NoError(t, r.populateOptimizerEmbeddingService(t.Context(), tt.vmcp, tt.config))
			assert.Len(t, drainEvents(recorder), 1)
		})
	}
}
