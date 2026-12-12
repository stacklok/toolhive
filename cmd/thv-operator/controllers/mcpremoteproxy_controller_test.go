// Copyright 2025 Stacklok, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package controllers

import (
	"context"
	stderrors "errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1/v1beta1test"
	"github.com/stacklok/toolhive/cmd/thv-operator/internal/testutil"
	ctrlutil "github.com/stacklok/toolhive/cmd/thv-operator/pkg/controllerutil"
	"github.com/stacklok/toolhive/pkg/auth/obo"
)

// TestMCPRemoteProxyValidateSpec tests the spec validation logic
func TestMCPRemoteProxyValidateSpec(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		proxy       *mcpv1beta1.MCPRemoteProxy
		expectError bool
		errContains string
	}{
		{
			name:        "valid spec",
			proxy:       v1beta1test.NewMCPRemoteProxy("valid-proxy", "default", v1beta1test.WithRemoteProxyURL("https://mcp.salesforce.com")),
			expectError: false,
		},
		{
			name: "missing remote URL",
			proxy: v1beta1test.NewMCPRemoteProxy("no-url-proxy", "default",
				v1beta1test.WithRemoteProxyURL("")),
			expectError: true,
			errContains: "remote URL must not be empty",
		},
		// Note: "missing OIDC config" test removed - OIDCConfig is now a required value type
		// with kubebuilder:validation:Required, so the API server prevents resources without it
		{
			name: "with valid external auth config",
			proxy: v1beta1test.NewMCPRemoteProxy("external-auth-proxy", "default",
				v1beta1test.WithRemoteProxyExternalAuthConfigRef("exchange-config")),
			expectError: true,
			errContains: "failed to validate external auth config",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)
			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithRuntimeObjects(tt.proxy).
				Build()

			reconciler := &MCPRemoteProxyReconciler{
				Client: fakeClient,
				Scheme: scheme,
			}

			err := reconciler.validateSpec(context.TODO(), tt.proxy)

			if tt.expectError {
				assert.Error(t, err)
				if tt.errContains != "" {
					assert.Contains(t, err.Error(), tt.errContains)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// TestMCPRemoteProxyReconcile_CreateResources tests the reconciliation creates all necessary resources
func TestMCPRemoteProxyReconcile_CreateResources(t *testing.T) {
	t.Parallel()

	proxy := v1beta1test.NewMCPRemoteProxy("test-proxy", "test-ns",
		v1beta1test.WithRemoteProxyURL("https://mcp.salesforce.com"))

	scheme := testutil.NewScheme(t)
	// Add RBAC types to scheme
	_ = rbacv1.AddToScheme(scheme)
	_ = appsv1.AddToScheme(scheme)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithRuntimeObjects(proxy).
		WithStatusSubresource(proxy).
		Build()

	reconciler := &MCPRemoteProxyReconciler{
		Client:           fakeClient,
		Scheme:           scheme,
		PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
	}

	ctx := context.TODO()
	req := ctrl.Request{
		NamespacedName: types.NamespacedName{
			Name:      proxy.Name,
			Namespace: proxy.Namespace,
		},
	}

	// First reconcile should create resources
	result, err := reconciler.Reconcile(ctx, req)
	require.NoError(t, err)
	// Result should not request immediate requeue
	assert.Equal(t, int64(0), result.RequeueAfter.Nanoseconds())

	// Verify ServiceAccount was created
	sa := &corev1.ServiceAccount{}
	err = fakeClient.Get(ctx, types.NamespacedName{
		Name:      proxyRunnerServiceAccountNameForRemoteProxy(proxy.Name),
		Namespace: proxy.Namespace,
	}, sa)
	assert.NoError(t, err, "ServiceAccount should be created")

	// Verify Role was created
	role := &rbacv1.Role{}
	err = fakeClient.Get(ctx, types.NamespacedName{
		Name:      proxyRunnerServiceAccountNameForRemoteProxy(proxy.Name),
		Namespace: proxy.Namespace,
	}, role)
	assert.NoError(t, err, "Role should be created")

	// Verify RoleBinding was created
	rb := &rbacv1.RoleBinding{}
	err = fakeClient.Get(ctx, types.NamespacedName{
		Name:      proxyRunnerServiceAccountNameForRemoteProxy(proxy.Name),
		Namespace: proxy.Namespace,
	}, rb)
	assert.NoError(t, err, "RoleBinding should be created")

	// Verify RunConfig ConfigMap was created
	cm := &corev1.ConfigMap{}
	err = fakeClient.Get(ctx, types.NamespacedName{
		Name:      fmt.Sprintf("%s-runconfig", proxy.Name),
		Namespace: proxy.Namespace,
	}, cm)
	assert.NoError(t, err, "RunConfig ConfigMap should be created")

	// Verify Deployment was created
	deployment := &appsv1.Deployment{}
	err = fakeClient.Get(ctx, types.NamespacedName{
		Name:      proxy.Name,
		Namespace: proxy.Namespace,
	}, deployment)
	assert.NoError(t, err, "Deployment should be created")

	// Verify Service was created
	svc := &corev1.Service{}
	err = fakeClient.Get(ctx, types.NamespacedName{
		Name:      createProxyServiceName(proxy.Name),
		Namespace: proxy.Namespace,
	}, svc)
	assert.NoError(t, err, "Service should be created")
}

// TestMCPRemoteProxyReconcile_NotFound tests reconciliation when resource is not found
func TestMCPRemoteProxyReconcile_NotFound(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		Build()

	reconciler := &MCPRemoteProxyReconciler{
		Client: fakeClient,
		Scheme: scheme,
	}

	req := ctrl.Request{
		NamespacedName: types.NamespacedName{
			Name:      "non-existent",
			Namespace: "default",
		},
	}

	result, err := reconciler.Reconcile(context.TODO(), req)
	assert.NoError(t, err)
	assert.Equal(t, int64(0), result.RequeueAfter.Nanoseconds())
}

// TestHandleToolConfig tests tool config reference handling
func TestHandleToolConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name               string
		proxy              *mcpv1beta1.MCPRemoteProxy
		toolConfig         *mcpv1beta1.MCPToolConfig
		interceptorFuncs   *interceptor.Funcs
		expectError        bool
		errContains        string
		expectCondition    bool
		expectedCondStatus metav1.ConditionStatus
		expectedCondReason string
	}{
		{
			name:            "no tool config reference",
			proxy:           v1beta1test.NewMCPRemoteProxy("no-tools-proxy", "default"),
			expectError:     false,
			expectCondition: false, // Condition should be removed when no reference
		},
		{
			name: "valid tool config reference",
			proxy: v1beta1test.NewMCPRemoteProxy("tools-proxy", "default",
				v1beta1test.WithRemoteProxyToolConfigRef("tool-config")),
			toolConfig: &mcpv1beta1.MCPToolConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "tool-config",
					Namespace: "default",
				},
				Spec: mcpv1beta1.MCPToolConfigSpec{
					ToolsFilter: []string{"tool1", "tool2"},
				},
				Status: mcpv1beta1.MCPToolConfigStatus{
					ConfigHash: "abc123",
				},
			},
			expectError:        false,
			expectCondition:    true,
			expectedCondStatus: metav1.ConditionTrue,
			expectedCondReason: mcpv1beta1.ConditionReasonMCPRemoteProxyToolConfigValid,
		},
		{
			name: "tool config hash update",
			proxy: v1beta1test.NewMCPRemoteProxy("tools-proxy", "default",
				v1beta1test.WithRemoteProxyToolConfigRef("tool-config"),
				v1beta1test.WithRemoteProxyStatus(mcpv1beta1.MCPRemoteProxyStatus{
					ToolConfigHash: "old-hash",
				})),
			toolConfig: &mcpv1beta1.MCPToolConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "tool-config",
					Namespace: "default",
				},
				Spec: mcpv1beta1.MCPToolConfigSpec{
					ToolsFilter: []string{"tool1", "tool2"},
				},
				Status: mcpv1beta1.MCPToolConfigStatus{
					ConfigHash: "new-hash",
				},
			},
			expectError:        false,
			expectCondition:    true,
			expectedCondStatus: metav1.ConditionTrue,
			expectedCondReason: mcpv1beta1.ConditionReasonMCPRemoteProxyToolConfigValid,
		},
		{
			name: "tool config reference removed",
			proxy: v1beta1test.NewMCPRemoteProxy("tools-proxy", "default",
				v1beta1test.WithRemoteProxyStatus(mcpv1beta1.MCPRemoteProxyStatus{
					ToolConfigHash: "old-hash",
				})),
			expectError:     false,
			expectCondition: false, // Condition should be removed when reference is removed
		},
		{
			name: "tool config not found",
			proxy: v1beta1test.NewMCPRemoteProxy("broken-proxy", "default",
				v1beta1test.WithRemoteProxyToolConfigRef("non-existent")),
			expectError:        true,
			errContains:        "not found in namespace",
			expectCondition:    true,
			expectedCondStatus: metav1.ConditionFalse,
			expectedCondReason: mcpv1beta1.ConditionReasonMCPRemoteProxyToolConfigNotFound,
		},
		{
			name: "tool config fetch error",
			proxy: v1beta1test.NewMCPRemoteProxy("error-proxy", "default",
				v1beta1test.WithRemoteProxyToolConfigRef("tool-config")),
			interceptorFuncs: &interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*mcpv1beta1.MCPToolConfig); ok {
						return fmt.Errorf("simulated API server error")
					}
					return c.Get(ctx, key, obj, opts...)
				},
			},
			expectError:        true,
			errContains:        "failed to fetch MCPToolConfig",
			expectCondition:    true,
			expectedCondStatus: metav1.ConditionFalse,
			expectedCondReason: mcpv1beta1.ConditionReasonMCPRemoteProxyToolConfigFetchError,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)
			objects := []runtime.Object{tt.proxy}
			if tt.toolConfig != nil {
				objects = append(objects, tt.toolConfig)
			}

			builder := fake.NewClientBuilder().
				WithScheme(scheme).
				WithRuntimeObjects(objects...).
				WithStatusSubresource(&mcpv1beta1.MCPRemoteProxy{})
			if tt.interceptorFuncs != nil {
				builder = builder.WithInterceptorFuncs(*tt.interceptorFuncs)
			}
			fakeClient := builder.Build()

			reconciler := &MCPRemoteProxyReconciler{
				Client: fakeClient,
				Scheme: scheme,
			}

			err := reconciler.handleToolConfig(context.TODO(), tt.proxy)

			if tt.expectError {
				assert.Error(t, err)
				if tt.errContains != "" {
					assert.Contains(t, err.Error(), tt.errContains)
				}

				// Verify condition on in-memory object for error cases
				if tt.expectCondition {
					cond := meta.FindStatusCondition(tt.proxy.Status.Conditions,
						mcpv1beta1.ConditionTypeMCPRemoteProxyToolConfigValidated)
					assert.NotNil(t, cond, "ToolConfigValidated condition should be set")
					if cond != nil {
						assert.Equal(t, tt.expectedCondStatus, cond.Status,
							"Condition status should match expected")
						assert.Equal(t, tt.expectedCondReason, cond.Reason,
							"Condition reason should match expected")
					}
				}
			} else {
				assert.NoError(t, err)

				// Verify status updates
				updatedProxy := &mcpv1beta1.MCPRemoteProxy{}
				err := fakeClient.Get(context.TODO(), client.ObjectKey{
					Name:      tt.proxy.Name,
					Namespace: tt.proxy.Namespace,
				}, updatedProxy)
				assert.NoError(t, err)

				if tt.toolConfig != nil && tt.proxy.Spec.ToolConfigRef != nil {
					// Hash should be set to the tool config's hash
					assert.Equal(t, tt.toolConfig.Status.ConfigHash, updatedProxy.Status.ToolConfigHash,
						"Status hash should be updated to match tool config")
				} else if tt.proxy.Spec.ToolConfigRef == nil && tt.proxy.Status.ToolConfigHash != "" {
					// Hash should be cleared when reference is removed
					assert.Empty(t, updatedProxy.Status.ToolConfigHash,
						"Status hash should be cleared when reference is removed")
				}

				// Verify condition (check in-memory object since conditions are set there)
				if tt.expectCondition {
					cond := meta.FindStatusCondition(tt.proxy.Status.Conditions,
						mcpv1beta1.ConditionTypeMCPRemoteProxyToolConfigValidated)
					assert.NotNil(t, cond, "ToolConfigValidated condition should be set")
					if cond != nil {
						assert.Equal(t, tt.expectedCondStatus, cond.Status,
							"Condition status should match expected")
						assert.Equal(t, tt.expectedCondReason, cond.Reason,
							"Condition reason should match expected")
					}
				} else {
					cond := meta.FindStatusCondition(tt.proxy.Status.Conditions,
						mcpv1beta1.ConditionTypeMCPRemoteProxyToolConfigValidated)
					assert.Nil(t, cond, "ToolConfigValidated condition should not be set when no reference")
				}
			}
		})
	}
}

// TestHandleExternalAuthConfig tests external auth config reference handling
func TestHandleExternalAuthConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                string
		proxy               *mcpv1beta1.MCPRemoteProxy
		externalAuth        *mcpv1beta1.MCPExternalAuthConfig
		interceptorFuncs    *interceptor.Funcs
		expectError         bool
		expectValidationErr bool // the error must be a terminal *obo.ValidationError
		errContains         string
		expectCondition     bool
		expectedCondStatus  metav1.ConditionStatus
		expectedCondReason  string
		expectedCondMessage string // when set, asserts the condition's Message verbatim
	}{
		{
			name:            "no external auth reference",
			proxy:           v1beta1test.NewMCPRemoteProxy("no-auth-proxy", "default"),
			expectError:     false,
			expectCondition: false, // Condition should be removed when no reference
		},
		{
			name: "valid external auth reference",
			proxy: v1beta1test.NewMCPRemoteProxy("auth-proxy", "default",
				v1beta1test.WithRemoteProxyExternalAuthConfigRef("auth-config")),
			externalAuth: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "auth-config",
					Namespace: "default",
				},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
					TokenExchange: &mcpv1beta1.TokenExchangeConfig{
						TokenURL: "https://keycloak.com/token",
						ClientID: "client-id",
						ClientSecretRef: &mcpv1beta1.SecretKeyRef{
							Name: "secret",
							Key:  "key",
						},
						Audience: "api",
					},
				},
				Status: mcpv1beta1.MCPExternalAuthConfigStatus{
					ConfigHash: "xyz789",
				},
			},
			expectError:        false,
			expectCondition:    true,
			expectedCondStatus: metav1.ConditionTrue,
			expectedCondReason: mcpv1beta1.ConditionReasonMCPRemoteProxyExternalAuthConfigValid,
		},
		{
			name: "external auth config hash update",
			proxy: v1beta1test.NewMCPRemoteProxy("auth-proxy", "default",
				v1beta1test.WithRemoteProxyExternalAuthConfigRef("auth-config"),
				v1beta1test.WithRemoteProxyStatus(mcpv1beta1.MCPRemoteProxyStatus{
					ExternalAuthConfigHash: "old-hash",
				})),
			externalAuth: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "auth-config",
					Namespace: "default",
				},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
					TokenExchange: &mcpv1beta1.TokenExchangeConfig{
						TokenURL: "https://keycloak.com/token",
						ClientID: "client-id",
						ClientSecretRef: &mcpv1beta1.SecretKeyRef{
							Name: "secret",
							Key:  "key",
						},
						Audience: "api",
					},
				},
				Status: mcpv1beta1.MCPExternalAuthConfigStatus{
					ConfigHash: "new-hash",
				},
			},
			expectError:        false,
			expectCondition:    true,
			expectedCondStatus: metav1.ConditionTrue,
			expectedCondReason: mcpv1beta1.ConditionReasonMCPRemoteProxyExternalAuthConfigValid,
		},
		{
			name: "external auth config reference removed",
			proxy: v1beta1test.NewMCPRemoteProxy("auth-proxy", "default",
				v1beta1test.WithRemoteProxyStatus(mcpv1beta1.MCPRemoteProxyStatus{
					ExternalAuthConfigHash: "old-hash",
				})),
			expectError:     false,
			expectCondition: false, // Condition should be removed when reference is removed
		},
		{
			name: "external auth config not found",
			proxy: v1beta1test.NewMCPRemoteProxy("broken-proxy", "default",
				v1beta1test.WithRemoteProxyExternalAuthConfigRef("non-existent")),
			expectError:        true,
			errContains:        "not found in namespace",
			expectCondition:    true,
			expectedCondStatus: metav1.ConditionFalse,
			expectedCondReason: mcpv1beta1.ConditionReasonMCPRemoteProxyExternalAuthConfigNotFound,
		},
		{
			name: "external auth config fetch error",
			proxy: v1beta1test.NewMCPRemoteProxy("error-proxy", "default",
				v1beta1test.WithRemoteProxyExternalAuthConfigRef("auth-config")),
			interceptorFuncs: &interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*mcpv1beta1.MCPExternalAuthConfig); ok {
						return fmt.Errorf("simulated API server error")
					}
					return c.Get(ctx, key, obj, opts...)
				},
			},
			expectError:        true,
			errContains:        "failed to fetch MCPExternalAuthConfig",
			expectCondition:    true,
			expectedCondStatus: metav1.ConditionFalse,
			expectedCondReason: mcpv1beta1.ConditionReasonMCPRemoteProxyExternalAuthConfigFetchError,
		},
		{
			// Mirror added for #5347: when the referenced MCPExternalAuthConfig
			// has Status.Conditions[Valid]=False, the proxy reconciler must
			// surface a parallel ExternalAuthConfigValidated=False with the
			// same reason and message.
			name: "referenced config Valid=False is mirrored onto the proxy",
			proxy: v1beta1test.NewMCPRemoteProxy("obo-mirror-proxy", "default",
				v1beta1test.WithRemoteProxyExternalAuthConfigRef("obo-config"),
				v1beta1test.MutateRemoteProxy(func(p *mcpv1beta1.MCPRemoteProxy) {
					p.Generation = 7
				})),
			externalAuth: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "obo-config",
					Namespace: "default",
				},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeOBO,
					OBO:  &mcpv1beta1.OBOConfig{},
				},
				Status: mcpv1beta1.MCPExternalAuthConfigStatus{
					Conditions: []metav1.Condition{{
						Type:    mcpv1beta1.ConditionTypeValid,
						Status:  metav1.ConditionFalse,
						Reason:  testSourceInvalidReason,
						Message: testSourceInvalidMessage,
					}},
				},
			},
			expectError:         true,
			errContains:         testSourceInvalidReason,
			expectCondition:     true,
			expectedCondStatus:  metav1.ConditionFalse,
			expectedCondReason:  testSourceInvalidReason,
			expectedCondMessage: mirroredConditionMessage("obo-config", testSourceInvalidMessage),
		},
		{
			name: "obo config without incoming OIDC is rejected as InvalidConfig",
			proxy: v1beta1test.NewMCPRemoteProxy("obo-no-oidc-proxy", "default",
				v1beta1test.WithRemoteProxyExternalAuthConfigRef("obo-valid")),
			externalAuth: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "obo-valid", Namespace: "default"},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeOBO,
					OBO:  &mcpv1beta1.OBOConfig{},
				},
			},
			expectError:         true,
			expectValidationErr: true,
			errContains:         "requires incoming authentication",
			expectCondition:     true,
			expectedCondStatus:  metav1.ConditionFalse,
			expectedCondReason:  mcpv1beta1.ConditionReasonInvalidConfig,
			expectedCondMessage: ctrlutil.MsgOBORequiresIncomingAuth,
		},
		{
			name: "obo config with incoming OIDC is accepted",
			proxy: v1beta1test.NewMCPRemoteProxy("obo-oidc-proxy", "default",
				v1beta1test.WithRemoteProxyExternalAuthConfigRef("obo-valid"),
				v1beta1test.MutateRemoteProxy(func(p *mcpv1beta1.MCPRemoteProxy) {
					p.Spec.OIDCConfigRef = &mcpv1beta1.MCPOIDCConfigReference{Name: "oidc"}
				})),
			externalAuth: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "obo-valid", Namespace: "default"},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeOBO,
					OBO:  &mcpv1beta1.OBOConfig{},
				},
			},
			expectCondition:    true,
			expectedCondStatus: metav1.ConditionTrue,
			expectedCondReason: mcpv1beta1.ConditionReasonMCPRemoteProxyExternalAuthConfigValid,
		},
		{
			name: "embedded auth server with multiple upstreams rejected",
			proxy: v1beta1test.NewMCPRemoteProxy("multi-upstream-proxy", "default",
				v1beta1test.WithRemoteProxyExternalAuthConfigRef("multi-upstream-config")),
			externalAuth: &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "multi-upstream-config",
					Namespace: "default",
				},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeEmbeddedAuthServer,
					EmbeddedAuthServer: &mcpv1beta1.EmbeddedAuthServerConfig{
						Issuer: "https://auth.example.com",
						UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
							{Name: "github", Type: mcpv1beta1.UpstreamProviderTypeOIDC, OIDCConfig: &mcpv1beta1.OIDCUpstreamConfig{IssuerURL: "https://github.com", ClientID: "id1"}},
							{Name: "google", Type: mcpv1beta1.UpstreamProviderTypeOIDC, OIDCConfig: &mcpv1beta1.OIDCUpstreamConfig{IssuerURL: "https://accounts.google.com", ClientID: "id2"}},
						},
					},
				},
				Status: mcpv1beta1.MCPExternalAuthConfigStatus{ConfigHash: "multi-hash"},
			},
			expectError:        true,
			errContains:        "only 1 is supported",
			expectCondition:    true,
			expectedCondStatus: metav1.ConditionFalse,
			expectedCondReason: mcpv1beta1.ConditionReasonMCPRemoteProxyExternalAuthConfigMultiUpstream,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)
			objects := []runtime.Object{tt.proxy}
			if tt.externalAuth != nil {
				objects = append(objects, tt.externalAuth)
			}

			builder := fake.NewClientBuilder().
				WithScheme(scheme).
				WithRuntimeObjects(objects...).
				WithStatusSubresource(&mcpv1beta1.MCPRemoteProxy{})
			if tt.interceptorFuncs != nil {
				builder = builder.WithInterceptorFuncs(*tt.interceptorFuncs)
			}
			fakeClient := builder.Build()

			reconciler := &MCPRemoteProxyReconciler{
				Client: fakeClient,
				Scheme: scheme,
			}

			err := reconciler.handleExternalAuthConfig(context.TODO(), tt.proxy)

			if tt.expectError {
				assert.Error(t, err)
				if tt.errContains != "" {
					assert.Contains(t, err.Error(), tt.errContains)
				}
				if tt.expectValidationErr {
					var validationErr *obo.ValidationError
					require.ErrorAs(t, err, &validationErr,
						"the rejection must be terminal so Reconcile does not requeue")
				}

				// Verify condition on in-memory object for error cases
				if tt.expectCondition {
					cond := meta.FindStatusCondition(tt.proxy.Status.Conditions,
						mcpv1beta1.ConditionTypeMCPRemoteProxyExternalAuthConfigValidated)
					assert.NotNil(t, cond, "ExternalAuthConfigValidated condition should be set")
					if cond != nil {
						assert.Equal(t, tt.expectedCondStatus, cond.Status,
							"Condition status should match expected")
						assert.Equal(t, tt.expectedCondReason, cond.Reason,
							"Condition reason should match expected")
						if tt.expectedCondMessage != "" {
							assert.Equal(t, tt.expectedCondMessage, cond.Message,
								"Condition message should match expected")
						}
						// F9: when the test fixture sets a non-zero Generation,
						// the mirror must stamp ObservedGeneration with it.
						if tt.proxy.Generation != 0 {
							assert.Equal(t, tt.proxy.Generation, cond.ObservedGeneration,
								"Condition.ObservedGeneration must match proxy.Generation")
						}
					}
				}
			} else {
				assert.NoError(t, err)

				// Verify status updates
				updatedProxy := &mcpv1beta1.MCPRemoteProxy{}
				err := fakeClient.Get(context.TODO(), client.ObjectKey{
					Name:      tt.proxy.Name,
					Namespace: tt.proxy.Namespace,
				}, updatedProxy)
				assert.NoError(t, err)

				if tt.externalAuth != nil && tt.proxy.Spec.ExternalAuthConfigRef != nil {
					// Hash should be set to the external auth config's hash
					assert.Equal(t, tt.externalAuth.Status.ConfigHash, updatedProxy.Status.ExternalAuthConfigHash,
						"Status hash should be updated to match external auth config")
				} else if tt.proxy.Spec.ExternalAuthConfigRef == nil && tt.proxy.Status.ExternalAuthConfigHash != "" {
					// Hash should be cleared when reference is removed
					assert.Empty(t, updatedProxy.Status.ExternalAuthConfigHash,
						"Status hash should be cleared when reference is removed")
				}

				// Verify condition (check in-memory object since conditions are set there)
				if tt.expectCondition {
					cond := meta.FindStatusCondition(tt.proxy.Status.Conditions,
						mcpv1beta1.ConditionTypeMCPRemoteProxyExternalAuthConfigValidated)
					assert.NotNil(t, cond, "ExternalAuthConfigValidated condition should be set")
					if cond != nil {
						assert.Equal(t, tt.expectedCondStatus, cond.Status,
							"Condition status should match expected")
						assert.Equal(t, tt.expectedCondReason, cond.Reason,
							"Condition reason should match expected")
					}
				} else {
					cond := meta.FindStatusCondition(tt.proxy.Status.Conditions,
						mcpv1beta1.ConditionTypeMCPRemoteProxyExternalAuthConfigValidated)
					assert.Nil(t, cond, "ExternalAuthConfigValidated condition should not be set when no reference")
				}
			}
		})
	}
}

// TestLabelsForMCPRemoteProxy tests label generation
func TestLabelsForMCPRemoteProxy(t *testing.T) {
	t.Parallel()

	expected := map[string]string{
		"app":                        "mcpremoteproxy",
		"app.kubernetes.io/name":     "mcpremoteproxy",
		"app.kubernetes.io/instance": "test-proxy",
		"toolhive":                   "true",
		"toolhive-name":              "test-proxy",
	}

	result := labelsForMCPRemoteProxy("test-proxy")
	assert.Equal(t, expected, result)
}

// TestServiceNameGeneration tests service name generation
func TestServiceNameGeneration(t *testing.T) {
	t.Parallel()

	tests := []struct {
		proxyName   string
		expected    string
		expectedURL string
	}{
		{
			proxyName:   "salesforce-proxy",
			expected:    "mcp-salesforce-proxy-remote-proxy",
			expectedURL: "http://mcp-salesforce-proxy-remote-proxy.default.svc.cluster.local:8080",
		},
		{
			proxyName:   "simple",
			expected:    "mcp-simple-remote-proxy",
			expectedURL: "http://mcp-simple-remote-proxy.default.svc.cluster.local:8080",
		},
	}

	for _, tt := range tests {
		t.Run(tt.proxyName, func(t *testing.T) {
			t.Parallel()

			serviceName := createProxyServiceName(tt.proxyName)
			assert.Equal(t, tt.expected, serviceName)

			serviceURL := createProxyServiceURL(tt.proxyName, "default", 8080)
			assert.Equal(t, tt.expectedURL, serviceURL)
		})
	}
}

// TestEnsureRBACResources tests RBAC resource creation
func TestEnsureRBACResources(t *testing.T) {
	t.Parallel()

	proxy := v1beta1test.NewMCPRemoteProxy("rbac-proxy", "default")

	scheme := testutil.NewScheme(t)
	// Add RBAC types to scheme
	_ = rbacv1.AddToScheme(scheme)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithRuntimeObjects(proxy).
		Build()

	reconciler := &MCPRemoteProxyReconciler{
		Client: fakeClient,
		Scheme: scheme,
	}

	err := reconciler.ensureRBACResources(context.TODO(), proxy)
	require.NoError(t, err)

	// Verify ServiceAccount
	sa := &corev1.ServiceAccount{}
	err = fakeClient.Get(context.TODO(), types.NamespacedName{
		Name:      proxyRunnerServiceAccountNameForRemoteProxy(proxy.Name),
		Namespace: proxy.Namespace,
	}, sa)
	assert.NoError(t, err)
	assert.Equal(t, proxyRunnerServiceAccountNameForRemoteProxy(proxy.Name), sa.Name)

	// Verify Role
	role := &rbacv1.Role{}
	err = fakeClient.Get(context.TODO(), types.NamespacedName{
		Name:      proxyRunnerServiceAccountNameForRemoteProxy(proxy.Name),
		Namespace: proxy.Namespace,
	}, role)
	assert.NoError(t, err)
	assert.Equal(t, remoteProxyRBACRules, role.Rules)
	assert.Empty(t, role.Rules, "a remote proxy makes no Kubernetes API calls")

	// Verify RoleBinding
	rb := &rbacv1.RoleBinding{}
	err = fakeClient.Get(context.TODO(), types.NamespacedName{
		Name:      proxyRunnerServiceAccountNameForRemoteProxy(proxy.Name),
		Namespace: proxy.Namespace,
	}, rb)
	assert.NoError(t, err)
	assert.Equal(t, proxyRunnerServiceAccountNameForRemoteProxy(proxy.Name), rb.RoleRef.Name)
}

func TestMCPRemoteProxyEnsureRBACResources_Update(t *testing.T) {
	t.Parallel()

	proxy := v1beta1test.NewMCPRemoteProxy("update-proxy", "default",
		v1beta1test.MutateRemoteProxy(func(p *mcpv1beta1.MCPRemoteProxy) {
			p.UID = "test-uid"
		}))

	scheme := testutil.NewScheme(t)
	_ = rbacv1.AddToScheme(scheme)

	saName := proxyRunnerServiceAccountNameForRemoteProxy(proxy.Name)

	// Pre-create RBAC resources with the rules earlier versions granted
	existingSA := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:            saName,
			Namespace:       proxy.Namespace,
			OwnerReferences: controlledBy(proxy, "MCPRemoteProxy"),
		},
	}
	existingRole := &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{
			Name:            saName,
			Namespace:       proxy.Namespace,
			OwnerReferences: controlledBy(proxy, "MCPRemoteProxy"),
		},
		Rules: []rbacv1.PolicyRule{
			{
				APIGroups: []string{""},
				Resources: []string{"configmaps", "secrets"},
				Verbs:     []string{"get", "list", "watch"},
			},
		},
	}
	existingRB := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:            saName,
			Namespace:       proxy.Namespace,
			OwnerReferences: controlledBy(proxy, "MCPRemoteProxy"),
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: "rbac.authorization.k8s.io",
			Kind:     "Role",
			Name:     saName,
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:      "ServiceAccount",
				Name:      saName,
				Namespace: proxy.Namespace,
			},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithRuntimeObjects(proxy, existingSA, existingRole, existingRB).
		Build()

	reconciler := &MCPRemoteProxyReconciler{
		Client: fakeClient,
		Scheme: scheme,
	}

	// Call ensureRBACResources - should update the Role with correct rules
	err := reconciler.ensureRBACResources(context.TODO(), proxy)
	require.NoError(t, err)

	// Verify Role was updated with correct rules
	role := &rbacv1.Role{}
	err = fakeClient.Get(context.TODO(), types.NamespacedName{
		Name:      saName,
		Namespace: proxy.Namespace,
	}, role)
	assert.NoError(t, err)
	assert.Empty(t, role.Rules, "Role from an earlier version should lose its rules")
}

func TestMCPRemoteProxyEnsureRBACResources_Idempotency(t *testing.T) {
	t.Parallel()

	proxy := v1beta1test.NewMCPRemoteProxy("idempotent-proxy", "default")

	scheme := testutil.NewScheme(t)
	_ = rbacv1.AddToScheme(scheme)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithRuntimeObjects(proxy).
		Build()

	reconciler := &MCPRemoteProxyReconciler{
		Client: fakeClient,
		Scheme: scheme,
	}

	// Call ensureRBACResources multiple times
	for i := 0; i < 3; i++ {
		err := reconciler.ensureRBACResources(context.TODO(), proxy)
		require.NoError(t, err, "iteration %d should succeed", i)
	}

	saName := proxyRunnerServiceAccountNameForRemoteProxy(proxy.Name)

	// Verify resources still exist with correct configuration
	sa := &corev1.ServiceAccount{}
	err := fakeClient.Get(context.TODO(), types.NamespacedName{
		Name:      saName,
		Namespace: proxy.Namespace,
	}, sa)
	assert.NoError(t, err)

	role := &rbacv1.Role{}
	err = fakeClient.Get(context.TODO(), types.NamespacedName{
		Name:      saName,
		Namespace: proxy.Namespace,
	}, role)
	assert.NoError(t, err)
	assert.Equal(t, remoteProxyRBACRules, role.Rules)

	rb := &rbacv1.RoleBinding{}
	err = fakeClient.Get(context.TODO(), types.NamespacedName{
		Name:      saName,
		Namespace: proxy.Namespace,
	}, rb)
	assert.NoError(t, err)
}

// TestMCPRemoteProxyEnsureRBACResources_CustomServiceAccount tests that RBAC resources
// are NOT created when a custom ServiceAccount is provided
func TestMCPRemoteProxyEnsureRBACResources_CustomServiceAccount(t *testing.T) {
	t.Parallel()

	proxy := v1beta1test.NewMCPRemoteProxy("custom-sa-proxy", "default",
		v1beta1test.WithRemoteProxyServiceAccount("custom-proxy-sa"))

	scheme := testutil.NewScheme(t)
	_ = rbacv1.AddToScheme(scheme)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithRuntimeObjects(proxy).
		Build()

	reconciler := &MCPRemoteProxyReconciler{
		Client: fakeClient,
		Scheme: scheme,
	}

	// Call ensureRBACResources - should return nil without creating resources
	err := reconciler.ensureRBACResources(context.TODO(), proxy)
	require.NoError(t, err)

	// Verify NO RBAC resources were created
	generatedSAName := proxyRunnerServiceAccountNameForRemoteProxy(proxy.Name)

	sa := &corev1.ServiceAccount{}
	err = fakeClient.Get(context.TODO(), types.NamespacedName{
		Name:      generatedSAName,
		Namespace: proxy.Namespace,
	}, sa)
	assert.Error(t, err, "ServiceAccount should not be created when custom ServiceAccount is provided")

	role := &rbacv1.Role{}
	err = fakeClient.Get(context.TODO(), types.NamespacedName{
		Name:      generatedSAName,
		Namespace: proxy.Namespace,
	}, role)
	assert.Error(t, err, "Role should not be created when custom ServiceAccount is provided")

	rb := &rbacv1.RoleBinding{}
	err = fakeClient.Get(context.TODO(), types.NamespacedName{
		Name:      generatedSAName,
		Namespace: proxy.Namespace,
	}, rb)
	assert.Error(t, err, "RoleBinding should not be created when custom ServiceAccount is provided")
}

// TestMCPRemoteProxyEnsureRBACResources_ImagePullSecrets verifies that
// spec.resourceOverrides.proxyDeployment.imagePullSecrets propagates to both
// the proxy-runner Deployment and ServiceAccount (regression for #5099).
func TestMCPRemoteProxyEnsureRBACResources_ImagePullSecrets(t *testing.T) {
	t.Parallel()

	proxy := v1beta1test.NewMCPRemoteProxy("pull-secrets-proxy", "default",
		v1beta1test.MutateRemoteProxy(func(p *mcpv1beta1.MCPRemoteProxy) {
			p.Spec.ResourceOverrides = &mcpv1beta1.ResourceOverrides{
				ProxyDeployment: &mcpv1beta1.ProxyDeploymentOverrides{
					ImagePullSecrets: []corev1.LocalObjectReference{
						{Name: "my-registry-secret"},
					},
				},
			}
		}))

	scheme := testutil.NewScheme(t)
	_ = rbacv1.AddToScheme(scheme)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithRuntimeObjects(proxy).
		Build()

	reconciler := &MCPRemoteProxyReconciler{
		Client:           fakeClient,
		Scheme:           scheme,
		PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
	}

	err := reconciler.ensureRBACResources(t.Context(), proxy)
	require.NoError(t, err)

	expectedSecrets := []corev1.LocalObjectReference{
		{Name: "my-registry-secret"},
	}

	// ServiceAccount must carry the image pull secrets so kubelet can pull
	// images using the SA's token reference.
	sa := &corev1.ServiceAccount{}
	err = fakeClient.Get(t.Context(), types.NamespacedName{
		Name:      proxyRunnerServiceAccountNameForRemoteProxy(proxy.Name),
		Namespace: proxy.Namespace,
	}, sa)
	require.NoError(t, err)
	assert.Equal(t, expectedSecrets, sa.ImagePullSecrets)

	// Deployment pod spec must also carry them so the pod-level setting is
	// applied even when the SA reference is overridden.
	dep := reconciler.deploymentForMCPRemoteProxy(t.Context(), proxy, "test-checksum")
	require.NotNil(t, dep)
	assert.Equal(t, expectedSecrets, dep.Spec.Template.Spec.ImagePullSecrets)
}

// TestUpdateMCPRemoteProxyStatus tests status update logic
func TestUpdateMCPRemoteProxyStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                     string
		proxy                    *mcpv1beta1.MCPRemoteProxy
		pods                     []corev1.Pod
		expectedPhase            mcpv1beta1.MCPRemoteProxyPhase
		expectedMessage          string
		expectedConditionMessage string
	}{
		{
			name:  "running pod",
			proxy: v1beta1test.NewMCPRemoteProxy("running-proxy", "default"),
			pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "running-proxy-pod",
						Namespace: "default",
						Labels:    labelsForMCPRemoteProxy("running-proxy"),
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						ContainerStatuses: []corev1.ContainerStatus{
							{Name: "proxy", Ready: true},
						},
					},
				},
			},
			expectedPhase: mcpv1beta1.MCPRemoteProxyPhaseReady,
		},
		{
			// The readiness probe is what tells us the proxy can serve traffic,
			// and the pod stays in the Running phase while it keeps failing.
			name:  "running pod with a container that is not ready",
			proxy: v1beta1test.NewMCPRemoteProxy("not-ready-proxy", "default"),
			pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "not-ready-proxy-pod",
						Namespace: "default",
						Labels:    labelsForMCPRemoteProxy("not-ready-proxy"),
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						ContainerStatuses: []corev1.ContainerStatus{
							{Name: "proxy", Ready: false},
						},
					},
				},
			},
			expectedPhase: mcpv1beta1.MCPRemoteProxyPhasePending,
		},
		{
			name:  "running pod in CrashLoopBackOff",
			proxy: v1beta1test.NewMCPRemoteProxy("crashloop-proxy", "default"),
			pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "crashloop-proxy-pod",
						Namespace: "default",
						Labels:    labelsForMCPRemoteProxy("crashloop-proxy"),
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						ContainerStatuses: []corev1.ContainerStatus{
							{
								Name:  "proxy",
								Ready: false,
								State: corev1.ContainerState{
									Waiting: &corev1.ContainerStateWaiting{
										Reason: "CrashLoopBackOff",
									},
								},
							},
						},
					},
				},
			},
			expectedPhase:            mcpv1beta1.MCPRemoteProxyPhaseFailed,
			expectedMessage:          "Remote proxy failed to start: CrashLoopBackOff",
			expectedConditionMessage: "Remote proxy failed to start: CrashLoopBackOff",
		},
		{
			// A Ready replica still serves traffic, so a second crash-looping
			// replica does not take the proxy out of the routable set. This is
			// the MCPServer verdict too (running is checked before failed).
			name:  "ready pod next to a crash-looping pod",
			proxy: v1beta1test.NewMCPRemoteProxy("mixed-ready-proxy", "default"),
			pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "mixed-ready-proxy-pod",
						Namespace: "default",
						Labels:    labelsForMCPRemoteProxy("mixed-ready-proxy"),
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						ContainerStatuses: []corev1.ContainerStatus{
							{Name: "proxy", Ready: true},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "mixed-ready-proxy-crashloop",
						Namespace: "default",
						Labels:    labelsForMCPRemoteProxy("mixed-ready-proxy"),
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						ContainerStatuses: []corev1.ContainerStatus{
							{
								Name:  "proxy",
								Ready: false,
								State: corev1.ContainerState{
									Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"},
								},
							},
						},
					},
				},
			},
			expectedPhase:   mcpv1beta1.MCPRemoteProxyPhaseReady,
			expectedMessage: "Remote proxy is running",
		},
		{
			// When no replica is ready, a failure outranks a starting pod, the
			// same order applyMCPServerPhaseFromCounts uses.
			name:  "pending pod next to a crash-looping pod",
			proxy: v1beta1test.NewMCPRemoteProxy("mixed-failed-proxy", "default"),
			pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "mixed-failed-proxy-pending",
						Namespace: "default",
						Labels:    labelsForMCPRemoteProxy("mixed-failed-proxy"),
					},
					Status: corev1.PodStatus{Phase: corev1.PodPending},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "mixed-failed-proxy-crashloop",
						Namespace: "default",
						Labels:    labelsForMCPRemoteProxy("mixed-failed-proxy"),
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						ContainerStatuses: []corev1.ContainerStatus{
							{
								Name:  "proxy",
								Ready: false,
								State: corev1.ContainerState{
									Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"},
								},
							},
						},
					},
				},
			},
			expectedPhase:            mcpv1beta1.MCPRemoteProxyPhaseFailed,
			expectedMessage:          "Remote proxy failed to start: CrashLoopBackOff",
			expectedConditionMessage: "Remote proxy failed to start: CrashLoopBackOff",
		},
		{
			// Every distinct failure reason is kept, sorted so the message does
			// not depend on the order the API server returns the pods in.
			name:  "multiple failing pods list every reason",
			proxy: v1beta1test.NewMCPRemoteProxy("multi-failed-proxy", "default"),
			pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "multi-failed-proxy-crashloop",
						Namespace: "default",
						Labels:    labelsForMCPRemoteProxy("multi-failed-proxy"),
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						ContainerStatuses: []corev1.ContainerStatus{
							{
								Name:  "proxy",
								Ready: false,
								State: corev1.ContainerState{
									Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"},
								},
							},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "multi-failed-proxy-create",
						Namespace: "default",
						Labels:    labelsForMCPRemoteProxy("multi-failed-proxy"),
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						ContainerStatuses: []corev1.ContainerStatus{
							{
								Name:  "proxy",
								Ready: false,
								State: corev1.ContainerState{
									Waiting: &corev1.ContainerStateWaiting{Reason: "CreateContainerError"},
								},
							},
						},
					},
				},
			},
			expectedPhase:            mcpv1beta1.MCPRemoteProxyPhaseFailed,
			expectedMessage:          "Remote proxy failed to start: CrashLoopBackOff, CreateContainerError",
			expectedConditionMessage: "Remote proxy failed to start: CrashLoopBackOff, CreateContainerError",
		},
		{
			// Terminating pods are excluded from the counts, the same way the
			// MCPServer reconciler excludes them, so a rolling update does not
			// report a proxy that no longer accepts traffic as ready.
			name:  "terminating pod",
			proxy: v1beta1test.NewMCPRemoteProxy("terminating-proxy", "default"),
			pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:              "terminating-proxy-pod",
						Namespace:         "default",
						Labels:            labelsForMCPRemoteProxy("terminating-proxy"),
						DeletionTimestamp: &metav1.Time{Time: time.Now()},
						// the fake client requires a finalizer on an object with a
						// deletion timestamp
						Finalizers: []string{"test-finalizer"},
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						ContainerStatuses: []corev1.ContainerStatus{
							{Name: "proxy", Ready: true},
						},
					},
				},
			},
			expectedPhase: mcpv1beta1.MCPRemoteProxyPhasePending,
		},
		{
			name:  "pending pod",
			proxy: v1beta1test.NewMCPRemoteProxy("pending-proxy", "default"),
			pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "pending-proxy-pod",
						Namespace: "default",
						Labels:    labelsForMCPRemoteProxy("pending-proxy"),
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodPending,
					},
				},
			},
			expectedPhase: mcpv1beta1.MCPRemoteProxyPhasePending,
		},
		{
			name:  "failed pod",
			proxy: v1beta1test.NewMCPRemoteProxy("failed-proxy", "default"),
			pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "failed-proxy-pod",
						Namespace: "default",
						Labels:    labelsForMCPRemoteProxy("failed-proxy"),
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodFailed,
					},
				},
			},
			expectedPhase: mcpv1beta1.MCPRemoteProxyPhaseFailed,
		},
		{
			name:          "no pods",
			proxy:         v1beta1test.NewMCPRemoteProxy("no-pods-proxy", "default"),
			pods:          []corev1.Pod{},
			expectedPhase: mcpv1beta1.MCPRemoteProxyPhasePending,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)
			objects := []runtime.Object{tt.proxy}
			for i := range tt.pods {
				objects = append(objects, &tt.pods[i])
			}

			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithRuntimeObjects(objects...).
				WithStatusSubresource(tt.proxy).
				Build()

			reconciler := &MCPRemoteProxyReconciler{
				Client: fakeClient,
				Scheme: scheme,
			}

			err := reconciler.updateMCPRemoteProxyStatus(context.TODO(), tt.proxy)
			assert.NoError(t, err)

			// Fetch updated proxy
			updatedProxy := &mcpv1beta1.MCPRemoteProxy{}
			err = fakeClient.Get(context.TODO(), types.NamespacedName{
				Name:      tt.proxy.Name,
				Namespace: tt.proxy.Namespace,
			}, updatedProxy)
			assert.NoError(t, err)
			assert.Equal(t, tt.expectedPhase, updatedProxy.Status.Phase)
			if tt.expectedMessage != "" {
				assert.Equal(t, tt.expectedMessage, updatedProxy.Status.Message)
			}
			if tt.expectedConditionMessage != "" {
				condition := meta.FindStatusCondition(updatedProxy.Status.Conditions, mcpv1beta1.ConditionTypeReady)
				require.NotNil(t, condition)
				assert.Equal(t, tt.expectedConditionMessage, condition.Message)
			}
		})
	}
}

// TestGetToolConfigForMCPRemoteProxy tests tool config fetching
func TestGetToolConfigForMCPRemoteProxy(t *testing.T) {
	t.Parallel()

	toolConfig := &mcpv1beta1.MCPToolConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-tools",
			Namespace: "default",
		},
		Spec: mcpv1beta1.MCPToolConfigSpec{
			ToolsFilter: []string{"tool1"},
		},
	}

	proxy := v1beta1test.NewMCPRemoteProxy("test-proxy", "default",
		v1beta1test.WithRemoteProxyURL(""),
		v1beta1test.WithRemoteProxyPort(0),
		v1beta1test.WithRemoteProxyToolConfigRef("test-tools"))

	scheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithRuntimeObjects(toolConfig, proxy).
		Build()

	result, err := ctrlutil.GetToolConfigForMCPRemoteProxy(context.TODO(), fakeClient, proxy)
	assert.NoError(t, err)
	assert.NotNil(t, result)
	assert.Equal(t, "test-tools", result.Name)
}

// TestGetExternalAuthConfigForMCPRemoteProxy tests external auth config fetching

func TestMCPRemoteProxyReconciler_InvalidUpstreamCABundleIsTerminal(t *testing.T) {
	t.Parallel()

	proxy := v1beta1test.NewMCPRemoteProxy("proxy", "default",
		v1beta1test.WithRemoteProxyURL("https://remote.example.com"),
		v1beta1test.WithRemoteProxyExternalAuthConfigRef("auth"),
	)
	authConfig := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "auth", Namespace: "default"},
		Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
			Type: mcpv1beta1.ExternalAuthTypeEmbeddedAuthServer,
			EmbeddedAuthServer: &mcpv1beta1.EmbeddedAuthServerConfig{UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{{
				Name: "upstream",
				Type: mcpv1beta1.UpstreamProviderTypeOIDC,
				OIDCConfig: &mcpv1beta1.OIDCUpstreamConfig{CABundleRef: &mcpv1beta1.CABundleSource{
					ConfigMapRef: &corev1.ConfigMapKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "bundle"}, Key: "ca.crt"},
				}},
			}}},
		},
	}
	bundle := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "bundle", Namespace: "default"}}
	reconciler, fakeClient := newTestMCPRemoteProxyReconciler(t, proxy, authConfig, bundle)

	result, err := reconciler.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(proxy)})
	require.NoError(t, err)
	assert.Zero(t, result)

	actual := &mcpv1beta1.MCPRemoteProxy{}
	require.NoError(t, fakeClient.Get(t.Context(), client.ObjectKeyFromObject(proxy), actual))
	assert.Equal(t, mcpv1beta1.MCPRemoteProxyPhaseFailed, actual.Status.Phase)
	ready := meta.FindStatusCondition(actual.Status.Conditions, mcpv1beta1.ConditionTypeReady)
	require.NotNil(t, ready)
	assert.Equal(t, metav1.ConditionFalse, ready.Status)
	condition := meta.FindStatusCondition(actual.Status.Conditions, mcpv1beta1.ConditionTypeMCPRemoteProxyExternalAuthConfigValidated)
	require.NotNil(t, condition)
	assert.Equal(t, metav1.ConditionFalse, condition.Status)
	assert.Equal(t, mcpv1beta1.ConditionReasonInvalidCABundle, condition.Reason)
}

// TestMCPRemoteProxyReconciler_OBOWithoutIncomingAuthIsTerminal drives
// Reconcile for an MCPRemoteProxy that references a valid obo config but has no
// oidcConfigRef. The rejection is a spec defect: Reconcile persists it on status
// and returns an empty result with no error instead of requeueing with backoff.
// Only a failure to persist that rejection is returned, so the write is retried.
func TestMCPRemoteProxyReconciler_OBOWithoutIncomingAuthIsTerminal(t *testing.T) {
	t.Parallel()

	statusErr := stderrors.New("simulated status write failure")
	// failRejectionWrite fails only the status write that records the obo
	// rejection, so an unrelated earlier write cannot satisfy the assertion.
	failRejectionWrite := interceptor.Funcs{
		SubResourceUpdate: func(
			ctx context.Context, c client.Client, subResource string, obj client.Object,
			opts ...client.SubResourceUpdateOption,
		) error {
			if p, ok := obj.(*mcpv1beta1.MCPRemoteProxy); ok {
				cond := meta.FindStatusCondition(p.Status.Conditions,
					mcpv1beta1.ConditionTypeMCPRemoteProxyExternalAuthConfigValidated)
				if cond != nil && cond.Reason == mcpv1beta1.ConditionReasonInvalidConfig {
					return statusErr
				}
			}
			return c.SubResource(subResource).Update(ctx, obj, opts...)
		},
	}

	tests := []struct {
		name        string
		interceptor *interceptor.Funcs
		wantErr     error
	}{
		{name: "rejection is persisted and not requeued"},
		{name: "failed status write is retried", interceptor: &failRejectionWrite, wantErr: statusErr},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			proxy := v1beta1test.NewMCPRemoteProxy("proxy", "default",
				v1beta1test.WithRemoteProxyURL("https://remote.example.com"),
				v1beta1test.WithRemoteProxyExternalAuthConfigRef("obo-config"),
			)
			authConfig := &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "obo-config", Namespace: "default"},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeOBO,
					OBO:  validOBOSpec(),
				},
			}
			scheme := testutil.NewScheme(t)
			builder := fake.NewClientBuilder().WithScheme(scheme).
				WithObjects(proxy, authConfig).
				WithStatusSubresource(&mcpv1beta1.MCPRemoteProxy{})
			if tt.interceptor != nil {
				builder = builder.WithInterceptorFuncs(*tt.interceptor)
			}
			fakeClient := builder.Build()
			reconciler := &MCPRemoteProxyReconciler{
				Client: fakeClient, Scheme: scheme, PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
			}

			result, err := reconciler.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(proxy)})
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr, "an unpersisted rejection must be retried, not dropped")
				return
			}
			require.NoError(t, err, "a spec defect must not be returned as an error (that requeues with backoff)")
			assert.Equal(t, ctrl.Result{}, result)

			actual := &mcpv1beta1.MCPRemoteProxy{}
			require.NoError(t, fakeClient.Get(t.Context(), client.ObjectKeyFromObject(proxy), actual))
			assert.Equal(t, mcpv1beta1.MCPRemoteProxyPhaseFailed, actual.Status.Phase)
			ready := meta.FindStatusCondition(actual.Status.Conditions, mcpv1beta1.ConditionTypeReady)
			require.NotNil(t, ready)
			assert.Equal(t, metav1.ConditionFalse, ready.Status)
			condition := meta.FindStatusCondition(actual.Status.Conditions,
				mcpv1beta1.ConditionTypeMCPRemoteProxyExternalAuthConfigValidated)
			require.NotNil(t, condition, "the rejection must be persisted, not only set in memory")
			assert.Equal(t, metav1.ConditionFalse, condition.Status)
			assert.Equal(t, mcpv1beta1.ConditionReasonInvalidConfig, condition.Reason)
			assert.Equal(t, ctrlutil.MsgOBORequiresIncomingAuth, condition.Message)
		})
	}
}

// TestMCPRemoteProxyReconciler_handleExternalAuthConfig_DoesNotFlapLastTransitionTime
// is the MCPRemoteProxy analogue of the MCPServer guard of the same name:
// mirrorInvalidOnRemoteProxy's clear branch must leave the healthy True
// condition and the single-upstream check's failure in place, or
// handleExternalAuthConfig re-adds them with a fresh LastTransitionTime on
// every reconcile.
func TestMCPRemoteProxyReconciler_handleExternalAuthConfig_DoesNotFlapLastTransitionTime(t *testing.T) {
	t.Parallel()

	const (
		authName   = "auth"
		namespace  = "default"
		configHash = "config-hash"
		generation = int64(3)
	)

	healthySource := func() *mcpv1beta1.MCPExternalAuthConfig {
		return &mcpv1beta1.MCPExternalAuthConfig{
			ObjectMeta: metav1.ObjectMeta{Name: authName, Namespace: namespace},
			Spec:       mcpv1beta1.MCPExternalAuthConfigSpec{Type: mcpv1beta1.ExternalAuthTypeUnauthenticated},
			Status: mcpv1beta1.MCPExternalAuthConfigStatus{
				ConfigHash: configHash,
				Conditions: []metav1.Condition{{
					Type:   mcpv1beta1.ConditionTypeValid,
					Status: metav1.ConditionTrue,
					Reason: "ValidationSucceeded",
				}},
			},
		}
	}
	multiUpstreamSource := func() *mcpv1beta1.MCPExternalAuthConfig {
		source := healthySource()
		source.Spec = mcpv1beta1.MCPExternalAuthConfigSpec{
			Type: mcpv1beta1.ExternalAuthTypeEmbeddedAuthServer,
			EmbeddedAuthServer: &mcpv1beta1.EmbeddedAuthServerConfig{UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
				{Name: "first", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
				{Name: "second", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
			}},
		}
		return source
	}

	tests := []struct {
		name        string
		source      *mcpv1beta1.MCPExternalAuthConfig
		seeded      metav1.Condition
		expectError bool
	}{
		{
			name:   "healthy ExternalAuthConfigValid condition",
			source: healthySource(),
			seeded: metav1.Condition{
				Status:  metav1.ConditionTrue,
				Reason:  mcpv1beta1.ConditionReasonMCPRemoteProxyExternalAuthConfigValid,
				Message: "MCPExternalAuthConfig 'auth' is valid",
			},
		},
		{
			name:   "multi-upstream failure owned by the single-upstream check",
			source: multiUpstreamSource(),
			seeded: metav1.Condition{
				Status:  metav1.ConditionFalse,
				Reason:  mcpv1beta1.ConditionReasonMCPRemoteProxyExternalAuthConfigMultiUpstream,
				Message: "MCPRemoteProxy supports only one upstream provider (found 2); use VirtualMCPServer for multi-upstream",
			},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Seeded well in the past: metav1.Time has second resolution, so a
			// remove-then-re-add within one reconcile is only observable against a
			// timestamp that predates the test run.
			seeded := tt.seeded
			seeded.Type = mcpv1beta1.ConditionTypeMCPRemoteProxyExternalAuthConfigValidated
			seeded.ObservedGeneration = generation
			seeded.LastTransitionTime = metav1.NewTime(time.Now().Add(-time.Hour).Truncate(time.Second))

			proxy := v1beta1test.NewMCPRemoteProxy("proxy", namespace,
				v1beta1test.WithRemoteProxyURL("https://remote.example.com"),
				v1beta1test.WithRemoteProxyExternalAuthConfigRef(authName),
				v1beta1test.WithRemoteProxyStatus(mcpv1beta1.MCPRemoteProxyStatus{
					ExternalAuthConfigHash: configHash,
					Conditions:             []metav1.Condition{seeded},
				}),
				v1beta1test.MutateRemoteProxy(func(p *mcpv1beta1.MCPRemoteProxy) {
					p.Generation = generation
				}),
			)
			reconciler, _ := newTestMCPRemoteProxyReconciler(t, proxy, tt.source)

			err := reconciler.handleExternalAuthConfig(t.Context(), proxy)
			if tt.expectError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}

			condition := meta.FindStatusCondition(proxy.Status.Conditions,
				mcpv1beta1.ConditionTypeMCPRemoteProxyExternalAuthConfigValidated)
			require.NotNil(t, condition)
			assert.Equal(t, seeded, *condition,
				"an unchanged condition must not be removed and re-added with a fresh LastTransitionTime")
		})
	}
}

func TestGetExternalAuthConfigForMCPRemoteProxy(t *testing.T) {
	t.Parallel()

	externalAuth := &mcpv1beta1.MCPExternalAuthConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-auth",
			Namespace: "default",
		},
		Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
			Type: mcpv1beta1.ExternalAuthTypeTokenExchange,
		},
	}

	proxy := v1beta1test.NewMCPRemoteProxy("test-proxy", "default",
		v1beta1test.WithRemoteProxyURL(""),
		v1beta1test.WithRemoteProxyPort(0),
		v1beta1test.WithRemoteProxyExternalAuthConfigRef("test-auth"))

	scheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithRuntimeObjects(externalAuth, proxy).
		Build()

	result, err := ctrlutil.GetExternalAuthConfigForMCPRemoteProxy(context.TODO(), fakeClient, proxy)
	assert.NoError(t, err)
	assert.NotNil(t, result)
	assert.Equal(t, "test-auth", result.Name)
}
