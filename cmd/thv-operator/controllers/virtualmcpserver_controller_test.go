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
	"cmp"
	"context"
	stderrors "errors"
	"maps"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1/v1beta1test"
	"github.com/stacklok/toolhive/cmd/thv-operator/internal/testutil"
	ctrlutil "github.com/stacklok/toolhive/cmd/thv-operator/pkg/controllerutil"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/runconfig/configmap/checksum"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/virtualmcpserverstatus"
	"github.com/stacklok/toolhive/pkg/telemetry"
	vmcpconfig "github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/workloads"
)

const (
	testChecksumValue = "test-checksum-123"
	testVmcpName      = "test-vmcp"
)

// TestVirtualMCPServerValidateGroupRef tests the GroupRef validation
func TestVirtualMCPServerValidateGroupRef(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		vmcp           *mcpv1beta1.VirtualMCPServer
		mcpGroup       *mcpv1beta1.MCPGroup
		mcpServers     []mcpv1beta1.MCPServer
		expectError    bool
		expectedPhase  mcpv1beta1.VirtualMCPServerPhase
		expectedReason string
	}{
		{
			name: "valid group ref with ready group",
			vmcp: v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
			),
			mcpGroup: &mcpv1beta1.MCPGroup{
				ObjectMeta: metav1.ObjectMeta{
					Name:      testGroupName,
					Namespace: "default",
				},
				Status: mcpv1beta1.MCPGroupStatus{
					Phase:   mcpv1beta1.MCPGroupPhaseReady,
					Servers: []string{"backend-1", "backend-2"},
				},
			},
			mcpServers: []mcpv1beta1.MCPServer{
				*v1beta1test.NewMCPServer("backend-1", "default",
					v1beta1test.WithStatus(mcpv1beta1.MCPServerStatus{
						Phase: mcpv1beta1.MCPServerPhaseReady,
						URL:   "http://backend-1.default.svc.cluster.local:8080",
					}),
				),
				*v1beta1test.NewMCPServer("backend-2", "default",
					v1beta1test.WithStatus(mcpv1beta1.MCPServerStatus{
						Phase: mcpv1beta1.MCPServerPhaseReady,
						URL:   "http://backend-2.default.svc.cluster.local:8080",
					}),
				),
			},
			expectError:    false,
			expectedReason: mcpv1beta1.ConditionReasonVirtualMCPServerGroupRefValid,
		},
		{
			name: "group ref not found",
			vmcp: v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef("missing-group"),
			),
			expectError:    true,
			expectedPhase:  mcpv1beta1.VirtualMCPServerPhaseFailed,
			expectedReason: mcpv1beta1.ConditionReasonVirtualMCPServerGroupRefNotFound,
		},
		{
			name: "group ref not ready",
			vmcp: v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef("pending-group"),
			),
			mcpGroup: &mcpv1beta1.MCPGroup{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "pending-group",
					Namespace: "default",
				},
				Status: mcpv1beta1.MCPGroupStatus{
					Phase: mcpv1beta1.MCPGroupPhasePending,
				},
			},
			expectError:    true,
			expectedPhase:  mcpv1beta1.VirtualMCPServerPhasePending,
			expectedReason: mcpv1beta1.ConditionReasonVirtualMCPServerGroupRefNotReady,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Setup fake client with resources
			objs := []client.Object{tt.vmcp}
			if tt.mcpGroup != nil {
				objs = append(objs, tt.mcpGroup)
			}
			for i := range tt.mcpServers {
				objs = append(objs, &tt.mcpServers[i])
			}

			r, _ := newTestVirtualMCPServerReconciler(t, objs...)

			statusManager := virtualmcpserverstatus.NewStatusManager(tt.vmcp)
			err := r.validateGroupRef(context.Background(), tt.vmcp, statusManager)
			// Apply status updates for test assertions
			_ = statusManager.UpdateStatus(context.Background(), &tt.vmcp.Status)

			if tt.expectError {
				assert.Error(t, err)
				assert.Equal(t, tt.expectedPhase, tt.vmcp.Status.Phase)

				// Check condition reason
				for _, cond := range tt.vmcp.Status.Conditions {
					if cond.Type == mcpv1beta1.ConditionTypeVirtualMCPServerGroupRefValidated {
						assert.Equal(t, tt.expectedReason, cond.Reason)
					}
				}
			} else {
				assert.NoError(t, err)

				// Check condition is set to true
				foundCondition := false
				for _, cond := range tt.vmcp.Status.Conditions {
					if cond.Type == mcpv1beta1.ConditionTypeVirtualMCPServerGroupRefValidated {
						foundCondition = true
						assert.Equal(t, metav1.ConditionTrue, cond.Status)
						assert.Equal(t, tt.expectedReason, cond.Reason)
					}
				}
				assert.True(t, foundCondition, "GroupRefValidated condition should be set")
			}
		})
	}
}

// TestVirtualMCPServerEnsureRBACResources tests RBAC resource creation
func TestVirtualMCPServerEnsureRBACResources(t *testing.T) {
	t.Parallel()

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
	)

	scheme := testutil.NewScheme(t)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp).
		Build()

	r := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: scheme,
	}

	err := r.ensureRBACResources(context.Background(), vmcp)
	require.NoError(t, err)

	// Verify ServiceAccount was created
	sa := &corev1.ServiceAccount{}
	err = fakeClient.Get(context.Background(), types.NamespacedName{
		Name:      vmcpServiceAccountName(vmcp.Name),
		Namespace: vmcp.Namespace,
	}, sa)
	require.NoError(t, err)
	assert.Equal(t, vmcpServiceAccountName(vmcp.Name), sa.Name)

	// Verify Role was created
	role := &rbacv1.Role{}
	err = fakeClient.Get(context.Background(), types.NamespacedName{
		Name:      vmcpServiceAccountName(vmcp.Name),
		Namespace: vmcp.Namespace,
	}, role)
	require.NoError(t, err)
	assert.Equal(t, vmcpServiceAccountName(vmcp.Name), role.Name)
	assert.NotEmpty(t, role.Rules)

	// Verify Role includes required ToolHive resources (mcpgroups, mcpservers, mcpremoteproxies, mcpexternalauthconfigs)
	var toolhiveRule *rbacv1.PolicyRule
	for i := range role.Rules {
		if len(role.Rules[i].APIGroups) > 0 && role.Rules[i].APIGroups[0] == "toolhive.stacklok.dev" {
			toolhiveRule = &role.Rules[i]
			break
		}
	}
	require.NotNil(t, toolhiveRule, "Role should have a rule for toolhive.stacklok.dev API group")
	assert.Contains(t, toolhiveRule.Resources, "mcpgroups", "Role should allow listing mcpgroups")
	assert.Contains(t, toolhiveRule.Resources, "mcpservers", "Role should allow listing mcpservers")
	assert.Contains(t, toolhiveRule.Resources, "mcpremoteproxies", "Role should allow listing mcpremoteproxies")
	assert.Contains(t, toolhiveRule.Resources, "mcpserverentries", "Role should allow listing mcpserverentries")
	assert.Contains(t, toolhiveRule.Resources, "mcpexternalauthconfigs", "Role should allow listing mcpexternalauthconfigs")

	// Verify RoleBinding was created
	rb := &rbacv1.RoleBinding{}
	err = fakeClient.Get(context.Background(), types.NamespacedName{
		Name:      vmcpServiceAccountName(vmcp.Name),
		Namespace: vmcp.Namespace,
	}, rb)
	require.NoError(t, err)
	assert.Equal(t, vmcpServiceAccountName(vmcp.Name), rb.Name)
	assert.Equal(t, vmcpServiceAccountName(vmcp.Name), rb.RoleRef.Name)
	assert.Len(t, rb.Subjects, 1)
	assert.Equal(t, vmcpServiceAccountName(vmcp.Name), rb.Subjects[0].Name)
}

// TestVirtualMCPServerEnsureRBACResources_ImagePullSecrets verifies that
// spec.imagePullSecrets propagates to the operator-managed ServiceAccount.
func TestVirtualMCPServerEnsureRBACResources_ImagePullSecrets(t *testing.T) {
	t.Parallel()

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Spec.ImagePullSecrets = []corev1.LocalObjectReference{
				{Name: "vmcp-creds"},
				{Name: "extra-creds"},
			}
		}),
	)

	scheme := testutil.NewScheme(t)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp).
		Build()

	r := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: scheme,
	}

	require.NoError(t, r.ensureRBACResources(t.Context(), vmcp))

	sa := &corev1.ServiceAccount{}
	require.NoError(t, fakeClient.Get(t.Context(), types.NamespacedName{
		Name:      vmcpServiceAccountName(vmcp.Name),
		Namespace: vmcp.Namespace,
	}, sa))

	expected := []corev1.LocalObjectReference{
		{Name: "vmcp-creds"},
		{Name: "extra-creds"},
	}
	assert.Equal(t, expected, sa.ImagePullSecrets)
}

func TestVirtualMCPServerEnsureRBACResources_Update(t *testing.T) {
	t.Parallel()

	vmcp := v1beta1test.NewVirtualMCPServer("update-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.UID = "test-uid"
		}),
	)

	scheme := testutil.NewScheme(t)

	saName := vmcpServiceAccountName(vmcp.Name)

	// Pre-create RBAC resources with outdated rules
	existingSA := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:      saName,
			Namespace: vmcp.Namespace,
		},
	}
	existingRole := &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{
			Name:      saName,
			Namespace: vmcp.Namespace,
		},
		Rules: []rbacv1.PolicyRule{
			{
				APIGroups: []string{""},
				Resources: []string{"pods"},
				Verbs:     []string{"get"},
			},
		},
	}
	existingRB := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      saName,
			Namespace: vmcp.Namespace,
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
				Namespace: vmcp.Namespace,
			},
		},
	}

	existingSA.OwnerReferences = controlledBy(vmcp, "VirtualMCPServer")
	existingRole.OwnerReferences = controlledBy(vmcp, "VirtualMCPServer")
	existingRB.OwnerReferences = controlledBy(vmcp, "VirtualMCPServer")
	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp, existingSA, existingRole, existingRB).
		Build()

	r := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: scheme,
	}

	// Call ensureRBACResources - should update the Role with correct rules
	err := r.ensureRBACResources(context.Background(), vmcp)
	require.NoError(t, err)

	// Verify Role was updated with correct rules
	role := &rbacv1.Role{}
	err = fakeClient.Get(context.Background(), types.NamespacedName{
		Name:      saName,
		Namespace: vmcp.Namespace,
	}, role)
	assert.NoError(t, err)
	assert.Equal(t, vmcpDiscoveredRBACRules, role.Rules, "Role should be updated with correct rules")
}

func TestVirtualMCPServerEnsureRBACResources_Idempotency(t *testing.T) {
	t.Parallel()

	vmcp := v1beta1test.NewVirtualMCPServer("idempotent-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
	)

	scheme := testutil.NewScheme(t)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp).
		Build()

	r := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: scheme,
	}

	// Call ensureRBACResources multiple times
	for i := range 3 {
		err := r.ensureRBACResources(context.Background(), vmcp)
		require.NoError(t, err, "iteration %d should succeed", i)
	}

	saName := vmcpServiceAccountName(vmcp.Name)

	// Verify resources still exist with correct configuration
	sa := &corev1.ServiceAccount{}
	err := fakeClient.Get(context.Background(), types.NamespacedName{
		Name:      saName,
		Namespace: vmcp.Namespace,
	}, sa)
	assert.NoError(t, err)

	role := &rbacv1.Role{}
	err = fakeClient.Get(context.Background(), types.NamespacedName{
		Name:      saName,
		Namespace: vmcp.Namespace,
	}, role)
	assert.NoError(t, err)
	assert.Equal(t, vmcpDiscoveredRBACRules, role.Rules)

	rb := &rbacv1.RoleBinding{}
	err = fakeClient.Get(context.Background(), types.NamespacedName{
		Name:      saName,
		Namespace: vmcp.Namespace,
	}, rb)
	assert.NoError(t, err)
}

// TestVirtualMCPServerEnsureRBACResources_InlineMode tests that inline mode uses
// minimal RBAC permissions (no secret/configmap access) for security
func TestVirtualMCPServerEnsureRBACResources_InlineMode(t *testing.T) {
	t.Parallel()

	vmcp := v1beta1test.NewVirtualMCPServer("inline-mode-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
			Source: "inline",
		}),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.UID = "test-uid"
		}),
	)

	scheme := testutil.NewScheme(t)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp).
		Build()

	r := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: scheme,
	}

	// Call ensureRBACResources in inline mode
	err := r.ensureRBACResources(context.Background(), vmcp)
	require.NoError(t, err)

	// Verify Role was created with minimal permissions (inline mode)
	saName := vmcpServiceAccountName(vmcp.Name)
	role := &rbacv1.Role{}
	err = fakeClient.Get(context.Background(), types.NamespacedName{
		Name:      saName,
		Namespace: vmcp.Namespace,
	}, role)
	assert.NoError(t, err, "Role should be created in inline mode")
	assert.Equal(t, vmcpInlineRBACRules, role.Rules, "Role should use minimal rules in inline mode")

	// Verify inline mode doesn't have secret/configmap access
	for _, rule := range role.Rules {
		for _, resource := range rule.Resources {
			assert.NotContains(t, resource, "secrets", "Inline mode should not have secret access")
			assert.NotContains(t, resource, "configmaps", "Inline mode should not have configmap access")
		}
	}

	// Verify inline mode still has status update permissions
	hasStatusPermission := false
	for _, rule := range role.Rules {
		for _, resource := range rule.Resources {
			if resource == "virtualmcpservers/status" {
				hasStatusPermission = true
				assert.Contains(t, rule.Verbs, "update", "Should have update permission for status")
				assert.Contains(t, rule.Verbs, "patch", "Should have patch permission for status")
			}
		}
	}
	assert.True(t, hasStatusPermission, "Inline mode should have status update permissions")
}

// TestVirtualMCPServerEnsureRBACResources_DiscoveredMode tests that discovered mode uses
// full RBAC permissions (including secret/configmap access) for backend discovery
func TestVirtualMCPServerEnsureRBACResources_DiscoveredMode(t *testing.T) {
	t.Parallel()

	vmcp := v1beta1test.NewVirtualMCPServer("discovered-mode-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
			Source: "discovered",
		}),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.UID = "test-uid"
		}),
	)

	scheme := testutil.NewScheme(t)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp).
		Build()

	r := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: scheme,
	}

	// Call ensureRBACResources in discovered mode
	err := r.ensureRBACResources(context.Background(), vmcp)
	require.NoError(t, err)

	// Verify Role was created with full permissions (discovered mode)
	saName := vmcpServiceAccountName(vmcp.Name)
	role := &rbacv1.Role{}
	err = fakeClient.Get(context.Background(), types.NamespacedName{
		Name:      saName,
		Namespace: vmcp.Namespace,
	}, role)
	assert.NoError(t, err, "Role should be created in discovered mode")
	assert.Equal(t, vmcpDiscoveredRBACRules, role.Rules, "Role should use full rules in discovered mode")

	// Verify discovered mode has secret/configmap access
	hasSecretAccess := false
	hasConfigMapAccess := false
	for _, rule := range role.Rules {
		for _, resource := range rule.Resources {
			if resource == "secrets" {
				hasSecretAccess = true
				assert.Contains(t, rule.Verbs, "get", "Should have get permission for secrets")
			}
			if resource == "configmaps" {
				hasConfigMapAccess = true
				assert.Contains(t, rule.Verbs, "get", "Should have get permission for configmaps")
			}
		}
	}
	assert.True(t, hasSecretAccess, "Discovered mode should have secret access")
	assert.True(t, hasConfigMapAccess, "Discovered mode should have configmap access")
}

// TestVirtualMCPServerEnsureRBACResources_CustomServiceAccount tests that RBAC resources
// are NOT created when a custom ServiceAccount is provided
func TestVirtualMCPServerEnsureRBACResources_CustomServiceAccount(t *testing.T) {
	t.Parallel()

	customSA := "custom-vmcp-sa"
	vmcp := v1beta1test.NewVirtualMCPServer("custom-sa-vmcp", "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPServiceAccount(customSA),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.UID = "test-uid"
		}),
	)

	scheme := testutil.NewScheme(t)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp).
		Build()

	r := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: scheme,
	}

	// Call ensureRBACResources - should return nil without creating resources
	err := r.ensureRBACResources(context.Background(), vmcp)
	require.NoError(t, err)

	// Verify NO RBAC resources were created
	generatedSAName := vmcpServiceAccountName(vmcp.Name)

	sa := &corev1.ServiceAccount{}
	err = fakeClient.Get(context.Background(), types.NamespacedName{
		Name:      generatedSAName,
		Namespace: vmcp.Namespace,
	}, sa)
	assert.Error(t, err, "ServiceAccount should not be created when custom ServiceAccount is provided")

	role := &rbacv1.Role{}
	err = fakeClient.Get(context.Background(), types.NamespacedName{
		Name:      generatedSAName,
		Namespace: vmcp.Namespace,
	}, role)
	assert.Error(t, err, "Role should not be created when custom ServiceAccount is provided")

	rb := &rbacv1.RoleBinding{}
	err = fakeClient.Get(context.Background(), types.NamespacedName{
		Name:      generatedSAName,
		Namespace: vmcp.Namespace,
	}, rb)
	assert.Error(t, err, "RoleBinding should not be created when custom ServiceAccount is provided")
}

// TestVirtualMCPServerEnsureService tests Service creation
func TestVirtualMCPServerEnsureService(t *testing.T) {
	t.Parallel()

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
	)

	scheme := testutil.NewScheme(t)

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp).
		Build()

	r := &VirtualMCPServerReconciler{
		Client: fakeClient,
		Scheme: scheme,
	}

	result, err := r.ensureService(context.Background(), vmcp)
	require.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)

	// Verify Service was created
	service := &corev1.Service{}
	err = fakeClient.Get(context.Background(), types.NamespacedName{
		Name:      vmcpServiceName(vmcp.Name),
		Namespace: vmcp.Namespace,
	}, service)
	require.NoError(t, err)
	assert.Equal(t, vmcpServiceName(vmcp.Name), service.Name)
	assert.Equal(t, corev1.ServiceTypeClusterIP, service.Spec.Type)

	// Verify port configuration
	require.Len(t, service.Spec.Ports, 1)
	assert.Equal(t, vmcpDefaultPort, service.Spec.Ports[0].Port)
	assert.Equal(t, "http", service.Spec.Ports[0].Name)
}

// TestVirtualMCPServerServiceType tests Service creation with different service types
func TestVirtualMCPServerServiceType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                string
		serviceType         string
		expectedServiceType corev1.ServiceType
	}{
		{
			name:                "default to ClusterIP",
			serviceType:         "",
			expectedServiceType: corev1.ServiceTypeClusterIP,
		},
		{
			name:                "explicit ClusterIP",
			serviceType:         "ClusterIP",
			expectedServiceType: corev1.ServiceTypeClusterIP,
		},
		{
			name:                "LoadBalancer",
			serviceType:         "LoadBalancer",
			expectedServiceType: corev1.ServiceTypeLoadBalancer,
		},
		{
			name:                "NodePort",
			serviceType:         "NodePort",
			expectedServiceType: corev1.ServiceTypeNodePort,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
				v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
					v.Spec.ServiceType = tt.serviceType
				}),
			)

			scheme := testutil.NewScheme(t)

			r := &VirtualMCPServerReconciler{
				Scheme: scheme,
			}

			// Test serviceForVirtualMCPServer
			service := r.serviceForVirtualMCPServer(context.Background(), vmcp)
			require.NotNil(t, service)
			assert.Equal(t, tt.expectedServiceType, service.Spec.Type)
		})
	}
}

// TestVirtualMCPServerServiceNeedsUpdate tests service update detection
func TestVirtualMCPServerServiceNeedsUpdate(t *testing.T) {
	t.Parallel()

	baseVmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Spec.ServiceType = "ClusterIP"
		}),
	)

	baseService := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      vmcpServiceName(baseVmcp.Name),
			Namespace: baseVmcp.Namespace,
			Labels:    labelsForVirtualMCPServer(baseVmcp.Name),
		},
		Spec: corev1.ServiceSpec{
			Type:            corev1.ServiceTypeClusterIP,
			SessionAffinity: corev1.ServiceAffinityClientIP,
			Ports: []corev1.ServicePort{{
				Name:       "http",
				Port:       vmcpDefaultPort,
				TargetPort: intstr.FromInt(int(vmcpDefaultPort)),
				Protocol:   corev1.ProtocolTCP,
			}},
		},
	}

	tests := []struct {
		name        string
		service     *corev1.Service
		vmcp        *mcpv1beta1.VirtualMCPServer
		needsUpdate bool
	}{
		{
			name:        "no update needed",
			service:     baseService.DeepCopy(),
			vmcp:        baseVmcp.DeepCopy(),
			needsUpdate: false,
		},
		{
			name:    "service type changed to LoadBalancer",
			service: baseService.DeepCopy(),
			vmcp: func() *mcpv1beta1.VirtualMCPServer {
				v := baseVmcp.DeepCopy()
				v.Spec.ServiceType = "LoadBalancer"
				return v
			}(),
			needsUpdate: true,
		},
		{
			name:    "service type changed to NodePort",
			service: baseService.DeepCopy(),
			vmcp: func() *mcpv1beta1.VirtualMCPServer {
				v := baseVmcp.DeepCopy()
				v.Spec.ServiceType = "NodePort"
				return v
			}(),
			needsUpdate: true,
		},
		{
			name: "port changed",
			service: func() *corev1.Service {
				s := baseService.DeepCopy()
				s.Spec.Ports[0].Port = 9999
				return s
			}(),
			vmcp:        baseVmcp.DeepCopy(),
			needsUpdate: true,
		},
		{
			name: "session affinity missing",
			service: func() *corev1.Service {
				s := baseService.DeepCopy()
				s.Spec.SessionAffinity = ""
				return s
			}(),
			vmcp:        baseVmcp.DeepCopy(),
			needsUpdate: true,
		},
		{
			name: "session affinity spec changed to None",
			service: func() *corev1.Service {
				s := baseService.DeepCopy()
				s.Spec.SessionAffinity = corev1.ServiceAffinityClientIP
				return s
			}(),
			vmcp: func() *mcpv1beta1.VirtualMCPServer {
				v := baseVmcp.DeepCopy()
				v.Spec.SessionAffinity = string(corev1.ServiceAffinityNone)
				return v
			}(),
			needsUpdate: true,
		},
		{
			name: "session affinity matches spec None",
			service: func() *corev1.Service {
				s := baseService.DeepCopy()
				s.Spec.SessionAffinity = corev1.ServiceAffinityNone
				return s
			}(),
			vmcp: func() *mcpv1beta1.VirtualMCPServer {
				v := baseVmcp.DeepCopy()
				v.Spec.SessionAffinity = string(corev1.ServiceAffinityNone)
				return v
			}(),
			needsUpdate: false,
		},
		{
			// Regression for #5730: a Service co-owned by GKE NEG/Gateway gets
			// cloud.google.com/* annotations written by the cloud controller. These are
			// not operator-owned and must not be treated as drift, or the operator
			// hot-loops Update and races the concurrent writer.
			name: "external cloud annotations ignored",
			service: func() *corev1.Service {
				s := baseService.DeepCopy()
				s.Annotations = map[string]string{
					"cloud.google.com/neg":        `{"ingress":true}`,
					"cloud.google.com/neg-status": `{"network_endpoint_groups":{"8080":"k8s1-abc"}}`,
				}
				return s
			}(),
			vmcp:        baseVmcp.DeepCopy(),
			needsUpdate: false,
		},
		{
			name: "external label ignored",
			service: func() *corev1.Service {
				s := baseService.DeepCopy()
				s.Labels["external.example.com/managed"] = "true"
				return s
			}(),
			vmcp:        baseVmcp.DeepCopy(),
			needsUpdate: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := &VirtualMCPServerReconciler{}
			result := r.serviceNeedsUpdate(tt.service, tt.vmcp)
			assert.Equal(t, tt.needsUpdate, result)
		})
	}
}

// TestVirtualMCPServerUpdateStatus tests status update logic
func TestVirtualMCPServerUpdateStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		vmcp          *mcpv1beta1.VirtualMCPServer
		pods          []corev1.Pod
		expectedPhase mcpv1beta1.VirtualMCPServerPhase
	}{
		{
			name: "ready pods",
			vmcp: v1beta1test.NewVirtualMCPServer(testVmcpName, "default"),
			pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      testVmcpName + "-pod-1",
						Namespace: "default",
						Labels:    labelsForVirtualMCPServer(testVmcpName),
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						Conditions: []corev1.PodCondition{
							{
								Type:   corev1.PodReady,
								Status: corev1.ConditionTrue,
							},
						},
					},
				},
			},
			expectedPhase: mcpv1beta1.VirtualMCPServerPhaseReady,
		},
		{
			name: "running but not ready pods",
			vmcp: v1beta1test.NewVirtualMCPServer(testVmcpName, "default"),
			pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      testVmcpName + "-pod-1",
						Namespace: "default",
						Labels:    labelsForVirtualMCPServer(testVmcpName),
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						// No PodReady condition or PodReady=False means pod isn't ready yet
						Conditions: []corev1.PodCondition{
							{
								Type:   corev1.PodReady,
								Status: corev1.ConditionFalse,
							},
						},
					},
				},
			},
			expectedPhase: mcpv1beta1.VirtualMCPServerPhasePending,
		},
		{
			name: "pending pods",
			vmcp: v1beta1test.NewVirtualMCPServer(testVmcpName, "default"),
			pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      testVmcpName + "-pod-1",
						Namespace: "default",
						Labels:    labelsForVirtualMCPServer(testVmcpName),
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodPending,
					},
				},
			},
			expectedPhase: mcpv1beta1.VirtualMCPServerPhasePending,
		},
		{
			name: "failed pods",
			vmcp: v1beta1test.NewVirtualMCPServer(testVmcpName, "default"),
			pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      testVmcpName + "-pod-1",
						Namespace: "default",
						Labels:    labelsForVirtualMCPServer(testVmcpName),
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodFailed,
					},
				},
			},
			expectedPhase: mcpv1beta1.VirtualMCPServerPhaseFailed,
		},
		{
			// Regression for NEW-1: the runtime snapshot (Status.Runtime) is the
			// freshest backend data, but the top-level DiscoveredBackends is only a
			// projection the operator writes once per reconcile. A vmcp fetched
			// mid-reconcile can carry a current Runtime snapshot (all unhealthy)
			// alongside a stale top-level field (all ready) from the previous
			// reconcile's patch. The phase decision must follow Runtime, not the
			// stale projection, within this same reconcile.
			name: "runtime snapshot overrides stale top-level backend field",
			vmcp: func() *mcpv1beta1.VirtualMCPServer {
				v := v1beta1test.NewVirtualMCPServer(testVmcpName, "default")
				v.Status.DiscoveredBackends = []mcpv1beta1.DiscoveredBackend{
					{Name: "backend", Status: mcpv1beta1.BackendStatusReady},
				}
				v.Status.Runtime = &mcpv1beta1.VirtualMCPServerRuntimeStatus{
					DiscoveredBackends: []mcpv1beta1.DiscoveredBackend{
						{Name: "backend", Status: mcpv1beta1.BackendStatusUnavailable},
					},
				}
				return v
			}(),
			pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      testVmcpName + "-pod-1",
						Namespace: "default",
						Labels:    labelsForVirtualMCPServer(testVmcpName),
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						Conditions: []corev1.PodCondition{
							{
								Type:   corev1.PodReady,
								Status: corev1.ConditionTrue,
							},
						},
					},
				},
			},
			expectedPhase: mcpv1beta1.VirtualMCPServerPhaseDegraded,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			objs := []client.Object{tt.vmcp}
			for i := range tt.pods {
				objs = append(objs, &tt.pods[i])
			}

			r, _ := newTestVirtualMCPServerReconciler(t, objs...)

			statusManager := virtualmcpserverstatus.NewStatusManager(tt.vmcp)
			err := r.updateVirtualMCPServerStatus(context.Background(), tt.vmcp, statusManager)
			require.NoError(t, err)
			// Apply status updates for test assertions
			_ = statusManager.UpdateStatus(context.Background(), &tt.vmcp.Status)
			assert.Equal(t, tt.expectedPhase, tt.vmcp.Status.Phase)
		})
	}
}

// TestVirtualMCPServerUpdateStatus_ReadyConditionOwnership locks in that the operator's
// derived Ready condition (reason DeploymentReady) wins over the runtime's own Ready
// condition (reason AllBackendsRoutable) projected from Status.Runtime. This is
// deliberate: the operator's decision already folds in the runtime's backend health
// plus pod/deployment readiness the runtime cannot observe, so it stays authoritative.
func TestVirtualMCPServerUpdateStatus_ReadyConditionOwnership(t *testing.T) {
	t.Parallel()

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default")
	vmcp.Status.Runtime = &mcpv1beta1.VirtualMCPServerRuntimeStatus{
		Phase: mcpv1beta1.VirtualMCPServerPhaseReady,
		Conditions: []metav1.Condition{{
			Type: "Ready", Status: metav1.ConditionTrue, Reason: "AllBackendsRoutable",
		}},
		DiscoveredBackends: []mcpv1beta1.DiscoveredBackend{
			{Name: "backend", Status: mcpv1beta1.BackendStatusReady},
		},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testVmcpName + "-pod-1",
			Namespace: "default",
			Labels:    labelsForVirtualMCPServer(testVmcpName),
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{
				{Type: corev1.PodReady, Status: corev1.ConditionTrue},
			},
		},
	}

	r, _ := newTestVirtualMCPServerReconciler(t, vmcp, pod)

	// NewStatusManager projects the runtime's Ready condition (AllBackendsRoutable)
	// into the collector's pending state, mirroring what happens at the top of Reconcile.
	statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)
	err := r.updateVirtualMCPServerStatus(context.Background(), vmcp, statusManager)
	require.NoError(t, err)
	_ = statusManager.UpdateStatus(context.Background(), &vmcp.Status)

	condition := findCondition(vmcp.Status.Conditions, mcpv1beta1.ConditionTypeVirtualMCPServerReady)
	require.NotNil(t, condition)
	assert.Equal(t, "DeploymentReady", condition.Reason)
	assert.NotEqual(t, "AllBackendsRoutable", condition.Reason)
}

// TestVirtualMCPServerLabels tests label generation
func TestVirtualMCPServerLabels(t *testing.T) {
	t.Parallel()

	name := testVmcpName
	labels := labelsForVirtualMCPServer(name)

	assert.Equal(t, "virtualmcpserver", labels["app"])
	assert.Equal(t, "virtualmcpserver", labels["app.kubernetes.io/name"])
	assert.Equal(t, name, labels["app.kubernetes.io/instance"])
	assert.Equal(t, "true", labels["toolhive"])
	assert.Equal(t, name, labels["toolhive-name"])
}

// TestVirtualMCPServerNaming tests naming functions
func TestVirtualMCPServerNaming(t *testing.T) {
	t.Parallel()

	vmcpName := "my-vmcp"

	// Test service account name
	saName := vmcpServiceAccountName(vmcpName)
	assert.Equal(t, "my-vmcp-vmcp", saName)

	// Test service name
	svcName := vmcpServiceName(vmcpName)
	assert.Equal(t, "vmcp-my-vmcp", svcName)

	// Test ConfigMap name
	cmName := vmcpConfigMapName(vmcpName)
	assert.Equal(t, "my-vmcp-vmcp-config", cmName)

	// Test service URL
	url := createVmcpServiceURL(vmcpName, "default", 8080)
	assert.Equal(t, "http://vmcp-my-vmcp.default.svc.cluster.local:8080", url)
}

// TestVirtualMCPServerAuthConfiguredCondition tests AuthConfigured condition setting
// with various secret validation scenarios
func TestVirtualMCPServerAuthConfiguredCondition(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                string
		vmcp                *mcpv1beta1.VirtualMCPServer
		secrets             []client.Object
		expectAuthCondition bool
		expectedAuthStatus  metav1.ConditionStatus
		expectedAuthReason  string
		expectError         bool
	}{
		{
			name: "valid auth with no secrets required (anonymous)",
			vmcp: v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
				v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
					Type: "anonymous",
				}),
			),
			secrets:             []client.Object{},
			expectAuthCondition: true,
			expectedAuthStatus:  metav1.ConditionTrue,
			expectedAuthReason:  mcpv1beta1.ConditionReasonAuthValid,
			expectError:         false,
		},
		{
			name: "OIDC with missing client secret via MCPOIDCConfig",
			vmcp: v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
				v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
					Type:          "oidc",
					OIDCConfigRef: &mcpv1beta1.MCPOIDCConfigReference{Name: "test-oidc", Audience: "test-audience"},
				}),
			),
			secrets: []client.Object{
				&mcpv1beta1.MCPOIDCConfig{
					ObjectMeta: metav1.ObjectMeta{Name: "test-oidc", Namespace: "default"},
					Spec: mcpv1beta1.MCPOIDCConfigSpec{
						Type: mcpv1beta1.MCPOIDCConfigTypeInline,
						Inline: &mcpv1beta1.InlineOIDCSharedConfig{
							Issuer: "https://issuer.example.com",
							ClientSecretRef: &mcpv1beta1.SecretKeyRef{
								Name: "missing-secret",
								Key:  "client-secret",
							},
						},
					},
				},
			},
			expectAuthCondition: true,
			expectedAuthStatus:  metav1.ConditionFalse,
			expectedAuthReason:  mcpv1beta1.ConditionReasonAuthInvalid,
			expectError:         true,
		},
		{
			name: "OIDC with valid client secret via MCPOIDCConfig",
			vmcp: v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
				v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
					Type:          "oidc",
					OIDCConfigRef: &mcpv1beta1.MCPOIDCConfigReference{Name: "test-oidc", Audience: "test-audience"},
				}),
			),
			secrets: []client.Object{
				&mcpv1beta1.MCPOIDCConfig{
					ObjectMeta: metav1.ObjectMeta{Name: "test-oidc", Namespace: "default"},
					Spec: mcpv1beta1.MCPOIDCConfigSpec{
						Type: mcpv1beta1.MCPOIDCConfigTypeInline,
						Inline: &mcpv1beta1.InlineOIDCSharedConfig{
							Issuer: "https://issuer.example.com",
							ClientSecretRef: &mcpv1beta1.SecretKeyRef{
								Name: "oidc-secret",
								Key:  "client-secret",
							},
						},
					},
				},
				&corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "oidc-secret",
						Namespace: "default",
					},
					Data: map[string][]byte{
						"client-secret": []byte("supersecret"),
					},
				},
			},
			expectAuthCondition: true,
			expectedAuthStatus:  metav1.ConditionTrue,
			expectedAuthReason:  mcpv1beta1.ConditionReasonAuthValid,
			expectError:         false,
		},
		{
			name: "OIDC secret exists but missing required key via MCPOIDCConfig",
			vmcp: v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
				v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
					Type:          "oidc",
					OIDCConfigRef: &mcpv1beta1.MCPOIDCConfigReference{Name: "test-oidc", Audience: "test-audience"},
				}),
			),
			secrets: []client.Object{
				&mcpv1beta1.MCPOIDCConfig{
					ObjectMeta: metav1.ObjectMeta{Name: "test-oidc", Namespace: "default"},
					Spec: mcpv1beta1.MCPOIDCConfigSpec{
						Type: mcpv1beta1.MCPOIDCConfigTypeInline,
						Inline: &mcpv1beta1.InlineOIDCSharedConfig{
							Issuer: "https://issuer.example.com",
							ClientSecretRef: &mcpv1beta1.SecretKeyRef{
								Name: "oidc-secret",
								Key:  "client-secret",
							},
						},
					},
				},
				&corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "oidc-secret",
						Namespace: "default",
					},
					Data: map[string][]byte{
						"wrong-key": []byte("supersecret"),
					},
				},
			},
			expectAuthCondition: true,
			expectedAuthStatus:  metav1.ConditionFalse,
			expectedAuthReason:  mcpv1beta1.ConditionReasonAuthInvalid,
			expectError:         true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			objs := append([]client.Object{tt.vmcp}, tt.secrets...)

			r, _ := newTestVirtualMCPServerReconciler(t, objs...)

			statusManager := virtualmcpserverstatus.NewStatusManager(tt.vmcp)
			_, err := r.ensureAllResources(context.Background(), tt.vmcp, nil, statusManager)

			if tt.expectError {
				assert.Error(t, err)
			}
			// ensureAllResources may return errors for missing resources like MCPGroup
			// We're only testing the auth condition setting

			// Apply status updates to check condition
			_ = statusManager.UpdateStatus(context.Background(), &tt.vmcp.Status)

			if tt.expectAuthCondition {
				// Find AuthConfigured condition
				var authCondition *metav1.Condition
				for i := range tt.vmcp.Status.Conditions {
					if tt.vmcp.Status.Conditions[i].Type == mcpv1beta1.ConditionTypeAuthConfigured {
						authCondition = &tt.vmcp.Status.Conditions[i]
						break
					}
				}

				require.NotNil(t, authCondition, "AuthConfigured condition should be set")
				assert.Equal(t, tt.expectedAuthStatus, authCondition.Status)
				assert.Equal(t, tt.expectedAuthReason, authCondition.Reason)
			}
		})
	}
}

func TestVirtualMCPServerReconcile_NotFound(t *testing.T) {
	t.Parallel()

	// Setup
	scheme := testutil.NewScheme(t)

	k8sClient := fake.NewClientBuilder().WithScheme(scheme).Build()

	reconciler := &VirtualMCPServerReconciler{
		Client: k8sClient,
		Scheme: scheme,
	}

	// Test reconciling a resource that doesn't exist
	req := ctrl.Request{
		NamespacedName: types.NamespacedName{
			Name:      "nonexistent",
			Namespace: "default",
		},
	}

	result, err := reconciler.Reconcile(context.Background(), req)

	// Should not error and should not requeue
	assert.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)
}

func TestVirtualMCPServerApplyStatusUpdates(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		setupVMCP      func() *mcpv1beta1.VirtualMCPServer
		setupCollector func(vmcp *mcpv1beta1.VirtualMCPServer) virtualmcpserverstatus.StatusManager
		expectUpdate   bool
		expectError    bool
	}{
		{
			name: "successful status update",
			setupVMCP: func() *mcpv1beta1.VirtualMCPServer {
				return v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
					v1beta1test.WithVMCPGroupRef(testGroupName),
					v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
						v.Generation = 1
					}),
				)
			},
			setupCollector: func(vmcp *mcpv1beta1.VirtualMCPServer) virtualmcpserverstatus.StatusManager {
				collector := virtualmcpserverstatus.NewStatusManager(vmcp)
				collector.SetPhase(mcpv1beta1.VirtualMCPServerPhaseReady)
				collector.SetMessage("All resources ready")
				return collector
			},
			expectUpdate: true,
			expectError:  false,
		},
		{
			name: "no changes to apply",
			setupVMCP: func() *mcpv1beta1.VirtualMCPServer {
				return v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
					v1beta1test.WithVMCPGroupRef(testGroupName),
					v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
						v.Generation = 1
					}),
				)
			},
			setupCollector: func(vmcp *mcpv1beta1.VirtualMCPServer) virtualmcpserverstatus.StatusManager {
				return virtualmcpserverstatus.NewStatusManager(vmcp)
			},
			expectUpdate: false,
			expectError:  false,
		},
		{
			name: "batch update with multiple changes",
			setupVMCP: func() *mcpv1beta1.VirtualMCPServer {
				return v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
					v1beta1test.WithVMCPGroupRef(testGroupName),
					v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
						v.Generation = 1
					}),
				)
			},
			setupCollector: func(vmcp *mcpv1beta1.VirtualMCPServer) virtualmcpserverstatus.StatusManager {
				collector := virtualmcpserverstatus.NewStatusManager(vmcp)
				collector.SetPhase(mcpv1beta1.VirtualMCPServerPhaseReady)
				collector.SetMessage("All resources ready")
				collector.SetURL("http://test.example.com")
				collector.SetObservedGeneration(1)
				collector.SetGroupRefValidatedCondition("GroupValid", "group is valid", metav1.ConditionTrue)
				collector.SetAuthConfiguredCondition("AuthValid", "auth is configured", metav1.ConditionTrue)
				collector.SetReadyCondition("DeploymentReady", "deployment is ready", metav1.ConditionTrue)
				return collector
			},
			expectUpdate: true,
			expectError:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			vmcp := tt.setupVMCP()
			reconciler, k8sClient := newTestVirtualMCPServerReconciler(t, vmcp)

			collector := tt.setupCollector(vmcp)

			err := reconciler.applyStatusUpdates(context.Background(), vmcp, collector)

			if tt.expectError {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)

				// Verify the status was updated
				updatedVMCP := &mcpv1beta1.VirtualMCPServer{}
				err := k8sClient.Get(context.Background(), types.NamespacedName{
					Name:      vmcp.Name,
					Namespace: vmcp.Namespace,
				}, updatedVMCP)
				require.NoError(t, err)

				if tt.expectUpdate {
					// Verify updates were applied
					assert.NotEqual(t, mcpv1beta1.VirtualMCPServerPhase(""), updatedVMCP.Status.Phase)
				}
			}
		})
	}
}

func TestVirtualMCPServerApplyStatusUpdates_ResourceNotFound(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Generation = 1
		}),
	)

	// Create client WITHOUT the resource
	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		Build()

	reconciler := &VirtualMCPServerReconciler{
		Client: k8sClient,
		Scheme: scheme,
	}

	collector := virtualmcpserverstatus.NewStatusManager(vmcp)
	collector.SetPhase(mcpv1beta1.VirtualMCPServerPhaseReady)

	err := reconciler.applyStatusUpdates(context.Background(), vmcp, collector)

	// Should return error when resource doesn't exist
	assert.Error(t, err)
}

func TestVirtualMCPServerEnsureAllResources_Errors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		setupVMCP   func() *mcpv1beta1.VirtualMCPServer
		setupClient func(t *testing.T, vmcp *mcpv1beta1.VirtualMCPServer) client.Client
		expectError bool
	}{
		{
			name: "no auth configured - valid",
			setupVMCP: func() *mcpv1beta1.VirtualMCPServer {
				return v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
					v1beta1test.WithVMCPGroupRef(testGroupName),
					v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
						v.Generation = 1
					}),
				)
			},
			setupClient: func(_ *testing.T, vmcp *mcpv1beta1.VirtualMCPServer) client.Client {
				scheme := testutil.NewScheme(t)

				mcpGroup := &mcpv1beta1.MCPGroup{
					ObjectMeta: metav1.ObjectMeta{
						Name:      testGroupName,
						Namespace: "default",
					},
					Status: mcpv1beta1.MCPGroupStatus{
						Phase: mcpv1beta1.MCPGroupPhaseReady,
					},
				}
				return fake.NewClientBuilder().
					WithScheme(scheme).
					WithObjects(vmcp, mcpGroup).
					WithStatusSubresource(vmcp).
					Build()
			},
			expectError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			vmcp := tt.setupVMCP()
			k8sClient := tt.setupClient(t, vmcp)

			reconciler := &VirtualMCPServerReconciler{
				Client: k8sClient,
				Scheme: k8sClient.Scheme(),
			}

			collector := virtualmcpserverstatus.NewStatusManager(vmcp)

			_, err := reconciler.ensureAllResources(context.Background(), vmcp, nil, collector)

			if tt.expectError {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestVirtualMCPServerContainerNeedsUpdate(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	reconciler := &VirtualMCPServerReconciler{
		Scheme: scheme,
	}

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
	)
	vmcpWithEnvOverride := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
		v1beta1test.WithVMCPPodTemplateSpec(&runtime.RawExtension{
			Raw: []byte(`{"spec":{"containers":[{"name":"vmcp","env":[{"name":"CUSTOM_FOO","value":"from-pts"}]}]}}`),
		}),
	)
	vmcpWithFieldRefEnv := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
		v1beta1test.WithVMCPPodTemplateSpec(&runtime.RawExtension{
			Raw: []byte(`{"spec":{"containers":[{"name":"vmcp","env":[{"name":"POD_NS","valueFrom":{"fieldRef":{"fieldPath":"metadata.namespace"}}}]}]}}`),
		}),
	)

	baseEnv := mustBuildEnvVarsForVmcp(reconciler, vmcp)
	mergedEnvOverride := mustDesiredMainContainerEnv(reconciler, vmcpWithEnvOverride)
	mergedFieldRefEnv := mustDesiredMainContainerEnv(reconciler, vmcpWithFieldRefEnv)

	tests := []struct {
		name           string
		deployment     *appsv1.Deployment
		vmcp           *mcpv1beta1.VirtualMCPServer
		expectedUpdate bool
	}{
		{
			name:           "nil deployment needs update",
			deployment:     nil,
			vmcp:           vmcp,
			expectedUpdate: true,
		},
		{
			name: "nil vmcp needs update",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:  "vmcp",
									Image: "test-image:latest",
								},
							},
						},
					},
				},
			},
			vmcp:           nil,
			expectedUpdate: true,
		},
		{
			name: "empty containers needs update",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{},
						},
					},
				},
			},
			vmcp:           vmcp,
			expectedUpdate: true,
		},
		{
			name: "image change needs update",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:  "vmcp",
									Image: "old-image:v1",
									Ports: []corev1.ContainerPort{
										{Name: "http", ContainerPort: 4483, Protocol: corev1.ProtocolTCP},
									},
									Env: mustBuildEnvVarsForVmcp(reconciler, vmcp),
								},
							},
							ServiceAccountName: vmcpServiceAccountName(vmcp.Name),
						},
					},
				},
			},
			vmcp:           vmcp,
			expectedUpdate: true,
		},
		{
			name: "port change needs update",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:  "vmcp",
									Image: getVmcpImage(),
									Ports: []corev1.ContainerPort{
										{ContainerPort: 8080},
									},
									Env: mustBuildEnvVarsForVmcp(reconciler, vmcp),
								},
							},
							ServiceAccountName: vmcpServiceAccountName(vmcp.Name),
						},
					},
				},
			},
			vmcp:           vmcp,
			expectedUpdate: true,
		},
		{
			name: "env var change needs update",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:  "vmcp",
									Image: getVmcpImage(),
									Ports: []corev1.ContainerPort{
										{Name: "http", ContainerPort: 4483, Protocol: corev1.ProtocolTCP},
									},
									Env: []corev1.EnvVar{
										{Name: "OLD_VAR", Value: "old-value"},
									},
								},
							},
							ServiceAccountName: vmcpServiceAccountName(vmcp.Name),
						},
					},
				},
			},
			vmcp:           vmcp,
			expectedUpdate: true,
		},
		{
			name: "service account change needs update",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:  "vmcp",
									Image: getVmcpImage(),
									Ports: []corev1.ContainerPort{
										{Name: "http", ContainerPort: 4483, Protocol: corev1.ProtocolTCP},
									},
									Args: reconciler.buildContainerArgsForVmcp(vmcp),
									Env:  mustBuildEnvVarsForVmcp(reconciler, vmcp),
								},
							},
							ServiceAccountName: "wrong-service-account",
						},
					},
				},
			},
			vmcp:           vmcp,
			expectedUpdate: true,
		},
		{
			name: "log level change to debug needs update",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:  "vmcp",
									Image: getVmcpImage(),
									Ports: []corev1.ContainerPort{
										{Name: "http", ContainerPort: 4483, Protocol: corev1.ProtocolTCP},
									},
									Args: []string{"serve", "--config=/etc/vmcp-config/config.yaml", "--host=0.0.0.0", "--port=4483"},
									Env:  mustBuildEnvVarsForVmcp(reconciler, vmcp),
								},
							},
							ServiceAccountName: vmcpServiceAccountName(vmcp.Name),
						},
					},
				},
			},
			vmcp: v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
				v1beta1test.WithVMCPConfig(vmcpconfig.Config{
					Group: testGroupName,
					Operational: &vmcpconfig.OperationalConfig{
						LogLevel: "debug",
					},
				}),
			),
			expectedUpdate: true,
		},
		{
			name: "log level removed from debug needs update",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:  "vmcp",
									Image: getVmcpImage(),
									Ports: []corev1.ContainerPort{
										{Name: "http", ContainerPort: 4483, Protocol: corev1.ProtocolTCP},
									},
									Args: []string{"serve", "--config=/etc/vmcp-config/config.yaml", "--host=0.0.0.0", "--port=4483", "--debug"},
									Env:  mustBuildEnvVarsForVmcp(reconciler, vmcp),
								},
							},
							ServiceAccountName: vmcpServiceAccountName(vmcp.Name),
						},
					},
				},
			},
			vmcp:           vmcp,
			expectedUpdate: true,
		},
		{
			name: "no changes - no update needed",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:  "vmcp",
									Image: getVmcpImage(),
									Ports: []corev1.ContainerPort{
										{Name: "http", ContainerPort: 4483, Protocol: corev1.ProtocolTCP},
									},
									Args: reconciler.buildContainerArgsForVmcp(vmcp),
									Env:  mustBuildEnvVarsForVmcp(reconciler, vmcp),
								},
							},
							ServiceAccountName: vmcpServiceAccountName(vmcp.Name),
						},
					},
				},
			},
			vmcp:           vmcp,
			expectedUpdate: false,
		},
		{
			name: "PodTemplateSpec env override present - no update needed",
			deployment: vmcpContainerDeployment(
				reconciler.buildContainerArgsForVmcp(vmcpWithEnvOverride),
				mergedEnvOverride,
				vmcpServiceAccountName(vmcpWithEnvOverride.Name),
			),
			vmcp:           vmcpWithEnvOverride,
			expectedUpdate: false,
		},
		{
			name: "PodTemplateSpec env override missing from live needs update",
			deployment: vmcpContainerDeployment(
				reconciler.buildContainerArgsForVmcp(vmcpWithEnvOverride),
				baseEnv,
				vmcpServiceAccountName(vmcpWithEnvOverride.Name),
			),
			vmcp:           vmcpWithEnvOverride,
			expectedUpdate: true,
		},
		{
			name: "defaulted SecretKeyRef.Optional is not drift",
			deployment: vmcpContainerDeployment(
				reconciler.buildContainerArgsForVmcp(vmcp),
				envWithDefaultedSecretOptional(baseEnv),
				vmcpServiceAccountName(vmcp.Name),
			),
			vmcp:           vmcp,
			expectedUpdate: false,
		},
		{
			name: "defaulted FieldRef.APIVersion is not drift",
			deployment: vmcpContainerDeployment(
				reconciler.buildContainerArgsForVmcp(vmcpWithFieldRefEnv),
				envWithDefaultedFieldRefAPIVersion(mergedFieldRefEnv),
				vmcpServiceAccountName(vmcpWithFieldRefEnv.Name),
			),
			vmcp:           vmcpWithFieldRefEnv,
			expectedUpdate: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			needsUpdate := reconciler.containerNeedsUpdate(context.Background(), tt.deployment, tt.vmcp, nil, []workloads.TypedWorkload{})
			assert.Equal(t, tt.expectedUpdate, needsUpdate)
		})
	}
}

func TestVirtualMCPServerDeploymentMetadataNeedsUpdate(t *testing.T) {
	t.Parallel()

	reconciler := &VirtualMCPServerReconciler{}

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default")

	tests := []struct {
		name           string
		deployment     *appsv1.Deployment
		vmcp           *mcpv1beta1.VirtualMCPServer
		expectedUpdate bool
	}{
		{
			name:           "nil deployment needs update",
			deployment:     nil,
			vmcp:           vmcp,
			expectedUpdate: true,
		},
		{
			name: "nil vmcp needs update",
			deployment: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Labels: labelsForVirtualMCPServer(testVmcpName),
				},
			},
			vmcp:           nil,
			expectedUpdate: true,
		},
		{
			name: "label change needs update",
			deployment: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Labels: map[string]string{
						"wrong-label": "wrong-value",
					},
					Annotations: make(map[string]string),
				},
			},
			vmcp:           vmcp,
			expectedUpdate: true,
		},
		{
			name: "extra annotations allowed - no update needed",
			deployment: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Labels: labelsForVirtualMCPServer(vmcp.Name),
					Annotations: map[string]string{
						"extra-annotation": "extra-value",
					},
				},
			},
			vmcp:           vmcp,
			expectedUpdate: false,
		},
		{
			name: "no changes - no update needed",
			deployment: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      labelsForVirtualMCPServer(vmcp.Name),
					Annotations: make(map[string]string),
				},
			},
			vmcp:           vmcp,
			expectedUpdate: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			needsUpdate := reconciler.deploymentMetadataNeedsUpdate(tt.deployment, tt.vmcp)
			assert.Equal(t, tt.expectedUpdate, needsUpdate)
		})
	}
}

func TestVirtualMCPServerPodTemplateMetadataNeedsUpdate(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	reconciler := &VirtualMCPServerReconciler{
		Scheme: scheme,
	}

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default")
	vmcpWithTenant := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPPodTemplateSpec(&runtime.RawExtension{
			Raw: []byte(`{"metadata":{"labels":{"tenant":"lava"}}}`),
		}),
	)

	vmcpConfigChecksum := testChecksumValue
	expectedLabels, expectedAnnotations := reconciler.buildPodTemplateMetadata(
		labelsForVirtualMCPServer(vmcp.Name), vmcp, vmcpConfigChecksum, "",
	)
	labelsWithTenant := cloneLabelsWith(expectedLabels, map[string]string{"tenant": "lava"})

	tests := []struct {
		name           string
		deployment     *appsv1.Deployment
		vmcp           *mcpv1beta1.VirtualMCPServer
		checksum       string
		expectedUpdate bool
	}{
		{
			name:           "nil deployment needs update",
			deployment:     nil,
			vmcp:           vmcp,
			checksum:       vmcpConfigChecksum,
			expectedUpdate: true,
		},
		{
			name: "nil vmcp needs update",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels:      expectedLabels,
							Annotations: expectedAnnotations,
						},
					},
				},
			},
			vmcp:           nil,
			checksum:       vmcpConfigChecksum,
			expectedUpdate: true,
		},
		{
			name: "pod template label change needs update",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels: map[string]string{
								"wrong-label": "wrong-value",
							},
							Annotations: expectedAnnotations,
						},
					},
				},
			},
			vmcp:           vmcp,
			checksum:       vmcpConfigChecksum,
			expectedUpdate: true,
		},
		{
			name: "pod template annotation change needs update",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels: expectedLabels,
							Annotations: map[string]string{
								"wrong-annotation": "wrong-value",
							},
						},
					},
				},
			},
			vmcp:           vmcp,
			checksum:       vmcpConfigChecksum,
			expectedUpdate: true,
		},
		{
			name: "checksum change needs update",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels: expectedLabels,
							Annotations: map[string]string{
								checksum.RunConfigChecksumAnnotation: "old-checksum",
							},
						},
					},
				},
			},
			vmcp:           vmcp,
			checksum:       vmcpConfigChecksum,
			expectedUpdate: true,
		},
		{
			name: "no changes - no update needed",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels:      expectedLabels,
							Annotations: expectedAnnotations,
						},
					},
				},
			},
			vmcp:           vmcp,
			checksum:       vmcpConfigChecksum,
			expectedUpdate: false,
		},
		{
			name: "extra live pod template label is not drift",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels: func() map[string]string {
								labels := make(map[string]string, len(expectedLabels)+1)
								for k, v := range expectedLabels {
									labels[k] = v
								}
								labels["stale-extra"] = "1"
								return labels
							}(),
							Annotations: expectedAnnotations,
						},
					},
				},
			},
			vmcp:           vmcp,
			checksum:       vmcpConfigChecksum,
			expectedUpdate: false,
		},
		{
			name: "kubectl rollout restart annotation is not drift",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels: expectedLabels,
							Annotations: func() map[string]string {
								ann := make(map[string]string, len(expectedAnnotations)+1)
								for k, v := range expectedAnnotations {
									ann[k] = v
								}
								ann[ctrlutil.KubectlRestartedAtAnnotation] = "2026-08-19T06:00:00Z"
								return ann
							}(),
						},
					},
				},
			},
			vmcp:           vmcp,
			checksum:       vmcpConfigChecksum,
			expectedUpdate: false,
		},
		{
			name: "configured tenant label present is not drift",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels:      labelsWithTenant,
							Annotations: expectedAnnotations,
						},
					},
				},
			},
			vmcp:           vmcpWithTenant,
			checksum:       vmcpConfigChecksum,
			expectedUpdate: false,
		},
		{
			name: "configured tenant label plus extra live keys is not drift",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels:      cloneLabelsWith(labelsWithTenant, map[string]string{"pod-template-hash": "abc123"}),
							Annotations: expectedAnnotations,
						},
					},
				},
			},
			vmcp:           vmcpWithTenant,
			checksum:       vmcpConfigChecksum,
			expectedUpdate: false,
		},
		{
			name: "configured tenant label mutated needs update",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels:      cloneLabelsWith(expectedLabels, map[string]string{"tenant": "other"}),
							Annotations: expectedAnnotations,
						},
					},
				},
			},
			vmcp:           vmcpWithTenant,
			checksum:       vmcpConfigChecksum,
			expectedUpdate: true,
		},
		{
			name: "configured tenant label removed needs update",
			deployment: &appsv1.Deployment{
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels:      expectedLabels,
							Annotations: expectedAnnotations,
						},
					},
				},
			},
			vmcp:           vmcpWithTenant,
			checksum:       vmcpConfigChecksum,
			expectedUpdate: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			needsUpdate := reconciler.podTemplateMetadataNeedsUpdate(tt.deployment, tt.vmcp, tt.checksum, "")
			assert.Equal(t, tt.expectedUpdate, needsUpdate)
		})
	}
}

func TestVirtualMCPServerDeploymentNeedsUpdate(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	reconciler := &VirtualMCPServerReconciler{
		Scheme: scheme,
	}

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
	)

	vmcpConfigChecksum := testChecksumValue
	expectedLabels, expectedAnnotations := reconciler.buildPodTemplateMetadata(
		labelsForVirtualMCPServer(vmcp.Name), vmcp, vmcpConfigChecksum, "",
	)
	desiredVolumeMounts, desiredVolumes, desiredVolumesHash, err := reconciler.buildPodVolumesForVmcp(
		context.Background(), vmcp, nil, nil,
	)
	require.NoError(t, err)

	tests := []struct {
		name           string
		deployment     *appsv1.Deployment
		expectedUpdate bool
	}{
		{
			name: "deployment metadata changed",
			deployment: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Labels: map[string]string{
						"wrong-label": "wrong-value",
					},
					Annotations: make(map[string]string),
				},
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels:      expectedLabels,
							Annotations: expectedAnnotations,
						},
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:  "vmcp",
									Image: getVmcpImage(),
									Ports: []corev1.ContainerPort{
										{Name: "http", ContainerPort: 4483, Protocol: corev1.ProtocolTCP},
									},
									Env: mustBuildEnvVarsForVmcp(reconciler, vmcp),
								},
							},
							ServiceAccountName: vmcpServiceAccountName(vmcp.Name),
						},
					},
				},
			},
			expectedUpdate: true,
		},
		{
			name: "pod template metadata changed",
			deployment: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      labelsForVirtualMCPServer(vmcp.Name),
					Annotations: make(map[string]string),
				},
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels: map[string]string{
								"wrong-label": "wrong-value",
							},
							Annotations: expectedAnnotations,
						},
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:  "vmcp",
									Image: getVmcpImage(),
									Ports: []corev1.ContainerPort{
										{Name: "http", ContainerPort: 4483, Protocol: corev1.ProtocolTCP},
									},
									Env: mustBuildEnvVarsForVmcp(reconciler, vmcp),
								},
							},
							ServiceAccountName: vmcpServiceAccountName(vmcp.Name),
						},
					},
				},
			},
			expectedUpdate: true,
		},
		{
			name: "container changed",
			deployment: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      labelsForVirtualMCPServer(vmcp.Name),
					Annotations: make(map[string]string),
				},
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels:      expectedLabels,
							Annotations: expectedAnnotations,
						},
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:  "vmcp",
									Image: "old-image:v1",
									Ports: []corev1.ContainerPort{
										{Name: "http", ContainerPort: 4483, Protocol: corev1.ProtocolTCP},
									},
									Args: reconciler.buildContainerArgsForVmcp(vmcp),
									Env:  mustBuildEnvVarsForVmcp(reconciler, vmcp),
								},
							},
							ServiceAccountName: vmcpServiceAccountName(vmcp.Name),
						},
					},
				},
			},
			expectedUpdate: true,
		},
		{
			name: "stale podTemplateSpec hash annotation",
			deployment: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      labelsForVirtualMCPServer(vmcp.Name),
					Annotations: map[string]string{podTemplateSpecHashAnnotation: "stale-hash"},
				},
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels:      expectedLabels,
							Annotations: expectedAnnotations,
						},
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:  "vmcp",
									Image: getVmcpImage(),
									Ports: []corev1.ContainerPort{
										{Name: "http", ContainerPort: 4483, Protocol: corev1.ProtocolTCP},
									},
									Args: reconciler.buildContainerArgsForVmcp(vmcp),
									Env:  mustBuildEnvVarsForVmcp(reconciler, vmcp),
								},
							},
							ServiceAccountName: vmcpServiceAccountName(vmcp.Name),
						},
					},
				},
			},
			expectedUpdate: true,
		},
		{
			name: "stale imagePullSecrets hash annotation",
			deployment: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      labelsForVirtualMCPServer(vmcp.Name),
					Annotations: map[string]string{imagePullRefsHashAnnotation: "stale-hash"},
				},
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels:      expectedLabels,
							Annotations: expectedAnnotations,
						},
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:  "vmcp",
									Image: getVmcpImage(),
									Ports: []corev1.ContainerPort{
										{Name: "http", ContainerPort: 4483, Protocol: corev1.ProtocolTCP},
									},
									Args: reconciler.buildContainerArgsForVmcp(vmcp),
									Env:  mustBuildEnvVarsForVmcp(reconciler, vmcp),
								},
							},
							ServiceAccountName: vmcpServiceAccountName(vmcp.Name),
						},
					},
				},
			},
			expectedUpdate: true,
		},
		{
			name: "no changes - no update needed",
			deployment: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      labelsForVirtualMCPServer(vmcp.Name),
					Annotations: map[string]string{podVolumesHashAnnotation: desiredVolumesHash},
				},
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels:      expectedLabels,
							Annotations: expectedAnnotations,
						},
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:  "vmcp",
									Image: getVmcpImage(),
									Ports: []corev1.ContainerPort{
										{Name: "http", ContainerPort: 4483, Protocol: corev1.ProtocolTCP},
									},
									Args:         reconciler.buildContainerArgsForVmcp(vmcp),
									Env:          mustBuildEnvVarsForVmcp(reconciler, vmcp),
									VolumeMounts: desiredVolumeMounts,
								},
							},
							Volumes:            desiredVolumes,
							ServiceAccountName: vmcpServiceAccountName(vmcp.Name),
						},
					},
				},
			},
			expectedUpdate: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			needsUpdate := reconciler.deploymentNeedsUpdate(context.Background(), tt.deployment, vmcp, vmcpConfigChecksum, "", nil, []workloads.TypedWorkload{})
			assert.Equal(t, tt.expectedUpdate, needsUpdate)
		})
	}
}

// Direct unit tests for podTemplateSpecNeedsUpdate live in
// virtualmcpserver_podtemplatespec_reconcile_test.go, and for
// imagePullSecretsNeedsUpdate in virtualmcpserver_deployment_test.go /
// virtualmcpserver_default_imagepullsecrets_test.go — no need to duplicate here.

func TestMergeDeploymentAnnotations(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		desired  map[string]string
		live     map[string]string
		expected map[string]string
	}{
		{
			name:     "prunes stale imagePullRefsHashAnnotation when desired no longer wants it",
			desired:  map[string]string{},
			live:     map[string]string{imagePullRefsHashAnnotation: "stale-hash"},
			expected: map[string]string{},
		},
		{
			name:     "prunes stale podTemplateSpecHashAnnotation when desired no longer wants it",
			desired:  map[string]string{},
			live:     map[string]string{podTemplateSpecHashAnnotation: "stale-hash"},
			expected: map[string]string{},
		},
		{
			name:     "prunes stale pod volumes hash annotation when desired no longer wants it",
			desired:  map[string]string{},
			live:     map[string]string{podVolumesHashAnnotation: "stale-hash"},
			expected: map[string]string{},
		},
		{
			name:     "keeps hash annotations desired still wants",
			desired:  map[string]string{imagePullRefsHashAnnotation: "new-hash", podTemplateSpecHashAnnotation: "new-hash"},
			live:     map[string]string{imagePullRefsHashAnnotation: "old-hash", podTemplateSpecHashAnnotation: "old-hash"},
			expected: map[string]string{imagePullRefsHashAnnotation: "new-hash", podTemplateSpecHashAnnotation: "new-hash"},
		},
		{
			name:     "preserves externally-managed annotations absent from desired",
			desired:  map[string]string{},
			live:     map[string]string{"external.io/managed-by": "someone-else"},
			expected: map[string]string{"external.io/managed-by": "someone-else"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			merged := mergeDeploymentAnnotations(tt.desired, tt.live)
			assert.Equal(t, tt.expected, merged)
		})
	}
}

func TestVirtualMCPServerReconcile_HappyPath(t *testing.T) {
	t.Parallel()

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Generation = 1
		}),
	)

	mcpGroup := &mcpv1beta1.MCPGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testGroupName,
			Namespace: "default",
		},
		Status: mcpv1beta1.MCPGroupStatus{
			Phase: mcpv1beta1.MCPGroupPhaseReady,
		},
	}

	// Create deployment that will be found by ensureDeployment
	replicas := int32(1)
	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testVmcpName,
			Namespace: "default",
			Labels:    labelsForVirtualMCPServer(vmcp.Name),
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{
				MatchLabels: labelsForVirtualMCPServer(vmcp.Name),
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: labelsForVirtualMCPServer(vmcp.Name),
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{
							Name:  "vmcp",
							Image: "test-image:latest",
						},
					},
				},
			},
		},
		Status: appsv1.DeploymentStatus{
			ReadyReplicas: 1,
		},
	}

	// Create service that will be found by ensureService
	service := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      vmcpServiceName(vmcp.Name),
			Namespace: "default",
			Labels:    labelsForVirtualMCPServer(vmcp.Name),
		},
		Spec: corev1.ServiceSpec{
			Selector: labelsForVirtualMCPServer(vmcp.Name),
			Ports: []corev1.ServicePort{
				{
					Port:       4483,
					TargetPort: intstr.FromInt(4483),
				},
			},
		},
	}

	// Create pod for status update
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      vmcp.Name + "-pod",
			Namespace: "default",
			Labels:    labelsForVirtualMCPServer(vmcp.Name),
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{
				{
					Type:   corev1.PodReady,
					Status: corev1.ConditionTrue,
				},
			},
		},
	}

	vmcp.UID = "test-vmcp-uid"
	deployment.OwnerReferences = controlledBy(vmcp, "VirtualMCPServer")
	service.OwnerReferences = controlledBy(vmcp, "VirtualMCPServer")
	reconciler, k8sClient := newTestVirtualMCPServerReconciler(t, vmcp, mcpGroup, deployment, service, pod)

	req := ctrl.Request{
		NamespacedName: types.NamespacedName{
			Name:      vmcp.Name,
			Namespace: vmcp.Namespace,
		},
	}

	result, err := reconciler.Reconcile(context.Background(), req)

	assert.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)

	// Verify status was updated
	updatedVMCP := &mcpv1beta1.VirtualMCPServer{}
	err = k8sClient.Get(context.Background(), types.NamespacedName{
		Name:      vmcp.Name,
		Namespace: vmcp.Namespace,
	}, updatedVMCP)
	require.NoError(t, err)

	// Verify conditions were set
	assert.NotEmpty(t, updatedVMCP.Status.Conditions)
}

// TestVirtualMCPServerReconcile_UnresolvedDeclaredOutgoingAuthIsReported runs
// a full reconcile for a VirtualMCPServer whose declared default cannot be
// resolved. The reconcile must publish nothing, and the reason has to reach the
// stored status: a condition that is only set on the in-memory status manager
// is lost when the reconcile returns. An unsupported auth type can only heal
// through a spec or referenced config change, so the resource is reported
// Failed with Ready=False and the reconcile is not retried. A missing config may
// still appear, so that failure is returned for a retry.
func TestVirtualMCPServerReconcile_UnresolvedDeclaredOutgoingAuthIsReported(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		defaultRef   string
		wantReason   string
		wantTerminal bool
	}{
		{
			name:         "unsupported auth type is terminal",
			defaultRef:   "bearer-auth",
			wantReason:   mcpv1beta1.ConditionReasonUnsupportedAuthType,
			wantTerminal: true,
		},
		{
			name:       "missing auth config is retried",
			defaultRef: "does-not-exist",
			wantReason: "ConversionFailed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
				v1beta1test.WithVMCPOutgoingAuth(&mcpv1beta1.OutgoingAuthConfig{
					Source: "inline",
					Default: &mcpv1beta1.BackendAuthConfig{
						Type:                  mcpv1beta1.BackendAuthTypeExternalAuthConfigRef,
						ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{Name: tt.defaultRef},
					},
				}),
				v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
					v.Generation = 1
				}),
			)
			mcpGroup := &mcpv1beta1.MCPGroup{
				ObjectMeta: metav1.ObjectMeta{Name: testGroupName, Namespace: "default"},
				Status:     mcpv1beta1.MCPGroupStatus{Phase: mcpv1beta1.MCPGroupPhaseReady},
			}
			// bearerToken is valid for MCPRemoteProxy but has no vMCP converter.
			bearerAuth := &mcpv1beta1.MCPExternalAuthConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "bearer-auth", Namespace: "default"},
				Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
					Type: mcpv1beta1.ExternalAuthTypeBearerToken,
					BearerToken: &mcpv1beta1.BearerTokenConfig{
						TokenSecretRef: &mcpv1beta1.SecretKeyRef{Name: "token-secret", Key: "token"},
					},
				},
			}

			reconciler, k8sClient := newTestVirtualMCPServerReconciler(t, vmcp, mcpGroup, bearerAuth)
			key := types.NamespacedName{Name: vmcp.Name, Namespace: vmcp.Namespace}

			result, err := reconciler.Reconcile(context.Background(), ctrl.Request{NamespacedName: key})
			if tt.wantTerminal {
				require.NoError(t, err, "a terminal failure must not be retried")
			} else {
				require.Error(t, err, "a failure that may heal on its own must be retried")
			}
			assert.Equal(t, ctrl.Result{}, result)

			configMap := &corev1.ConfigMap{}
			err = k8sClient.Get(context.Background(), types.NamespacedName{
				Name:      vmcpConfigMapName(vmcp.Name),
				Namespace: vmcp.Namespace,
			}, configMap)
			require.True(t, apierrors.IsNotFound(err), "no config may be published, got: %v", err)

			updated := &mcpv1beta1.VirtualMCPServer{}
			require.NoError(t, k8sClient.Get(context.Background(), key, updated))
			condition := meta.FindStatusCondition(updated.Status.Conditions, "DefaultAuthConfig")
			require.NotNil(t, condition, "the unresolved default must be reported in the stored status")
			assert.Equal(t, metav1.ConditionFalse, condition.Status)
			assert.Equal(t, tt.wantReason, condition.Reason)
			if !tt.wantTerminal {
				return
			}

			assert.Contains(t, condition.Message, "bearerToken")
			assert.Equal(t, mcpv1beta1.VirtualMCPServerPhaseFailed, updated.Status.Phase)
			assert.Contains(t, updated.Status.Message, "default (bearerToken)")
			assert.Equal(t, vmcp.Generation, updated.Status.ObservedGeneration)
			ready := meta.FindStatusCondition(updated.Status.Conditions, mcpv1beta1.ConditionTypeVirtualMCPServerReady)
			require.NotNil(t, ready, "a terminal failure must be reflected in Ready")
			assert.Equal(t, metav1.ConditionFalse, ready.Status)
			assert.Equal(t, mcpv1beta1.ConditionReasonUnsupportedAuthType, ready.Reason)
		})
	}
}

func TestVirtualMCPServerReconcile_ValidateGroupRefError(t *testing.T) {
	t.Parallel()

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef("nonexistent-group"),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Generation = 1
		}),
	)

	// Don't create the MCPGroup so validation fails
	reconciler, k8sClient := newTestVirtualMCPServerReconciler(t, vmcp)

	req := ctrl.Request{
		NamespacedName: types.NamespacedName{
			Name:      vmcp.Name,
			Namespace: vmcp.Namespace,
		},
	}

	result, err := reconciler.Reconcile(context.Background(), req)

	assert.Error(t, err)
	assert.Equal(t, ctrl.Result{}, result)

	// Verify status was updated with error condition
	updatedVMCP := &mcpv1beta1.VirtualMCPServer{}
	err = k8sClient.Get(context.Background(), types.NamespacedName{
		Name:      vmcp.Name,
		Namespace: vmcp.Namespace,
	}, updatedVMCP)
	require.NoError(t, err)

	assert.Equal(t, mcpv1beta1.VirtualMCPServerPhaseFailed, updatedVMCP.Status.Phase)
	assert.NotEmpty(t, updatedVMCP.Status.Message)
}

func TestVirtualMCPServerReconcile_GroupNotReady(t *testing.T) {
	t.Parallel()

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Generation = 1
		}),
	)

	mcpGroup := &mcpv1beta1.MCPGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testGroupName,
			Namespace: "default",
		},
		Status: mcpv1beta1.MCPGroupStatus{
			Phase: mcpv1beta1.MCPGroupPhasePending, // Not ready
		},
	}

	reconciler, k8sClient := newTestVirtualMCPServerReconciler(t, vmcp, mcpGroup)

	req := ctrl.Request{
		NamespacedName: types.NamespacedName{
			Name:      vmcp.Name,
			Namespace: vmcp.Namespace,
		},
	}

	result, err := reconciler.Reconcile(context.Background(), req)

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "is not ready")
	assert.Equal(t, ctrl.Result{}, result)

	// Verify status was updated
	updatedVMCP := &mcpv1beta1.VirtualMCPServer{}
	err = k8sClient.Get(context.Background(), types.NamespacedName{
		Name:      vmcp.Name,
		Namespace: vmcp.Namespace,
	}, updatedVMCP)
	require.NoError(t, err)

	assert.Equal(t, mcpv1beta1.VirtualMCPServerPhasePending, updatedVMCP.Status.Phase)
}

func TestVirtualMCPServerReconcile_GetError(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	// Create empty client - resource won't be found but we'll test non-NotFound errors
	// by using a client that returns a generic error
	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		Build()

	reconciler := &VirtualMCPServerReconciler{
		Client: k8sClient,
		Scheme: scheme,
	}

	req := ctrl.Request{
		NamespacedName: types.NamespacedName{
			Name:      testVmcpName,
			Namespace: "default",
		},
	}

	result, err := reconciler.Reconcile(context.Background(), req)

	// For a not found error, should not error and not requeue
	assert.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)
}

func TestVirtualMCPServerEnsureDeployment_ConfigMapNotFound(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
	)

	// Don't create ConfigMap - it won't be found
	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp).
		Build()

	reconciler := &VirtualMCPServerReconciler{
		Client: k8sClient,
		Scheme: scheme,
	}

	result, err := reconciler.ensureDeployment(context.Background(), vmcp, nil, []workloads.TypedWorkload{})

	// Should requeue after 5 seconds when ConfigMap not found
	assert.NoError(t, err)
	assert.Equal(t, 5*time.Second, result.RequeueAfter)
}

func TestVirtualMCPServerEnsureDeployment_CreateDeployment(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
	)

	// Create ConfigMap so checksum can be retrieved
	configMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      vmcpConfigMapName(vmcp.Name),
			Namespace: "default",
			Annotations: map[string]string{
				checksum.ContentChecksumAnnotation: "test-checksum",
			},
		},
		Data: map[string]string{
			"config.yaml": "test-config",
		},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp, configMap).
		Build()

	reconciler := &VirtualMCPServerReconciler{
		Client: k8sClient,
		Scheme: scheme,
	}

	result, err := reconciler.ensureDeployment(context.Background(), vmcp, nil, []workloads.TypedWorkload{})

	assert.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)

	// Verify deployment was created
	deployment := &appsv1.Deployment{}
	err = k8sClient.Get(context.Background(), types.NamespacedName{
		Name:      vmcp.Name,
		Namespace: vmcp.Namespace,
	}, deployment)
	assert.NoError(t, err)
	assert.Equal(t, vmcp.Name, deployment.Name)
	// spec.replicas is nil — nil-passthrough for HPA compatibility
	assert.Nil(t, deployment.Spec.Replicas)

	require.Len(t, deployment.Spec.Template.Spec.Containers, 1)
	container := deployment.Spec.Template.Spec.Containers[0]
	assert.Equal(t, "vmcp", container.Name)
	assert.NotEmpty(t, container.Image)
	assert.Contains(t, container.Args, "serve")
	assert.Contains(t, container.Args, "--config=/etc/vmcp-config/config.yaml")

	// Verify checksum annotation is set using standard annotation key
	assert.Equal(t, "test-checksum",
		deployment.Spec.Template.Annotations[checksum.RunConfigChecksumAnnotation])
}

func TestVirtualMCPServerEnsureDeployment_UpdateDeployment(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
	)

	configMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      vmcpConfigMapName(vmcp.Name),
			Namespace: "default",
			Annotations: map[string]string{
				checksum.ContentChecksumAnnotation: "test-checksum",
			},
		},
		Data: map[string]string{
			"config.yaml": "test-config",
		},
	}

	// Create existing deployment with old image
	oldDeployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testVmcpName,
			Namespace: "default",
			Labels:    labelsForVirtualMCPServer(vmcp.Name),
		},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{
				MatchLabels: labelsForVirtualMCPServer(vmcp.Name),
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: labelsForVirtualMCPServer(vmcp.Name),
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{
							Name:  "vmcp",
							Image: "old-image:v1",
						},
					},
				},
			},
		},
	}

	vmcp.UID = "test-vmcp-uid"
	oldDeployment.OwnerReferences = controlledBy(vmcp, "VirtualMCPServer")
	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp, configMap, oldDeployment).
		Build()

	reconciler := &VirtualMCPServerReconciler{
		Client: k8sClient,
		Scheme: scheme,
	}

	result, err := reconciler.ensureDeployment(context.Background(), vmcp, nil, []workloads.TypedWorkload{})

	assert.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)

	// Verify deployment was updated
	deployment := &appsv1.Deployment{}
	err = k8sClient.Get(context.Background(), types.NamespacedName{
		Name:      vmcp.Name,
		Namespace: vmcp.Namespace,
	}, deployment)
	assert.NoError(t, err)
	assert.Equal(t, getVmcpImage(), deployment.Spec.Template.Spec.Containers[0].Image)
}

func TestVirtualMCPServerEnsureDeployment_NoUpdateNeeded(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
	)

	configMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      vmcpConfigMapName(vmcp.Name),
			Namespace: "default",
			Annotations: map[string]string{
				checksum.ContentChecksumAnnotation: "test-checksum",
			},
		},
		Data: map[string]string{
			"config.yaml": "test-config",
		},
	}

	reconciler := &VirtualMCPServerReconciler{
		Client: fake.NewClientBuilder().WithScheme(scheme).Build(),
		Scheme: scheme,
	}

	// Create deployment matching current spec
	expectedLabels, expectedAnnotations := reconciler.buildPodTemplateMetadata(
		labelsForVirtualMCPServer(vmcp.Name), vmcp, "test-checksum", "",
	)

	correctDeployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:        testVmcpName,
			Namespace:   "default",
			Labels:      labelsForVirtualMCPServer(vmcp.Name),
			Annotations: make(map[string]string),
		},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{
				MatchLabels: labelsForVirtualMCPServer(vmcp.Name),
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      expectedLabels,
					Annotations: expectedAnnotations,
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{
							Name:  "vmcp",
							Image: getVmcpImage(),
							Ports: []corev1.ContainerPort{
								{Name: "http", ContainerPort: 4483, Protocol: corev1.ProtocolTCP},
							},
							Env: mustBuildEnvVarsForVmcp(reconciler, vmcp),
						},
					},
					ServiceAccountName: vmcpServiceAccountName(vmcp.Name),
				},
			},
		},
	}

	vmcp.UID = "test-vmcp-uid"
	correctDeployment.OwnerReferences = controlledBy(vmcp, "VirtualMCPServer")
	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp, configMap, correctDeployment).
		Build()

	reconciler.Client = k8sClient

	result, err := reconciler.ensureDeployment(context.Background(), vmcp, nil, []workloads.TypedWorkload{})

	assert.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)
}

func TestVirtualMCPServerEnsureDeployment_BackfillsPodVolumesHashOnce(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	scheme := testutil.NewScheme(t)
	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
	)
	configMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      vmcpConfigMapName(vmcp.Name),
			Namespace: vmcp.Namespace,
			Annotations: map[string]string{
				checksum.ContentChecksumAnnotation: "test-checksum",
			},
		},
		Data: map[string]string{"config.yaml": "test-config"},
	}

	deploymentUpdates := 0
	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp, configMap).
		WithInterceptorFuncs(interceptor.Funcs{
			Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
				if _, ok := obj.(*appsv1.Deployment); ok {
					deploymentUpdates++
				}
				return c.Update(ctx, obj, opts...)
			},
		}).
		Build()
	reconciler := &VirtualMCPServerReconciler{
		Client:           k8sClient,
		Scheme:           scheme,
		PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
	}

	deployment := reconciler.deploymentForVirtualMCPServer(ctx, vmcp, "test-checksum", "", nil, nil)
	require.NotNil(t, deployment)
	require.NotEmpty(t, deployment.Annotations[podVolumesHashAnnotation])
	delete(deployment.Annotations, podVolumesHashAnnotation)
	require.NoError(t, k8sClient.Create(ctx, deployment))

	result, err := reconciler.ensureDeployment(ctx, vmcp, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)
	assert.Equal(t, 1, deploymentUpdates, "a missing hash annotation must cause exactly one update")

	updated := &appsv1.Deployment{}
	require.NoError(t, k8sClient.Get(ctx, types.NamespacedName{Name: vmcp.Name, Namespace: vmcp.Namespace}, updated))
	require.NotEmpty(t, updated.Annotations[podVolumesHashAnnotation])
	resourceVersion := updated.ResourceVersion

	result, err = reconciler.ensureDeployment(ctx, vmcp, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)
	assert.Equal(t, 1, deploymentUpdates, "the rebuilt deployment must be steady state")

	updated = &appsv1.Deployment{}
	require.NoError(t, k8sClient.Get(ctx, types.NamespacedName{Name: vmcp.Name, Namespace: vmcp.Namespace}, updated))
	assert.Equal(t, resourceVersion, updated.ResourceVersion, "steady-state reconcile must not write again")
}

func TestVirtualMCPServerEnsureDeployment_UpdatesMCPServerEntryCABundleVolume(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	scheme := testutil.NewScheme(t)
	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
	)
	configMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      vmcpConfigMapName(vmcp.Name),
			Namespace: vmcp.Namespace,
			Annotations: map[string]string{
				checksum.ContentChecksumAnnotation: "test-checksum",
			},
		},
		Data: map[string]string{"config.yaml": "test-config"},
	}
	entry := &mcpv1beta1.MCPServerEntry{
		ObjectMeta: metav1.ObjectMeta{Name: "remote-entry", Namespace: vmcp.Namespace},
		Spec: mcpv1beta1.MCPServerEntrySpec{
			RemoteURL: "https://mcp.example.com",
			Transport: "streamable-http",
			GroupRef:  &mcpv1beta1.MCPGroupRef{Name: testGroupName},
			CABundleRef: &mcpv1beta1.CABundleSource{ConfigMapRef: &corev1.ConfigMapKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: "ca-bundle-v1"},
				Key:                  "ca.crt",
			}},
		},
	}
	typedWorkloads := []workloads.TypedWorkload{{
		Name: entry.Name,
		Type: workloads.WorkloadTypeMCPServerEntry,
	}}

	deploymentUpdates := 0
	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp, configMap, entry).
		WithInterceptorFuncs(interceptor.Funcs{
			Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
				if _, ok := obj.(*appsv1.Deployment); ok {
					deploymentUpdates++
				}
				return c.Update(ctx, obj, opts...)
			},
		}).
		Build()
	reconciler := &VirtualMCPServerReconciler{
		Client:           k8sClient,
		Scheme:           scheme,
		PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
	}

	deployment := reconciler.deploymentForVirtualMCPServer(
		ctx, vmcp, "test-checksum", "", nil, typedWorkloads,
	)
	require.NotNil(t, deployment)
	initialHash := deployment.Annotations[podVolumesHashAnnotation]
	require.NotEmpty(t, initialHash)
	require.NoError(t, k8sClient.Create(ctx, deployment))

	updatedEntry := &mcpv1beta1.MCPServerEntry{}
	require.NoError(t, k8sClient.Get(ctx, types.NamespacedName{Name: entry.Name, Namespace: entry.Namespace}, updatedEntry))
	updatedEntry.Spec.CABundleRef.ConfigMapRef.Name = "ca-bundle-v2"
	require.NoError(t, k8sClient.Update(ctx, updatedEntry))

	result, err := reconciler.ensureDeployment(ctx, vmcp, nil, typedWorkloads)
	require.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)
	assert.Equal(t, 1, deploymentUpdates, "changing only the ConfigMap volume source must update the deployment")

	updated := &appsv1.Deployment{}
	require.NoError(t, k8sClient.Get(ctx, types.NamespacedName{Name: vmcp.Name, Namespace: vmcp.Namespace}, updated))
	assert.NotEqual(t, initialHash, updated.Annotations[podVolumesHashAnnotation])
	var caBundleConfigMapName string
	for _, volume := range updated.Spec.Template.Spec.Volumes {
		if volume.Name == caBundleVolumeName(entry.Name) && volume.ConfigMap != nil {
			caBundleConfigMapName = volume.ConfigMap.Name
			break
		}
	}
	assert.Equal(t, "ca-bundle-v2", caBundleConfigMapName)
	resourceVersion := updated.ResourceVersion

	result, err = reconciler.ensureDeployment(ctx, vmcp, nil, typedWorkloads)
	require.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)
	assert.Equal(t, 1, deploymentUpdates, "the updated CA bundle reference must reach steady state")

	updated = &appsv1.Deployment{}
	require.NoError(t, k8sClient.Get(ctx, types.NamespacedName{Name: vmcp.Name, Namespace: vmcp.Namespace}, updated))
	assert.Equal(t, resourceVersion, updated.ResourceVersion, "steady-state reconcile must not write again")
}

// TestVirtualMCPServerEnsureDeployment_RemovesStaleHashAnnotation is a regression test
// for #5817/#5818: a stale operator-owned hash annotation left over from a prior
// reconcile (when the corresponding field was non-empty) must be removed once that
// field is cleared, and reconciling again from the cleaned-up state must be a no-op
// rather than looping forever.
func TestVirtualMCPServerEnsureDeployment_RemovesStaleHashAnnotation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		staleHashAnno string
	}{
		{name: "imagePullSecrets", staleHashAnno: imagePullRefsHashAnnotation},
		{name: "podTemplateSpec", staleHashAnno: podTemplateSpecHashAnnotation},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)

			vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
			)

			configMap := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:      vmcpConfigMapName(vmcp.Name),
					Namespace: "default",
					Annotations: map[string]string{
						checksum.ContentChecksumAnnotation: "test-checksum",
					},
				},
				Data: map[string]string{
					"config.yaml": "test-config",
				},
			}

			reconciler := &VirtualMCPServerReconciler{
				Client: fake.NewClientBuilder().WithScheme(scheme).Build(),
				Scheme: scheme,
			}

			expectedLabels, expectedAnnotations := reconciler.buildPodTemplateMetadata(
				labelsForVirtualMCPServer(vmcp.Name), vmcp, "test-checksum", "",
			)

			// Deployment otherwise matches the desired state exactly, except it
			// carries a stale hash annotation from before the corresponding
			// VirtualMCPServer field was cleared.
			staleDeployment := &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:      testVmcpName,
					Namespace: "default",
					Labels:    labelsForVirtualMCPServer(vmcp.Name),
					Annotations: map[string]string{
						tt.staleHashAnno: "stale-hash",
					},
				},
				Spec: appsv1.DeploymentSpec{
					Selector: &metav1.LabelSelector{
						MatchLabels: labelsForVirtualMCPServer(vmcp.Name),
					},
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels:      expectedLabels,
							Annotations: expectedAnnotations,
						},
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:  "vmcp",
									Image: getVmcpImage(),
									Ports: []corev1.ContainerPort{
										{Name: "http", ContainerPort: 4483, Protocol: corev1.ProtocolTCP},
									},
									Env: mustBuildEnvVarsForVmcp(reconciler, vmcp),
								},
							},
							ServiceAccountName: vmcpServiceAccountName(vmcp.Name),
						},
					},
				},
			}

			vmcp.UID = "test-vmcp-uid"
			staleDeployment.OwnerReferences = controlledBy(vmcp, "VirtualMCPServer")
			k8sClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(vmcp, configMap, staleDeployment).
				Build()
			reconciler.Client = k8sClient

			// First reconcile cleans up the stale annotation.
			result, err := reconciler.ensureDeployment(context.Background(), vmcp, nil, []workloads.TypedWorkload{})
			require.NoError(t, err)
			assert.Equal(t, ctrl.Result{}, result)

			deployment := &appsv1.Deployment{}
			require.NoError(t, k8sClient.Get(context.Background(), types.NamespacedName{
				Name:      vmcp.Name,
				Namespace: vmcp.Namespace,
			}, deployment))
			_, present := deployment.Annotations[tt.staleHashAnno]
			assert.False(t, present, "stale hash annotation must be removed once the corresponding field is unset")

			resourceVersionAfterCleanup := deployment.ResourceVersion

			// Second reconcile from the now-clean steady state must be a no-op.
			// Without both fixes, this would keep re-detecting drift and updating
			// forever — the hot-reconcile loop from #5817/#5818.
			result, err = reconciler.ensureDeployment(context.Background(), vmcp, nil, []workloads.TypedWorkload{})
			require.NoError(t, err)
			assert.Equal(t, ctrl.Result{}, result)

			deployment = &appsv1.Deployment{}
			require.NoError(t, k8sClient.Get(context.Background(), types.NamespacedName{
				Name:      vmcp.Name,
				Namespace: vmcp.Namespace,
			}, deployment))
			assert.Equal(t, resourceVersionAfterCleanup, deployment.ResourceVersion,
				"reconciling from steady state must not write again")
		})
	}
}

func TestVirtualMCPServerEnsureService_CreateService(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
	)

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp).
		Build()

	reconciler := &VirtualMCPServerReconciler{
		Client: k8sClient,
		Scheme: scheme,
	}

	result, err := reconciler.ensureService(context.Background(), vmcp)

	assert.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)

	// Verify service was created
	service := &corev1.Service{}
	err = k8sClient.Get(context.Background(), types.NamespacedName{
		Name:      vmcpServiceName(vmcp.Name),
		Namespace: vmcp.Namespace,
	}, service)
	assert.NoError(t, err)
	assert.Equal(t, vmcpServiceName(vmcp.Name), service.Name)
}

func TestVirtualMCPServerEnsureService_UpdateService(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Spec.ServiceType = "LoadBalancer"
		}),
	)

	// Create existing service with wrong type
	oldService := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      vmcpServiceName(vmcp.Name),
			Namespace: "default",
			Labels:    labelsForVirtualMCPServer(vmcp.Name),
		},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: labelsForVirtualMCPServer(vmcp.Name),
			Ports: []corev1.ServicePort{
				{
					Port:       4483,
					TargetPort: intstr.FromInt(4483),
				},
			},
		},
	}

	vmcp.UID = "test-vmcp-uid"
	oldService.OwnerReferences = controlledBy(vmcp, "VirtualMCPServer")
	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp, oldService).
		Build()

	reconciler := &VirtualMCPServerReconciler{
		Client: k8sClient,
		Scheme: scheme,
	}

	result, err := reconciler.ensureService(context.Background(), vmcp)

	assert.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)

	// Verify service was updated
	service := &corev1.Service{}
	err = k8sClient.Get(context.Background(), types.NamespacedName{
		Name:      vmcpServiceName(vmcp.Name),
		Namespace: vmcp.Namespace,
	}, service)
	assert.NoError(t, err)
	assert.Equal(t, corev1.ServiceTypeLoadBalancer, service.Spec.Type)
}

// TestVirtualMCPServerEnsureService_PreservesExternalAnnotations is a regression test
// for #5730: when a genuine operator-owned change triggers a Service update, annotations
// written by an external controller (e.g. GKE NEG) must be preserved, not stripped.
func TestVirtualMCPServerEnsureService_PreservesExternalAnnotations(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Spec.ServiceType = "LoadBalancer"
		}),
	)

	// Existing service with wrong type (triggers update) plus a cloud-owned annotation.
	oldService := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      vmcpServiceName(vmcp.Name),
			Namespace: "default",
			Labels:    labelsForVirtualMCPServer(vmcp.Name),
			Annotations: map[string]string{
				"cloud.google.com/neg-status": `{"network_endpoint_groups":{"8080":"k8s1-abc"}}`,
			},
		},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: labelsForVirtualMCPServer(vmcp.Name),
			Ports:    []corev1.ServicePort{{Port: 4483, TargetPort: intstr.FromInt(4483)}},
		},
	}

	vmcp.UID = "test-vmcp-uid"
	oldService.OwnerReferences = controlledBy(vmcp, "VirtualMCPServer")
	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp, oldService).
		Build()

	reconciler := &VirtualMCPServerReconciler{Client: k8sClient, Scheme: scheme}

	_, err := reconciler.ensureService(context.Background(), vmcp)
	assert.NoError(t, err)

	service := &corev1.Service{}
	err = k8sClient.Get(context.Background(), types.NamespacedName{
		Name:      vmcpServiceName(vmcp.Name),
		Namespace: vmcp.Namespace,
	}, service)
	assert.NoError(t, err)
	// Operator-owned field applied...
	assert.Equal(t, corev1.ServiceTypeLoadBalancer, service.Spec.Type)
	// ...and the external annotation preserved.
	assert.Equal(t, `{"network_endpoint_groups":{"8080":"k8s1-abc"}}`,
		service.Annotations["cloud.google.com/neg-status"])
}

func TestVirtualMCPServerEnsureService_NoUpdateNeeded(t *testing.T) {
	t.Parallel()

	scheme := testutil.NewScheme(t)

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
	)

	// Create service matching current spec
	correctService := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:        vmcpServiceName(vmcp.Name),
			Namespace:   "default",
			Labels:      labelsForVirtualMCPServer(vmcp.Name),
			Annotations: make(map[string]string),
		},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: labelsForVirtualMCPServer(vmcp.Name),
			Ports: []corev1.ServicePort{
				{
					Port:       4483,
					TargetPort: intstr.FromInt(4483),
				},
			},
		},
	}

	vmcp.UID = "test-vmcp-uid"
	correctService.OwnerReferences = controlledBy(vmcp, "VirtualMCPServer")
	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(vmcp, correctService).
		Build()

	reconciler := &VirtualMCPServerReconciler{
		Client: k8sClient,
		Scheme: scheme,
	}

	result, err := reconciler.ensureService(context.Background(), vmcp)

	assert.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)
}

// TestVirtualMCPServerValidateEmbeddingServerRef tests the EmbeddingServerRef validation.
// validateEmbeddingServerRef only validates existence, not readiness — readiness is
// checked by isEmbeddingServerReady.
func TestVirtualMCPServerValidateEmbeddingServerRef(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		vmcp            *mcpv1beta1.VirtualMCPServer
		embeddingServer *mcpv1beta1.EmbeddingServer
		expectError     bool
		expectedPhase   mcpv1beta1.VirtualMCPServerPhase
		expectedReason  string
	}{
		{
			name: "no ref configured (skip validation)",
			vmcp: v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
			),
			expectError: false,
		},
		{
			name: "referenced EmbeddingServer exists and is running",
			vmcp: v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
				v1beta1test.WithVMCPEmbeddingServerRef("shared-embedding"),
			),
			embeddingServer: v1beta1test.NewEmbeddingServer("shared-embedding", "default",
				v1beta1test.WithEmbeddingStatus(mcpv1beta1.EmbeddingServerStatus{
					Phase:         mcpv1beta1.EmbeddingServerPhaseReady,
					ReadyReplicas: 1,
				}),
			),
			expectError: false,
		},
		{
			name: "referenced EmbeddingServer not found",
			vmcp: v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
				v1beta1test.WithVMCPEmbeddingServerRef("missing-embedding"),
			),
			expectError:    true,
			expectedPhase:  mcpv1beta1.VirtualMCPServerPhaseFailed,
			expectedReason: mcpv1beta1.ConditionReasonEmbeddingServerNotFound,
		},
		{
			name: "referenced EmbeddingServer exists but not ready (pending) - existence validated",
			vmcp: v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
				v1beta1test.WithVMCPEmbeddingServerRef("pending-embedding"),
			),
			embeddingServer: v1beta1test.NewEmbeddingServer("pending-embedding", "default",
				v1beta1test.WithEmbeddingStatus(mcpv1beta1.EmbeddingServerStatus{
					Phase:         mcpv1beta1.EmbeddingServerPhasePending,
					ReadyReplicas: 0,
				}),
			),
			expectError: false,
		},
		{
			name: "referenced EmbeddingServer running but zero ready replicas - existence validated",
			vmcp: v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
				v1beta1test.WithVMCPEmbeddingServerRef("no-replicas-embedding"),
			),
			embeddingServer: v1beta1test.NewEmbeddingServer("no-replicas-embedding", "default",
				v1beta1test.WithEmbeddingStatus(mcpv1beta1.EmbeddingServerStatus{
					Phase:         mcpv1beta1.EmbeddingServerPhaseReady,
					ReadyReplicas: 0,
				}),
			),
			expectError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Setup fake client with resources
			scheme := testutil.NewScheme(t)

			objs := []client.Object{tt.vmcp}
			if tt.embeddingServer != nil {
				objs = append(objs, tt.embeddingServer)
			}

			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(objs...).
				WithStatusSubresource(
					&mcpv1beta1.VirtualMCPServer{},
					&mcpv1beta1.EmbeddingServer{},
				).
				Build()

			r := &VirtualMCPServerReconciler{
				Client:           fakeClient,
				Scheme:           scheme,
				PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
			}

			statusManager := virtualmcpserverstatus.NewStatusManager(tt.vmcp)
			err := r.validateEmbeddingServerRef(context.Background(), tt.vmcp, statusManager)
			// Apply status updates for test assertions
			_ = statusManager.UpdateStatus(context.Background(), &tt.vmcp.Status)

			if tt.expectError {
				assert.Error(t, err)
				assert.Equal(t, tt.expectedPhase, tt.vmcp.Status.Phase)

				// Check condition reason
				for _, cond := range tt.vmcp.Status.Conditions {
					if cond.Type == mcpv1beta1.ConditionTypeEmbeddingServerReady {
						assert.Equal(t, tt.expectedReason, cond.Reason)
						assert.Equal(t, metav1.ConditionFalse, cond.Status)
					}
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// TestVirtualMCPServerEnsureDeployment_ReplicaSync_SpecDriven verifies that when
// spec.replicas is set, ensureDeployment updates the Deployment to match.
// TestVirtualMCPServerEnsureDeployment_ReplicaSync covers spec.replicas
// syncing to the live Deployment: a spec-driven value overrides whatever is
// live, while nil leaves the live value untouched (HPA-managed passthrough).
func TestVirtualMCPServerEnsureDeployment_ReplicaSync(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		specReplicas     *int32
		existingReplicas int32
		wantReplicas     int32
	}{
		{
			name:             "spec-driven value overrides existing replica count",
			specReplicas:     ptr.To(int32(3)),
			existingReplicas: 1,
			wantReplicas:     3,
		},
		{
			name:             "nil spec.replicas does not overwrite HPA-managed count",
			specReplicas:     nil,
			existingReplicas: 5,
			wantReplicas:     5,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			opts := []v1beta1test.VirtualMCPServerOption{v1beta1test.WithVMCPGroupRef(testGroupName)}
			if tt.specReplicas != nil {
				opts = append(opts, v1beta1test.WithVMCPReplicas(*tt.specReplicas))
			}
			vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default", opts...)

			mcpGroup := &mcpv1beta1.MCPGroup{
				ObjectMeta: metav1.ObjectMeta{Name: testGroupName, Namespace: "default"},
				Status:     mcpv1beta1.MCPGroupStatus{Phase: mcpv1beta1.MCPGroupPhaseReady},
			}

			configMap := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:      vmcpConfigMapName(vmcp.Name),
					Namespace: "default",
					Annotations: map[string]string{
						checksum.ContentChecksumAnnotation: testChecksumValue,
					},
				},
				Data: map[string]string{"config.yaml": "{}"},
			}

			existingReplicas := tt.existingReplicas
			existingDeployment := &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:      vmcp.Name,
					Namespace: "default",
					Labels:    labelsForVirtualMCPServer(vmcp.Name),
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: &existingReplicas,
					Selector: &metav1.LabelSelector{MatchLabels: labelsForVirtualMCPServer(vmcp.Name)},
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{Labels: labelsForVirtualMCPServer(vmcp.Name)},
						Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "vmcp", Image: "test:latest"}}},
					},
				},
			}

			scheme := testutil.NewScheme(t)

			vmcp.UID = "test-vmcp-uid"
			existingDeployment.OwnerReferences = controlledBy(vmcp, "VirtualMCPServer")
			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(vmcp, mcpGroup, configMap, existingDeployment).
				Build()

			r := &VirtualMCPServerReconciler{
				Client:           fakeClient,
				Scheme:           scheme,
				PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
			}

			result, err := r.ensureDeployment(context.Background(), vmcp, nil, []workloads.TypedWorkload{})
			require.NoError(t, err)
			assert.Equal(t, ctrl.Result{}, result)

			updated := &appsv1.Deployment{}
			err = fakeClient.Get(context.Background(), types.NamespacedName{
				Name: vmcp.Name, Namespace: vmcp.Namespace,
			}, updated)
			require.NoError(t, err)
			require.NotNil(t, updated.Spec.Replicas)
			assert.Equal(t, tt.wantReplicas, *updated.Spec.Replicas)
		})
	}
}

// mustBuildEnvVarsForVmcp is a test helper that calls buildEnvVarsForVmcp and panics on error.
// All test VirtualMCPServers use anonymous auth (no OIDCConfigRef), so the error path is unreachable.
func mustBuildEnvVarsForVmcp(r *VirtualMCPServerReconciler, vmcp *mcpv1beta1.VirtualMCPServer) []corev1.EnvVar {
	env, err := r.buildEnvVarsForVmcp(context.Background(), vmcp, nil, []workloads.TypedWorkload{})
	if err != nil {
		panic("mustBuildEnvVarsForVmcp: " + err.Error())
	}
	return env
}

func mustDesiredMainContainerEnv(r *VirtualMCPServerReconciler, vmcp *mcpv1beta1.VirtualMCPServer) []corev1.EnvVar {
	env, err := r.desiredMainContainerEnv(context.Background(), vmcp, nil, []workloads.TypedWorkload{})
	if err != nil {
		panic("mustDesiredMainContainerEnv: " + err.Error())
	}
	return env
}

func vmcpContainerDeployment(args []string, env []corev1.EnvVar, serviceAccount string) *appsv1.Deployment {
	return &appsv1.Deployment{
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{
							Name:  "vmcp",
							Image: getVmcpImage(),
							Ports: []corev1.ContainerPort{
								{Name: "http", ContainerPort: 4483, Protocol: corev1.ProtocolTCP},
							},
							Args: args,
							Env:  env,
						},
					},
					ServiceAccountName: serviceAccount,
				},
			},
		},
	}
}

func cloneLabelsWith(base map[string]string, extra map[string]string) map[string]string {
	out := maps.Clone(base)
	if out == nil {
		out = map[string]string{}
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func envWithDefaultedSecretOptional(env []corev1.EnvVar) []corev1.EnvVar {
	out := make([]corev1.EnvVar, len(env))
	for i := range env {
		out[i] = *env[i].DeepCopy()
		if src := out[i].ValueFrom; src != nil && src.SecretKeyRef != nil {
			out[i].ValueFrom.SecretKeyRef.Optional = ptr.To(false)
		}
	}
	return out
}

func envWithDefaultedFieldRefAPIVersion(env []corev1.EnvVar) []corev1.EnvVar {
	out := make([]corev1.EnvVar, len(env))
	for i := range env {
		out[i] = *env[i].DeepCopy()
		if src := out[i].ValueFrom; src != nil && src.FieldRef != nil {
			out[i].ValueFrom.FieldRef.APIVersion = "v1"
		}
	}
	return out
}

// TestGetExternalAuthConfigNameFromWorkload tests auth config ref extraction from all workload types
func TestGetExternalAuthConfigNameFromWorkload(t *testing.T) {
	t.Parallel()

	mcpServerMap := map[string]*mcpv1beta1.MCPServer{
		"server-with-auth": {
			Spec: mcpv1beta1.MCPServerSpec{
				ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
					Name: "server-auth-config",
				},
			},
		},
		"server-no-auth": {
			Spec: mcpv1beta1.MCPServerSpec{},
		},
	}

	mcpRemoteProxyMap := map[string]*mcpv1beta1.MCPRemoteProxy{
		"proxy-with-auth": v1beta1test.NewMCPRemoteProxy("proxy-with-auth", "default",
			v1beta1test.WithRemoteProxyExternalAuthConfigRef("proxy-auth-config"),
		),
	}

	mcpServerEntryMap := map[string]*mcpv1beta1.MCPServerEntry{
		"entry-with-auth": {
			Spec: mcpv1beta1.MCPServerEntrySpec{
				ExternalAuthConfigRef: &mcpv1beta1.ExternalAuthConfigRef{
					Name: "entry-auth-config",
				},
			},
		},
		"entry-no-auth": {
			Spec: mcpv1beta1.MCPServerEntrySpec{},
		},
	}

	tests := []struct {
		name         string
		workload     workloads.TypedWorkload
		expectedName string
	}{
		{
			name: "MCPServer with auth config ref",
			workload: workloads.TypedWorkload{
				Name: "server-with-auth",
				Type: workloads.WorkloadTypeMCPServer,
			},
			expectedName: "server-auth-config",
		},
		{
			name: "MCPServer without auth config ref",
			workload: workloads.TypedWorkload{
				Name: "server-no-auth",
				Type: workloads.WorkloadTypeMCPServer,
			},
			expectedName: "",
		},
		{
			name: "MCPServer not found in map",
			workload: workloads.TypedWorkload{
				Name: "non-existent",
				Type: workloads.WorkloadTypeMCPServer,
			},
			expectedName: "",
		},
		{
			name: "MCPRemoteProxy with auth config ref",
			workload: workloads.TypedWorkload{
				Name: "proxy-with-auth",
				Type: workloads.WorkloadTypeMCPRemoteProxy,
			},
			expectedName: "proxy-auth-config",
		},
		{
			name: "MCPServerEntry with auth config ref",
			workload: workloads.TypedWorkload{
				Name: "entry-with-auth",
				Type: workloads.WorkloadTypeMCPServerEntry,
			},
			expectedName: "entry-auth-config",
		},
		{
			name: "MCPServerEntry without auth config ref",
			workload: workloads.TypedWorkload{
				Name: "entry-no-auth",
				Type: workloads.WorkloadTypeMCPServerEntry,
			},
			expectedName: "",
		},
		{
			name: "MCPServerEntry not found in map",
			workload: workloads.TypedWorkload{
				Name: "non-existent-entry",
				Type: workloads.WorkloadTypeMCPServerEntry,
			},
			expectedName: "",
		},
		{
			name: "unknown workload type",
			workload: workloads.TypedWorkload{
				Name: "unknown",
				Type: workloads.WorkloadType("UnknownType"),
			},
			expectedName: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := &VirtualMCPServerReconciler{}
			result := r.getExternalAuthConfigNameFromWorkload(
				tt.workload,
				mcpServerMap,
				mcpRemoteProxyMap,
				mcpServerEntryMap,
			)
			assert.Equal(t, tt.expectedName, result)
		})
	}
}

// TestDiscoveredRBACRulesIncludeMCPServerEntries verifies that the RBAC rules
// for discovered mode include mcpserverentries as an allowed resource
func TestDiscoveredRBACRulesIncludeMCPServerEntries(t *testing.T) {
	t.Parallel()

	foundMCPServerEntries := false
	for _, rule := range vmcpDiscoveredRBACRules {
		for _, apiGroup := range rule.APIGroups {
			if apiGroup == "toolhive.stacklok.dev" {
				for _, resource := range rule.Resources {
					if resource == "mcpserverentries" {
						foundMCPServerEntries = true
					}
				}
			}
		}
	}
	assert.True(t, foundMCPServerEntries, "vmcpDiscoveredRBACRules should include mcpserverentries")
}

// TestVirtualMCPServerValidateAuthzUpstreamAvailable verifies that the
// validator fires only when the embedded AuthServer is configured without any
// upstream providers alongside AuthzConfig. Direct-IdP flows (clients present
// an already-validated IdP token) leave AuthServerConfig nil and are valid —
// Cedar evaluates against the identity's claims via the default branch.
//
// The validator also emits an advisory AuthzUpstreamSelectionWarning condition
// when multiple upstreams are declared, naming the auto-selected provider.
func TestVirtualMCPServerValidateAuthzUpstreamAvailable(t *testing.T) {
	t.Parallel()

	// inlineAuthzRef is the baseline inline authz config used by tests that
	// place the explicit primary on the canonical spec.authServerConfig
	// location.
	inlineAuthzRef := &mcpv1beta1.AuthzConfigRef{
		Type: "inline",
		Inline: &mcpv1beta1.InlineAuthzConfig{
			Policies: []string{`permit(principal, action, resource);`},
		},
	}

	// authzRefWithDeprecatedInlinePrimary builds an inline authz ref that
	// sets PrimaryUpstreamProvider on the deprecated InlineAuthzConfig field.
	// Used to exercise the backward-compatibility fallback path on
	// ExplicitPrimaryUpstreamProvider.
	authzRefWithDeprecatedInlinePrimary := func(primary string) *mcpv1beta1.AuthzConfigRef {
		return &mcpv1beta1.AuthzConfigRef{
			Type: "inline",
			Inline: &mcpv1beta1.InlineAuthzConfig{
				Policies: []string{`permit(principal, action, resource);`},
				//nolint:staticcheck // Exercises backward compatibility for the deprecated field.
				PrimaryUpstreamProvider: primary,
			},
		}
	}

	// warningExpectation captures the expected state of the advisory
	// AuthzUpstreamSelectionWarning condition after validation. When
	// expectPresent is false the condition must not appear in status at
	// all — the advisory only applies to the narrow multi-upstream slice.
	type warningExpectation struct {
		expectPresent bool
		status        metav1.ConditionStatus
		reason        string
		messageSubstr string // empty when we don't care about the message
	}

	tests := []struct {
		name             string
		incomingAuth     *mcpv1beta1.IncomingAuthConfig
		authServerConfig *mcpv1beta1.EmbeddedAuthServerConfig
		expectError      bool
		expectedReason   string
		expectedMessage  string
		expectedWarning  warningExpectation
	}{
		{
			name:            "no incoming auth is valid",
			incomingAuth:    nil,
			expectedWarning: warningExpectation{expectPresent: false},
		},
		{
			name: "incoming auth without authz is valid",
			incomingAuth: &mcpv1beta1.IncomingAuthConfig{
				Type: "anonymous",
			},
			expectedWarning: warningExpectation{expectPresent: false},
		},
		{
			name: "authz with nil auth server config is valid (direct IdP flow)",
			incomingAuth: &mcpv1beta1.IncomingAuthConfig{
				Type:        "oidc",
				AuthzConfig: inlineAuthzRef,
			},
			authServerConfig: nil,
			expectError:      false,
			expectedWarning:  warningExpectation{expectPresent: false},
		},
		{
			name: "authz with empty upstream providers and delegate client is invalid",
			incomingAuth: &mcpv1beta1.IncomingAuthConfig{
				Type:        "oidc",
				AuthzConfig: inlineAuthzRef,
			},
			authServerConfig: &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer:          "https://authserver.example.com",
				DelegateClients: []mcpv1beta1.DelegateClientConfig{{ClientID: "delegate-client"}},
			},
			expectError:     true,
			expectedReason:  mcpv1beta1.ConditionReasonAuthzRequiresUpstream,
			expectedMessage: "Grant-only token issuance does not create the provenance-bound upstream-token entries Cedar needs to select upstream-derived claims.",
			expectedWarning: warningExpectation{expectPresent: false},
		},
		{
			name: "authz with empty upstream providers and JWT bearer issuer is invalid",
			incomingAuth: &mcpv1beta1.IncomingAuthConfig{
				Type:        "oidc",
				AuthzConfig: inlineAuthzRef,
			},
			authServerConfig: &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer: "https://authserver.example.com",
				TrustedIssuers: []mcpv1beta1.TrustedIssuerConfig{{
					IssuerURL:      "https://issuer.example.com",
					JWTBearerGrant: &mcpv1beta1.JWTBearerGrantConfig{},
				}},
			},
			expectError:     true,
			expectedReason:  mcpv1beta1.ConditionReasonAuthzRequiresUpstream,
			expectedMessage: "Grant-only token issuance does not create the provenance-bound upstream-token entries Cedar needs to select upstream-derived claims.",
			expectedWarning: warningExpectation{expectPresent: false},
		},
		{
			name: "authz with empty upstream providers is invalid",
			incomingAuth: &mcpv1beta1.IncomingAuthConfig{
				Type:        "oidc",
				AuthzConfig: inlineAuthzRef,
			},
			authServerConfig: &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer:            "https://authserver.example.com",
				UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{},
			},
			expectError:     true,
			expectedReason:  mcpv1beta1.ConditionReasonAuthzRequiresUpstream,
			expectedWarning: warningExpectation{expectPresent: false},
		},
		{
			name: "authz with single upstream is valid",
			incomingAuth: &mcpv1beta1.IncomingAuthConfig{
				Type:        "oidc",
				AuthzConfig: inlineAuthzRef,
			},
			authServerConfig: &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer: "https://authserver.example.com",
				UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
					{Name: "okta", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
				},
			},
			expectedWarning: warningExpectation{expectPresent: false},
		},
		{
			name: "authz with multiple upstreams emits advisory warning",
			incomingAuth: &mcpv1beta1.IncomingAuthConfig{
				Type:        "oidc",
				AuthzConfig: inlineAuthzRef,
			},
			authServerConfig: &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer: "https://authserver.example.com",
				UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
					{Name: "okta", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
					{Name: "entra", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
				},
			},
			expectedWarning: warningExpectation{
				expectPresent: true,
				status:        metav1.ConditionTrue,
				reason:        mcpv1beta1.ConditionReasonAuthzUpstreamAutoSelected,
				messageSubstr: `"okta"`,
			},
		},
		{
			// Explicit PrimaryUpstreamProvider matching one of the upstreams is
			// valid and emits no advisory — the user has disambiguated the choice.
			name: "explicit primary provider matching an upstream is valid",
			incomingAuth: &mcpv1beta1.IncomingAuthConfig{
				Type:        "oidc",
				AuthzConfig: inlineAuthzRef,
			},
			authServerConfig: &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer: "https://authserver.example.com",
				UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
					{Name: "okta", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
					{Name: "entra", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
				},
				PrimaryUpstreamProvider: "entra",
			},
			expectedWarning: warningExpectation{expectPresent: false},
		},
		{
			// Explicit PrimaryUpstreamProvider with multiple upstreams suppresses
			// the advisory warning — auto-selection is no longer happening.
			name: "explicit primary provider suppresses multi-upstream advisory",
			incomingAuth: &mcpv1beta1.IncomingAuthConfig{
				Type:        "oidc",
				AuthzConfig: inlineAuthzRef,
			},
			authServerConfig: &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer: "https://authserver.example.com",
				UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
					{Name: "okta", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
					{Name: "entra", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
					{Name: "google", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
				},
				PrimaryUpstreamProvider: "okta",
			},
			expectedWarning: warningExpectation{expectPresent: false},
		},
		{
			// Explicit PrimaryUpstreamProvider that does not match any declared
			// upstream is rejected at admission. Cedar would otherwise deny every
			// request at runtime; failing loudly is the right behavior.
			name: "explicit primary provider not matching any upstream is invalid",
			incomingAuth: &mcpv1beta1.IncomingAuthConfig{
				Type:        "oidc",
				AuthzConfig: inlineAuthzRef,
			},
			authServerConfig: &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer: "https://authserver.example.com",
				UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
					{Name: "okta", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
					{Name: "entra", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
				},
				PrimaryUpstreamProvider: "ping",
			},
			expectError:     true,
			expectedReason:  mcpv1beta1.ConditionReasonAuthzUpstreamUnknown,
			expectedWarning: warningExpectation{expectPresent: false},
		},
		{
			// Explicit PrimaryUpstreamProvider with no embedded auth server at
			// all is rejected at admission. The field names an upstream IDP on
			// the embedded AS — without an AS there is nothing for it to refer
			// to, and the converter would otherwise forward an unresolvable
			// name. Distinct condition reason from the upstream-mismatch case
			// so tooling can route the two misconfigurations separately. With
			// authServerConfig=nil the canonical location can't carry the
			// field, so this case exercises the deprecated inline fallback.
			name: "explicit primary provider without embedded auth server is invalid",
			incomingAuth: &mcpv1beta1.IncomingAuthConfig{
				Type:        "oidc",
				AuthzConfig: authzRefWithDeprecatedInlinePrimary("okta"),
			},
			authServerConfig: nil,
			expectError:      true,
			expectedReason:   mcpv1beta1.ConditionReasonAuthzPrimaryProviderRequiresAuthServer,
			expectedWarning:  warningExpectation{expectPresent: false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
				v1beta1test.WithVMCPIncomingAuth(tt.incomingAuth),
				v1beta1test.WithVMCPAuthServerConfig(tt.authServerConfig),
				v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
					v.Generation = 1
				}),
			)

			r := &VirtualMCPServerReconciler{}
			statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)
			err := r.validateAuthzUpstreamAvailable(t.Context(), vmcp, statusManager)

			if tt.expectError {
				require.Error(t, err)
				// Error path writes phase, message, and the AuthServerConfigValidated
				// condition — UpdateStatus must report a change.
				assert.True(t, statusManager.UpdateStatus(t.Context(), &vmcp.Status))
				assert.Equal(t, mcpv1beta1.VirtualMCPServerPhaseFailed, vmcp.Status.Phase)
				assert.NotEmpty(t, vmcp.Status.Message)
				if tt.expectedMessage != "" {
					assert.Contains(t, vmcp.Status.Message, tt.expectedMessage)
				}

				found := false
				for _, cond := range vmcp.Status.Conditions {
					if cond.Type == mcpv1beta1.ConditionTypeAuthServerConfigValidated {
						found = true
						assert.Equal(t, metav1.ConditionFalse, cond.Status)
						assert.Equal(t, tt.expectedReason, cond.Reason)
						if tt.expectedMessage != "" {
							assert.Contains(t, cond.Message, tt.expectedMessage)
						}
					}
				}
				assert.True(t, found, "AuthServerConfigValidated condition should be set to False")
			} else {
				require.NoError(t, err)
				// Positive path: apply any pending status changes (only the
				// multi-upstream case emits the advisory; other valid paths
				// leave the collector unchanged).
				_ = statusManager.UpdateStatus(t.Context(), &vmcp.Status)
				assert.NotEqual(t, mcpv1beta1.VirtualMCPServerPhaseFailed, vmcp.Status.Phase)
				for _, cond := range vmcp.Status.Conditions {
					if cond.Type == mcpv1beta1.ConditionTypeAuthServerConfigValidated {
						assert.NotEqual(t, mcpv1beta1.ConditionReasonAuthzRequiresUpstream, cond.Reason)
					}
				}
			}

			// The advisory AuthzUpstreamSelectionWarning condition should only
			// appear on the narrow multi-upstream path. Every other path must
			// leave it absent so kubectl describe stays clean.
			var warning *metav1.Condition
			for i := range vmcp.Status.Conditions {
				if vmcp.Status.Conditions[i].Type == mcpv1beta1.ConditionTypeAuthzUpstreamSelectionWarning {
					warning = &vmcp.Status.Conditions[i]
					break
				}
			}
			if !tt.expectedWarning.expectPresent {
				assert.Nil(t, warning, "AuthzUpstreamSelectionWarning condition should not be present")
				return
			}
			require.NotNil(t, warning, "AuthzUpstreamSelectionWarning condition should be present")
			assert.Equal(t, tt.expectedWarning.status, warning.Status)
			assert.Equal(t, tt.expectedWarning.reason, warning.Reason)
			if tt.expectedWarning.messageSubstr != "" {
				assert.Contains(t, warning.Message, tt.expectedWarning.messageSubstr)
			}
		})
	}
}

// TestVirtualMCPServerValidateAuthzUpstreamAvailable_DeprecationEvent confirms
// that when validateAuthzUpstreamAvailable resolves the primary upstream from
// the deprecated spec.incomingAuth.authzConfig.inline.primaryUpstreamProvider
// location, a Warning event is recorded with reason
// AuthzPrimaryUpstreamProviderDeprecated. The canonical location does not emit
// the event. The event is the only user-visible signal that the deprecated
// field is being read, so its emission must remain test-locked.
func TestVirtualMCPServerValidateAuthzUpstreamAvailable_DeprecationEvent(t *testing.T) {
	t.Parallel()

	inlineAuthzRefWithDeprecatedPrimary := &mcpv1beta1.AuthzConfigRef{
		Type: "inline",
		Inline: &mcpv1beta1.InlineAuthzConfig{
			Policies: []string{`permit(principal, action, resource);`},
			//nolint:staticcheck // Exercises backward compatibility for the deprecated field.
			PrimaryUpstreamProvider: "okta",
		},
	}
	inlineAuthzRef := &mcpv1beta1.AuthzConfigRef{
		Type: "inline",
		Inline: &mcpv1beta1.InlineAuthzConfig{
			Policies: []string{`permit(principal, action, resource);`},
		},
	}

	tests := []struct {
		name               string
		incomingAuth       *mcpv1beta1.IncomingAuthConfig
		authServerConfig   *mcpv1beta1.EmbeddedAuthServerConfig
		observedGeneration int64
		wantEvent          bool
		wantError          bool
	}{
		{
			name: "deprecated inline primary emits the deprecation event",
			incomingAuth: &mcpv1beta1.IncomingAuthConfig{
				Type:        "oidc",
				AuthzConfig: inlineAuthzRefWithDeprecatedPrimary,
			},
			authServerConfig: &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer: "https://authserver.example.com",
				UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
					{Name: "okta", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
				},
			},
			wantEvent: true,
		},
		{
			// Steady-state reconcile (e.g. watch resync, dependent resource
			// change) on a VMCP whose spec has already been observed. The
			// deprecation hint must not fire again until the user changes the
			// spec, so logs are not flooded during the deprecation window.
			name: "deprecated inline primary suppresses event when generation already observed",
			incomingAuth: &mcpv1beta1.IncomingAuthConfig{
				Type:        "oidc",
				AuthzConfig: inlineAuthzRefWithDeprecatedPrimary,
			},
			authServerConfig: &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer: "https://authserver.example.com",
				UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
					{Name: "okta", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
				},
			},
			observedGeneration: 1,
			wantEvent:          false,
		},
		{
			name: "canonical authServerConfig primary does not emit the event",
			incomingAuth: &mcpv1beta1.IncomingAuthConfig{
				Type:        "oidc",
				AuthzConfig: inlineAuthzRef,
			},
			authServerConfig: &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer: "https://authserver.example.com",
				UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
					{Name: "okta", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
				},
				PrimaryUpstreamProvider: "okta",
			},
			wantEvent: false,
		},
		{
			name: "no explicit primary does not emit the event",
			incomingAuth: &mcpv1beta1.IncomingAuthConfig{
				Type:        "oidc",
				AuthzConfig: inlineAuthzRef,
			},
			authServerConfig: &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer: "https://authserver.example.com",
				UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
					{Name: "okta", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
				},
			},
			wantEvent: false,
		},
		{
			// Mid-migration: user removed AuthServerConfig (or hasn't added it
			// yet) but still has the deprecated inline field set. The
			// validator rejects (no auth server to anchor the provider
			// against), but the deprecation hint must still fire so the user
			// sees what to fix.
			name: "deprecated inline primary in no-auth-server branch emits the event before reject",
			incomingAuth: &mcpv1beta1.IncomingAuthConfig{
				Type:        "oidc",
				AuthzConfig: inlineAuthzRefWithDeprecatedPrimary,
			},
			authServerConfig: nil,
			wantEvent:        true,
			wantError:        true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
				v1beta1test.WithVMCPIncomingAuth(tt.incomingAuth),
				v1beta1test.WithVMCPAuthServerConfig(tt.authServerConfig),
				v1beta1test.WithVMCPStatus(mcpv1beta1.VirtualMCPServerStatus{
					ObservedGeneration: tt.observedGeneration,
				}),
				v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
					v.Generation = 1
				}),
			)

			recorder := events.NewFakeRecorder(10)
			r := &VirtualMCPServerReconciler{Recorder: recorder}
			statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)
			err := r.validateAuthzUpstreamAvailable(t.Context(), vmcp, statusManager)
			if tt.wantError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}

			select {
			case event := <-recorder.Events:
				if !tt.wantEvent {
					t.Errorf("expected no event, got %q", event)
					return
				}
				assert.Contains(t, event, "Warning")
				assert.Contains(t, event, "AuthzPrimaryUpstreamProviderDeprecated")
				assert.Contains(t, event,
					"spec.incomingAuth.authzConfig.inline.primaryUpstreamProvider is deprecated")
			case <-time.After(50 * time.Millisecond):
				if tt.wantEvent {
					t.Errorf("expected AuthzPrimaryUpstreamProviderDeprecated event, none recorded")
				}
			}
		})
	}
}

func TestVirtualMCPServerEmitInlineTelemetryIgnoredEvent(t *testing.T) {
	t.Parallel()

	inlineTelemetry := vmcpconfig.Config{
		Telemetry: &telemetry.Config{Endpoint: "otlp-collector:4317"},
	}

	tests := []struct {
		name               string
		config             vmcpconfig.Config
		withTelemetryRef   bool
		observedGeneration int64
		nilRecorder        bool
		wantEvent          bool
	}{
		{
			name:      "inline telemetry without ref emits the warning",
			config:    inlineTelemetry,
			wantEvent: true,
		},
		{
			name:               "inline telemetry suppresses event when generation already observed",
			config:             inlineTelemetry,
			observedGeneration: 1,
			wantEvent:          false,
		},
		{
			name:             "inline telemetry with telemetryConfigRef does not emit",
			config:           inlineTelemetry,
			withTelemetryRef: true,
			wantEvent:        false,
		},
		{
			name:      "no inline telemetry does not emit",
			wantEvent: false,
		},
		{
			name:        "no-op when recorder is nil",
			config:      inlineTelemetry,
			nilRecorder: true,
			wantEvent:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			opts := []v1beta1test.VirtualMCPServerOption{
				v1beta1test.WithVMCPGroupRef(testGroupName),
				v1beta1test.WithVMCPConfig(tt.config),
				v1beta1test.WithVMCPStatus(mcpv1beta1.VirtualMCPServerStatus{
					ObservedGeneration: tt.observedGeneration,
				}),
				v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
					v.Generation = 1
				}),
			}
			if tt.withTelemetryRef {
				opts = append(opts, v1beta1test.WithVMCPTelemetryConfigRef("otel"))
			}
			vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default", opts...)

			recorder := events.NewFakeRecorder(10)
			r := &VirtualMCPServerReconciler{}
			if !tt.nilRecorder {
				r.Recorder = recorder
			}

			r.emitInlineTelemetryIgnoredEvent(vmcp)

			select {
			case event := <-recorder.Events:
				if !tt.wantEvent {
					t.Errorf("expected no event, got %q", event)
					return
				}
				assert.Contains(t, event, "Warning")
				assert.Contains(t, event, "InlineTelemetryIgnored")
				assert.Contains(t, event, "spec.config.telemetry is ignored by the operator")
			default:
				if tt.wantEvent {
					t.Errorf("expected InlineTelemetryIgnored event, none recorded")
				}
			}
		})
	}
}

// TestVirtualMCPServerValidateAuthzUpstreamAvailable_ClearsStaleWarning verifies
// the transition case: a VMCP that was previously multi-upstream (advisory True
// on its status) is reconfigured to a single upstream, and the stale advisory
// condition must be removed after the next validation pass.
func TestVirtualMCPServerValidateAuthzUpstreamAvailable_ClearsStaleWarning(t *testing.T) {
	t.Parallel()

	inlineAuthzRef := &mcpv1beta1.AuthzConfigRef{
		Type: "inline",
		Inline: &mcpv1beta1.InlineAuthzConfig{
			Policies: []string{`permit(principal, action, resource);`},
		},
	}

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
			Type:        "oidc",
			AuthzConfig: inlineAuthzRef,
		}),
		// Single upstream now — the advisory should be cleared.
		v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{
			Issuer: "https://authserver.example.com",
			UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
				{Name: "okta", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
			},
		}),
		// Simulate a stale True advisory from a previous multi-upstream
		// reconciliation.
		v1beta1test.WithVMCPStatus(mcpv1beta1.VirtualMCPServerStatus{
			Conditions: []metav1.Condition{
				{
					Type:    mcpv1beta1.ConditionTypeAuthzUpstreamSelectionWarning,
					Status:  metav1.ConditionTrue,
					Reason:  mcpv1beta1.ConditionReasonAuthzUpstreamAutoSelected,
					Message: `multiple upstreamProviders configured; Cedar policies will evaluate claims from the first upstream ("okta").`,
				},
			},
		}),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Generation = 2
		}),
	)

	r := &VirtualMCPServerReconciler{}
	statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)
	require.NoError(t, r.validateAuthzUpstreamAvailable(t.Context(), vmcp, statusManager))

	// Applying the status should remove the stale condition.
	assert.True(t, statusManager.UpdateStatus(t.Context(), &vmcp.Status),
		"UpdateStatus must report a change because a stale condition was removed")

	for _, cond := range vmcp.Status.Conditions {
		assert.NotEqual(t, mcpv1beta1.ConditionTypeAuthzUpstreamSelectionWarning, cond.Type,
			"stale AuthzUpstreamSelectionWarning condition should have been removed")
	}
}

// TestVirtualMCPServerValidateAuthzUpstreamAvailable_ConfigMapFallThrough
// pins the documented fall-through contract for configMap-sourced authz: the
// new admission rejections never fire because primaryUpstreamProvider lives on
// InlineAuthzConfig only. ConfigMap users get auto-selection of the first
// upstream and the multi-upstream advisory, identical to inline users with no
// explicit override. Locks the inline-only contract until the configMap
// loader (TODO #5208) is implemented.
func TestVirtualMCPServerValidateAuthzUpstreamAvailable_ConfigMapFallThrough(t *testing.T) {
	t.Parallel()

	configMapAuthzRef := &mcpv1beta1.AuthzConfigRef{
		Type: "configMap",
		ConfigMap: &mcpv1beta1.ConfigMapAuthzRef{
			Name: "authz-policies",
			Key:  "authz.json",
		},
	}

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
			Type:        "oidc",
			AuthzConfig: configMapAuthzRef,
		}),
		v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{
			Issuer: "https://authserver.example.com",
			UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
				{Name: "okta", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
				{Name: "entra", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
			},
		}),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Generation = 1
		}),
	)

	r := &VirtualMCPServerReconciler{}
	statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)
	require.NoError(t, r.validateAuthzUpstreamAvailable(t.Context(), vmcp, statusManager))
	statusManager.UpdateStatus(t.Context(), &vmcp.Status)

	advisoryFound := false
	for _, cond := range vmcp.Status.Conditions {
		if cond.Type == mcpv1beta1.ConditionTypeAuthzUpstreamSelectionWarning {
			advisoryFound = true
			assert.Equal(t, metav1.ConditionTrue, cond.Status)
			assert.Equal(t, mcpv1beta1.ConditionReasonAuthzUpstreamAutoSelected, cond.Reason)
		}
		assert.NotEqual(t, mcpv1beta1.ConditionReasonAuthzPrimaryProviderRequiresAuthServer, cond.Reason,
			"configMap-sourced authz should not trip the no-AS rejection")
		assert.NotEqual(t, mcpv1beta1.ConditionReasonAuthzUpstreamUnknown, cond.Reason,
			"configMap-sourced authz should not trip the upstream-mismatch rejection")
	}
	assert.True(t, advisoryFound, "multi-upstream advisory should be present for configMap authz")
}

// TestVirtualMCPServerValidateAuthzUpstreamAvailable_ClearsStaleAuthzUnknown
// verifies the recovery path for the new failure reasons: a VMCP that was
// previously rejected with AuthServerConfigValidated=False (either reason)
// must transition back to a passing state after the spec is corrected.
// Without this, a fix-then-reconcile cycle would leave the VMCP stuck in
// Failed phase forever.
//
// AuthServerConfigValidated is co-owned by validateAuthServerConfig (sets True
// on success) and validateAuthzUpstreamAvailable (sets False on authz
// rejection). The True transition comes from validateAuthServerConfig running
// first; this test asserts validateAuthzUpstreamAvailable does NOT re-emit a
// False rejection on a corrected spec, so the True from the prior validator
// survives through to status.
func TestVirtualMCPServerValidateAuthzUpstreamAvailable_ClearsStaleAuthzUnknown(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		staleReason string
	}{
		{
			name:        "recovers from AuthzUpstreamUnknown after fixing the explicit name",
			staleReason: mcpv1beta1.ConditionReasonAuthzUpstreamUnknown,
		},
		{
			name:        "recovers from AuthzPrimaryProviderRequiresAuthServer after configuring AS",
			staleReason: mcpv1beta1.ConditionReasonAuthzPrimaryProviderRequiresAuthServer,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			authzRef := &mcpv1beta1.AuthzConfigRef{
				Type: "inline",
				Inline: &mcpv1beta1.InlineAuthzConfig{
					Policies: []string{`permit(principal, action, resource);`},
				},
			}

			vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
				v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
					Type:        "oidc",
					AuthzConfig: authzRef,
				}),
				// Spec is now valid: explicit "okta" matches the single declared upstream.
				v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{
					Issuer: "https://authserver.example.com",
					UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{
						{Name: "okta", Type: mcpv1beta1.UpstreamProviderTypeOIDC},
					},
					PrimaryUpstreamProvider: "okta",
				}),
				v1beta1test.WithVMCPStatus(mcpv1beta1.VirtualMCPServerStatus{
					Phase: mcpv1beta1.VirtualMCPServerPhaseFailed,
					Conditions: []metav1.Condition{
						{
							Type:    mcpv1beta1.ConditionTypeAuthServerConfigValidated,
							Status:  metav1.ConditionFalse,
							Reason:  tt.staleReason,
							Message: "previous rejection from before the spec was fixed",
						},
					},
				}),
				v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
					v.Generation = 2
				}),
			)

			r := &VirtualMCPServerReconciler{}
			statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)

			// Mirror the production reconcile order: AuthServerConfig validates
			// first (sets AuthServerConfigValidated=True on success, overwriting
			// the stale False), then the authz validator runs.
			require.NoError(t, r.validateAuthServerConfig(vmcp, statusManager))
			require.NoError(t, r.validateAuthzUpstreamAvailable(t.Context(), vmcp, statusManager))
			statusManager.UpdateStatus(t.Context(), &vmcp.Status)

			cond := meta.FindStatusCondition(vmcp.Status.Conditions, mcpv1beta1.ConditionTypeAuthServerConfigValidated)
			require.NotNil(t, cond, "AuthServerConfigValidated condition should be present after recovery")
			assert.Equal(t, metav1.ConditionTrue, cond.Status,
				"AuthServerConfigValidated must transition back to True after the spec is corrected")
			assert.NotEqual(t, tt.staleReason, cond.Reason,
				"stale rejection reason must not survive the recovery cycle")
		})
	}
}

// TestVirtualMCPServerValidateAuthServerConfig_IdentitySynthesizedCondition
// is the parity test: same condition shape as MCPExternalAuthConfig emits
// for the same upstreamProviders, on a VirtualMCPServer's inline AuthServerConfig.
func TestVirtualMCPServerValidateAuthServerConfig_IdentitySynthesizedCondition(t *testing.T) {
	t.Parallel()

	oauth2Upstream := func(name string, withUserInfo bool) mcpv1beta1.UpstreamProviderConfig {
		cfg := &mcpv1beta1.OAuth2UpstreamConfig{
			AuthorizationEndpoint: "https://idp.example.com/authorize",
			TokenEndpoint:         "https://idp.example.com/token",
			ClientID:              "client",
		}
		if withUserInfo {
			cfg.UserInfo = &mcpv1beta1.UserInfoConfig{EndpointURL: "https://idp.example.com/userinfo"}
		}
		return mcpv1beta1.UpstreamProviderConfig{
			Name:         name,
			Type:         mcpv1beta1.UpstreamProviderTypeOAuth2,
			OAuth2Config: cfg,
		}
	}

	tests := []struct {
		name           string
		upstreams      []mcpv1beta1.UpstreamProviderConfig
		wantStatus     metav1.ConditionStatus
		wantReason     string
		wantNamesInMsg []string
	}{
		{
			name:       "all OAuth2 upstreams have userInfo: condition False",
			upstreams:  []mcpv1beta1.UpstreamProviderConfig{oauth2Upstream("primary", true)},
			wantStatus: metav1.ConditionFalse,
			wantReason: mcpv1beta1.ConditionReasonIdentitySynthesizedInactive,
		},
		{
			name: "one OAuth2 upstream missing userInfo: condition True with name in message",
			upstreams: []mcpv1beta1.UpstreamProviderConfig{
				oauth2Upstream("primary", true),
				oauth2Upstream("atlassian", false),
			},
			wantStatus:     metav1.ConditionTrue,
			wantReason:     mcpv1beta1.ConditionReasonIdentitySynthesizedActive,
			wantNamesInMsg: []string{"atlassian"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef(testGroupName),
				v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{
					Issuer:            "https://authserver.example.com",
					UpstreamProviders: tt.upstreams,
				}),
				v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
					v.Generation = 1
				}),
			)

			r := &VirtualMCPServerReconciler{}
			statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)
			// runAuthValidations runs the synthesis advisory before
			// validateAuthServerConfig so the condition tracks the spec on both
			// pass and fail paths. Mirror that ordering here.
			r.applyAuthServerIdentitySynthesizedCondition(vmcp, statusManager)
			require.NoError(t, r.validateAuthServerConfig(vmcp, statusManager))
			statusManager.UpdateStatus(t.Context(), &vmcp.Status)

			cond := findCondition(vmcp.Status.Conditions, mcpv1beta1.ConditionTypeIdentitySynthesized)
			require.NotNil(t, cond, "IdentitySynthesized condition should be set on a valid AuthServerConfig")
			assert.Equal(t, tt.wantStatus, cond.Status)
			assert.Equal(t, tt.wantReason, cond.Reason)
			for _, name := range tt.wantNamesInMsg {
				assert.Contains(t, cond.Message, name,
					"upstream %q should be named in the condition message", name)
			}
		})
	}
}

// TestVirtualMCPServerReconciler_IdentitySynthesizedTransitionsOnValidationFailure
// pins the contract that the IdentitySynthesized advisory is recomputed from
// the current spec on every reconcile, including paths where
// validateAuthServerConfig early-returns (Issuer == "", empty UpstreamProviders,
// invalid AdditionalAuthorizationParams). Without this, breaking the spec
// after a synthesizing upstream was reported leaves a stale True/upstream-name
// dangling next to the new AuthServerConfigValidated=False.
func TestVirtualMCPServerReconciler_IdentitySynthesizedTransitionsOnValidationFailure(t *testing.T) {
	t.Parallel()

	syntheticUpstream := mcpv1beta1.UpstreamProviderConfig{
		Name: "atlassian",
		Type: mcpv1beta1.UpstreamProviderTypeOAuth2,
		OAuth2Config: &mcpv1beta1.OAuth2UpstreamConfig{
			AuthorizationEndpoint: "https://idp.example.com/authorize",
			TokenEndpoint:         "https://idp.example.com/token",
			ClientID:              "client",
			// UserInfo intentionally nil — synthesizes identity.
		},
	}

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef(testGroupName),
		v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{
			Issuer:            "https://authserver.example.com",
			UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{syntheticUpstream},
		}),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Generation = 1
		}),
	)

	r := &VirtualMCPServerReconciler{}

	// Pass 1: valid spec with synthesizing upstream.
	statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)
	r.applyAuthServerIdentitySynthesizedCondition(vmcp, statusManager)
	require.NoError(t, r.validateAuthServerConfig(vmcp, statusManager))
	statusManager.UpdateStatus(t.Context(), &vmcp.Status)

	cond := findCondition(vmcp.Status.Conditions, mcpv1beta1.ConditionTypeIdentitySynthesized)
	require.NotNil(t, cond, "synthesizing upstream should produce IdentitySynthesized condition")
	assert.Equal(t, metav1.ConditionTrue, cond.Status)
	assert.Equal(t, mcpv1beta1.ConditionReasonIdentitySynthesizedActive, cond.Reason)
	assert.Contains(t, cond.Message, "atlassian", "initial message must name the synthesizing upstream")

	// Pass 2: mutate the spec to break validation. Empty Issuer triggers the
	// first early-return in validateAuthServerConfig and removes the
	// synthesizing upstream that the prior message names.
	vmcp.Spec.AuthServerConfig.Issuer = ""
	vmcp.Spec.AuthServerConfig.UpstreamProviders = nil
	vmcp.Generation = 2

	statusManager = virtualmcpserverstatus.NewStatusManager(vmcp)
	r.applyAuthServerIdentitySynthesizedCondition(vmcp, statusManager)
	require.Error(t, r.validateAuthServerConfig(vmcp, statusManager),
		"empty Issuer must fail validation")
	statusManager.UpdateStatus(t.Context(), &vmcp.Status)

	cond = findCondition(vmcp.Status.Conditions, mcpv1beta1.ConditionTypeIdentitySynthesized)
	require.NotNil(t, cond, "advisory must be recomputed on the validation-failure path, not left stale")
	assert.Equal(t, metav1.ConditionFalse, cond.Status,
		"empty upstream list has no synthesizing providers; advisory must flip to False")
	assert.Equal(t, mcpv1beta1.ConditionReasonIdentitySynthesizedInactive, cond.Reason)
	assert.NotContains(t, cond.Message, "atlassian",
		"stale message naming the now-removed upstream must not survive the broken edit")
}

// TestVirtualMCPServerValidateAuthServerConfig_InsecureAllowHTTP exercises the
// admission-time check that rejects http:// issuers for non-localhost hosts
// unless insecureAllowHTTP is explicitly set.
func TestVirtualMCPServerValidateAuthServerConfig_InsecureAllowHTTP(t *testing.T) {
	t.Parallel()

	validUpstreams := []mcpv1beta1.UpstreamProviderConfig{
		{
			Name: "dex",
			Type: mcpv1beta1.UpstreamProviderTypeOIDC,
			OIDCConfig: &mcpv1beta1.OIDCUpstreamConfig{
				IssuerURL: "https://dex.example.com",
				ClientID:  "test-client",
			},
		},
	}

	tests := []struct {
		name              string
		issuer            string
		insecureAllowHTTP bool
		wantErr           bool
		wantCondition     metav1.ConditionStatus
	}{
		{
			name:          "https issuer: always valid",
			issuer:        "https://authserver.example.com",
			wantCondition: metav1.ConditionTrue,
		},
		{
			name:          "http localhost issuer: valid without flag",
			issuer:        "http://localhost:4483",
			wantCondition: metav1.ConditionTrue,
		},
		{
			name:          "http in-cluster issuer without flag: rejected",
			issuer:        "http://vmcp-test.default.svc.cluster.local:4483",
			wantErr:       true,
			wantCondition: metav1.ConditionFalse,
		},
		{
			name:              "http in-cluster issuer with flag: accepted",
			issuer:            "http://vmcp-test.default.svc.cluster.local:4483",
			insecureAllowHTTP: true,
			wantCondition:     metav1.ConditionTrue,
		},
		{
			name:          "http non-localhost issuer without flag: rejected",
			issuer:        "http://authserver.example.com",
			wantErr:       true,
			wantCondition: metav1.ConditionFalse,
		},
		{
			name:              "http non-localhost issuer with flag: accepted",
			issuer:            "http://authserver.example.com",
			insecureAllowHTTP: true,
			wantCondition:     metav1.ConditionTrue,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{
					Issuer:            tt.issuer,
					InsecureAllowHTTP: tt.insecureAllowHTTP,
					UpstreamProviders: validUpstreams,
				}),
				v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
					v.Generation = 1
				}),
			)

			r := &VirtualMCPServerReconciler{}
			statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)
			err := r.validateAuthServerConfig(vmcp, statusManager)
			statusManager.UpdateStatus(t.Context(), &vmcp.Status)

			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}

			cond := findCondition(vmcp.Status.Conditions, mcpv1beta1.ConditionTypeAuthServerConfigValidated)
			require.NotNil(t, cond, "AuthServerConfigValidated condition must be set")
			assert.Equal(t, tt.wantCondition, cond.Status)

			if tt.wantErr {
				assert.Equal(t, mcpv1beta1.ConditionReasonAuthServerConfigInvalid, cond.Reason)
				assert.Contains(t, cond.Message, "insecureAllowHTTP",
					"rejection message must guide the user to the fix")
			}
		})
	}
}

// TestVirtualMCPServerValidateAuthServerConfig_TLSListener exercises the
// tlsListener rules enforced through EmbeddedAuthServerConfig.ValidateTLSListener.
func TestVirtualMCPServerValidateAuthServerConfig_TLSListener(t *testing.T) {
	t.Parallel()

	listener := &mcpv1beta1.TLSListenerConfig{
		CertificateSecretRef: &mcpv1beta1.SecretKeyRef{Name: "listener-tls", Key: "certificate"},
		PrivateKeySecretRef:  &mcpv1beta1.SecretKeyRef{Name: "listener-tls", Key: "private-key"},
	}
	x509Grants := &mcpv1beta1.InboundGrantsConfig{SPIFFEClientAuth: []mcpv1beta1.SPIFFEClientConfig{{
		TrustDomainRef:   "example",
		PrincipalPattern: "spiffe://example.org/ns/default/agent",
		ClientID:         "spiffe-client",
		Methods:          []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodX509},
		Audiences:        []string{"https://mcp.example.com"},
		Resources:        []string{"https://mcp.example.com"},
		Scopes:           []string{"openid"},
		GrantTypes:       []string{"urn:ietf:params:oauth:grant-type:token-exchange"},
	}}}

	tests := []struct {
		name        string
		listener    *mcpv1beta1.TLSListenerConfig
		issuer      string
		source      *mcpv1beta1.SPIFFEBundleSourceConfig
		wantMessage string
	}{
		{
			name:        "x509 association without listener",
			wantMessage: "spec.authServerConfig: tlsListener is required when SPIFFE X.509 client authentication is configured",
		},
		{name: "x509 association with listener", listener: listener},
		{
			name:        "x509 association with an http issuer",
			listener:    listener,
			issuer:      "http://authserver.example.com",
			wantMessage: "spec.authServerConfig: SPIFFE X.509 authentication requires an https issuer",
		},
		{
			name:     "workload_api bundle source is not supported by this build",
			listener: listener,
			source: &mcpv1beta1.SPIFFEBundleSourceConfig{
				Type:        mcpv1beta1.SPIFFEBundleSourceTypeWorkloadAPI,
				WorkloadAPI: &mcpv1beta1.SPIFFEWorkloadAPIBundleSourceConfig{},
			},
			wantMessage: `spec.authServerConfig: spiffeTrustDomains[0].bundleSource: type "workload_api" is not supported by this build; only "file" is supported`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			bundleSource := mcpv1beta1.SPIFFEBundleSourceConfig{
				Type: mcpv1beta1.SPIFFEBundleSourceTypeFile,
				File: &mcpv1beta1.SPIFFEFileBundleSourceConfig{ConfigMapName: "spire-bundle", ConfigMapKey: "bundle.json"},
			}
			if tt.source != nil {
				bundleSource = *tt.source
			}
			issuer := cmp.Or(tt.issuer, "https://authserver.example.com")
			vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{
					Issuer: issuer,
					SPIFFETrustDomains: []mcpv1beta1.SPIFFETrustDomainConfig{{
						Name: "example", TrustDomain: "example.org",
						Methods:      []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodX509},
						BundleSource: bundleSource,
					}},
					InboundGrants: x509Grants,
					TLSListener:   tt.listener,
				}),
				v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
					v.Generation = 1
				}),
			)

			r := &VirtualMCPServerReconciler{}
			statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)
			err := r.validateAuthServerConfig(vmcp, statusManager)
			statusManager.UpdateStatus(t.Context(), &vmcp.Status)

			cond := findCondition(vmcp.Status.Conditions, mcpv1beta1.ConditionTypeAuthServerConfigValidated)
			require.NotNil(t, cond, "AuthServerConfigValidated condition must be set")
			if tt.wantMessage == "" {
				require.NoError(t, err)
				assert.Equal(t, metav1.ConditionTrue, cond.Status)
				assert.NotEqual(t, mcpv1beta1.VirtualMCPServerPhaseFailed, vmcp.Status.Phase)
				return
			}
			require.EqualError(t, err, tt.wantMessage)
			assert.Equal(t, mcpv1beta1.VirtualMCPServerPhaseFailed, vmcp.Status.Phase)
			assert.Equal(t, metav1.ConditionFalse, cond.Status)
			assert.Equal(t, mcpv1beta1.ConditionReasonAuthServerConfigInvalid, cond.Reason)
			assert.Equal(t, tt.wantMessage, cond.Message)
		})
	}
}

func TestVirtualMCPServerValidateAuthServerConfig_ZeroUpstreamAlternatives(t *testing.T) {
	t.Parallel()

	jwtGrant := &mcpv1beta1.JWTBearerGrantConfig{
		MaxAssertionAge: &metav1.Duration{Duration: time.Minute},
		SubjectBindings: []mcpv1beta1.JWTBearerSubjectBinding{{
			Subject:          "service-account",
			AllowedResources: []string{"https://mcp.example.com"},
		}},
	}
	tests := []struct {
		name   string
		config *mcpv1beta1.EmbeddedAuthServerConfig
	}{
		{
			name: "delegate client",
			config: &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer: "https://auth.example.com",
				DelegateClients: []mcpv1beta1.DelegateClientConfig{{
					ClientID:        "delegate-client",
					ClientSecretRef: &mcpv1beta1.SecretKeyRef{Name: "delegate-secret", Key: "client-secret"},
					Scopes:          []string{"openid"},
					Audiences:       []string{"https://mcp.example.com"},
				}},
			},
		},
		{
			name: "JWT bearer trusted issuer",
			config: &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer: "https://auth.example.com",
				TrustedIssuers: []mcpv1beta1.TrustedIssuerConfig{{
					IssuerURL:      "https://issuer.example.com",
					JWTBearerGrant: jwtGrant,
				}},
			},
		},
		{
			name: "SPIFFE client associations",
			config: &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer: "https://auth.example.com",
				TLSListener: &mcpv1beta1.TLSListenerConfig{
					CertificateSecretRef: &mcpv1beta1.SecretKeyRef{Name: "listener-tls", Key: "certificate"},
					PrivateKeySecretRef:  &mcpv1beta1.SecretKeyRef{Name: "listener-tls", Key: "private-key"},
				},
				SPIFFETrustDomains: []mcpv1beta1.SPIFFETrustDomainConfig{{
					Name: "example", TrustDomain: "example.org",
					Methods: []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodX509},
					BundleSource: mcpv1beta1.SPIFFEBundleSourceConfig{
						Type: mcpv1beta1.SPIFFEBundleSourceTypeFile,
						File: &mcpv1beta1.SPIFFEFileBundleSourceConfig{ConfigMapName: "spire-bundle", ConfigMapKey: "bundle.json"},
					},
				}},
				InboundGrants: &mcpv1beta1.InboundGrantsConfig{
					SPIFFEClientAuth: []mcpv1beta1.SPIFFEClientConfig{{
						TrustDomainRef: "example", PrincipalPattern: "spiffe://example.org/ns/default/agent",
						ClientID:  "spiffe-client",
						Methods:   []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodX509},
						Resources: []string{"https://mcp.example.com"}, Scopes: []string{"openid"},
						GrantTypes: []string{"urn:ietf:params:oauth:grant-type:token-exchange"},
					}},
				},
			},
		},
		{
			name: "canonical inbound grants",
			config: &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer: "https://auth.example.com",
				InboundGrants: &mcpv1beta1.InboundGrantsConfig{
					TokenExchange: &mcpv1beta1.TokenExchangeInboundGrantConfig{
						DelegateClients: []mcpv1beta1.DelegateClientConfig{{
							ClientID:        "delegate-client",
							ClientSecretRef: &mcpv1beta1.SecretKeyRef{Name: "delegate-secret", Key: "client-secret"},
							Scopes:          []string{"openid"},
							Audiences:       []string{"https://mcp.example.com"},
						}},
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPAuthServerConfig(tt.config),
			)
			statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)

			require.NoError(t, (&VirtualMCPServerReconciler{}).validateAuthServerConfig(vmcp, statusManager))
			statusManager.UpdateStatus(t.Context(), &vmcp.Status)
			condition := findCondition(vmcp.Status.Conditions, mcpv1beta1.ConditionTypeAuthServerConfigValidated)
			require.NotNil(t, condition)
			assert.Equal(t, metav1.ConditionTrue, condition.Status)
			assert.Equal(t, mcpv1beta1.ConditionReasonAuthServerConfigValid, condition.Reason)
		})
	}
}

func TestVirtualMCPServerValidateAuthServerConfig_CanonicalTrustedIssuer(t *testing.T) {
	t.Parallel()

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{
			Issuer: "https://auth.example.com",
			TrustedIssuers: []mcpv1beta1.TrustedIssuerConfig{{
				Name: "external", IssuerURL: "https://auth.example.com",
			}},
			InboundGrants: &mcpv1beta1.InboundGrantsConfig{
				TokenExchange: &mcpv1beta1.TokenExchangeInboundGrantConfig{
					IssuerPolicies: []mcpv1beta1.TokenExchangeIssuerPolicyConfig{{
						IssuerRef: "external", ExpectedAudience: "audience",
						AllowedDelegateClients: []string{"delegate"},
					}},
				},
			},
		}),
	)
	statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)

	err := (&VirtualMCPServerReconciler{}).validateAuthServerConfig(vmcp, statusManager)
	statusManager.UpdateStatus(t.Context(), &vmcp.Status)

	require.ErrorContains(t, err, "must not equal the authorization server's own issuer")
	condition := findCondition(vmcp.Status.Conditions, mcpv1beta1.ConditionTypeAuthServerConfigValidated)
	require.NotNil(t, condition)
	assert.Equal(t, metav1.ConditionFalse, condition.Status)
}

func TestVirtualMCPServerValidateAuthServerConfig_SPIFFEAssociationRequiresResources(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		resources  []string
		grantTypes []string
		wantErr    string
	}{
		{
			name:       "missing resources",
			grantTypes: []string{"urn:ietf:params:oauth:grant-type:token-exchange"},
			wantErr:    "inboundGrants.spiffeClientAuth[0].resources is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{
					Issuer: "https://auth.example.com",
					TLSListener: &mcpv1beta1.TLSListenerConfig{
						CertificateSecretRef: &mcpv1beta1.SecretKeyRef{Name: "listener-tls", Key: "certificate"},
						PrivateKeySecretRef:  &mcpv1beta1.SecretKeyRef{Name: "listener-tls", Key: "private-key"},
					},
					SPIFFETrustDomains: []mcpv1beta1.SPIFFETrustDomainConfig{{
						Name: "example", TrustDomain: "example.org",
						Methods: []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodX509},
						BundleSource: mcpv1beta1.SPIFFEBundleSourceConfig{
							Type: mcpv1beta1.SPIFFEBundleSourceTypeFile,
							File: &mcpv1beta1.SPIFFEFileBundleSourceConfig{ConfigMapName: "spire-bundle", ConfigMapKey: "bundle.json"},
						},
					}},
					InboundGrants: &mcpv1beta1.InboundGrantsConfig{
						SPIFFEClientAuth: []mcpv1beta1.SPIFFEClientConfig{{
							TrustDomainRef: "example", PrincipalPattern: "spiffe://example.org/ns/default/agent",
							ClientID:   "spiffe-client",
							Methods:    []mcpv1beta1.SPIFFEAuthenticationMethod{mcpv1beta1.SPIFFEAuthenticationMethodX509},
							Resources:  tt.resources,
							Scopes:     []string{"openid"},
							GrantTypes: tt.grantTypes,
						}},
					},
				}),
			)
			statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)

			err := (&VirtualMCPServerReconciler{}).validateAuthServerConfig(vmcp, statusManager)
			statusManager.UpdateStatus(t.Context(), &vmcp.Status)

			require.ErrorContains(t, err, tt.wantErr)
			condition := findCondition(vmcp.Status.Conditions, mcpv1beta1.ConditionTypeAuthServerConfigValidated)
			require.NotNil(t, condition)
			assert.Equal(t, metav1.ConditionFalse, condition.Status)
			assert.Equal(t, mcpv1beta1.ConditionReasonAuthServerConfigInvalid, condition.Reason)
			assert.Contains(t, condition.Message, tt.wantErr)
		})
	}
}

func TestVirtualMCPServerValidateAuthServerConfig_TrustedIssuerEndpointRecovery(t *testing.T) {
	t.Parallel()

	const unsafeIssuerURL = "https://sentinel-user:sentinel-password@issuer.example.com"

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{
			Issuer: "https://auth.example.com",
			TrustedIssuers: []mcpv1beta1.TrustedIssuerConfig{{
				Name: "external", IssuerURL: unsafeIssuerURL,
			}},
			InboundGrants: &mcpv1beta1.InboundGrantsConfig{TokenExchange: &mcpv1beta1.TokenExchangeInboundGrantConfig{
				IssuerPolicies: []mcpv1beta1.TokenExchangeIssuerPolicyConfig{{
					IssuerRef: "external", ExpectedAudience: "audience", AllowedDelegateClients: []string{"delegate"},
				}},
			}},
		}),
	)
	r := &VirtualMCPServerReconciler{}
	statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)

	require.ErrorContains(t, r.validateAuthServerConfig(vmcp, statusManager), "must not contain userinfo")
	statusManager.UpdateStatus(t.Context(), &vmcp.Status)
	condition := findCondition(vmcp.Status.Conditions, mcpv1beta1.ConditionTypeAuthServerConfigValidated)
	require.NotNil(t, condition)
	assert.Equal(t, metav1.ConditionFalse, condition.Status)
	assert.Contains(t, condition.Message, "must not contain userinfo")
	assert.NotContains(t, condition.Message, unsafeIssuerURL)
	assert.NotContains(t, condition.Message, "sentinel-user")
	assert.NotContains(t, condition.Message, "sentinel-password")

	vmcp.Spec.AuthServerConfig.TrustedIssuers[0].IssuerURL = "https://issuer.example.com"
	statusManager = virtualmcpserverstatus.NewStatusManager(vmcp)
	require.NoError(t, r.validateAuthServerConfig(vmcp, statusManager))
	statusManager.UpdateStatus(t.Context(), &vmcp.Status)
	condition = findCondition(vmcp.Status.Conditions, mcpv1beta1.ConditionTypeAuthServerConfigValidated)
	require.NotNil(t, condition)
	assert.Equal(t, metav1.ConditionTrue, condition.Status)
	assert.Equal(t, mcpv1beta1.ConditionReasonAuthServerConfigValid, condition.Reason)
}

func TestVirtualMCPServerValidateAuthServerConfig_DelegateClientsRejectUnsafeHTTP(t *testing.T) {
	t.Parallel()

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{
			Issuer: "http://vmcp-test.default.svc.cluster.local:4483",
			DelegateClients: []mcpv1beta1.DelegateClientConfig{{
				ClientID:        "delegate-client",
				ClientSecretRef: &mcpv1beta1.SecretKeyRef{Name: "delegate-secret", Key: "client-secret"},
				Scopes:          []string{"openid"},
				Audiences:       []string{"https://api.example.com"},
			}},
			UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{{
				Name:       "dex",
				Type:       mcpv1beta1.UpstreamProviderTypeOIDC,
				OIDCConfig: &mcpv1beta1.OIDCUpstreamConfig{IssuerURL: "https://dex.example.com", ClientID: "test-client"},
			}},
		}),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Generation = 1
		}),
	)

	r := &VirtualMCPServerReconciler{}
	statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)
	err := r.validateAuthServerConfig(vmcp, statusManager)
	statusManager.UpdateStatus(t.Context(), &vmcp.Status)

	require.Error(t, err)
	cond := findCondition(vmcp.Status.Conditions, mcpv1beta1.ConditionTypeAuthServerConfigValidated)
	require.NotNil(t, cond)
	assert.Equal(t, metav1.ConditionFalse, cond.Status)
	assert.Contains(t, cond.Message, "plain-HTTP non-loopback")
	assert.NotContains(t, cond.Message, "set spec.authServerConfig.insecureAllowHTTP: true")
}

func TestVirtualMCPServerReconciler_handleInvalidEmbeddedAuthServerConfig(t *testing.T) {
	t.Parallel()

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPStatus(mcpv1beta1.VirtualMCPServerStatus{
			Conditions: []metav1.Condition{{
				Type:   mcpv1beta1.ConditionTypeReady,
				Status: metav1.ConditionTrue,
			}},
		}),
	)
	reconciler, k8sClient := newTestVirtualMCPServerReconciler(t, vmcp)
	statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)

	handled, err := reconciler.handleInvalidEmbeddedAuthServerConfig(
		t.Context(), vmcp, statusManager,
		&ctrlutil.InvalidEmbeddedAuthServerConfigError{Err: stderrors.New("invalid delegate client")},
	)
	require.NoError(t, err)
	assert.True(t, handled)

	updated := &mcpv1beta1.VirtualMCPServer{}
	require.NoError(t, k8sClient.Get(t.Context(), types.NamespacedName{Name: vmcp.Name, Namespace: vmcp.Namespace}, updated))
	assert.Equal(t, mcpv1beta1.VirtualMCPServerPhaseFailed, updated.Status.Phase)
	assert.Contains(t, updated.Status.Message, "invalid delegate client")
	condition := findCondition(updated.Status.Conditions, mcpv1beta1.ConditionTypeAuthServerConfigValidated)
	require.NotNil(t, condition)
	assert.Equal(t, metav1.ConditionFalse, condition.Status)
	assert.Equal(t, mcpv1beta1.ConditionReasonAuthServerConfigInvalid, condition.Reason)
	ready := findCondition(updated.Status.Conditions, mcpv1beta1.ConditionTypeReady)
	require.NotNil(t, ready)
	assert.Equal(t, metav1.ConditionFalse, ready.Status)
}

// vmcpCABundleAuthServerConfig returns an inline auth server config whose only
// defect is whatever state the referenced "bundle" ConfigMap is left in.
func vmcpCABundleAuthServerConfig() *mcpv1beta1.EmbeddedAuthServerConfig {
	return &mcpv1beta1.EmbeddedAuthServerConfig{
		Issuer:               "https://auth.example.com",
		SigningKeySecretRefs: []mcpv1beta1.SecretKeyRef{{Name: "signing-key", Key: "private.pem"}},
		HMACSecretRefs:       []mcpv1beta1.SecretKeyRef{{Name: "hmac-secret", Key: "hmac"}},
		UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{{
			Name: "upstream",
			Type: mcpv1beta1.UpstreamProviderTypeOIDC,
			OIDCConfig: &mcpv1beta1.OIDCUpstreamConfig{
				IssuerURL: "https://idp.example.com",
				ClientID:  "client",
				CABundleRef: &mcpv1beta1.CABundleSource{ConfigMapRef: &corev1.ConfigMapKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: "bundle"}, Key: "ca.crt",
				}},
			},
		}},
	}
}

// A bundle ConfigMap without the key it names cannot be fixed by retrying, so
// the failure is recorded and reported as terminal rather than propagated.
func TestVirtualMCPServer_AuthServerConfigCABundleInvalidIsTerminal(t *testing.T) {
	t.Parallel()

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Generation = 1
			v.Spec.AuthServerConfig = vmcpCABundleAuthServerConfig()
		}),
	)
	bundle := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "bundle", Namespace: "default"}}
	reconciler, _ := newTestVirtualMCPServerReconciler(t, vmcp, bundle)
	statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)

	terminal, err := reconciler.validateAuthServerConfigCABundles(t.Context(), vmcp, statusManager)

	require.Error(t, err)
	assert.True(t, terminal, "malformed bundle content is terminal")
}

func TestVirtualMCPServerInlineInboundGrantDeprecationTransitions(t *testing.T) {
	t.Parallel()

	delegate := mcpv1beta1.DelegateClientConfig{
		ClientID:        "sensitive-client-id",
		ClientSecretRef: &mcpv1beta1.SecretKeyRef{Name: "sensitive-secret", Key: "sensitive-token-key"},
		Scopes:          []string{"openid"}, Audiences: []string{"https://api.example.com"},
	}
	vmcp := v1beta1test.NewVirtualMCPServer("deprecated-inline-grants", "default",
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Generation = 4
			v.Spec.AuthServerConfig = &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer: "https://auth.example.com", DelegateClients: []mcpv1beta1.DelegateClientConfig{delegate},
			}
		}),
	)
	r, fakeClient := newTestVirtualMCPServerReconciler(t, vmcp)
	recorder := events.NewFakeRecorder(10)
	r.Recorder = recorder
	key := types.NamespacedName{Name: vmcp.Name, Namespace: vmcp.Namespace}

	applyAndGet := func(current *mcpv1beta1.VirtualMCPServer) mcpv1beta1.VirtualMCPServer {
		t.Helper()
		manager := virtualmcpserverstatus.NewStatusManager(current)
		r.applyInlineInboundGrantDeprecationCondition(current, manager)
		manager.SetObservedGeneration(current.Generation)
		require.NoError(t, r.applyStatusUpdates(t.Context(), current, manager))
		var got mcpv1beta1.VirtualMCPServer
		require.NoError(t, fakeClient.Get(t.Context(), key, &got))
		return got
	}
	assertCondition := func(got mcpv1beta1.VirtualMCPServer, status metav1.ConditionStatus, reason string, generation int64) {
		t.Helper()
		condition := meta.FindStatusCondition(got.Status.Conditions,
			mcpv1beta1.ConditionTypeVirtualMCPServerDeprecatedInboundGrantConfiguration)
		require.NotNil(t, condition)
		assert.Equal(t, status, condition.Status)
		assert.Equal(t, reason, condition.Reason)
		assert.Equal(t, generation, condition.ObservedGeneration)
		assert.NotContains(t, condition.Message, "sensitive-client-id")
		assert.NotContains(t, condition.Message, "sensitive-secret")
		assert.NotContains(t, condition.Message, "sensitive-token-key")
	}

	got := applyAndGet(vmcp)
	assertCondition(got, metav1.ConditionTrue,
		mcpv1beta1.ConditionReasonVirtualMCPServerLegacyInboundGrantFields, 4)
	assert.Contains(t, meta.FindStatusCondition(got.Status.Conditions,
		mcpv1beta1.ConditionTypeVirtualMCPServerDeprecatedInboundGrantConfiguration).Message,
		"spec.authServerConfig.delegateClients -> spec.authServerConfig.inboundGrants.tokenExchange.delegateClients")
	assert.Equal(t, 1, countContaining(drainEvents(recorder), inboundGrantDeprecationEventReason))

	steadyResourceVersion := got.ResourceVersion
	got = applyAndGet(&got)
	assert.Equal(t, steadyResourceVersion, got.ResourceVersion, "steady state must not write status")
	assert.Zero(t, countContaining(drainEvents(recorder), inboundGrantDeprecationEventReason))

	got.Spec.AuthServerConfig.DelegateClients = nil
	got.Spec.AuthServerConfig.InboundGrants = &mcpv1beta1.InboundGrantsConfig{
		TokenExchange: &mcpv1beta1.TokenExchangeInboundGrantConfig{
			DelegateClients: []mcpv1beta1.DelegateClientConfig{delegate},
		},
	}
	got.Generation = 5
	require.NoError(t, fakeClient.Update(t.Context(), &got))
	got = applyAndGet(&got)
	assertCondition(got, metav1.ConditionFalse,
		mcpv1beta1.ConditionReasonVirtualMCPServerCanonicalInboundGrantConfiguration, 5)
	assert.Zero(t, countContaining(drainEvents(recorder), inboundGrantDeprecationEventReason))

	got.Spec.AuthServerConfig.InboundGrants = nil
	got.Spec.AuthServerConfig.DelegateClients = []mcpv1beta1.DelegateClientConfig{delegate}
	got.Generation = 6
	require.NoError(t, fakeClient.Update(t.Context(), &got))
	got = applyAndGet(&got)
	assertCondition(got, metav1.ConditionTrue,
		mcpv1beta1.ConditionReasonVirtualMCPServerLegacyInboundGrantFields, 6)
	assert.Equal(t, 1, countContaining(drainEvents(recorder), inboundGrantDeprecationEventReason))
}

// it must propagate so the caller requeues, and must not be painted onto status
// as a spec defect that would outlive the outage.
func TestVirtualMCPServer_AuthServerConfigCABundleGetErrorIsTransient(t *testing.T) {
	t.Parallel()

	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Generation = 1
			v.Spec.AuthServerConfig = vmcpCABundleAuthServerConfig()
		}),
	)
	scheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(vmcp, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "bundle", Namespace: "default"}}).
		WithStatusSubresource(&mcpv1beta1.VirtualMCPServer{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*corev1.ConfigMap); ok && key.Name == "bundle" {
					return apierrors.NewServiceUnavailable("apiserver is having a moment")
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).
		Build()
	reconciler := &VirtualMCPServerReconciler{
		Client:           fakeClient,
		Scheme:           scheme,
		PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
	}
	statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)

	terminal, err := reconciler.validateAuthServerConfigCABundles(t.Context(), vmcp, statusManager)

	require.Error(t, err, "a transient read failure must surface so the caller requeues")
	assert.False(t, terminal, "an unavailable apiserver is not a spec defect")
	assert.NotEqual(t, mcpv1beta1.VirtualMCPServerPhaseFailed, vmcp.Status.Phase,
		"a transient read failure must not stamp a terminal phase")
}

// TestVirtualMCPServer_RunAuthValidations_StatusWriteFailurePropagates verifies
// that a failed status write inside runAuthValidations surfaces as an error
// (so the caller requeues with backoff) instead of being logged and swallowed
// as if the terminal validation path had completed cleanly.
func TestVirtualMCPServer_RunAuthValidations_StatusWriteFailurePropagates(t *testing.T) {
	t.Parallel()

	// An empty Issuer fails validateAuthServerConfig on its first check,
	// driving runAuthValidations into the applyStatusUpdates call whose
	// error propagation this test targets.
	vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
		v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{}),
		v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
			v.Generation = 1
		}),
	)

	scheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(vmcp).
		WithStatusSubresource(&mcpv1beta1.VirtualMCPServer{}).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourcePatch: func(_ context.Context, _ client.Client, _ string, _ client.Object,
				_ client.Patch, _ ...client.SubResourcePatchOption) error {
				return apierrors.NewServiceUnavailable("apiserver is having a moment")
			},
		}).
		Build()

	reconciler := &VirtualMCPServerReconciler{
		Client:           fakeClient,
		Scheme:           scheme,
		PlatformDetector: ctrlutil.NewSharedPlatformDetector(),
	}
	statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)

	ok, err := reconciler.runAuthValidations(t.Context(), vmcp, statusManager)

	require.Error(t, err, "a failed status write must surface so the caller requeues, not be swallowed")
	assert.False(t, ok)
}

// TestSetBackendNameConflictCondition verifies that group members skipped for a
// cross-kind name conflict are reported on an advisory condition, and that the
// condition is cleared once every name is unique.
func TestSetBackendNameConflictCondition(t *testing.T) {
	t.Parallel()

	staleCondition := metav1.Condition{
		Type:   mcpv1beta1.ConditionTypeVirtualMCPServerBackendNameConflict,
		Status: metav1.ConditionTrue,
		Reason: mcpv1beta1.ConditionReasonVirtualMCPServerBackendNameConflict,
	}

	tests := []struct {
		name         string
		existing     []metav1.Condition
		conflicts    []workloads.NameConflict
		wantPresent  bool
		wantMessages []string
	}{
		{
			name: "conflicts are reported",
			conflicts: []workloads.NameConflict{
				{Name: "shared", Kept: workloads.WorkloadTypeMCPServer, Skipped: workloads.WorkloadTypeMCPRemoteProxy},
				{Name: "shared", Kept: workloads.WorkloadTypeMCPServer, Skipped: workloads.WorkloadTypeMCPServerEntry},
			},
			wantPresent: true,
			wantMessages: []string{
				`MCPRemoteProxy "shared" (name used by MCPServer)`,
				`MCPServerEntry "shared" (name used by MCPServer)`,
			},
		},
		{
			name:        "condition is cleared when names are unique",
			existing:    []metav1.Condition{staleCondition},
			wantPresent: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			vmcp := &mcpv1beta1.VirtualMCPServer{
				ObjectMeta: metav1.ObjectMeta{Name: "vmcp", Namespace: "default"},
				Status:     mcpv1beta1.VirtualMCPServerStatus{Conditions: tt.existing},
			}
			statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)

			setBackendNameConflictCondition(statusManager, tt.conflicts)

			status := vmcp.Status.DeepCopy()
			statusManager.UpdateStatus(context.Background(), status)
			cond := meta.FindStatusCondition(status.Conditions, mcpv1beta1.ConditionTypeVirtualMCPServerBackendNameConflict)
			if !tt.wantPresent {
				assert.Nil(t, cond)
				return
			}
			require.NotNil(t, cond)
			assert.Equal(t, metav1.ConditionTrue, cond.Status)
			assert.Equal(t, mcpv1beta1.ConditionReasonVirtualMCPServerBackendNameConflict, cond.Reason)
			for _, want := range tt.wantMessages {
				assert.Contains(t, cond.Message, want)
			}
		})
	}
}

func TestVirtualMCPServerValidateAuthServerConfig_RequiredUpstreams(t *testing.T) {
	t.Parallel()

	oidcUpstream := func(name string, required *bool) mcpv1beta1.UpstreamProviderConfig {
		return mcpv1beta1.UpstreamProviderConfig{
			Name: name,
			Type: mcpv1beta1.UpstreamProviderTypeOIDC,
			OIDCConfig: &mcpv1beta1.OIDCUpstreamConfig{
				IssuerURL: "https://" + name + ".example.com",
				ClientID:  "test-client",
			},
			Required: required,
		}
	}
	optional := false

	tests := []struct {
		name      string
		upstreams []mcpv1beta1.UpstreamProviderConfig
		errMsg    string
	}{
		{
			name:      "optional later upstream is valid",
			upstreams: []mcpv1beta1.UpstreamProviderConfig{oidcUpstream("first", nil), oidcUpstream("second", &optional)},
		},
		{
			name:      "optional first upstream is invalid",
			upstreams: []mcpv1beta1.UpstreamProviderConfig{oidcUpstream("first", &optional), oidcUpstream("second", nil)},
			errMsg:    "the first upstream provider leads every authorization chain",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			vmcp := v1beta1test.NewVirtualMCPServer(testVmcpName, "default",
				v1beta1test.WithVMCPGroupRef("test-group"),
				v1beta1test.WithVMCPAuthServerConfig(&mcpv1beta1.EmbeddedAuthServerConfig{
					Issuer:            "https://authserver.example.com",
					UpstreamProviders: tt.upstreams,
				}),
				v1beta1test.MutateVMCP(func(v *mcpv1beta1.VirtualMCPServer) {
					v.Generation = 1
				}),
			)

			r := &VirtualMCPServerReconciler{}
			statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)
			err := r.validateAuthServerConfig(vmcp, statusManager)
			statusManager.UpdateStatus(t.Context(), &vmcp.Status)

			cond := findCondition(vmcp.Status.Conditions, mcpv1beta1.ConditionTypeAuthServerConfigValidated)
			require.NotNil(t, cond, "AuthServerConfigValidated condition must be set")
			if tt.errMsg == "" {
				require.NoError(t, err)
				assert.Equal(t, metav1.ConditionTrue, cond.Status)
				return
			}
			require.Error(t, err)
			assert.Equal(t, metav1.ConditionFalse, cond.Status)
			assert.Equal(t, mcpv1beta1.ConditionReasonAuthServerConfigInvalid, cond.Reason)
			assert.Contains(t, cond.Message, tt.errMsg)
		})
	}
}
