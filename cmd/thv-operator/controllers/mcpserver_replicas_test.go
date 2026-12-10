// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1/v1beta1test"
	"github.com/stacklok/toolhive/cmd/thv-operator/internal/testutil"
	ctrlutil "github.com/stacklok/toolhive/cmd/thv-operator/pkg/controllerutil"
	"github.com/stacklok/toolhive/pkg/container/kubernetes"
	"github.com/stacklok/toolhive/pkg/transport/session"
)

func testWorkloadStatefulSet(name, namespace string) *appsv1.StatefulSet {
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
		},
	}
}

func TestReplicaBehavior(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		transport        string
		currentReplicas  int32
		expectedReplicas int32
		expectRequeue    bool
		description      string
	}{
		{
			name:             "SSE transport allows scaling to 3",
			transport:        "sse",
			currentReplicas:  3,
			expectedReplicas: 3,
			expectRequeue:    false,
			description:      "Non-stdio transports should not have replicas reverted",
		},
		{
			name:             "streamable-http transport allows scaling to 5",
			transport:        "streamable-http",
			currentReplicas:  5,
			expectedReplicas: 5,
			expectRequeue:    false,
			description:      "Non-stdio transports should not have replicas reverted",
		},
		{
			name:             "stdio transport caps at 1 when scaled to 3",
			transport:        "stdio",
			currentReplicas:  3,
			expectedReplicas: 1,
			expectRequeue:    true,
			description:      "stdio requires 1:1 proxy-to-backend connections",
		},
		{
			name:             "stdio transport stays at 1",
			transport:        "stdio",
			currentReplicas:  1,
			expectedReplicas: 1,
			expectRequeue:    false,
			description:      "stdio at 1 replica should not trigger an update",
		},
		{
			name:             "SSE transport allows scale to 0",
			transport:        "sse",
			currentReplicas:  0,
			expectedReplicas: 0,
			expectRequeue:    false,
			description:      "Scale-to-zero should be allowed for any transport",
		},
		{
			name:             "stdio transport allows scale to 0",
			transport:        "stdio",
			currentReplicas:  0,
			expectedReplicas: 0,
			expectRequeue:    false,
			description:      "Scale-to-zero should be allowed even for stdio",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			name := "replica-test"
			namespace := testNamespaceDefault

			mcpServer := v1beta1test.NewMCPServer(name, namespace, v1beta1test.WithTransport(tt.transport))
			mcpServer.UID = "replica-test-uid"

			testScheme := testutil.NewScheme(t)

			// Create a deployment with the desired replica count
			deployment := &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:            name,
					Namespace:       namespace,
					OwnerReferences: controlledBy(mcpServer, "MCPServer"),
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: int32Ptr(tt.currentReplicas),
					Selector: &metav1.LabelSelector{
						MatchLabels: labelsForMCPServer(name),
					},
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels: labelsForMCPServer(name),
						},
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:  "mcp",
									Image: "test-image:latest",
								},
							},
						},
					},
				},
			}

			// Create a service so reconcile doesn't bail early
			service := &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{
					Name:            fmt.Sprintf("mcp-%s-proxy", name),
					Namespace:       namespace,
					OwnerReferences: controlledBy(mcpServer, "MCPServer"),
				},
				Spec: corev1.ServiceSpec{
					Ports: []corev1.ServicePort{
						{Port: 8080},
					},
				},
			}

			fakeClient := fake.NewClientBuilder().
				WithScheme(testScheme).
				WithObjects(mcpServer, deployment, service).
				WithStatusSubresource(&mcpv1beta1.MCPServer{}).
				Build()

			reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)

			result, err := reconciler.Reconcile(t.Context(), ctrl.Request{
				NamespacedName: types.NamespacedName{
					Name:      name,
					Namespace: namespace,
				},
			})
			require.NoError(t, err)

			if tt.expectRequeue {
				//nolint:staticcheck // Requeue is what the controller actually returns
				assert.True(t, result.Requeue, tt.description)
			}

			// Verify the deployment replicas
			updatedDeployment := &appsv1.Deployment{}
			err = fakeClient.Get(t.Context(), types.NamespacedName{
				Name:      name,
				Namespace: namespace,
			}, updatedDeployment)
			require.NoError(t, err)
			assert.Equal(t, tt.expectedReplicas, *updatedDeployment.Spec.Replicas, tt.description)
		})
	}
}

func TestConfigUpdatePreservesReplicas(t *testing.T) {
	t.Parallel()

	name := "config-update-test"
	namespace := testNamespaceDefault

	// Changed image triggers deployment update
	mcpServer := v1beta1test.NewMCPServer(name, namespace,
		v1beta1test.WithImage("new-image:v2"),
		v1beta1test.WithTransport("sse"))
	mcpServer.UID = "config-update-test-uid"

	testScheme := testutil.NewScheme(t)

	// Create deployment with 3 replicas and an old image
	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:            name,
			Namespace:       namespace,
			OwnerReferences: controlledBy(mcpServer, "MCPServer"),
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: int32Ptr(3),
			Selector: &metav1.LabelSelector{
				MatchLabels: labelsForMCPServer(name),
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: labelsForMCPServer(name),
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{
							Name:  "mcp",
							Image: "old-runner-image:v1", // Different from current runner image
						},
					},
				},
			},
		},
	}

	service := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:            fmt.Sprintf("mcp-%s-proxy", name),
			Namespace:       namespace,
			OwnerReferences: controlledBy(mcpServer, "MCPServer"),
		},
		Spec: corev1.ServiceSpec{
			Ports: []corev1.ServicePort{
				{Port: 8080},
			},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(mcpServer, deployment, service).
		WithStatusSubresource(&mcpv1beta1.MCPServer{}).
		Build()

	reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)

	_, err := reconciler.Reconcile(t.Context(), ctrl.Request{
		NamespacedName: types.NamespacedName{
			Name:      name,
			Namespace: namespace,
		},
	})
	require.NoError(t, err)

	// Verify the deployment replicas are preserved
	updatedDeployment := &appsv1.Deployment{}
	err = fakeClient.Get(t.Context(), types.NamespacedName{
		Name:      name,
		Namespace: namespace,
	}, updatedDeployment)
	require.NoError(t, err)
	assert.Equal(t, int32(3), *updatedDeployment.Spec.Replicas,
		"Config update should preserve replicas set by external tools")
}

func TestUpdateMCPServerStatusScaledToZero(t *testing.T) {
	t.Parallel()

	name := "stopped-test"
	namespace := testNamespaceDefault

	mcpServer := v1beta1test.NewMCPServer(name, namespace, v1beta1test.WithTransport("sse"))

	testScheme := testutil.NewScheme(t)

	// Create deployment scaled to zero
	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: int32Ptr(0),
			Selector: &metav1.LabelSelector{
				MatchLabels: labelsForMCPServer(name),
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: labelsForMCPServer(name),
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{
							Name:  "mcp",
							Image: "test-image:latest",
						},
					},
				},
			},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(mcpServer, deployment).
		WithStatusSubresource(&mcpv1beta1.MCPServer{}).
		Build()

	reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)

	err := reconciler.updateMCPServerStatus(t.Context(), mcpServer)
	require.NoError(t, err)

	// Fetch the updated MCPServer
	updatedMCPServer := &mcpv1beta1.MCPServer{}
	err = fakeClient.Get(t.Context(), types.NamespacedName{
		Name:      name,
		Namespace: namespace,
	}, updatedMCPServer)
	require.NoError(t, err)

	assert.Equal(t, mcpv1beta1.MCPServerPhaseStopped, updatedMCPServer.Status.Phase)
	assert.Equal(t, "MCP server is stopped (scaled to zero)", updatedMCPServer.Status.Message)
	assert.Equal(t, int32(0), updatedMCPServer.Status.ReadyReplicas)
}

func TestUpdateMCPServerStatusReadyReplicas(t *testing.T) {
	t.Parallel()

	name := "ready-replicas-test"
	namespace := testNamespaceDefault

	mcpServer := v1beta1test.NewMCPServer(name, namespace, v1beta1test.WithTransport("sse"))

	testScheme := testutil.NewScheme(t)

	// Create deployment with 3 replicas
	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: int32Ptr(3),
			Selector: &metav1.LabelSelector{
				MatchLabels: labelsForMCPServer(name),
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: labelsForMCPServer(name),
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{
							Name:  "mcp",
							Image: "test-image:latest",
						},
					},
				},
			},
		},
	}

	// Create 2 running pods and 1 pending
	runningPod1 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s-pod-0", name),
			Namespace: namespace,
			Labels:    labelsForMCPServer(name),
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "mcp", Image: "test-image:latest"},
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
			},
		},
	}
	runningPod2 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s-pod-1", name),
			Namespace: namespace,
			Labels:    labelsForMCPServer(name),
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "mcp", Image: "test-image:latest"},
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
			},
		},
	}
	pendingPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s-pod-2", name),
			Namespace: namespace,
			Labels:    labelsForMCPServer(name),
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "mcp", Image: "test-image:latest"},
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(mcpServer, deployment, testWorkloadStatefulSet(name, namespace), runningPod1, runningPod2, pendingPod).
		WithStatusSubresource(&mcpv1beta1.MCPServer{}).
		Build()

	reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)

	err := reconciler.updateMCPServerStatus(t.Context(), mcpServer)
	require.NoError(t, err)

	// Fetch the updated MCPServer
	updatedMCPServer := &mcpv1beta1.MCPServer{}
	err = fakeClient.Get(t.Context(), types.NamespacedName{
		Name:      name,
		Namespace: namespace,
	}, updatedMCPServer)
	require.NoError(t, err)

	assert.Equal(t, mcpv1beta1.MCPServerPhaseReady, updatedMCPServer.Status.Phase)
	assert.Equal(t, int32(2), updatedMCPServer.Status.ReadyReplicas,
		"ReadyReplicas should match the number of running pods")
}

func TestDefaultCreationHasNilReplicas(t *testing.T) {
	t.Parallel()

	name := "default-creation"
	namespace := testNamespaceDefault

	mcpServer := v1beta1test.NewMCPServer(name, namespace, v1beta1test.WithTransport("sse"))

	testScheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(mcpServer).
		WithStatusSubresource(&mcpv1beta1.MCPServer{}).
		Build()

	reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)

	// First reconcile creates the deployment
	result, err := reconciler.Reconcile(t.Context(), ctrl.Request{
		NamespacedName: types.NamespacedName{
			Name:      name,
			Namespace: namespace,
		},
	})
	require.NoError(t, err)
	//nolint:staticcheck // Requeue is what the controller actually returns
	assert.True(t, result.Requeue, "First reconcile should requeue after creating deployment")

	// Verify the deployment was created with nil replicas (nil-passthrough for HPA compatibility)
	deployment := &appsv1.Deployment{}
	err = fakeClient.Get(t.Context(), types.NamespacedName{
		Name:      name,
		Namespace: namespace,
	}, deployment)
	require.NoError(t, err)
	assert.Nil(t, deployment.Spec.Replicas,
		"Default deployment should have nil replicas (hands-off mode for HPA/KEDA)")
}

// --- resolveDeploymentReplicas unit tests ---

func TestResolveDeploymentReplicasNil(t *testing.T) {
	t.Parallel()
	result := resolveDeploymentReplicas("sse", nil)
	assert.Nil(t, result, "nil spec.replicas should return nil (hands-off mode)")
}

func TestResolveDeploymentReplicas1(t *testing.T) {
	t.Parallel()
	result := resolveDeploymentReplicas("sse", int32Ptr(1))
	require.NotNil(t, result)
	assert.Equal(t, int32(1), *result)
}

func TestResolveDeploymentReplicas3SSE(t *testing.T) {
	t.Parallel()
	result := resolveDeploymentReplicas("sse", int32Ptr(3))
	require.NotNil(t, result)
	assert.Equal(t, int32(3), *result)
}

func TestResolveDeploymentReplicasStdioCap(t *testing.T) {
	t.Parallel()
	result := resolveDeploymentReplicas("stdio", int32Ptr(3))
	require.NotNil(t, result)
	assert.Equal(t, int32(1), *result, "stdio transport must be capped at 1")
}

// --- deploymentForMCPServer unit tests ---

func TestTerminationGracePeriodSet(t *testing.T) {
	t.Parallel()

	name := "tgp-test"
	namespace := testNamespaceDefault

	mcpServer := v1beta1test.NewMCPServer(name, namespace, v1beta1test.WithTransport("sse"))

	testScheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(mcpServer).
		WithStatusSubresource(&mcpv1beta1.MCPServer{}).
		Build()

	reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)
	dep, err := reconciler.deploymentForMCPServer(t.Context(), mcpServer, "")
	require.NoError(t, err)
	require.NotNil(t, dep)
	require.NotNil(t, dep.Spec.Template.Spec.TerminationGracePeriodSeconds)
	assert.Equal(t, int64(30), *dep.Spec.Template.Spec.TerminationGracePeriodSeconds)
}

func TestSpecDrivenReplicasNil(t *testing.T) {
	t.Parallel()

	name := "nil-replicas-test"
	namespace := testNamespaceDefault

	mcpServer := v1beta1test.NewMCPServer(name, namespace, v1beta1test.WithTransport("sse"))

	testScheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(mcpServer).
		WithStatusSubresource(&mcpv1beta1.MCPServer{}).
		Build()

	reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)
	dep, err := reconciler.deploymentForMCPServer(t.Context(), mcpServer, "")
	require.NoError(t, err)
	require.NotNil(t, dep)
	assert.Nil(t, dep.Spec.Replicas, "nil spec.replicas should produce nil Deployment.Spec.Replicas")
}

func TestSpecDrivenReplicas3(t *testing.T) {
	t.Parallel()

	name := "three-replicas-test"
	namespace := testNamespaceDefault

	mcpServer := v1beta1test.NewMCPServer(name, namespace,
		v1beta1test.WithTransport("sse"),
		v1beta1test.WithReplicas(3))

	testScheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(mcpServer).
		WithStatusSubresource(&mcpv1beta1.MCPServer{}).
		Build()

	reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)
	dep, err := reconciler.deploymentForMCPServer(t.Context(), mcpServer, "")
	require.NoError(t, err)
	require.NotNil(t, dep)
	require.NotNil(t, dep.Spec.Replicas)
	assert.Equal(t, int32(3), *dep.Spec.Replicas)
}

// --- reconciler-level condition tests ---

func TestStdioCapConditionSet(t *testing.T) {
	t.Parallel()

	name := "stdio-cap-test"
	namespace := testNamespaceDefault

	mcpServer := v1beta1test.NewMCPServer(name, namespace,
		v1beta1test.WithReplicas(3))

	testScheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(mcpServer).
		WithStatusSubresource(&mcpv1beta1.MCPServer{}).
		Build()

	reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)

	// First reconcile creates the deployment
	_, err := reconciler.Reconcile(t.Context(), ctrl.Request{
		NamespacedName: types.NamespacedName{Name: name, Namespace: namespace},
	})
	require.NoError(t, err)

	// Read back the MCPServer to check conditions
	updated := &mcpv1beta1.MCPServer{}
	err = fakeClient.Get(t.Context(), types.NamespacedName{Name: name, Namespace: namespace}, updated)
	require.NoError(t, err)

	var found bool
	for _, cond := range updated.Status.Conditions {
		if cond.Type == mcpv1beta1.ConditionStdioReplicaCapped {
			found = true
			assert.Equal(t, metav1.ConditionTrue, cond.Status)
			assert.Equal(t, mcpv1beta1.ConditionReasonStdioReplicaCapped, cond.Reason)
		}
	}
	assert.True(t, found, "ConditionStdioReplicaCapped condition should be set")
}

func TestSessionStorageWarningSet(t *testing.T) {
	t.Parallel()

	name := "session-storage-warning-test"
	namespace := testNamespaceDefault

	// No SessionStorage configured
	mcpServer := v1beta1test.NewMCPServer(name, namespace,
		v1beta1test.WithTransport("sse"),
		v1beta1test.WithReplicas(2))

	testScheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(mcpServer).
		WithStatusSubresource(&mcpv1beta1.MCPServer{}).
		Build()

	reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)

	_, err := reconciler.Reconcile(t.Context(), ctrl.Request{
		NamespacedName: types.NamespacedName{Name: name, Namespace: namespace},
	})
	require.NoError(t, err)

	updated := &mcpv1beta1.MCPServer{}
	err = fakeClient.Get(t.Context(), types.NamespacedName{Name: name, Namespace: namespace}, updated)
	require.NoError(t, err)

	var found bool
	for _, cond := range updated.Status.Conditions {
		if cond.Type == mcpv1beta1.ConditionSessionStorageWarning {
			found = true
			assert.Equal(t, metav1.ConditionTrue, cond.Status)
			assert.Equal(t, mcpv1beta1.ConditionReasonSessionStorageMissing, cond.Reason)
		}
	}
	assert.True(t, found, "ConditionSessionStorageWarning condition should be set")
}

func TestSessionStorageWarningCleared(t *testing.T) {
	t.Parallel()

	name := "session-storage-ok-test"
	namespace := testNamespaceDefault

	mcpServer := v1beta1test.NewMCPServer(name, namespace,
		v1beta1test.WithTransport("sse"),
		v1beta1test.WithReplicas(2),
		v1beta1test.WithSessionStorage(&mcpv1beta1.SessionStorageConfig{
			Provider: mcpv1beta1.SessionStorageProviderRedis,
			Address:  "redis:6379",
		}))

	testScheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(mcpServer).
		WithStatusSubresource(&mcpv1beta1.MCPServer{}).
		Build()

	reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)

	_, err := reconciler.Reconcile(t.Context(), ctrl.Request{
		NamespacedName: types.NamespacedName{Name: name, Namespace: namespace},
	})
	require.NoError(t, err)

	updated := &mcpv1beta1.MCPServer{}
	err = fakeClient.Get(t.Context(), types.NamespacedName{Name: name, Namespace: namespace}, updated)
	require.NoError(t, err)

	var found bool
	for _, cond := range updated.Status.Conditions {
		if cond.Type == mcpv1beta1.ConditionSessionStorageWarning {
			found = true
			assert.Equal(t, metav1.ConditionFalse, cond.Status)
			assert.Equal(t, mcpv1beta1.ConditionReasonSessionStorageConfigured, cond.Reason)
		}
	}
	assert.True(t, found, "ConditionSessionStorageWarning condition should be set to False when Redis is configured")
}

func TestCategorizePodStatusExcludesTerminatingPods(t *testing.T) {
	t.Parallel()

	now := metav1.NewTime(time.Now())

	tests := []struct {
		name            string
		pod             corev1.Pod
		expectedRunning int
		expectedPending int
		expectedFailed  int
	}{
		{
			name: "terminating pod with running containers is excluded",
			pod: corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					DeletionTimestamp: &now,
				},
				Status: corev1.PodStatus{
					Phase: corev1.PodRunning,
					ContainerStatuses: []corev1.ContainerStatus{
						{Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
					},
				},
			},
			expectedRunning: 0,
			expectedPending: 0,
			expectedFailed:  0,
		},
		{
			name: "non-terminating running pod is counted",
			pod: corev1.Pod{
				Status: corev1.PodStatus{
					Phase: corev1.PodRunning,
					ContainerStatuses: []corev1.ContainerStatus{
						{Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
					},
				},
			},
			expectedRunning: 1,
			expectedPending: 0,
			expectedFailed:  0,
		},
		{
			name: "terminating pending pod is excluded",
			pod: corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					DeletionTimestamp: &now,
				},
				Status: corev1.PodStatus{
					Phase: corev1.PodPending,
				},
			},
			expectedRunning: 0,
			expectedPending: 0,
			expectedFailed:  0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			running, pending, failed, _ := categorizePodStatus(tt.pod)
			assert.Equal(t, tt.expectedRunning, running, "running count")
			assert.Equal(t, tt.expectedPending, pending, "pending count")
			assert.Equal(t, tt.expectedFailed, failed, "failed count")
		})
	}
}

func TestUpdateMCPServerStatusExcludesTerminatingPods(t *testing.T) {
	t.Parallel()

	name := "terminating-pods-test"
	namespace := testNamespaceDefault
	now := metav1.NewTime(time.Now())

	mcpServer := v1beta1test.NewMCPServer(name, namespace, v1beta1test.WithTransport("sse"))

	testScheme := testutil.NewScheme(t)

	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: int32Ptr(2),
			Selector: &metav1.LabelSelector{
				MatchLabels: labelsForMCPServer(name),
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: labelsForMCPServer(name),
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{Name: "mcp", Image: "test-image:latest"},
					},
				},
			},
		},
	}

	// 2 running pods + 1 terminating-but-ready pod (old replica during rollout)
	runningPod1 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s-pod-0", name),
			Namespace: namespace,
			Labels:    labelsForMCPServer(name),
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "mcp", Image: "test-image:latest"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
			},
		},
	}
	runningPod2 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s-pod-1", name),
			Namespace: namespace,
			Labels:    labelsForMCPServer(name),
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "mcp", Image: "test-image:latest"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
			},
		},
	}
	terminatingPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              fmt.Sprintf("%s-pod-old", name),
			Namespace:         namespace,
			Labels:            labelsForMCPServer(name),
			DeletionTimestamp: &now,
			Finalizers:        []string{"test-finalizer"}, // required for fake client with DeletionTimestamp
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "mcp", Image: "test-image:latest"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
			},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(testScheme).
		WithObjects(mcpServer, deployment, testWorkloadStatefulSet(name, namespace), runningPod1, runningPod2, terminatingPod).
		WithStatusSubresource(&mcpv1beta1.MCPServer{}).
		Build()

	reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)

	err := reconciler.updateMCPServerStatus(t.Context(), mcpServer)
	require.NoError(t, err)

	updatedMCPServer := &mcpv1beta1.MCPServer{}
	err = fakeClient.Get(t.Context(), types.NamespacedName{
		Name:      name,
		Namespace: namespace,
	}, updatedMCPServer)
	require.NoError(t, err)

	assert.Equal(t, mcpv1beta1.MCPServerPhaseReady, updatedMCPServer.Status.Phase)
	assert.Equal(t, int32(2), updatedMCPServer.Status.ReadyReplicas,
		"ReadyReplicas should exclude terminating pods")
}

func TestRateLimitConfigValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		spec         mcpv1beta1.MCPServerSpec
		expectStatus metav1.ConditionStatus
		expectReason string
	}{
		{
			name: "no-rate-limiting",
			spec: mcpv1beta1.MCPServerSpec{
				Image:     "test-image:latest",
				Transport: "sse",
				ProxyPort: 8080,
			},
			expectStatus: metav1.ConditionTrue,
			expectReason: mcpv1beta1.ConditionReasonRateLimitNotApplicable,
		},
		{
			name: "peruser-with-auth",
			spec: mcpv1beta1.MCPServerSpec{
				Image:     "test-image:latest",
				Transport: "sse",
				ProxyPort: 8080,
				SessionStorage: &mcpv1beta1.SessionStorageConfig{
					Provider: mcpv1beta1.SessionStorageProviderRedis,
					Address:  "redis:6379",
				},
				OIDCConfigRef: &mcpv1beta1.MCPOIDCConfigReference{Name: "test-oidc", Audience: "test"},
				RateLimiting: &mcpv1beta1.RateLimitConfig{
					PerUser: &mcpv1beta1.RateLimitBucket{
						MaxTokens:    100,
						RefillPeriod: metav1.Duration{Duration: time.Minute},
					},
				},
			},
			expectStatus: metav1.ConditionTrue,
			expectReason: mcpv1beta1.ConditionReasonRateLimitConfigValid,
		},
		{
			name: "peruser-without-auth",
			spec: mcpv1beta1.MCPServerSpec{
				Image:     "test-image:latest",
				Transport: "sse",
				ProxyPort: 8080,
				SessionStorage: &mcpv1beta1.SessionStorageConfig{
					Provider: mcpv1beta1.SessionStorageProviderRedis,
					Address:  "redis:6379",
				},
				RateLimiting: &mcpv1beta1.RateLimitConfig{
					PerUser: &mcpv1beta1.RateLimitBucket{
						MaxTokens:    100,
						RefillPeriod: metav1.Duration{Duration: time.Minute},
					},
				},
			},
			expectStatus: metav1.ConditionFalse,
			expectReason: mcpv1beta1.ConditionReasonRateLimitPerUserRequiresAuth,
		},
		{
			name: "per-tool-peruser-without-auth",
			spec: mcpv1beta1.MCPServerSpec{
				Image:     "test-image:latest",
				Transport: "sse",
				ProxyPort: 8080,
				SessionStorage: &mcpv1beta1.SessionStorageConfig{
					Provider: mcpv1beta1.SessionStorageProviderRedis,
					Address:  "redis:6379",
				},
				RateLimiting: &mcpv1beta1.RateLimitConfig{
					Tools: []mcpv1beta1.ToolRateLimitConfig{
						{
							Name: "search",
							PerUser: &mcpv1beta1.RateLimitBucket{
								MaxTokens:    10,
								RefillPeriod: metav1.Duration{Duration: time.Minute},
							},
						},
					},
				},
			},
			expectStatus: metav1.ConditionFalse,
			expectReason: mcpv1beta1.ConditionReasonRateLimitPerUserRequiresAuth,
		},
		{
			name: "shared-only-no-auth",
			spec: mcpv1beta1.MCPServerSpec{
				Image:     "test-image:latest",
				Transport: "sse",
				ProxyPort: 8080,
				SessionStorage: &mcpv1beta1.SessionStorageConfig{
					Provider: mcpv1beta1.SessionStorageProviderRedis,
					Address:  "redis:6379",
				},
				RateLimiting: &mcpv1beta1.RateLimitConfig{
					Shared: &mcpv1beta1.RateLimitBucket{
						MaxTokens:    1000,
						RefillPeriod: metav1.Duration{Duration: time.Minute},
					},
				},
			},
			expectStatus: metav1.ConditionTrue,
			expectReason: mcpv1beta1.ConditionReasonRateLimitConfigValid,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			name := "rl-" + tt.name
			namespace := testNamespaceDefault

			mcpServer := &mcpv1beta1.MCPServer{
				ObjectMeta: metav1.ObjectMeta{
					Name:      name,
					Namespace: namespace,
				},
				Spec: tt.spec,
			}

			testScheme := testutil.NewScheme(t)
			clientBuilder := fake.NewClientBuilder().
				WithScheme(testScheme).
				WithObjects(mcpServer).
				WithStatusSubresource(&mcpv1beta1.MCPServer{})

			// Add referenced MCPOIDCConfig to fake client if spec references one
			if mcpServer.Spec.OIDCConfigRef != nil {
				oidcCfg := &mcpv1beta1.MCPOIDCConfig{
					ObjectMeta: metav1.ObjectMeta{
						Name:      mcpServer.Spec.OIDCConfigRef.Name,
						Namespace: namespace,
					},
					Spec: mcpv1beta1.MCPOIDCConfigSpec{
						Type: mcpv1beta1.MCPOIDCConfigTypeInline,
						Inline: &mcpv1beta1.InlineOIDCSharedConfig{
							Issuer: "https://auth.example.com",
						},
					},
				}
				oidcCfg.Status.Conditions = []metav1.Condition{
					{
						Type:               mcpv1beta1.ConditionTypeValid,
						Status:             metav1.ConditionTrue,
						Reason:             "Valid",
						LastTransitionTime: metav1.Now(),
					},
				}
				clientBuilder = clientBuilder.
					WithObjects(oidcCfg).
					WithStatusSubresource(&mcpv1beta1.MCPOIDCConfig{})
			}

			fakeClient := clientBuilder.Build()

			reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)

			_, err := reconciler.Reconcile(t.Context(), ctrl.Request{
				NamespacedName: types.NamespacedName{Name: name, Namespace: namespace},
			})
			require.NoError(t, err)

			updated := &mcpv1beta1.MCPServer{}
			err = fakeClient.Get(t.Context(), types.NamespacedName{Name: name, Namespace: namespace}, updated)
			require.NoError(t, err)

			var found bool
			for _, cond := range updated.Status.Conditions {
				if cond.Type == mcpv1beta1.ConditionRateLimitConfigValid {
					found = true
					assert.Equal(t, tt.expectStatus, cond.Status)
					assert.Equal(t, tt.expectReason, cond.Reason)
				}
			}
			assert.True(t, found, "ConditionRateLimitConfigValid condition should be set")
		})
	}
}

// TestMCPServerBuildRedisPasswordEnvVar tests conditional Redis password env var injection.
func TestMCPServerBuildRedisPasswordEnvVar(t *testing.T) {
	t.Parallel()

	r := &MCPServerReconciler{}
	passwordRef := &mcpv1beta1.SecretKeyRef{Name: "redis-secret", Key: "password"}

	tests := []struct {
		name        string
		storage     *mcpv1beta1.SessionStorageConfig
		expectEnVar bool
	}{
		{
			name:        "nil sessionStorage produces no env var",
			storage:     nil,
			expectEnVar: false,
		},
		{
			name:        "memory provider produces no env var",
			storage:     &mcpv1beta1.SessionStorageConfig{Provider: "memory"},
			expectEnVar: false,
		},
		{
			name:        "redis without passwordRef produces no env var",
			storage:     &mcpv1beta1.SessionStorageConfig{Provider: mcpv1beta1.SessionStorageProviderRedis, Address: "redis:6379"},
			expectEnVar: false,
		},
		{
			name:        "redis with passwordRef produces THV_SESSION_REDIS_PASSWORD",
			storage:     &mcpv1beta1.SessionStorageConfig{Provider: mcpv1beta1.SessionStorageProviderRedis, Address: "redis:6379", PasswordRef: passwordRef},
			expectEnVar: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := v1beta1test.NewMCPServer("test-mcp", "default",
				v1beta1test.WithSessionStorage(tc.storage))
			env := r.buildRedisPasswordEnvVar(m)
			if tc.expectEnVar {
				require.Len(t, env, 1)
				assert.Equal(t, session.RedisPasswordEnvVar, env[0].Name)
				assert.Empty(t, env[0].Value, "must not use plaintext Value")
				require.NotNil(t, env[0].ValueFrom)
				require.NotNil(t, env[0].ValueFrom.SecretKeyRef)
				assert.Equal(t, passwordRef.Name, env[0].ValueFrom.SecretKeyRef.Name)
				assert.Equal(t, passwordRef.Key, env[0].ValueFrom.SecretKeyRef.Key)
			} else {
				assert.Empty(t, env)
			}
		})
	}
}

func TestMCPServerBuildRedisPasswordEnvVar_GlobalDefault(t *testing.T) {
	t.Parallel()

	m := v1beta1test.NewMCPServer("test-mcp", "default")
	r := &MCPServerReconciler{DefaultRedisConfig: &ctrlutil.DefaultRedisConfig{
		Addr: "global-redis:6379", SecretName: "global-redis-secret", SecretKey: "redis-password",
	}}
	got := r.buildRedisPasswordEnvVar(m)

	require.Len(t, got, 1)
	assert.Equal(t, session.RedisPasswordEnvVar, got[0].Name)
	assert.Empty(t, got[0].Value, "must not use plaintext Value")
	require.NotNil(t, got[0].ValueFrom)
	require.NotNil(t, got[0].ValueFrom.SecretKeyRef)
	assert.Equal(t, "global-redis-secret", got[0].ValueFrom.SecretKeyRef.Name)
	assert.Equal(t, "redis-password", got[0].ValueFrom.SecretKeyRef.Key)
}

func TestMCPServerBuildRedisPasswordEnvVar_NonRedisProviderNotOverriddenByGlobal(t *testing.T) {
	t.Parallel()

	m := v1beta1test.NewMCPServer("test-mcp", "default",
		v1beta1test.WithSessionStorage(&mcpv1beta1.SessionStorageConfig{Provider: "memory"}))
	r := &MCPServerReconciler{DefaultRedisConfig: &ctrlutil.DefaultRedisConfig{
		Addr: "global-redis:6379", SecretName: "global-secret", SecretKey: "redis-password",
	}}
	got := r.buildRedisPasswordEnvVar(m)
	assert.Empty(t, got, "non-Redis provider should not receive global Redis password env var")
}

func TestMCPServerBuildRedisPasswordEnvVar_PasswordlessGlobalDefault(t *testing.T) {
	t.Parallel()

	m := v1beta1test.NewMCPServer("test-mcp", "default")
	r := &MCPServerReconciler{DefaultRedisConfig: &ctrlutil.DefaultRedisConfig{Addr: "global-redis:6379"}}
	got := r.buildRedisPasswordEnvVar(m)
	assert.Empty(t, got, "global default without a secret name must not inject a password env var")
}

// TestMCPServerDeploymentInjectsRedisPasswordEnvVar asserts the rendered proxy
// Deployment carries the THV_SESSION_REDIS_PASSWORD env var with a SecretKeyRef.
func TestMCPServerDeploymentInjectsRedisPasswordEnvVar(t *testing.T) {
	t.Parallel()

	passwordRef := &mcpv1beta1.SecretKeyRef{Name: "redis-secret", Key: "password"}

	mcpServer := v1beta1test.NewMCPServer("test-mcp-redis", "default",
		v1beta1test.WithTransport("streamable-http"),
		v1beta1test.WithSessionStorage(&mcpv1beta1.SessionStorageConfig{
			Provider:    mcpv1beta1.SessionStorageProviderRedis,
			Address:     "redis:6379",
			PasswordRef: passwordRef,
		}))

	testScheme := testutil.NewScheme(t)
	r := newTestMCPServerReconciler(nil, testScheme, kubernetes.PlatformKubernetes)

	deployment, err := r.deploymentForMCPServer(t.Context(), mcpServer, "test-checksum")
	require.NoError(t, err)
	require.NotNil(t, deployment)
	require.NotEmpty(t, deployment.Spec.Template.Spec.Containers)

	// The proxy runner container is the toolhive container — scan its env.
	var proxyContainer *corev1.Container
	for i, c := range deployment.Spec.Template.Spec.Containers {
		if c.Name == "toolhive" {
			proxyContainer = &deployment.Spec.Template.Spec.Containers[i]
			break
		}
	}
	require.NotNil(t, proxyContainer, "deployment must contain the toolhive proxy container")

	var found bool
	for _, e := range proxyContainer.Env {
		if e.Name == session.RedisPasswordEnvVar {
			found = true
			assert.Empty(t, e.Value, "password must not appear as plaintext")
			require.NotNil(t, e.ValueFrom)
			require.NotNil(t, e.ValueFrom.SecretKeyRef)
			assert.Equal(t, passwordRef.Name, e.ValueFrom.SecretKeyRef.Name)
			assert.Equal(t, passwordRef.Key, e.ValueFrom.SecretKeyRef.Key)
		}
	}
	assert.True(t, found, "deployment proxy container should contain %s env var", session.RedisPasswordEnvVar)
}

// TestMCPServerDeploymentRedisPasswordOverridesUserEnvOnCollision asserts the
// secretRef-backed env var wins over a plaintext ResourceOverrides override
// with the same name (last-wins kubelet ordering).
func TestMCPServerDeploymentRedisPasswordOverridesUserEnvOnCollision(t *testing.T) {
	t.Parallel()

	passwordRef := &mcpv1beta1.SecretKeyRef{Name: "redis-secret", Key: "password"}

	mcpServer := &mcpv1beta1.MCPServer{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-mcp-redis-collision",
			Namespace: "default",
		},
		Spec: mcpv1beta1.MCPServerSpec{
			Image:     "test-image:latest",
			Transport: "streamable-http",
			ProxyPort: 8080,
			SessionStorage: &mcpv1beta1.SessionStorageConfig{
				Provider:    mcpv1beta1.SessionStorageProviderRedis,
				Address:     "redis:6379",
				PasswordRef: passwordRef,
			},
			ResourceOverrides: &mcpv1beta1.ResourceOverrides{
				ProxyDeployment: &mcpv1beta1.ProxyDeploymentOverrides{
					Env: []mcpv1beta1.EnvVar{
						{Name: session.RedisPasswordEnvVar, Value: "user-supplied-plaintext"},
					},
				},
			},
		},
	}

	testScheme := testutil.NewScheme(t)
	r := newTestMCPServerReconciler(nil, testScheme, kubernetes.PlatformKubernetes)

	deployment, err := r.deploymentForMCPServer(t.Context(), mcpServer, "test-checksum")
	require.NoError(t, err)
	require.NotNil(t, deployment)

	var proxyContainer *corev1.Container
	for i, c := range deployment.Spec.Template.Spec.Containers {
		if c.Name == "toolhive" {
			proxyContainer = &deployment.Spec.Template.Spec.Containers[i]
			break
		}
	}
	require.NotNil(t, proxyContainer)

	// Find the LAST occurrence — kubelet's duplicate-name resolution is
	// last-wins, so that's the one that actually applies to the container.
	var last *corev1.EnvVar
	for i, e := range proxyContainer.Env {
		if e.Name == session.RedisPasswordEnvVar {
			last = &proxyContainer.Env[i]
		}
	}
	require.NotNil(t, last, "deployment proxy container should contain %s env var", session.RedisPasswordEnvVar)
	assert.Empty(t, last.Value, "final occurrence must be the secretRef-backed one (no plaintext)")
	require.NotNil(t, last.ValueFrom)
	require.NotNil(t, last.ValueFrom.SecretKeyRef)
	assert.Equal(t, passwordRef.Name, last.ValueFrom.SecretKeyRef.Name)
	assert.Equal(t, passwordRef.Key, last.ValueFrom.SecretKeyRef.Key)
}

// TestDeploymentNeedsUpdate_RedisPasswordEnvVar is a regression test for #5365:
// deploymentNeedsUpdate must mirror buildRedisPasswordEnvVar at the same position
// as deploymentForMCPServer, otherwise Redis session storage causes perpetual drift.
func TestDeploymentNeedsUpdate_RedisPasswordEnvVar(t *testing.T) {
	t.Parallel()

	passwordRef := &mcpv1beta1.SecretKeyRef{Name: "redis-secret", Key: "password"}

	mcpServer := v1beta1test.NewMCPServer("test-mcp-redis-drift", "default",
		v1beta1test.WithTransport("streamable-http"),
		v1beta1test.WithSessionStorage(&mcpv1beta1.SessionStorageConfig{
			Provider:    mcpv1beta1.SessionStorageProviderRedis,
			Address:     "redis:6379",
			PasswordRef: passwordRef,
		}))

	testScheme := testutil.NewScheme(t)
	r := newTestMCPServerReconciler(nil, testScheme, kubernetes.PlatformKubernetes)

	deployment, err := r.deploymentForMCPServer(t.Context(), mcpServer, "test-checksum")
	require.NoError(t, err)
	require.NotNil(t, deployment)

	assert.False(t, r.deploymentNeedsUpdate(t.Context(), deployment, mcpServer, "test-checksum"),
		"freshly built Deployment with Redis passwordRef must not be flagged for update by drift detection")
}
