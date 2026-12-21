// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1/v1beta1test"
	"github.com/stacklok/toolhive/cmd/thv-operator/internal/testutil"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/kubernetes/ownership"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/runconfig/configmap/checksum"
)

func replicasTestProxy(replicas *int32) *mcpv1beta1.MCPRemoteProxy {
	return v1beta1test.NewMCPRemoteProxy("replicas-proxy", "default",
		v1beta1test.MutateRemoteProxy(func(p *mcpv1beta1.MCPRemoteProxy) {
			p.Spec.Replicas = replicas
		}),
	)
}

// TestDeploymentForMCPRemoteProxyReplicas verifies spec.replicas flows into
// the generated Deployment: nil stays nil (apiserver defaults to 1, and an
// HPA can manage the count thereafter), non-nil is set verbatim.
func TestDeploymentForMCPRemoteProxyReplicas(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		replicas *int32
	}{
		{name: "nil replicas leaves Deployment.Spec.Replicas unset", replicas: nil},
		{name: "replicas 3 is set on the Deployment", replicas: int32Ptr(3)},
		{name: "replicas 0 is set on the Deployment", replicas: int32Ptr(0)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)
			r := &MCPRemoteProxyReconciler{
				Client: fake.NewClientBuilder().WithScheme(scheme).Build(),
				Scheme: scheme,
			}

			dep := r.deploymentForMCPRemoteProxy(context.Background(), replicasTestProxy(tt.replicas), "test-checksum")
			require.NotNil(t, dep)

			if tt.replicas == nil {
				assert.Nil(t, dep.Spec.Replicas)
			} else {
				require.NotNil(t, dep.Spec.Replicas)
				assert.Equal(t, *tt.replicas, *dep.Spec.Replicas)
			}
		})
	}
}

// TestMCPRemoteProxyDeploymentNeedsUpdateReplicas pins the drift semantics:
// non-nil spec.replicas is operator-owned and any divergence triggers an
// update; nil spec.replicas is hands-off so external scaling (HPA) is never
// fought by the reconciler.
func TestMCPRemoteProxyDeploymentNeedsUpdateReplicas(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		specReplicas *int32
		liveReplicas *int32
		wantUpdate   bool
	}{
		{name: "nil spec ignores externally scaled count", specReplicas: nil, liveReplicas: int32Ptr(5), wantUpdate: false},
		{name: "set spec reconciles drifted count", specReplicas: int32Ptr(3), liveReplicas: int32Ptr(1), wantUpdate: true},
		{name: "set spec matches live count", specReplicas: int32Ptr(3), liveReplicas: int32Ptr(3), wantUpdate: false},
		{name: "set spec with nil live count", specReplicas: int32Ptr(2), liveReplicas: nil, wantUpdate: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)
			r := &MCPRemoteProxyReconciler{
				Client: fake.NewClientBuilder().WithScheme(scheme).Build(),
				Scheme: scheme,
			}

			proxy := replicasTestProxy(tt.specReplicas)
			// Generate the desired deployment so all non-replica comparisons
			// in deploymentNeedsUpdate see identical state.
			deployment := r.deploymentForMCPRemoteProxy(context.Background(), proxy, "test-checksum")
			require.NotNil(t, deployment)
			deployment.Spec.Replicas = tt.liveReplicas

			assert.Equal(t, tt.wantUpdate,
				r.deploymentNeedsUpdate(context.Background(), deployment, proxy, "test-checksum"))
		})
	}
}

// TestMCPRemoteProxyEnsureDeploymentReplicaSync drives ensureDeployment
// against a fake cluster to verify the update path end to end: a live count
// scaled by an external controller survives when spec.replicas is nil, and is
// overwritten when spec.replicas is set.
func TestMCPRemoteProxyEnsureDeploymentReplicaSync(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		specReplicas *int32
		liveReplicas int32
		wantReplicas int32
	}{
		{name: "nil spec preserves HPA-scaled count", specReplicas: nil, liveReplicas: 5, wantReplicas: 5},
		{name: "set spec overrides drifted count", specReplicas: int32Ptr(3), liveReplicas: 5, wantReplicas: 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)
			proxy := replicasTestProxy(tt.specReplicas)
			proxy.UID = "replicas-proxy-uid"

			// Seed the RunConfig ConfigMap so getRunConfigChecksum resolves the
			// same checksum the test passes to the deployment generator.
			runConfigCM := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:        proxy.Name + "-runconfig",
					Namespace:   proxy.Namespace,
					Annotations: map[string]string{checksum.ContentChecksumAnnotation: "test-checksum"},
				},
			}

			seedReconciler := &MCPRemoteProxyReconciler{
				Client: fake.NewClientBuilder().WithScheme(scheme).Build(),
				Scheme: scheme,
			}
			liveDeployment := seedReconciler.deploymentForMCPRemoteProxy(context.Background(), proxy, "test-checksum")
			require.NotNil(t, liveDeployment)
			liveDeployment.Spec.Replicas = int32Ptr(tt.liveReplicas)

			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithRuntimeObjects(proxy, runConfigCM, liveDeployment).
				Build()
			r := &MCPRemoteProxyReconciler{Client: fakeClient, Scheme: scheme}

			_, err := r.ensureDeployment(context.Background(), proxy)
			require.NoError(t, err)

			got := &appsv1.Deployment{}
			require.NoError(t, fakeClient.Get(context.Background(),
				types.NamespacedName{Name: proxy.Name, Namespace: proxy.Namespace}, got))
			require.NotNil(t, got.Spec.Replicas)
			assert.Equal(t, tt.wantReplicas, *got.Spec.Replicas)
		})
	}
}

// TestValidateSessionStorageForReplicasRemoteProxy mirrors the MCPServer and
// VirtualMCPServer validators: the SessionStorageWarning condition is True
// only when replicas > 1 without Redis-backed session storage.
func TestValidateSessionStorageForReplicasRemoteProxy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		replicas   *int32
		storage    *mcpv1beta1.SessionStorageConfig
		wantStatus metav1.ConditionStatus
		wantReason string
	}{
		{
			name:       "nil replicas is not applicable",
			replicas:   nil,
			wantStatus: metav1.ConditionFalse,
			wantReason: mcpv1beta1.ConditionReasonSessionStorageNotApplicable,
		},
		{
			name:       "single replica is not applicable",
			replicas:   int32Ptr(1),
			wantStatus: metav1.ConditionFalse,
			wantReason: mcpv1beta1.ConditionReasonSessionStorageNotApplicable,
		},
		{
			name:       "multiple replicas without session storage warns",
			replicas:   int32Ptr(3),
			wantStatus: metav1.ConditionTrue,
			wantReason: mcpv1beta1.ConditionReasonSessionStorageMissing,
		},
		{
			name:       "multiple replicas with memory provider warns",
			replicas:   int32Ptr(3),
			storage:    &mcpv1beta1.SessionStorageConfig{Provider: "memory"},
			wantStatus: metav1.ConditionTrue,
			wantReason: mcpv1beta1.ConditionReasonSessionStorageMissing,
		},
		{
			name:     "multiple replicas with redis provider is configured",
			replicas: int32Ptr(3),
			storage: &mcpv1beta1.SessionStorageConfig{
				Provider: mcpv1beta1.SessionStorageProviderRedis,
				Address:  "redis:6379",
			},
			wantStatus: metav1.ConditionFalse,
			wantReason: mcpv1beta1.ConditionReasonSessionStorageConfigured,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			proxy := replicasTestProxy(tt.replicas)
			proxy.Spec.SessionStorage = tt.storage

			r := &MCPRemoteProxyReconciler{}
			r.validateSessionStorageForReplicas(proxy)

			cond := meta.FindStatusCondition(proxy.Status.Conditions, mcpv1beta1.ConditionSessionStorageWarning)
			require.NotNil(t, cond, "SessionStorageWarning condition must always be set")
			assert.Equal(t, tt.wantStatus, cond.Status)
			assert.Equal(t, tt.wantReason, cond.Reason)
		})
	}
}

// TestMCPRemoteProxyEnsureDeploymentOwnership verifies ensureDeployment only
// updates a Deployment the proxy controls: one controlled by another object or
// one with no controller is refused and left untouched, and the proxy reports
// Ready=False with reason ResourceNotOwned.
func TestMCPRemoteProxyEnsureDeploymentOwnership(t *testing.T) {
	t.Parallel()

	proxyGVK := mcpv1beta1.GroupVersion.WithKind("MCPRemoteProxy")
	other := &mcpv1beta1.MCPRemoteProxy{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "default", UID: "other-uid"}}

	tests := []struct {
		name              string
		ownerRefs         func(proxy *mcpv1beta1.MCPRemoteProxy) []metav1.OwnerReference
		wantNotControlled bool
	}{
		{
			name: "owned deployment is updated",
			ownerRefs: func(proxy *mcpv1beta1.MCPRemoteProxy) []metav1.OwnerReference {
				return []metav1.OwnerReference{*metav1.NewControllerRef(proxy, proxyGVK)}
			},
		},
		{
			name: "deployment controlled by another object is refused",
			ownerRefs: func(*mcpv1beta1.MCPRemoteProxy) []metav1.OwnerReference {
				return []metav1.OwnerReference{*metav1.NewControllerRef(other, proxyGVK)}
			},
			wantNotControlled: true,
		},
		{
			name:              "un-owned deployment is refused, not adopted",
			ownerRefs:         func(*mcpv1beta1.MCPRemoteProxy) []metav1.OwnerReference { return nil },
			wantNotControlled: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)
			proxy := replicasTestProxy(int32Ptr(3))
			proxy.UID = "proxy-uid"
			runConfigCM := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:        proxy.Name + "-runconfig",
					Namespace:   proxy.Namespace,
					Annotations: map[string]string{checksum.ContentChecksumAnnotation: "test-checksum"},
				},
			}
			// A Deployment with the proxy's name but a foreign template and
			// replica count, so ensureDeployment wants to update it.
			existing := &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:            proxy.Name,
					Namespace:       proxy.Namespace,
					OwnerReferences: tt.ownerRefs(proxy),
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: int32Ptr(1),
					Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
						Containers: []corev1.Container{{Name: "app", Image: "team/app:1"}},
					}},
				},
			}
			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithRuntimeObjects(proxy, runConfigCM, existing).
				WithStatusSubresource(&mcpv1beta1.MCPRemoteProxy{}).
				Build()
			r := &MCPRemoteProxyReconciler{Client: fakeClient, Scheme: scheme}

			_, err := r.ensureDeployment(t.Context(), proxy)

			got := &appsv1.Deployment{}
			require.NoError(t, fakeClient.Get(t.Context(),
				types.NamespacedName{Name: proxy.Name, Namespace: proxy.Namespace}, got))
			if !tt.wantNotControlled {
				require.NoError(t, err)
				assert.Equal(t, int32(3), *got.Spec.Replicas)
				assert.NotEqual(t, "team/app:1", got.Spec.Template.Spec.Containers[0].Image)
				return
			}

			require.True(t, ownership.IsNotControlled(err), "want NotControlledError, got %v", err)
			assert.Equal(t, int32(1), *got.Spec.Replicas)
			assert.Equal(t, "team/app:1", got.Spec.Template.Spec.Containers[0].Image)
			assert.Equal(t, existing.OwnerReferences, got.OwnerReferences)

			result, statusErr := r.handleResourceNotOwned(t.Context(), proxy, err)
			require.NoError(t, statusErr)
			assert.Equal(t, ownership.RequeueAfter, result.RequeueAfter)
			updated := &mcpv1beta1.MCPRemoteProxy{}
			require.NoError(t, fakeClient.Get(t.Context(),
				types.NamespacedName{Name: proxy.Name, Namespace: proxy.Namespace}, updated))
			assert.Equal(t, mcpv1beta1.MCPRemoteProxyPhaseFailed, updated.Status.Phase)
			ready := meta.FindStatusCondition(updated.Status.Conditions, mcpv1beta1.ConditionTypeReady)
			require.NotNil(t, ready)
			assert.Equal(t, metav1.ConditionFalse, ready.Status)
			assert.Equal(t, mcpv1beta1.ConditionReasonResourceNotOwned, ready.Reason)
		})
	}
}
