// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1/v1beta1test"
	"github.com/stacklok/toolhive/cmd/thv-operator/internal/testutil"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/kubernetes/ownership"
	"github.com/stacklok/toolhive/pkg/container/kubernetes"
)

// controlledBy returns the owner references of a child controlled by owner, a
// toolhive custom resource of the given kind. Tests seed existing children with
// it, since the controllers only update children their resource controls.
func controlledBy(owner client.Object, kind string) []metav1.OwnerReference {
	return []metav1.OwnerReference{*metav1.NewControllerRef(owner, mcpv1beta1.GroupVersion.WithKind(kind))}
}

// TestMCPServerReconcile_ChildNotOwned verifies that an MCPServer whose
// Deployment, proxy Service, backend Service or RunConfig ConfigMap name is
// taken by an object it does not control leaves that object untouched, does not
// create the Deployment, reports Ready=False with reason ResourceNotOwned
// without first writing another phase, and settles: a second reconcile changes
// nothing.
func TestMCPServerReconcile_ChildNotOwned(t *testing.T) {
	t.Parallel()

	const name = "taken"
	tests := []struct {
		name  string
		child client.Object
	}{
		{
			// Zero replicas would make the pod-based status pass report Stopped
			// if it ran before the ownership check.
			name: "foreign deployment",
			child: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespaceDefault},
				Spec:       appsv1.DeploymentSpec{Replicas: int32Ptr(0)},
			},
		},
		{
			name: "foreign proxy service",
			child: &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Name: "mcp-" + name + "-proxy", Namespace: testNamespaceDefault},
				Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 9999}}},
			},
		},
		{
			// The proxy-runner force-applies this Service, so the Deployment that
			// runs it must not be created.
			name: "foreign backend service",
			child: &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Name: "mcp-" + name, Namespace: testNamespaceDefault},
				Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 9999}}},
			},
		},
		{
			name: "backend headless service controlled by another object",
			child: &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{
					Name: "mcp-" + name + "-headless", Namespace: testNamespaceDefault,
					OwnerReferences: []metav1.OwnerReference{{
						APIVersion: "apps/v1", Kind: "Deployment", Name: "other", UID: "other-uid",
						Controller: boolPtr(true),
					}},
				},
				Spec: corev1.ServiceSpec{ClusterIP: corev1.ClusterIPNone, Ports: []corev1.ServicePort{{Port: 9999}}},
			},
		},
		{
			// Reported after the pod-based status pass would have run, so this
			// case catches a status write that alternates with that pass.
			name: "foreign runconfig configmap",
			child: &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: name + "-runconfig", Namespace: testNamespaceDefault},
				Data:       map[string]string{"runconfig.json": "{}"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := testutil.NewScheme(t)
			mcpServer := v1beta1test.NewMCPServer(name, testNamespaceDefault, v1beta1test.WithTransport("sse"))
			mcpServer.UID = "taken-uid"
			// Phases of every MCPServer status write, to catch a status pass that
			// writes a computed phase before the conflict is reported as Failed:
			// two alternating writes per reconcile would re-trigger it forever.
			var writtenPhases []mcpv1beta1.MCPServerPhase
			recordPhase := func(obj client.Object) {
				if m, ok := obj.(*mcpv1beta1.MCPServer); ok {
					writtenPhases = append(writtenPhases, m.Status.Phase)
				}
			}
			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(mcpServer, tt.child).
				WithStatusSubresource(&mcpv1beta1.MCPServer{}).
				WithInterceptorFuncs(interceptor.Funcs{
					SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object,
						opts ...client.SubResourceUpdateOption) error {
						recordPhase(obj)
						return c.SubResource(sub).Update(ctx, obj, opts...)
					},
					SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object,
						patch client.Patch, opts ...client.SubResourcePatchOption) error {
						recordPhase(obj)
						return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
					},
				}).
				Build()
			r := newTestMCPServerReconciler(fakeClient, scheme, kubernetes.PlatformKubernetes)
			req := ctrl.Request{NamespacedName: types.NamespacedName{Name: name, Namespace: testNamespaceDefault}}
			before := tt.child.DeepCopyObject().(client.Object)
			require.NoError(t, fakeClient.Get(t.Context(), client.ObjectKeyFromObject(tt.child), before))

			result, err := r.Reconcile(t.Context(), req)
			require.NoError(t, err)
			assert.Equal(t, ownership.RequeueAfter, result.RequeueAfter)
			assertOnlyFailedPhaseWritten(t, writtenPhases)
			if _, isDeployment := tt.child.(*appsv1.Deployment); !isDeployment {
				err := fakeClient.Get(t.Context(), req.NamespacedName, &appsv1.Deployment{})
				assert.True(t, apierrors.IsNotFound(err), "the proxy Deployment must not be created, got %v", err)
			}

			got := &mcpv1beta1.MCPServer{}
			require.NoError(t, fakeClient.Get(t.Context(), req.NamespacedName, got))
			assert.Equal(t, mcpv1beta1.MCPServerPhaseFailed, got.Status.Phase)
			ready := meta.FindStatusCondition(got.Status.Conditions, mcpv1beta1.ConditionTypeReady)
			require.NotNil(t, ready)
			assert.Equal(t, mcpv1beta1.ConditionReasonResourceNotOwned, ready.Reason)

			child := tt.child.DeepCopyObject().(client.Object)
			require.NoError(t, fakeClient.Get(t.Context(), client.ObjectKeyFromObject(tt.child), child))
			assert.Equal(t, before.GetResourceVersion(), child.GetResourceVersion(), "the foreign object must not be written")
			assert.Equal(t, before.GetOwnerReferences(), child.GetOwnerReferences(), "the foreign object must not be adopted")

			writtenPhases = nil
			_, err = r.Reconcile(t.Context(), req)
			require.NoError(t, err)
			assertOnlyFailedPhaseWritten(t, writtenPhases)
			again := &mcpv1beta1.MCPServer{}
			require.NoError(t, fakeClient.Get(t.Context(), req.NamespacedName, again))
			// The fake client bumps resourceVersion on every write, even a no-op,
			// so compare content: a repeated reconcile must not flip the status.
			assert.Equal(t, got.Status, again.Status, "a repeated reconcile must not change status")
		})
	}
}

// assertOnlyFailedPhaseWritten fails when a status write set a phase other than
// Failed. Writes that leave the phase unset, such as condition updates before
// the ownership check, are allowed.
func assertOnlyFailedPhaseWritten(t *testing.T, phases []mcpv1beta1.MCPServerPhase) {
	t.Helper()
	require.NotEmpty(t, phases, "the conflict must be reported by a status write")
	for _, phase := range phases {
		if phase != "" {
			assert.Equal(t, mcpv1beta1.MCPServerPhaseFailed, phase, "status writes: %v", phases)
		}
	}
}
