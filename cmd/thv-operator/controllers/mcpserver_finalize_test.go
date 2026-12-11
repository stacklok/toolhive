// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/internal/testutil"
)

// TestFinalizeMCPServer_DeletesOnlyOwnChildren verifies the finalizer deletes
// the children named after the MCPServer only when they belong to it, so that
// deleting an MCPServer named after another workload's objects leaves them.
func TestFinalizeMCPServer_DeletesOnlyOwnChildren(t *testing.T) {
	t.Parallel()

	runnerLabels := map[string]string{"toolhive": "true", "toolhive-name": "fetch"}
	other := &mcpv1beta1.MCPServer{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "default", UID: "uid-other"}}
	mcpServer := &mcpv1beta1.MCPServer{
		ObjectMeta: metav1.ObjectMeta{Name: "fetch", Namespace: "default", UID: "uid-fetch"},
	}

	// The runner labels mark only the runner's StatefulSet and Services; the
	// operator always creates the RunConfig ConfigMap with an owner reference.
	runnerKindsOnly := map[string]bool{"StatefulSet": true, "Service": true}
	all := map[string]bool{"StatefulSet": true, "Service": true, "ConfigMap": true}

	tests := []struct {
		name        string
		labels      map[string]string
		ownerRefs   []metav1.OwnerReference
		wantDeleted map[string]bool
	}{
		{
			name:        "controlled by the MCPServer is deleted",
			ownerRefs:   controlledBy(mcpServer, "MCPServer"),
			wantDeleted: all,
		},
		{
			name:      "controlled by another object is kept",
			labels:    runnerLabels,
			ownerRefs: controlledBy(other, "MCPServer"),
		},
		{
			name:        "no controller with the runner labels: the StatefulSet and Services are deleted",
			labels:      runnerLabels,
			wantDeleted: runnerKindsOnly,
		},
		{
			name:   "no controller without the runner labels is kept",
			labels: map[string]string{"app": "fetch"},
		},
		{
			name:   "no controller with runner labels for another MCPServer is kept",
			labels: map[string]string{"toolhive": "true", "toolhive-name": "other"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			scheme := testutil.NewScheme(t)

			meta := func(name string) metav1.ObjectMeta {
				return metav1.ObjectMeta{
					Name: name, Namespace: "default", Labels: tt.labels, OwnerReferences: tt.ownerRefs,
				}
			}
			children := []client.Object{
				&appsv1.StatefulSet{ObjectMeta: meta("fetch")},
				&corev1.Service{ObjectMeta: meta("mcp-fetch-headless")},
				&corev1.Service{ObjectMeta: meta("mcp-fetch")},
				&corev1.ConfigMap{ObjectMeta: meta("fetch-runconfig")},
			}

			server := mcpServer.DeepCopy()
			k8sClient := fake.NewClientBuilder().WithScheme(scheme).
				WithObjects(append(children, server)...).
				WithStatusSubresource(server).
				Build()
			r := &MCPServerReconciler{Client: k8sClient, Scheme: scheme}

			require.NoError(t, r.finalizeMCPServer(context.Background(), server))

			for _, child := range children {
				kind := reflect.TypeOf(child).Elem().Name()
				err := k8sClient.Get(context.Background(), client.ObjectKeyFromObject(child), child)
				if tt.wantDeleted[kind] {
					assert.True(t, apierrors.IsNotFound(err), "%T %s should be deleted, got %v",
						child, child.GetName(), err)
				} else {
					assert.NoError(t, err, "%T %s should be kept", child, child.GetName())
				}
			}
		})
	}
}

// TestFinalizeMCPServer_LeavesStatefulSetOwnedServicesToGC verifies the
// finalizer does not delete the backend Services the workload StatefulSet
// controls: garbage collection removes them with the StatefulSet.
func TestFinalizeMCPServer_LeavesStatefulSetOwnedServicesToGC(t *testing.T) {
	t.Parallel()
	scheme := testutil.NewScheme(t)

	server := &mcpv1beta1.MCPServer{
		ObjectMeta: metav1.ObjectMeta{Name: "fetch", Namespace: "default", UID: "uid-fetch"},
	}
	stsRef := []metav1.OwnerReference{{
		APIVersion: "apps/v1", Kind: "StatefulSet", Name: "fetch", UID: "uid-sts", Controller: boolPtr(true),
	}}
	services := []client.Object{
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "mcp-fetch", Namespace: "default", OwnerReferences: stsRef}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{
			Name: "mcp-fetch-headless", Namespace: "default", OwnerReferences: stsRef,
		}},
	}
	k8sClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(append(services, server)...).
		WithStatusSubresource(server).
		Build()
	r := &MCPServerReconciler{Client: k8sClient, Scheme: scheme}

	require.NoError(t, r.finalizeMCPServer(context.Background(), server))

	for _, svc := range services {
		assert.NoError(t, k8sClient.Get(context.Background(), client.ObjectKeyFromObject(svc), svc),
			"%s is left to garbage collection", svc.GetName())
	}
}
