// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package ownership

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestRequireControlledBy(t *testing.T) {
	t.Parallel()

	gvk := corev1.SchemeGroupVersion.WithKind("ConfigMap")
	owner := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "owner", Namespace: "ns", UID: "owner-uid"}}
	other := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "ns", UID: "other-uid"}}
	sameNameOldUID := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "owner", Namespace: "ns", UID: "old-uid"}}
	nonControllerRef := *metav1.NewControllerRef(owner, gvk)
	nonControllerRef.Controller = nil

	tests := []struct {
		name      string
		ownerRefs []metav1.OwnerReference
		wantErr   bool
	}{
		{name: "controlled by owner", ownerRefs: []metav1.OwnerReference{*metav1.NewControllerRef(owner, gvk)}},
		{name: "controlled by another object", ownerRefs: []metav1.OwnerReference{*metav1.NewControllerRef(other, gvk)}, wantErr: true},
		{name: "controlled by a deleted owner of the same name", ownerRefs: []metav1.OwnerReference{*metav1.NewControllerRef(sameNameOldUID, gvk)}, wantErr: true},
		{name: "owner reference without controller flag", ownerRefs: []metav1.OwnerReference{nonControllerRef}, wantErr: true},
		{name: "no owner references", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			obj := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{
				Name: "child", Namespace: "ns", OwnerReferences: tt.ownerRefs,
			}}
			err := RequireControlledBy(obj, owner)
			if !tt.wantErr {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.True(t, IsNotControlled(fmt.Errorf("wrapped: %w", err)))
			assert.Contains(t, err.Error(), "Deployment ns/child already exists and is not controlled by this resource")
		})
	}
}

func TestIsNotControlled(t *testing.T) {
	t.Parallel()

	assert.False(t, IsNotControlled(nil))
	assert.False(t, IsNotControlled(fmt.Errorf("other failure")))
	assert.True(t, IsNotControlled(&NotControlledError{Kind: "Service", Namespace: "ns", Name: "svc"}))
}
