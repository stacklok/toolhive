// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package ownership checks that an existing child object belongs to the
// custom resource being reconciled before the operator updates it.
//
// Child object names derive from the custom resource name, so an object with
// the wanted name may already exist and belong to someone else. The operator
// must not update or adopt such an object. Every get-then-update path calls
// RequireControlledBy on the existing object first.
package ownership

import (
	"errors"
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// RequeueAfter is how long a reconciler waits before checking a name conflict
// again. The conflicting object is not owned by the resource, so its removal
// does not enqueue the resource; the periodic requeue picks it up instead.
const RequeueAfter = time.Minute

// NotControlledError reports that an object the operator would manage already
// exists under the wanted name but is not controlled by the resource being
// reconciled.
type NotControlledError struct {
	Kind      string
	Namespace string
	Name      string
}

// Error implements the error interface.
func (e *NotControlledError) Error() string {
	return fmt.Sprintf("%s %s/%s already exists and is not controlled by this resource; "+
		"the operator does not update or adopt it, delete or rename it to continue",
		e.Kind, e.Namespace, e.Name)
}

// RequireControlledBy returns nil when owner is the controller of obj, and a
// *NotControlledError otherwise, including when obj has no controller at all.
// The comparison is by UID, so an object left behind by a deleted resource of
// the same name is also refused.
func RequireControlledBy(obj, owner client.Object) error {
	if metav1.IsControlledBy(obj, owner) {
		return nil
	}
	return &NotControlledError{
		Kind:      kindOf(obj),
		Namespace: obj.GetNamespace(),
		Name:      obj.GetName(),
	}
}

// IsNotControlled reports whether err is or wraps a *NotControlledError.
func IsNotControlled(err error) bool {
	var notControlled *NotControlledError
	return errors.As(err, &notControlled)
}

// kindOf returns the object's kind. Typed objects read through the client
// usually carry no TypeMeta, so the kind is looked up in the client-go scheme,
// which registers the built-in types the operator manages.
func kindOf(obj client.Object) string {
	if gvks, _, err := clientgoscheme.Scheme.ObjectKinds(obj); err == nil {
		return gvks[0].Kind
	}
	return obj.GetObjectKind().GroupVersionKind().Kind
}
