// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package rbac

import (
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/kubernetes/ownership"
)

const (
	// RBACAPIGroup is the Kubernetes API group for RBAC resources
	RBACAPIGroup = "rbac.authorization.k8s.io"
)

// OperationResult is an alias for controllerutil.OperationResult for convenience.
type OperationResult = controllerutil.OperationResult

// Client provides convenience methods for working with Kubernetes RBAC resources.
type Client struct {
	client client.Client
	scheme *runtime.Scheme
}

// NewClient creates a new rbac Client instance.
// The scheme is required for operations that need to set owner references.
func NewClient(c client.Client, scheme *runtime.Scheme) *Client {
	return &Client{
		client: c,
		scheme: scheme,
	}
}

// UpsertServiceAccountWithOwnerReference creates or updates a Kubernetes ServiceAccount with an owner reference.
// The owner reference ensures the service account is garbage collected when the owner is deleted.
// Returns the operation result (Created, Updated, or Unchanged) and any error.
// Callers should return errors to let the controller work queue handle retries.
func (c *Client) UpsertServiceAccountWithOwnerReference(
	ctx context.Context,
	serviceAccount *corev1.ServiceAccount,
	owner client.Object,
) (OperationResult, error) {
	return c.upsertServiceAccount(ctx, serviceAccount, owner)
}

// upsertServiceAccount creates or updates a Kubernetes ServiceAccount.
// If owner is provided, sets a controller reference to establish ownership.
// This ensures the service account is garbage collected when the owner is deleted.
// An existing service account that owner does not control is neither updated nor
// adopted; the function returns an *ownership.NotControlledError instead.
// Returns the operation result (Created, Updated, or Unchanged) and any error.
//
// IMPORTANT: This function preserves existing Secrets and ImagePullSecrets fields
// when the desired values are nil OR an empty slice. This is critical for OpenShift
// compatibility, where the openshift-controller-manager automatically manages these
// fields by creating kubernetes.io/service-account-token and kubernetes.io/dockercfg
// secrets. Overwriting these fields with nil causes OpenShift to create new secrets
// on each reconciliation, leading to unbounded secret accumulation.
//
// An empty (non-nil) slice is treated identically to nil: tooling like kustomize,
// helm, or ArgoCD overlays can produce []LocalObjectReference{} unintentionally,
// and silently wiping platform-managed pull secrets in that case is destructive
// and undiagnosable from the CRD field's docs. Callers that need to truly clear
// the SA's existing pull secrets must do so out of band (e.g., delete & recreate
// the ServiceAccount).
// See: https://github.com/operator-framework/operator-sdk/issues/6494
func (c *Client) upsertServiceAccount(
	ctx context.Context,
	serviceAccount *corev1.ServiceAccount,
	owner client.Object,
) (OperationResult, error) {
	// Store the desired state before calling CreateOrUpdate.
	// This is necessary because CreateOrUpdate first fetches the existing object from the API server
	// and overwrites the object we pass in. Any values we set on the object (other than Name/Namespace)
	// would be lost. By storing them here, we can apply them in the mutate function after the fetch.
	// See: https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/controller/controllerutil#CreateOrUpdate
	desiredLabels := serviceAccount.Labels
	desiredAnnotations := serviceAccount.Annotations
	desiredAutomountServiceAccountToken := serviceAccount.AutomountServiceAccountToken
	desiredImagePullSecrets := serviceAccount.ImagePullSecrets
	desiredSecrets := serviceAccount.Secrets

	// Create a service account object with only Name and Namespace set.
	// CreateOrUpdate requires this minimal object - it will fetch the full object from the API server.
	existing := &corev1.ServiceAccount{}
	existing.Name = serviceAccount.Name
	existing.Namespace = serviceAccount.Namespace

	result, err := controllerutil.CreateOrUpdate(ctx, c.client, existing, func() error {
		if owner != nil && existing.ResourceVersion != "" {
			if err := ownership.RequireControlledBy(existing, owner); err != nil {
				return err
			}
		}

		// Set the desired state
		existing.Labels = desiredLabels
		existing.Annotations = desiredAnnotations
		existing.AutomountServiceAccountToken = desiredAutomountServiceAccountToken

		// Preserve existing Secrets and ImagePullSecrets if not explicitly set.
		// On OpenShift, the openshift-controller-manager automatically manages these
		// fields by creating token and dockercfg secrets. If we overwrite them with
		// nil/empty values, OpenShift will detect the SA as "missing dockercfg" and
		// create new secrets, while the old ones become orphaned.
		//
		// An empty (non-nil) slice is treated as "not set" — the same as nil — so
		// tooling that emits []LocalObjectReference{} during overlays/patches doesn't
		// silently wipe platform-managed pull secrets.
		if len(desiredImagePullSecrets) > 0 {
			existing.ImagePullSecrets = desiredImagePullSecrets
		}
		if len(desiredSecrets) > 0 {
			existing.Secrets = desiredSecrets
		}

		// Set owner reference if provided
		if owner != nil {
			if err := controllerutil.SetControllerReference(owner, existing, c.scheme); err != nil {
				return fmt.Errorf("failed to set controller reference: %w", err)
			}
		}

		return nil
	})

	if err != nil {
		return controllerutil.OperationResultNone, fmt.Errorf("failed to upsert service account %s in namespace %s: %w",
			serviceAccount.Name, serviceAccount.Namespace, err)
	}

	return result, nil
}

// UpsertRoleWithOwnerReference creates or updates a Kubernetes Role with an owner reference.
// The owner reference ensures the role is garbage collected when the owner is deleted.
// Returns the operation result (Created, Updated, or Unchanged) and any error.
// Callers should return errors to let the controller work queue handle retries.
func (c *Client) UpsertRoleWithOwnerReference(
	ctx context.Context,
	role *rbacv1.Role,
	owner client.Object,
) (OperationResult, error) {
	return c.upsertRole(ctx, role, owner)
}

// upsertRole creates or updates a Kubernetes Role.
// If owner is provided, sets a controller reference to establish ownership.
// This ensures the role is garbage collected when the owner is deleted.
// An existing role that owner does not control is neither updated nor adopted;
// the function returns an *ownership.NotControlledError instead.
// Returns the operation result (Created, Updated, or Unchanged) and any error.
func (c *Client) upsertRole(
	ctx context.Context,
	role *rbacv1.Role,
	owner client.Object,
) (OperationResult, error) {
	// Store the desired state before calling CreateOrUpdate.
	// This is necessary because CreateOrUpdate first fetches the existing object from the API server
	// and overwrites the object we pass in. Any values we set on the object (other than Name/Namespace)
	// would be lost. By storing them here, we can apply them in the mutate function after the fetch.
	// See: https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/controller/controllerutil#CreateOrUpdate
	desiredLabels := role.Labels
	desiredAnnotations := role.Annotations
	desiredRules := role.Rules

	// Create a role object with only Name and Namespace set.
	// CreateOrUpdate requires this minimal object - it will fetch the full object from the API server.
	existing := &rbacv1.Role{}
	existing.Name = role.Name
	existing.Namespace = role.Namespace

	result, err := controllerutil.CreateOrUpdate(ctx, c.client, existing, func() error {
		if owner != nil && existing.ResourceVersion != "" {
			if err := ownership.RequireControlledBy(existing, owner); err != nil {
				return err
			}
		}

		// Set the desired state
		existing.Labels = desiredLabels
		existing.Annotations = desiredAnnotations
		existing.Rules = desiredRules

		// Set owner reference if provided
		if owner != nil {
			if err := controllerutil.SetControllerReference(owner, existing, c.scheme); err != nil {
				return fmt.Errorf("failed to set controller reference: %w", err)
			}
		}

		return nil
	})

	if err != nil {
		return controllerutil.OperationResultNone, fmt.Errorf("failed to upsert role %s in namespace %s: %w",
			role.Name, role.Namespace, err)
	}

	return result, nil
}

// UpsertRoleBindingWithOwnerReference creates or updates a Kubernetes RoleBinding with an owner reference.
// The owner reference ensures the role binding is garbage collected when the owner is deleted.
// Returns the operation result (Created, Updated, or Unchanged) and any error.
// Callers should return errors to let the controller work queue handle retries.
func (c *Client) UpsertRoleBindingWithOwnerReference(
	ctx context.Context,
	roleBinding *rbacv1.RoleBinding,
	owner client.Object,
) (OperationResult, error) {
	return c.upsertRoleBinding(ctx, roleBinding, owner)
}

// upsertRoleBinding creates or updates a Kubernetes RoleBinding.
// If owner is provided, sets a controller reference to establish ownership.
// This ensures the role binding is garbage collected when the owner is deleted.
// An existing role binding that owner does not control is neither updated nor
// adopted; the function returns an *ownership.NotControlledError instead.
// Returns the operation result (Created, Updated, or Unchanged) and any error.
//
// IMPORTANT: RoleRef is immutable after creation. It can only be set when creating a new RoleBinding.
// An existing role binding that owner controls but whose RoleRef differs from the
// wanted one (say, after an operator upgrade renamed the role) is deleted and
// recreated with the wanted RoleRef. Without an owner, such a binding is refused:
// nothing establishes that it is this caller's to replace.
func (c *Client) upsertRoleBinding(
	ctx context.Context,
	roleBinding *rbacv1.RoleBinding,
	owner client.Object,
) (OperationResult, error) {
	// Store the desired state before calling CreateOrUpdate.
	// This is necessary because CreateOrUpdate first fetches the existing object from the API server
	// and overwrites the object we pass in. Any values we set on the object (other than Name/Namespace)
	// would be lost. By storing them here, we can apply them in the mutate function after the fetch.
	// See: https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/controller/controllerutil#CreateOrUpdate
	desiredLabels := roleBinding.Labels
	desiredAnnotations := roleBinding.Annotations
	desiredRoleRef := roleBinding.RoleRef
	desiredSubjects := roleBinding.Subjects

	// Create a role binding object with only Name and Namespace set.
	// CreateOrUpdate requires this minimal object - it will fetch the full object from the API server.
	existing := &rbacv1.RoleBinding{}
	existing.Name = roleBinding.Name
	existing.Namespace = roleBinding.Namespace

	result, err := controllerutil.CreateOrUpdate(ctx, c.client, existing, func() error {
		if owner != nil && existing.ResourceVersion != "" {
			if err := ownership.RequireControlledBy(existing, owner); err != nil {
				return err
			}
		}

		// Set the desired state
		existing.Labels = desiredLabels
		existing.Annotations = desiredAnnotations
		// RoleRef is immutable after creation - only set it when creating a new RoleBinding
		if existing.ResourceVersion == "" {
			existing.RoleRef = desiredRoleRef
		} else if existing.RoleRef != desiredRoleRef {
			if owner != nil {
				// The ownership check above passed, so the binding is ours to replace.
				return errStaleRoleRef
			}
			return fmt.Errorf("role binding %s/%s refers to %s %q, want %s %q; delete it so it can be recreated",
				existing.Namespace, existing.Name, existing.RoleRef.Kind, existing.RoleRef.Name,
				desiredRoleRef.Kind, desiredRoleRef.Name)
		}
		existing.Subjects = desiredSubjects

		// Set owner reference if provided
		if owner != nil {
			if err := controllerutil.SetControllerReference(owner, existing, c.scheme); err != nil {
				return fmt.Errorf("failed to set controller reference: %w", err)
			}
		}

		return nil
	})

	if errors.Is(err, errStaleRoleRef) {
		return c.replaceRoleBinding(ctx, existing, roleBinding, owner)
	}
	if err != nil {
		return controllerutil.OperationResultNone, fmt.Errorf("failed to upsert role binding %s in namespace %s: %w",
			roleBinding.Name, roleBinding.Namespace, err)
	}

	return result, nil
}

// errStaleRoleRef tells upsertRoleBinding that the existing role binding is
// controlled by the owner but refers to a different role.
var errStaleRoleRef = errors.New("role binding refers to a different role")

// replaceRoleBinding deletes stale, a role binding owner controls whose RoleRef
// differs from desired's, and creates desired in its place. The delete is
// conditioned on stale's UID and resourceVersion, so a binding changed or
// replaced since it was read is left alone and the error is returned for a
// retry. The result is Updated.
func (c *Client) replaceRoleBinding(
	ctx context.Context,
	stale *rbacv1.RoleBinding,
	desired *rbacv1.RoleBinding,
	owner client.Object,
) (OperationResult, error) {
	uid, resourceVersion := stale.UID, stale.ResourceVersion
	err := c.client.Delete(ctx, stale, client.Preconditions{UID: &uid, ResourceVersion: &resourceVersion})
	if err != nil {
		return controllerutil.OperationResultNone, fmt.Errorf(
			"failed to delete role binding %s in namespace %s to change its role: %w",
			desired.Name, desired.Namespace, err)
	}

	recreated := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:        desired.Name,
			Namespace:   desired.Namespace,
			Labels:      desired.Labels,
			Annotations: desired.Annotations,
		},
		RoleRef:  desired.RoleRef,
		Subjects: desired.Subjects,
	}
	if err := controllerutil.SetControllerReference(owner, recreated, c.scheme); err != nil {
		return controllerutil.OperationResultNone, fmt.Errorf("failed to set controller reference: %w", err)
	}
	if err := c.client.Create(ctx, recreated); err != nil {
		return controllerutil.OperationResultNone, fmt.Errorf(
			"failed to recreate role binding %s in namespace %s: %w", desired.Name, desired.Namespace, err)
	}
	return controllerutil.OperationResultUpdated, nil
}

// EnsureRBACResourcesParams contains the parameters for EnsureRBACResources.
type EnsureRBACResourcesParams struct {
	// Name is the name to use for all RBAC resources (ServiceAccount, Role, RoleBinding)
	Name string
	// Namespace is the namespace where the RBAC resources will be created
	Namespace string
	// Rules are the RBAC policy rules for the Role
	Rules []rbacv1.PolicyRule
	// Owner is the owner object for setting owner references
	Owner client.Object
	// Labels are optional labels to apply to all RBAC resources
	Labels map[string]string
	// ImagePullSecrets are optional image pull secrets to apply to the ServiceAccount
	ImagePullSecrets []corev1.LocalObjectReference
}

// OperationResults contains the operation results for each RBAC resource.
type OperationResults struct {
	// ServiceAccount is the result of the ServiceAccount operation
	ServiceAccount OperationResult
	// Role is the result of the Role operation
	Role OperationResult
	// RoleBinding is the result of the RoleBinding operation
	RoleBinding OperationResult
}

// EnsureRBACResources creates or updates a complete set of RBAC resources:
// ServiceAccount, Role, and RoleBinding. All resources use the same name and
// are created in the same namespace. The RoleBinding binds the ServiceAccount
// to the Role. All resources have owner references set for automatic cleanup.
//
// This is a convenience method that consolidates the common pattern of creating
// RBAC resources for a controller. It returns the operation results for each
// resource and an error if any operation fails.
//
// Callers should return errors to let the controller work queue handle retries.
//
// Non-atomic behavior: Resource creation is sequential and non-atomic. If a later
// resource fails, earlier resources will remain. This is acceptable because:
//   - Controller reconciliation will retry and complete the setup
//   - All resources have owner references for automatic cleanup
//   - Partial state is temporary and self-healing via reconciliation
func (c *Client) EnsureRBACResources(ctx context.Context, params EnsureRBACResourcesParams) (OperationResults, error) {
	results := OperationResults{}

	// Ensure ServiceAccount
	serviceAccount := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:      params.Name,
			Namespace: params.Namespace,
			Labels:    params.Labels,
		},
		ImagePullSecrets: params.ImagePullSecrets,
	}
	saResult, err := c.UpsertServiceAccountWithOwnerReference(ctx, serviceAccount, params.Owner)
	if err != nil {
		return results, fmt.Errorf("failed to ensure service account: %w", err)
	}
	results.ServiceAccount = saResult

	// Ensure Role
	role := &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{
			Name:      params.Name,
			Namespace: params.Namespace,
			Labels:    params.Labels,
		},
		Rules: params.Rules,
	}
	roleResult, err := c.UpsertRoleWithOwnerReference(ctx, role, params.Owner)
	if err != nil {
		return results, fmt.Errorf("failed to ensure role: %w", err)
	}
	results.Role = roleResult

	// Ensure RoleBinding
	roleBinding := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      params.Name,
			Namespace: params.Namespace,
			Labels:    params.Labels,
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: RBACAPIGroup,
			Kind:     "Role",
			Name:     params.Name,
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:      "ServiceAccount",
				Name:      params.Name,
				Namespace: params.Namespace,
			},
		},
	}
	rbResult, err := c.UpsertRoleBindingWithOwnerReference(ctx, roleBinding, params.Owner)
	if err != nil {
		return results, fmt.Errorf("failed to ensure role binding: %w", err)
	}
	results.RoleBinding = rbResult

	return results, nil
}
