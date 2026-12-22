// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package k8s provides Kubernetes integration for Virtual MCP Server dynamic mode.
package k8s

import (
	"context"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/workloads"
)

const (
	// caBundleConfigMapIndex is the field index for MCPServerEntry→ConfigMap lookups.
	// Used to efficiently find MCPServerEntries referencing a specific CA bundle ConfigMap.
	caBundleConfigMapIndex = ".spec.caBundleRef.configMapRef.name"
)

// BackendReconciler watches MCPServers, MCPRemoteProxies, and MCPServerEntries,
// converting them to vmcp.Backend and updating the DynamicRegistry when backends change.
//
// This reconciler is specifically designed for vMCP dynamic mode where backends
// can be added/removed without restarting the vMCP server. It filters backends
// by groupRef to only process workloads belonging to the configured MCPGroup.
//
// Namespace Scoping:
//   - Each BackendWatcher (and its reconciler) is scoped to a SINGLE namespace
//   - The controller-runtime manager is configured with DefaultNamespaces (single namespace)
//   - Backend IDs use name-only format (no namespace prefix) because namespace collisions are impossible
//   - This matches how the discoverer stores backends (ID = resource.Name)
//
// Design Philosophy:
//   - Reuses existing conversion logic from workloads.Discoverer.GetWorkloadAsVMCPBackend()
//   - Filters workloads by groupRef before conversion (security + performance)
//   - Handles MCPServer, MCPRemoteProxy, and MCPServerEntry resources
//   - Updates DynamicRegistry which triggers version-based cache invalidation
//   - Watches ExternalAuthConfig for auth changes (critical security path)
//   - Watches ConfigMaps for CA bundle updates (MCPServerEntry TLS verification)
//   - Does NOT watch Secrets directly (performance optimization)
//
// Reconciliation Flow:
//  1. Fetch resource (try MCPServer, then MCPRemoteProxy, then MCPServerEntry)
//  2. If not found (deleted) → Remove from registry
//  3. If groupRef doesn't match → Remove from registry (moved to different group)
//  4. Convert to vmcp.Backend using discoverer
//  5. If conversion fails or returns nil (auth failed, no URL) → Reserve its ID
//     (removed from the backends, ID still known to composite step resolution);
//     a Registry that is not a vmcp.ReservingRegistry removes it instead
//  6. Apply config-level outgoing auth (same semantics as startup discovery)
//  7. Upsert backend to registry (triggers version increment + cache invalidation)
type BackendReconciler struct {
	client.Client

	// Namespace is the namespace to watch for resources (matches BackendWatcher)
	Namespace string

	// GroupRef is the MCPGroup name to filter workloads (format: "group-name")
	GroupRef string

	// Registry is the DynamicRegistry to update when backends change. When it
	// is also a vmcp.ReservingRegistry, a group member that cannot be
	// converted is reserved rather than removed.
	Registry vmcp.DynamicRegistry

	// Discoverer converts K8s resources to vmcp.Backend (reuses existing code)
	Discoverer workloads.Discoverer

	// OutgoingAuth is the vMCP config-level outgoing auth configuration. It is
	// applied to every reconciled backend with the same precedence startup
	// discovery uses (backends[<name>] first, then discovered CR-side auth,
	// then Default), so a reconcile does not strip auth that only exists in
	// the config. May be nil: backends then keep only their discovered auth.
	OutgoingAuth *config.OutgoingAuthConfig
}

// SetupIndexes registers field indexes required by the reconciler's watch handlers.
// Must be called before SetupWithManager.
func (*BackendReconciler) SetupIndexes(ctx context.Context, mgr ctrl.Manager) error {
	return mgr.GetFieldIndexer().IndexField(ctx, &mcpv1beta1.MCPServerEntry{}, caBundleConfigMapIndex,
		func(obj client.Object) []string {
			entry, ok := obj.(*mcpv1beta1.MCPServerEntry)
			if !ok {
				return nil
			}
			if entry.Spec.CABundleRef == nil || entry.Spec.CABundleRef.ConfigMapRef == nil {
				return nil
			}
			return []string{entry.Spec.CABundleRef.ConfigMapRef.Name}
		},
	)
}

// Reconcile handles MCPServer, MCPRemoteProxy, and MCPServerEntry events, updating the DynamicRegistry.
//
// This method is called by controller-runtime whenever:
//   - A watched resource (MCPServer, MCPRemoteProxy, MCPServerEntry, ExternalAuthConfig, ConfigMap) changes
//   - An event handler maps a resource change to this reconcile request
//
// The reconciler filters by groupRef to only process backends belonging to the
// configured MCPGroup, ensuring security isolation between vMCP servers.
//
// Returns:
//   - ctrl.Result{}, nil: Reconciliation succeeded, no requeue needed
//   - ctrl.Result{}, err: Reconciliation failed, controller-runtime will requeue
func (r *BackendReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	ctxLogger := log.FromContext(ctx)

	// Fetch backend resource and determine type
	resourceInfo, err := r.fetchBackendResource(ctx, req.NamespacedName)
	if err != nil {
		return ctrl.Result{}, err
	}

	// Resource deleted - remove from registry
	if resourceInfo == nil {
		return r.removeBackendFromRegistry(ctx, req.Name, "Resource deleted")
	}

	// GroupRef filtering: Only process backends belonging to our MCPGroup
	if resourceInfo.GroupRef != r.GroupRef {
		ctxLogger.V(1).Info(
			"Resource does not match groupRef, removing from registry",
			"backendID", req.Name,
			"resourceGroupRef", resourceInfo.GroupRef,
			"watcherGroupRef", r.GroupRef,
		)
		return r.removeBackendFromRegistry(ctx, req.Name, "GroupRef mismatch")
	}

	// Convert resource to vmcp.Backend and upsert to registry
	return r.convertAndUpsertBackend(ctx, req.Name, resourceInfo)
}

// backendResourceInfo holds information about a fetched backend resource
type backendResourceInfo struct {
	Name     string
	GroupRef string
	Type     workloads.WorkloadType
}

// fetchBackendResource looks the name up as an MCPServer, an MCPRemoteProxy and
// an MCPServerEntry.
//
// Backend IDs are the bare object name, so objects of different kinds can claim
// the same ID. When more than one of them belongs to the watcher's group, the
// first in the order MCPServer, MCPRemoteProxy, MCPServerEntry becomes the
// backend and the others are skipped (workloads.ResolveNameConflicts), matching
// startup discovery and the operator. A same-named object in another group never
// shadows one in this group.
//
// Returns:
//   - (*backendResourceInfo, nil) for the winning object in the watcher's group,
//     or, when none is in the group, for the first object found (so the caller
//     removes the backend for a group mismatch)
//   - (nil, nil) if all resources are NotFound (resource deleted)
//   - (nil, error) if API error occurs (returns first non-NotFound error)
func (r *BackendReconciler) fetchBackendResource(
	ctx context.Context,
	namespacedName types.NamespacedName,
) (*backendResourceInfo, error) {
	ctxLogger := log.FromContext(ctx)

	var found []backendResourceInfo
	lookups := []struct {
		kind  workloads.WorkloadType
		fetch func() (string, error)
	}{
		{workloads.WorkloadTypeMCPServer, func() (string, error) {
			obj := &mcpv1beta1.MCPServer{}
			err := r.Get(ctx, namespacedName, obj)
			return obj.Spec.GroupRef.GetName(), err
		}},
		{workloads.WorkloadTypeMCPRemoteProxy, func() (string, error) {
			obj := &mcpv1beta1.MCPRemoteProxy{}
			err := r.Get(ctx, namespacedName, obj)
			return obj.Spec.GroupRef.GetName(), err
		}},
		{workloads.WorkloadTypeMCPServerEntry, func() (string, error) {
			obj := &mcpv1beta1.MCPServerEntry{}
			err := r.Get(ctx, namespacedName, obj)
			return obj.Spec.GroupRef.GetName(), err
		}},
	}
	for _, lookup := range lookups {
		groupRef, err := lookup.fetch()
		if err != nil {
			if errors.IsNotFound(err) {
				continue
			}
			// Prioritize real API errors over a partial answer.
			ctxLogger.Error(err, "Failed to get backend resource", "kind", lookup.kind)
			return nil, err
		}
		found = append(found, backendResourceInfo{Name: namespacedName.Name, GroupRef: groupRef, Type: lookup.kind})
	}

	if len(found) == 0 {
		return nil, nil
	}

	inGroup := make([]workloads.TypedWorkload, 0, len(found))
	for _, info := range found {
		if info.GroupRef == r.GroupRef {
			inGroup = append(inGroup, workloads.TypedWorkload{Name: info.Name, Type: info.Type})
		}
	}
	if len(inGroup) == 0 {
		return &found[0], nil
	}

	kept, conflicts := workloads.ResolveNameConflicts(inGroup)
	for _, conflict := range conflicts {
		ctxLogger.Info("Skipping backend whose name is already used by another kind in the group",
			"name", conflict.Name, "skippedKind", conflict.Skipped, "keptKind", conflict.Kept)
	}
	return &backendResourceInfo{Name: kept[0].Name, GroupRef: r.GroupRef, Type: kept[0].Type}, nil
}

// MapAuthConfigToEntries returns reconcile requests for MCPServerEntries that reference
// the given ExternalAuthConfig name. Used by the ExternalAuthConfig watch handler.
func (r *BackendReconciler) MapAuthConfigToEntries(ctx context.Context, authConfigName string) []reconcile.Request {
	entryList := &mcpv1beta1.MCPServerEntryList{}
	if err := r.List(ctx, entryList, client.InNamespace(r.Namespace)); err != nil {
		log.FromContext(ctx).Error(err, "Failed to list MCPServerEntries for ExternalAuthConfig watch")
		return nil
	}

	var requests []reconcile.Request
	for _, entry := range entryList.Items {
		if entry.Spec.GroupRef.GetName() != r.GroupRef {
			continue
		}
		if entry.Spec.ExternalAuthConfigRef != nil &&
			entry.Spec.ExternalAuthConfigRef.Name == authConfigName {
			requests = append(requests, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Name:      entry.Name,
					Namespace: entry.Namespace,
				},
			})
		}
	}
	return requests
}

// removeBackendFromRegistry removes a backend from the registry with consistent logging.
// Safe to use name-only ID because BackendWatcher is namespace-scoped.
func (r *BackendReconciler) removeBackendFromRegistry(ctx context.Context, backendID, reason string) (ctrl.Result, error) {
	ctxLogger := log.FromContext(ctx)
	ctxLogger.Info("Removing backend from registry", "backendID", backendID, "reason", reason)

	if err := r.Registry.Remove(backendID); err != nil {
		ctxLogger.Error(err, "Failed to remove backend from registry")
		return ctrl.Result{}, err
	}

	return ctrl.Result{}, nil
}

// reserveBackend reserves backendID when the registry is a
// vmcp.ReservingRegistry and otherwise removes it, which is what a registry
// without reservations did before they existed.
func (r *BackendReconciler) reserveBackend(backendID string) error {
	if reserver, ok := r.Registry.(vmcp.ReservingRegistry); ok {
		return reserver.Reserve(backendID)
	}
	return r.Registry.Remove(backendID)
}

// convertAndUpsertBackend converts a backend resource to vmcp.Backend and upserts to registry.
func (r *BackendReconciler) convertAndUpsertBackend(
	ctx context.Context,
	backendID string,
	resourceInfo *backendResourceInfo,
) (ctrl.Result, error) {
	ctxLogger := log.FromContext(ctx)

	// Build TypedWorkload for discoverer
	workload := workloads.TypedWorkload{
		Name: resourceInfo.Name,
		Type: resourceInfo.Type,
	}

	// Convert to vmcp.Backend using discoverer (handles auth resolution, URL discovery)
	// A group member that cannot be converted stays a member: it is reserved,
	// not removed, so it is never routed to but its ID stays known and a
	// composite step naming it is never resolved to another backend's tool
	// (router.ResolveToolRef).
	backend, err := r.Discoverer.GetWorkloadAsVMCPBackend(ctx, workload)
	if err != nil {
		ctxLogger.Error(err, "Failed to convert workload to backend", "workload", workload.Name)
		// Reserve if conversion fails (could be auth failure)
		// Ignore reservation errors and return the original conversion error for requeue
		if reserveErr := r.reserveBackend(backendID); reserveErr != nil {
			ctxLogger.Error(reserveErr, "Failed to reserve backend after conversion error")
		}
		return ctrl.Result{}, err
	}

	// backend is nil if auth resolution failed or workload not accessible
	// This is a security-critical check - we MUST NOT add backends without valid auth
	if backend == nil {
		ctxLogger.Info("Backend conversion returned nil (auth failure or no URL), reserving its ID",
			"backendID", backendID)
		if err := r.reserveBackend(backendID); err != nil {
			ctxLogger.Error(err, "Failed to reserve backend in registry")
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}

	// Apply config-level outgoing auth with the same precedence startup discovery
	// uses (backends[<name>] first, then discovered CR-side auth, then Default).
	// The discoverer above only resolves auth from the resource's own references,
	// so without this step a reconcile would strip auth that exists only in the
	// vMCP config (outgoingAuth.default / outgoingAuth.backends).
	r.OutgoingAuth.ApplyToBackend(backend, resourceInfo.Name)

	// Upsert backend to registry (triggers version increment + cache invalidation)
	if err := r.Registry.Upsert(*backend); err != nil {
		ctxLogger.Error(err, "Failed to upsert backend to registry", "backendID", backend.ID)
		return ctrl.Result{}, err
	}

	ctxLogger.Info(
		"Successfully reconciled backend",
		"backendID", backend.ID,
		"registryVersion", r.Registry.Version(),
	)

	return ctrl.Result{}, nil
}

// SetupWithManager registers the BackendReconciler with the controller manager.
//
// This method configures the reconciler to watch:
//   - MCPServers (secondary watch via Watches() with groupRef filtering)
//   - MCPRemoteProxies (mapped via event handler with groupRef filter)
//   - MCPServerEntries (mapped via event handler with groupRef filter)
//   - MCPExternalAuthConfigs (mapped to servers/proxies/entries that reference them)
//   - ConfigMaps (mapped to MCPServerEntries that reference them via caBundleRef)
//
// Note: We use Watches() instead of For() for MCPServer because MCPServerReconciler
// is already the primary controller. Using For() in multiple controllers causes
// reconciliation conflicts and race conditions.
//
// The reconciler does NOT watch Secrets directly for performance reasons.
// Secrets change frequently for unrelated reasons (TLS certs, app configs, etc.).
// Auth updates will trigger via ExternalAuthConfig changes or pod restarts.
//
// Watch Design:
//  1. Watches(&MCPServer{}) - Secondary watch with groupRef filter
//  2. Watches(&MCPRemoteProxy{}) - Secondary watch with groupRef filter
//  3. Watches(&MCPServerEntry{}) - Secondary watch with groupRef filter
//  4. Watches(&ExternalAuthConfig{}) - Maps to servers/proxies/entries that reference it
//  5. Watches(&ConfigMap{}) - Maps to MCPServerEntries that reference it via caBundleRef
//
// All watches are scoped to the reconciler's namespace (configured in BackendWatcher).
//
//nolint:gocyclo // Event handlers and watch setup require multiple conditional paths
func (r *BackendReconciler) SetupWithManager(mgr ctrl.Manager) error {
	// Event handler for ExternalAuthConfig changes
	// Maps ExternalAuthConfig → MCPServers/MCPRemoteProxies that reference it
	externalAuthConfigHandler := handler.EnqueueRequestsFromMapFunc(
		func(ctx context.Context, obj client.Object) []reconcile.Request {
			authConfig, ok := obj.(*mcpv1beta1.MCPExternalAuthConfig)
			if !ok {
				return nil
			}

			var requests []reconcile.Request

			// Find MCPServers referencing this ExternalAuthConfig
			mcpServerList := &mcpv1beta1.MCPServerList{}
			if err := r.List(ctx, mcpServerList, client.InNamespace(r.Namespace)); err != nil {
				log.FromContext(ctx).Error(err, "Failed to list MCPServers for ExternalAuthConfig watch")
				return nil
			}

			for _, server := range mcpServerList.Items {
				// Only reconcile if server matches our groupRef AND references this auth config
				if server.Spec.GroupRef.GetName() != r.GroupRef {
					continue
				}

				if server.Spec.ExternalAuthConfigRef != nil &&
					server.Spec.ExternalAuthConfigRef.Name == authConfig.Name {
					requests = append(requests, reconcile.Request{
						NamespacedName: types.NamespacedName{
							Name:      server.Name,
							Namespace: server.Namespace,
						},
					})
				}
			}

			// Find MCPRemoteProxies referencing this ExternalAuthConfig
			proxyList := &mcpv1beta1.MCPRemoteProxyList{}
			if err := r.List(ctx, proxyList, client.InNamespace(r.Namespace)); err != nil {
				log.FromContext(ctx).Error(err, "Failed to list MCPRemoteProxies for ExternalAuthConfig watch")
				return nil
			}

			for _, proxy := range proxyList.Items {
				// Only reconcile if proxy matches our groupRef AND references this auth config
				if proxy.Spec.GroupRef.GetName() != r.GroupRef {
					continue
				}

				if proxy.Spec.ExternalAuthConfigRef != nil &&
					proxy.Spec.ExternalAuthConfigRef.Name == authConfig.Name {
					requests = append(requests, reconcile.Request{
						NamespacedName: types.NamespacedName{
							Name:      proxy.Name,
							Namespace: proxy.Namespace,
						},
					})
				}
			}

			// Find MCPServerEntries referencing this ExternalAuthConfig
			requests = append(requests, r.MapAuthConfigToEntries(ctx, authConfig.Name)...)

			return requests
		},
	)

	// Event handler for MCPServer changes
	// Maps MCPServer events → reconcile requests with groupRef filter
	serverHandler := handler.EnqueueRequestsFromMapFunc(
		func(_ context.Context, obj client.Object) []reconcile.Request {
			server, ok := obj.(*mcpv1beta1.MCPServer)
			if !ok {
				return nil
			}

			// Only reconcile if matches groupRef (security + performance)
			if server.Spec.GroupRef.GetName() != r.GroupRef {
				return nil
			}

			return []reconcile.Request{
				{
					NamespacedName: types.NamespacedName{
						Name:      server.Name,
						Namespace: server.Namespace,
					},
				},
			}
		},
	)

	// Event handler for MCPRemoteProxy changes
	// Maps MCPRemoteProxy events → reconcile requests with groupRef filter
	proxyHandler := handler.EnqueueRequestsFromMapFunc(
		func(_ context.Context, obj client.Object) []reconcile.Request {
			proxy, ok := obj.(*mcpv1beta1.MCPRemoteProxy)
			if !ok {
				return nil
			}

			// Only reconcile if matches groupRef (security + performance)
			if proxy.Spec.GroupRef.GetName() != r.GroupRef {
				return nil
			}

			return []reconcile.Request{
				{
					NamespacedName: types.NamespacedName{
						Name:      proxy.Name,
						Namespace: proxy.Namespace,
					},
				},
			}
		},
	)

	// Event handler for MCPServerEntry changes
	// Maps MCPServerEntry events → reconcile requests with groupRef filter
	entryHandler := handler.EnqueueRequestsFromMapFunc(
		func(_ context.Context, obj client.Object) []reconcile.Request {
			entry, ok := obj.(*mcpv1beta1.MCPServerEntry)
			if !ok {
				return nil
			}

			// Only reconcile if matches groupRef (security + performance)
			if entry.Spec.GroupRef.GetName() != r.GroupRef {
				return nil
			}

			return []reconcile.Request{
				{
					NamespacedName: types.NamespacedName{
						Name:      entry.Name,
						Namespace: entry.Namespace,
					},
				},
			}
		},
	)

	// Event handler for ConfigMap changes (CA bundle updates)
	// Uses field index for efficient lookup of MCPServerEntries referencing the ConfigMap
	caBundleConfigMapHandler := handler.EnqueueRequestsFromMapFunc(
		func(ctx context.Context, obj client.Object) []reconcile.Request {
			configMap, ok := obj.(*corev1.ConfigMap)
			if !ok {
				return nil
			}

			// Use field index to find MCPServerEntries referencing this ConfigMap
			entryList := &mcpv1beta1.MCPServerEntryList{}
			if err := r.List(ctx, entryList,
				client.InNamespace(r.Namespace),
				client.MatchingFields{caBundleConfigMapIndex: configMap.Name},
			); err != nil {
				log.FromContext(ctx).Error(err, "Failed to list MCPServerEntries for ConfigMap watch")
				return nil
			}

			var requests []reconcile.Request
			for _, entry := range entryList.Items {
				if entry.Spec.GroupRef.GetName() != r.GroupRef {
					continue
				}
				requests = append(requests, reconcile.Request{
					NamespacedName: types.NamespacedName{
						Name:      entry.Name,
						Namespace: entry.Namespace,
					},
				})
			}

			return requests
		},
	)

	controllerName := "backend-reconciler-" + r.GroupRef
	return ctrl.NewControllerManagedBy(mgr).
		Named(controllerName).
		Watches(&mcpv1beta1.MCPServer{}, serverHandler).                         // Watch MCPServer as secondary controller
		Watches(&mcpv1beta1.MCPRemoteProxy{}, proxyHandler).                     // Watch MCPRemoteProxy
		Watches(&mcpv1beta1.MCPServerEntry{}, entryHandler).                     // Watch MCPServerEntry
		Watches(&mcpv1beta1.MCPExternalAuthConfig{}, externalAuthConfigHandler). // Watch auth configs
		Watches(&corev1.ConfigMap{}, caBundleConfigMapHandler).                  // Watch CA bundle ConfigMaps
		Complete(r)
}
