// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package controllers contains the reconciliation logic for the VirtualMCPServer custom resource.
// It handles the creation, update, and deletion of Virtual MCP Servers in Kubernetes.
package controllers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	stderrors "errors"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	ctrlutil "github.com/stacklok/toolhive/cmd/thv-operator/pkg/controllerutil"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/externalauthsupport"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/imagepullsecrets"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/kubernetes/ownership"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/kubernetes/rbac"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/runconfig/configmap/checksum"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/virtualmcpserverstatus"
	operatorvmcpconfig "github.com/stacklok/toolhive/cmd/thv-operator/pkg/vmcpconfig"
	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/authserver/upstreamfilter"
	"github.com/stacklok/toolhive/pkg/networking"
	vmcptypes "github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/auth/converters"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	vmcpconfig "github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/workloads"
)

const (
	// OutgoingAuthSourceDiscovered indicates that auth configs should be automatically discovered from MCPServers
	OutgoingAuthSourceDiscovered = "discovered"
	// OutgoingAuthSourceInline indicates that auth configs should be explicitly specified
	OutgoingAuthSourceInline = "inline"

	// Auth config error context constants
	authContextDefault          = "default"
	authContextBackendPrefix    = "backend:"
	authContextDiscoveredPrefix = "discovered:"

	// authReasonAmbiguousSubjectProvider is the condition Reason surfaced when
	// injectSubjectProviderIfNeeded returns authtypes.ErrAmbiguousSubjectProvider.
	authReasonAmbiguousSubjectProvider = "AmbiguousSubjectProvider"
)

// AuthConfigError represents a single auth config conversion failure.
// It captures context about which auth config failed and why, allowing the controller
// to continue in degraded mode while exposing the failure via status conditions.
//
// Context patterns:
//   - "default": Default auth config (OutgoingAuth.Default)
//   - "backend:<name>": Inline backend-specific config (OutgoingAuth.Backends[name])
//   - "discovered:<name>": Discovered from MCPServer/MCPRemoteProxy ExternalAuthConfigRef
type AuthConfigError struct {
	// Context describes where the error occurred: "default", "backend:<name>", or "discovered:<name>"
	Context string
	// BackendName is the backend name (empty for default auth config)
	BackendName string
	// Error is the underlying error that occurred during conversion
	Error error
	// Reason, when non-empty, overrides the default "ConversionFailed" condition reason.
	// Used to mirror upstream MCPExternalAuthConfig.Status.Conditions[Valid].Reason
	// (e.g. "InvalidConfig") onto the per-backend auth config condition so the
	// failure surfaces with the same taxonomy on the consumer CR.
	Reason string
}

// SpecValidationError represents a spec validation failure that the user must fix.
// Unlike transient errors, these should NOT trigger requeue — the controller sets
// a status condition and waits for the user to update the spec.
type SpecValidationError struct {
	Message string
}

func (e *SpecValidationError) Error() string {
	return e.Message
}

// authConfigErrorReason returns the reason string to use when surfacing an
// auth-config error via SetAuthConfigCondition: the mirrored source reason
// when present, otherwise the generic "ConversionFailed".
func authConfigErrorReason(authErr *AuthConfigError) string {
	if authErr != nil && authErr.Reason != "" {
		return authErr.Reason
	}
	return "ConversionFailed"
}

// subjectProviderErrorReason maps an error returned by injectSubjectProviderIfNeeded
// to a condition Reason. Falls back to "" so the caller's AuthConfigError.Reason
// stays empty and authConfigErrorReason applies its default ("ConversionFailed").
func subjectProviderErrorReason(err error) string {
	if stderrors.Is(err, authtypes.ErrAmbiguousSubjectProvider) {
		return authReasonAmbiguousSubjectProvider
	}
	return ""
}

// VirtualMCPServerReconciler reconciles a VirtualMCPServer object
//
// Resource Cleanup Strategy:
// VirtualMCPServer does NOT use finalizers because all managed resources have owner references
// set via controllerutil.SetControllerReference. Kubernetes automatically cascade-deletes
// owned resources when the VirtualMCPServer is deleted. Managed resources include:
//   - Deployment (owned)
//   - Service (owned)
//   - ConfigMap for vmcp config (owned)
//   - ServiceAccount, Role, RoleBinding via rbac.Client (owned)
//
// This differs from MCPServer which uses finalizers to explicitly delete resources that
// may not have owner references (StatefulSet, headless Service, RunConfig ConfigMap).
type VirtualMCPServerReconciler struct {
	client.Client
	Scheme           *runtime.Scheme
	Recorder         events.EventRecorder
	PlatformDetector *ctrlutil.SharedPlatformDetector
	// DefaultRedisConfig is the read-only global Redis snapshot loaded at startup.
	// Nil means no global fallback is configured.
	DefaultRedisConfig *ctrlutil.DefaultRedisConfig
	// ImagePullSecretsDefaults are cluster-wide defaults sourced from the
	// operator chart that are merged with vmcp.Spec.ImagePullSecrets when
	// constructing workloads. The zero value is a usable empty Defaults.
	ImagePullSecretsDefaults imagepullsecrets.Defaults
}

// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=virtualmcpservers,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=virtualmcpservers/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=virtualmcpservers/finalizers,verbs=update
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=mcpgroups,verbs=get;list;watch
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=mcpservers,verbs=get;list;watch
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=mcpremoteproxies,verbs=get;list;watch
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=mcpserverentries,verbs=get;list;watch
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=mcpexternalauthconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=mcptoolconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=virtualmcpcompositetooldefinitions,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=create;delete;get;list;patch;update;watch
// +kubebuilder:rbac:groups="",resources=services,verbs=create;delete;get;list;patch;update;watch
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=roles,verbs=create;delete;get;list;patch;update;watch
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=rolebindings,verbs=create;delete;get;list;patch;update;watch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=create;get;list;watch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=create;delete;get;list;patch;update;watch
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=create;delete;get;list;patch;update;watch
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=mcpoidcconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=mcpauthzconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=embeddingservers,verbs=get;list;watch
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=embeddingservers/status,verbs=get
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=mcptelemetryconfigs,verbs=get;list;watch

// handleInvalidEmbeddedAuthServerConfig persists a terminal status for invalid
// inline auth server configuration. It returns handled=false for transient errors.
func (r *VirtualMCPServerReconciler) handleInvalidEmbeddedAuthServerConfig(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
	err error,
) (handled bool, retErr error) {
	var invalidConfigErr *ctrlutil.InvalidEmbeddedAuthServerConfigError
	if !stderrors.As(err, &invalidConfigErr) {
		return false, nil
	}

	statusManager.SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed)
	message := fmt.Sprintf("Failed to build configuration: %s", err)
	statusManager.SetMessage(message)
	statusManager.SetReadyCondition(
		mcpv1beta1.ConditionReasonAuthServerConfigInvalid,
		message,
		metav1.ConditionFalse,
	)
	statusManager.SetAuthServerConfigValidatedCondition(
		mcpv1beta1.ConditionReasonAuthServerConfigInvalid,
		err.Error(),
		metav1.ConditionFalse,
	)
	statusManager.SetObservedGeneration(vmcp.Generation)
	if err := r.applyStatusUpdates(ctx, vmcp, statusManager); err != nil {
		return true, err
	}
	return true, nil
}

func (r *VirtualMCPServerReconciler) reconcileResources(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	telemetryCfg *mcpv1beta1.MCPTelemetryConfig,
	statusManager virtualmcpserverstatus.StatusManager,
) (ctrl.Result, bool, error) {
	result, err := r.ensureAllResources(ctx, vmcp, telemetryCfg, statusManager)
	if err != nil {
		if ownership.IsNotControlled(err) {
			notOwnedResult, statusErr := r.handleResourceNotOwned(ctx, vmcp, statusManager, err)
			return notOwnedResult, true, statusErr
		}
		if handled, statusErr := r.handleInvalidEmbeddedAuthServerConfig(ctx, vmcp, statusManager, err); handled {
			if statusErr != nil {
				log.FromContext(ctx).Error(statusErr, "Failed to apply status updates after invalid embedded auth server configuration")
			}
			return ctrl.Result{}, true, statusErr
		}

		// A spec the user must fix ends the reconcile here, without requeue.
		// Continuing would let the pod-based status pass overwrite the Failed
		// phase and Ready=False with the state of the pods still serving the
		// previous configuration.
		var specErr *SpecValidationError
		if stderrors.As(err, &specErr) {
			return ctrl.Result{}, true, r.handleSpecValidationError(ctx, vmcp, statusManager, err)
		}

		if applyErr := r.applyStatusUpdates(ctx, vmcp, statusManager); applyErr != nil {
			log.FromContext(ctx).Error(applyErr, "Failed to apply status updates after resource reconciliation error")
		}
		return ctrl.Result{}, true, err
	}
	if result.RequeueAfter > 0 {
		if applyErr := r.applyStatusUpdates(ctx, vmcp, statusManager); applyErr != nil {
			log.FromContext(ctx).Error(applyErr, "Failed to apply status updates before requeue")
		}
		return result, true, nil
	}
	return ctrl.Result{}, false, nil
}

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
func (r *VirtualMCPServerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	ctxLogger := log.FromContext(ctx)

	// Fetch the VirtualMCPServer instance
	vmcp := &mcpv1beta1.VirtualMCPServer{}
	err := r.Get(ctx, req.NamespacedName, vmcp)
	if err != nil {
		if errors.IsNotFound(err) {
			ctxLogger.Info("VirtualMCPServer resource not found. Ignoring since object must be deleted")
			return ctrl.Result{}, nil
		}
		ctxLogger.Error(err, "Failed to get VirtualMCPServer")
		return ctrl.Result{}, err
	}

	// Create status manager for batched updates
	statusManager := virtualmcpserverstatus.NewStatusManager(vmcp)
	r.applyInlineInboundGrantDeprecationCondition(vmcp, statusManager)

	// Run all pre-reconciliation validations.
	// Returns (true, nil) to continue, (false, nil) when validation failed but
	// should not requeue (user must fix spec), or (false, err) for transient errors
	// that should trigger requeue.
	if cont, err := r.runValidations(ctx, vmcp, statusManager); err != nil {
		return ctrl.Result{}, err
	} else if !cont {
		return ctrl.Result{}, nil
	}

	// Validate shared config references (OIDC, Authz, Telemetry) before resource creation.
	// Each handler is a no-op when its respective ref is nil.
	// telemetryCfg is the fetched MCPTelemetryConfig (nil when not referenced),
	// threaded through to downstream functions to avoid redundant API calls.
	telemetryCfg, err := r.handleConfigRefs(ctx, vmcp, statusManager)
	if err != nil {
		if applyErr := r.applyStatusUpdates(ctx, vmcp, statusManager); applyErr != nil {
			ctxLogger.Error(applyErr, "Failed to apply status updates after config ref validation error")
		}
		return ctrl.Result{}, err
	}

	if result, done, err := r.reconcileResources(ctx, vmcp, telemetryCfg, statusManager); done {
		return result, err
	}

	// Backend discovery and health reporting is now delegated to the vMCP runtime (StatusReporter).
	// The runtime reports status.discoveredBackends, status.backendCount, backend health, and
	// BackendsDiscovered condition based on actual MCP connectivity and health checks.
	//
	// Controller responsibilities (infrastructure-only):
	// - RBAC (ServiceAccount, Role, RoleBinding)
	// - Deployment, Service, ConfigMap
	// - GroupRef validation
	// - Infrastructure conditions (DeploymentReady, ServiceReady)
	// - status.URL
	//
	// Runtime responsibilities (via StatusReporter with VMCP_NAME/VMCP_NAMESPACE env vars):
	// - Backend discovery from MCPGroup
	// - Backend health monitoring (ready/degraded/unavailable)
	// - status.Phase (Ready/Degraded/Failed)
	// - status.discoveredBackends with health status
	// - status.backendCount
	// - BackendsDiscovered condition

	// Fetch the latest version before updating status to ensure we use the current Generation
	latestVMCP := &mcpv1beta1.VirtualMCPServer{}
	if err := r.Get(ctx, types.NamespacedName{
		Name:      vmcp.Name,
		Namespace: vmcp.Namespace,
	}, latestVMCP); err != nil {
		ctxLogger.Error(err, "Failed to get latest VirtualMCPServer before status update")
		return ctrl.Result{}, err
	}

	// Update status based on pod health using the latest Generation
	if err := r.updateVirtualMCPServerStatus(ctx, latestVMCP, statusManager); err != nil {
		ctxLogger.Error(err, "Failed to update VirtualMCPServer status")
		return ctrl.Result{}, err
	}

	// Apply all collected status changes in a single batch update
	if err := r.applyStatusUpdates(ctx, latestVMCP, statusManager); err != nil {
		ctxLogger.Error(err, "Failed to apply final status updates")
		return ctrl.Result{}, err
	}

	// Reconciliation complete - rely on event-driven reconciliation
	// Kubernetes will automatically trigger reconcile when:
	// - VirtualMCPServer spec changes
	// - Referenced resources (MCPGroup, Secrets) change
	// - Owned resources (Deployment, Service) status changes
	// - vmcp pods emit events about backend health
	return ctrl.Result{}, nil
}

func (*VirtualMCPServerReconciler) applyInlineInboundGrantDeprecationCondition(
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) {
	if vmcp.Spec.AuthServerConfig == nil {
		statusManager.RemoveConditionsWithPrefix(
			mcpv1beta1.ConditionTypeVirtualMCPServerDeprecatedInboundGrantConfiguration, nil)
		return
	}
	fields := deprecatedInboundGrantFields(vmcp.Spec.AuthServerConfig, "spec.authServerConfig")
	if len(fields) == 0 {
		statusManager.SetCondition(
			mcpv1beta1.ConditionTypeVirtualMCPServerDeprecatedInboundGrantConfiguration,
			mcpv1beta1.ConditionReasonVirtualMCPServerCanonicalInboundGrantConfiguration,
			"Only canonical inbound grant configuration is populated",
			metav1.ConditionFalse,
		)
		return
	}
	statusManager.SetCondition(
		mcpv1beta1.ConditionTypeVirtualMCPServerDeprecatedInboundGrantConfiguration,
		mcpv1beta1.ConditionReasonVirtualMCPServerLegacyInboundGrantFields,
		deprecatedInboundGrantMessage(fields),
		metav1.ConditionTrue,
	)
}

// validateSpec validates the VirtualMCPServer spec and updates status on error.
// Returns an error if validation fails, which signals the caller to stop reconciliation.
func (r *VirtualMCPServerReconciler) validateSpec(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) error {
	ctxLogger := log.FromContext(ctx)

	// Defaulting is controller-side and deliberately not persisted to the API
	// server; it must run before validation (#4628).
	vmcp.ApplyDefaults()

	if err := vmcp.Validate(); err != nil {
		ctxLogger.Error(err, "VirtualMCPServer spec validation failed")
		statusManager.SetObservedGeneration(vmcp.Generation)
		statusManager.SetCondition(mcpv1beta1.ConditionTypeValid, "ValidationFailed", err.Error(), metav1.ConditionFalse)
		if applyErr := r.applyStatusUpdates(ctx, vmcp, statusManager); applyErr != nil {
			ctxLogger.Error(applyErr, "Failed to apply status updates after validation error")
		}
		return err
	}

	// Validation succeeded - set Valid=True condition
	statusManager.SetObservedGeneration(vmcp.Generation)
	statusManager.SetCondition(mcpv1beta1.ConditionTypeValid, "ValidationSucceeded", "Spec validation passed", metav1.ConditionTrue)

	return nil
}

// applyStatusUpdates applies all collected status changes in a single batch update.
// This implements the StatusCollector pattern to reduce API calls and prevent update conflicts.
func (r *VirtualMCPServerReconciler) applyStatusUpdates(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) error {
	ctxLogger := log.FromContext(ctx)

	// Fetch the latest version to avoid conflicts
	latest := &mcpv1beta1.VirtualMCPServer{}
	if err := r.Get(ctx, types.NamespacedName{
		Name:      vmcp.Name,
		Namespace: vmcp.Namespace,
	}, latest); err != nil {
		return fmt.Errorf("failed to get latest VirtualMCPServer: %w", err)
	}

	wasDeprecated := conditionStatusIs(latest.Status.Conditions,
		mcpv1beta1.ConditionTypeVirtualMCPServerDeprecatedInboundGrantConfiguration, metav1.ConditionTrue)
	becameDeprecated := false
	if err := ctrlutil.MutateAndPatchStatus(ctx, r.Client, latest,
		func(c *mcpv1beta1.VirtualMCPServer) {
			statusManager.UpdateStatus(ctx, &c.Status)
			becameDeprecated = conditionStatusIs(c.Status.Conditions,
				mcpv1beta1.ConditionTypeVirtualMCPServerDeprecatedInboundGrantConfiguration, metav1.ConditionTrue)
		}); err != nil {
		if errors.IsConflict(err) {
			ctxLogger.V(1).Info("Conflict updating status, will requeue")
		}
		return fmt.Errorf("failed to update VirtualMCPServer status: %w", err)
	}
	if !wasDeprecated && becameDeprecated && r.Recorder != nil {
		r.Recorder.Eventf(latest, nil, corev1.EventTypeWarning,
			inboundGrantDeprecationEventReason, "MigrateInboundGrants",
			"Released legacy inbound grant fields are deprecated; see status condition for canonical replacement paths")
	}

	return nil
}

// runValidations runs all pre-reconciliation validations in order: schema-level
// spec validation, PodTemplateSpec, GroupRef, CompositeToolRefs, EmbeddingServerRef,
// auth-related checks (inline AuthServerConfig + AuthzConfig/upstream coherence,
// delegated to runAuthValidations), and advisory OIDC CA bundle and SessionStorage checks.
// Returns (true, nil) to continue reconciliation.
// Returns (false, nil) for spec validation errors that should NOT trigger requeue
// (user must fix the spec; next reconciliation is triggered by spec changes).
// Returns (false, error) for transient errors that should trigger requeue.
func (r *VirtualMCPServerReconciler) runValidations(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) (bool, error) {
	ctxLogger := log.FromContext(ctx)

	// Validate spec configuration early (schema-level validation from types.go).
	// Don't requeue on validation errors — user must fix spec.
	if err := r.validateSpec(ctx, vmcp, statusManager); err != nil {
		return false, nil
	}

	// Validate PodTemplateSpec early - before other validations.
	// Don't requeue — user must fix the PodTemplateSpec.
	if !r.validateAndUpdatePodTemplateStatus(ctx, vmcp, statusManager) {
		if err := r.applyStatusUpdates(ctx, vmcp, statusManager); err != nil {
			ctxLogger.Error(err, "Failed to apply status updates after PodTemplateSpec validation error")
		}
		return false, nil
	}

	// Validate GroupRef
	if err := r.validateGroupRef(ctx, vmcp, statusManager); err != nil {
		if applyErr := r.applyStatusUpdates(ctx, vmcp, statusManager); applyErr != nil {
			ctxLogger.Error(applyErr, "Failed to apply status updates after GroupRef validation error")
		}
		return false, err
	}

	// Validate CompositeToolRefs
	if err := r.validateCompositeToolRefs(ctx, vmcp, statusManager); err != nil {
		if applyErr := r.applyStatusUpdates(ctx, vmcp, statusManager); applyErr != nil {
			ctxLogger.Error(applyErr, "Failed to apply status updates after CompositeToolRefs validation error")
		}
		return false, err
	}

	// Validate EmbeddingServerRef (when using reference mode)
	if vmcp.Spec.EmbeddingServerRef != nil {
		if err := r.validateEmbeddingServerRef(ctx, vmcp, statusManager); err != nil {
			if applyErr := r.applyStatusUpdates(ctx, vmcp, statusManager); applyErr != nil {
				ctxLogger.Error(applyErr, "Failed to apply status updates after EmbeddingServerRef validation error")
			}
			return false, err
		}
	}

	// Validate auth-related spec fields (AuthServerConfig + AuthzConfig coherence).
	if ok, err := r.runAuthValidations(ctx, vmcp, statusManager); err != nil {
		return false, err
	} else if !ok {
		return false, nil
	}

	// Advisory: warn when replicas > 1 but session storage is not Redis-backed.
	r.validateSessionStorageForReplicas(vmcp, statusManager)
	if err := r.validateCABundleRef(ctx, vmcp, statusManager); err != nil {
		return false, err
	}

	return true, nil
}

// runAuthValidations runs the auth-related spec validations: the inline
// AuthServerConfig (when specified) and the AuthzConfig/upstream coherence
// check. Returns (true, nil) to continue; (false, nil) when a spec validation
// failed and the user must fix it, so reconciliation stops without requeue;
// (false, err) for a transient failure the caller should requeue on.
func (r *VirtualMCPServerReconciler) runAuthValidations(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) (bool, error) {
	// Validate inline AuthServerConfig (when specified).
	if vmcp.Spec.AuthServerConfig != nil {
		// Surface the IdentitySynthesized advisory upfront, before validation.
		// The advisory is a pure function of the upstream provider field shape
		// (which OAuth2 upstreams have nil userInfo) and is independent of
		// issuer URL validity or other validation concerns. Running it before
		// validateAuthServerConfig keeps the condition consistent with the
		// current spec on every reconcile — including paths that early-return
		// from validation — so a broken edit cannot leave a stale True with
		// an upstream name the new spec no longer mentions.
		r.applyAuthServerIdentitySynthesizedCondition(vmcp, statusManager)
		if err := r.validateAuthServerConfig(vmcp, statusManager); err != nil {
			if applyErr := r.applyStatusUpdates(ctx, vmcp, statusManager); applyErr != nil {
				return false, applyErr
			}
			return false, nil
		}
		if terminal, err := r.validateAuthServerConfigCABundles(ctx, vmcp, statusManager); err != nil {
			if applyErr := r.applyStatusUpdates(ctx, vmcp, statusManager); applyErr != nil {
				return false, applyErr
			}
			if terminal {
				return false, nil
			}
			return false, err
		}
	} else {
		// Remove stale conditions if AuthServerConfig was previously set then removed.
		statusManager.RemoveConditionsWithPrefix(mcpv1beta1.ConditionTypeAuthServerConfigValidated, []string{})
		statusManager.RemoveConditionsWithPrefix(mcpv1beta1.ConditionTypeIdentitySynthesized, []string{})
	}

	// Re-check the upstream filter's full static invariants against the
	// configured upstream providers. CEL enforces only cheap structural
	// invariants at admission time (filter requires authServerConfig, min
	// two upstream providers); deeper reference-integrity checks (every
	// referenced provider exists, no reference to the mandatory first
	// provider, no duplicates, no empty values) are enforced here before
	// the ConfigMap is written. Runs regardless of AuthServerConfig
	// presence so a filter set without a corresponding AuthServerConfig
	// also surfaces as a terminal spec error.
	if err := r.validateAuthServerUpstreamFilter(vmcp, statusManager); err != nil {
		if applyErr := r.applyStatusUpdates(ctx, vmcp, statusManager); applyErr != nil {
			return false, applyErr
		}
		return false, nil
	}

	// Validate that authz policies have an upstream IDP available to source
	// claims from. Runs after the AuthServerConfig branch so it can set the
	// AuthServerConfigValidated condition without being clobbered by the
	// RemoveConditionsWithPrefix call above when AuthServerConfig is nil.
	if err := r.validateAuthzUpstreamAvailable(ctx, vmcp, statusManager); err != nil {
		if applyErr := r.applyStatusUpdates(ctx, vmcp, statusManager); applyErr != nil {
			return false, applyErr
		}
		return false, nil
	}

	return true, nil
}

// validateAuthServerUpstreamFilter re-checks the upstream filter's static
// invariants against the configured upstream providers. This repeats the CEL
// admission rules so a resource that bypassed admission (fake client, pre-CEL
// stored object) is still rejected before its ConfigMap is written.
//
// Returns a terminal validation error — the caller should surface the
// condition and return without requeueing. Returns nil when no filter is
// configured.
func (*VirtualMCPServerReconciler) validateAuthServerUpstreamFilter(
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) error {
	filter := vmcp.Spec.AuthServerUpstreamFilter
	if filter == nil {
		return nil
	}
	cfg := vmcp.Spec.AuthServerConfig
	if cfg == nil {
		return setAuthServerUpstreamFilterError(vmcp, statusManager,
			"spec.authServerUpstreamFilter requires spec.authServerConfig to be set")
	}

	configured := make([]string, len(cfg.UpstreamProviders))
	for i := range cfg.UpstreamProviders {
		configured[i] = cfg.UpstreamProviders[i].Name
	}

	runtimeCfg := operatorvmcpconfig.ConvertUpstreamFilter(filter)
	if _, err := upstreamfilter.NewGroupBasedFilter(*runtimeCfg, configured); err != nil {
		return setAuthServerUpstreamFilterError(vmcp, statusManager,
			fmt.Sprintf("spec.authServerUpstreamFilter: %v", err))
	}
	return nil
}

// setAuthServerUpstreamFilterError stamps a terminal AuthServerUpstreamFilter
// validation failure onto status. Reuses ConditionTypeAuthServerConfigValidated
// (rather than introducing a new condition type) so operators observe all
// auth-server spec defects through a single surface; the message carries the
// precise field path.
func setAuthServerUpstreamFilterError(
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
	message string,
) error {
	statusManager.SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed)
	statusManager.SetMessage(message)
	statusManager.SetAuthServerConfigValidatedCondition(
		mcpv1beta1.ConditionReasonAuthServerConfigInvalid,
		message,
		metav1.ConditionFalse,
	)
	statusManager.SetObservedGeneration(vmcp.Generation)
	return stderrors.New(message)
}

// validateAuthServerConfigCABundles resolves inline upstream CA dependencies.
//
// Returns (true, err) when the failure is terminal — a malformed reference or
// non-PEM content, which no retry fixes — with the failure already stamped on
// status. Returns (false, err) when the ConfigMap read itself failed, which may
// be transient: nothing is stamped, because recording a spec defect for an
// unavailable apiserver would outlive its cause. Returns (false, nil) on
// success.
func (r *VirtualMCPServerReconciler) validateAuthServerConfigCABundles(
	ctx context.Context, vmcp *mcpv1beta1.VirtualMCPServer, statusManager virtualmcpserverstatus.StatusManager,
) (bool, error) {
	err := ctrlutil.ValidateEmbeddedAuthServerCABundles(ctx, r.Client, vmcp.Namespace, vmcp.Spec.AuthServerConfig)
	if err == nil {
		return false, nil
	}
	var invalidCABundleErr *ctrlutil.InvalidCABundleError
	if !stderrors.As(err, &invalidCABundleErr) {
		return false, err
	}
	message := ctrlutil.InvalidCABundleMessage(err)
	statusManager.SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed)
	statusManager.SetMessage(message)
	statusManager.SetAuthServerConfigValidatedCondition(
		mcpv1beta1.ConditionReasonAuthServerConfigInvalid, message, metav1.ConditionFalse)
	statusManager.SetObservedGeneration(vmcp.Generation)
	return true, err
}

// validateSessionStorageForReplicas emits a SessionStorageWarning condition when
// replicas > 1 but session storage is not configured with a Redis backend.
// Reconciliation continues regardless; this is advisory only.
func (*VirtualMCPServerReconciler) validateSessionStorageForReplicas(
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) {
	if vmcp.Spec.Replicas != nil && *vmcp.Spec.Replicas > 1 {
		if vmcp.Spec.SessionStorage == nil || vmcp.Spec.SessionStorage.Provider != mcpv1beta1.SessionStorageProviderRedis {
			statusManager.SetCondition(
				mcpv1beta1.ConditionSessionStorageWarning,
				mcpv1beta1.ConditionReasonSessionStorageMissing,
				"replicas > 1 but sessionStorage.provider is not redis; sessions are not shared across replicas",
				metav1.ConditionTrue,
			)
		} else {
			statusManager.SetCondition(
				mcpv1beta1.ConditionSessionStorageWarning,
				mcpv1beta1.ConditionReasonSessionStorageConfigured,
				"Redis session storage is configured",
				metav1.ConditionFalse,
			)
		}
	} else {
		statusManager.SetCondition(
			mcpv1beta1.ConditionSessionStorageWarning,
			mcpv1beta1.ConditionReasonSessionStorageNotApplicable,
			"session storage warning is not active",
			metav1.ConditionFalse,
		)
	}
}

// validateAuthServerConfig validates inline AuthServerConfig and sets the
// AuthServerConfigValidated condition. Returns an error when validation fails
// (caller should NOT requeue — user must fix the spec).
func (*VirtualMCPServerReconciler) validateAuthServerConfig(
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) error {
	cfg := vmcp.Spec.AuthServerConfig

	if cfg.Issuer == "" {
		return failAuthServerConfig(vmcp, statusManager, "spec.authServerConfig.issuer is required")
	}

	if err := cfg.ValidateTLSListener(); err != nil {
		return failAuthServerConfig(vmcp, statusManager, fmt.Sprintf("spec.authServerConfig: %v", err))
	}

	if err := cfg.ValidateInboundGrants(); err != nil {
		return failAuthServerConfig(vmcp, statusManager, fmt.Sprintf("spec.authServerConfig: %v", err))
	}

	if err := cfg.ValidateSPIFFEBundleSourceTypes(); err != nil {
		return failAuthServerConfig(vmcp, statusManager, fmt.Sprintf("spec.authServerConfig: %v", err))
	}

	if err := cfg.ValidateUpstreamRequired(); err != nil {
		return failAuthServerConfig(vmcp, statusManager, fmt.Sprintf("spec.authServerConfig: %v", err))
	}

	// Admission-time check: http:// issuers for non-localhost hosts require
	// insecureAllowHTTP to be set explicitly. Without it the proxyrunner pod
	// will crash at startup with a validateIssuerURL failure.
	if message := insecureHTTPIssuerMessage(cfg); message != "" {
		return failAuthServerConfig(vmcp, statusManager, message)
	}

	if len(cfg.UpstreamProviders) == 0 && len(cfg.DelegateClients) == 0 && cfg.InboundGrants == nil &&
		!slices.ContainsFunc(cfg.TrustedIssuers, func(issuer mcpv1beta1.TrustedIssuerConfig) bool {
			return issuer.JWTBearerGrant != nil
		}) {
		return failAuthServerConfig(vmcp, statusManager, "spec.authServerConfig requires at least one upstream provider unless "+
			"delegateClients, inboundGrants, or a trustedIssuer with jwtBearerGrant is configured")
	}

	// Validate additionalAuthorizationParams / additionalTokenParams on each
	// upstream provider
	for i := range cfg.UpstreamProviders {
		prefix := fmt.Sprintf("spec.authServerConfig.upstreamProviders[%d]", i)
		params := cfg.UpstreamProviders[i].AdditionalAuthorizationParams()
		err := mcpv1beta1.ValidateAdditionalAuthorizationParams(prefix, params)
		if err == nil {
			err = mcpv1beta1.ValidateAdditionalTokenParams(prefix, cfg.UpstreamProviders[i].AdditionalTokenParams())
		}
		if err != nil {
			return failAuthServerConfig(vmcp, statusManager, err.Error())
		}
	}

	// AuthServerConfig is valid
	statusManager.SetAuthServerConfigValidatedCondition(
		mcpv1beta1.ConditionReasonAuthServerConfigValid,
		"AuthServerConfig is valid",
		metav1.ConditionTrue,
	)
	statusManager.SetObservedGeneration(vmcp.Generation)

	return nil
}

// failAuthServerConfig records an invalid AuthServerConfig on the status and
// returns the message as an error.
func failAuthServerConfig(
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
	message string,
) error {
	statusManager.SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed)
	statusManager.SetMessage(message)
	statusManager.SetAuthServerConfigValidatedCondition(
		mcpv1beta1.ConditionReasonAuthServerConfigInvalid,
		message,
		metav1.ConditionFalse,
	)
	statusManager.SetObservedGeneration(vmcp.Generation)
	return stderrors.New(message)
}

// insecureHTTPIssuerMessage returns the rejection message for an http://
// issuer on a non-localhost host without insecureAllowHTTP, or "" when the
// issuer is acceptable.
func insecureHTTPIssuerMessage(cfg *mcpv1beta1.EmbeddedAuthServerConfig) string {
	if !strings.HasPrefix(cfg.Issuer, "http://") {
		return ""
	}
	// url.Parse succeeds for any URL that passes the CRD regex; the
	// parsed.Host != "" guard defends against the degenerate empty-host case.
	parsed, err := url.Parse(cfg.Issuer)
	if err != nil || parsed.Host == "" || networking.IsLocalhost(parsed.Host) || cfg.InsecureAllowHTTP {
		return ""
	}
	return fmt.Sprintf(
		"spec.authServerConfig.issuer %q uses http:// with a non-localhost host; "+
			"set spec.authServerConfig.insecureAllowHTTP: true to allow this for trusted "+
			"in-cluster deployments, or use https:// for production deployments",
		cfg.Issuer,
	)
}

// applyAuthServerIdentitySynthesizedCondition surfaces the IdentitySynthesized
// advisory derived from the inline AuthServerConfig's upstream provider field
// shape. Pure function of spec — does not depend on validation results — so
// callers can run it before the validation guards and the advisory will track
// the current spec on both pass and fail paths. Parity with
// MCPExternalAuthConfigReconciler.applyIdentitySynthesizedCondition.
func (*VirtualMCPServerReconciler) applyAuthServerIdentitySynthesizedCondition(
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) {
	cfg := vmcp.Spec.AuthServerConfig
	if cfg == nil {
		return
	}
	syntheticUpstreams := cfg.SyntheticIdentityUpstreams()
	if len(syntheticUpstreams) > 0 {
		statusManager.SetCondition(
			mcpv1beta1.ConditionTypeIdentitySynthesized,
			mcpv1beta1.ConditionReasonIdentitySynthesizedActive,
			fmt.Sprintf(
				"OAuth2 upstream(s) %v have no userInfo configured; the embedded auth server will "+
					"synthesize a non-PII subject from the access token (no Name/Email claims). "+
					"If a userInfo endpoint exists for these upstreams, configure it to resolve real identity.",
				syntheticUpstreams,
			),
			metav1.ConditionTrue,
		)
		return
	}
	statusManager.SetCondition(
		mcpv1beta1.ConditionTypeIdentitySynthesized,
		mcpv1beta1.ConditionReasonIdentitySynthesizedInactive,
		"All OAuth2 upstreams have userInfo configured; user identity is resolved from the upstream",
		metav1.ConditionFalse,
	)
}

// rejectAuthzAdmission centralizes the boilerplate shared by every
// authz-spec rejection branch in validateAuthzUpstreamAvailable: clear any
// stale advisory, log the rejection, set Phase=Failed plus the
// AuthServerConfigValidated=False condition, and return a *SpecValidationError
// the reconciler converts into a non-requeueing outcome.
func rejectAuthzAdmission(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
	logMsg, reason, userMessage, errSummary string,
	extraLogFields ...any,
) *SpecValidationError {
	statusManager.RemoveConditionsWithPrefix(mcpv1beta1.ConditionTypeAuthzUpstreamSelectionWarning, []string{})
	logFields := append([]any{
		"name", vmcp.Name,
		"namespace", vmcp.Namespace,
		"reason", reason,
	}, extraLogFields...)
	log.FromContext(ctx).Info(logMsg, logFields...)
	statusManager.SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed)
	statusManager.SetMessage(userMessage)
	statusManager.SetAuthServerConfigValidatedCondition(reason, userMessage, metav1.ConditionFalse)
	statusManager.SetObservedGeneration(vmcp.Generation)
	return &SpecValidationError{Message: errSummary}
}

// validateAuthzUpstreamAvailable ensures that when authorization policies are
// configured via IncomingAuth.AuthzConfig AND an embedded AuthServer is in use,
// at least one upstream IDP is declared so Cedar evaluates claim references
// (e.g. principal.claim_department) against the upstream token rather than the
// ToolHive-issued AS token — whose claim namespace (sub, aud, tsid) can overlap
// upstream claims and silently authorize against the wrong identity.
//
// Direct-IdP incoming auth (clients present an already-validated IdP token, no
// embedded AS) is legitimate: Cedar evaluates against the identity's claims via
// the default branch and no upstream is needed. The validator ignores that case.
//
// When multiple upstream providers are declared alongside AuthzConfig, only the
// first one is authoritative for Cedar. Surface an advisory
// AuthzUpstreamSelectionWarning condition naming the selected provider so the
// operator can reorder or prune the list if the auto-selection is wrong.
//
// When spec.incomingAuth.authzConfig.inline.primaryUpstreamProvider is set
// explicitly, the validator additionally rejects (a) the direct-IdP case (no
// embedded AS) because the field is meaningless without an AS, and (b) any
// name that does not resolve to one of spec.authServerConfig.upstreamProviders.
// emitPrimaryUpstreamProviderDeprecatedEvent emits a Warning event with reason
// AuthzPrimaryUpstreamProviderDeprecated when the resolved primary upstream
// provider value came from the deprecated
// spec.incomingAuth.authzConfig.inline.primaryUpstreamProvider location.
// Called from every validation branch that observes the explicit provider so
// the kubectl-visible hint is consistent regardless of the validation outcome.
//
// Only emits when the spec has changed since the last observed generation, so
// the event fires once per spec change instead of on every reconcile. K8s
// event aggregation would dedupe within a 10-minute window anyway, but spec
// changes are the load-bearing signal users care about.
func (r *VirtualMCPServerReconciler) emitPrimaryUpstreamProviderDeprecatedEvent(
	vmcp *mcpv1beta1.VirtualMCPServer,
	fromDeprecated bool,
) {
	if !fromDeprecated || r.Recorder == nil {
		return
	}
	if vmcp.Generation == vmcp.Status.ObservedGeneration {
		return
	}
	r.Recorder.Eventf(vmcp, nil, corev1.EventTypeWarning,
		"AuthzPrimaryUpstreamProviderDeprecated", "ResolvePrimaryUpstreamProvider",
		"spec.incomingAuth.authzConfig.inline.primaryUpstreamProvider is deprecated; "+
			"move the value to spec.authServerConfig.primaryUpstreamProvider")
}

// emitInlineTelemetryIgnoredEvent emits a Warning when VirtualMCPServer still
// sets the deprecated spec.config.telemetry field without telemetryConfigRef.
// The operator does not apply inline telemetry; GET /metrics then falls through
// to the MCP handler (HTTP 406).
//
// The generation==observedGeneration guard suppresses the event after a
// successful reconcile advances status. Retries that fail before
// observedGeneration is updated can re-emit; Kubernetes event aggregation
// is the practical dedupe in that window.
func (r *VirtualMCPServerReconciler) emitInlineTelemetryIgnoredEvent(
	vmcp *mcpv1beta1.VirtualMCPServer,
) {
	usesIgnoredInline := vmcp.Spec.Config.Telemetry != nil && vmcp.Spec.TelemetryConfigRef == nil
	if !usesIgnoredInline || r.Recorder == nil {
		return
	}
	if vmcp.Generation == vmcp.Status.ObservedGeneration {
		return
	}
	r.Recorder.Eventf(vmcp, nil, corev1.EventTypeWarning,
		"InlineTelemetryIgnored", "ConvertTelemetry",
		"spec.config.telemetry is ignored by the operator; set spec.telemetryConfigRef "+
			"to an MCPTelemetryConfig. Without that, GET /metrics is not registered and "+
			"returns HTTP 406 from the MCP streamable handler.")
}

func (r *VirtualMCPServerReconciler) validateAuthzUpstreamAvailable(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) error {
	// No authz configured, or no incoming auth at all: nothing to check and
	// no advisory to maintain. Remove any stale condition from a previous
	// multi-upstream configuration.
	if vmcp.Spec.IncomingAuth == nil || vmcp.Spec.IncomingAuth.AuthzConfig == nil {
		statusManager.RemoveConditionsWithPrefix(mcpv1beta1.ConditionTypeAuthzUpstreamSelectionWarning, []string{})
		return nil
	}

	// Direct-IdP flow: no embedded AS. Cedar evaluates against identity.Claims
	// populated by incoming OIDC middleware from the IdP token. No upstream
	// needed; nothing to warn about. Remove any stale condition.
	//
	// However, an explicit primaryUpstreamProvider is meaningless in this mode
	// — there is no upstream-token table for Cedar to look it up in — so the
	// converter would forward a name that cannot resolve at runtime. Reject at
	// admission for the same "fail loudly instead of denying every request"
	// reason as the configured-AS mismatch path below.
	if vmcp.Spec.AuthServerConfig == nil {
		explicitProvider, fromDeprecated := vmcp.ExplicitPrimaryUpstreamProvider()
		if explicitProvider != "" {
			// A user mid-migration may still have the deprecated inline field
			// set while removing AuthServerConfig (or before configuring it).
			// Emit the deprecation event here too so the kubectl-visible hint
			// is consistent across both reject and accept paths.
			r.emitPrimaryUpstreamProviderDeprecatedEvent(vmcp, fromDeprecated)
			message := fmt.Sprintf(
				"primaryUpstreamProvider=%q is set but spec.authServerConfig is not configured. "+
					"The field names an upstream IDP on the embedded auth server, which is required "+
					"for it to take effect. Remove primaryUpstreamProvider, or configure "+
					"spec.authServerConfig with an upstream of that name.",
				explicitProvider,
			)
			return rejectAuthzAdmission(ctx, vmcp, statusManager,
				"authz primaryUpstreamProvider set without an embedded auth server; rejecting VirtualMCPServer",
				mcpv1beta1.ConditionReasonAuthzPrimaryProviderRequiresAuthServer,
				message,
				fmt.Sprintf("authz primaryUpstreamProvider %q set without an embedded auth server", explicitProvider),
				"primaryUpstreamProvider", explicitProvider,
			)
		}
		statusManager.RemoveConditionsWithPrefix(mcpv1beta1.ConditionTypeAuthzUpstreamSelectionWarning, []string{})
		return nil
	}

	// Embedded AS configured but no upstreams: token-only issuance does not
	// create provenance-bound upstream-token entries that Cedar needs to select
	// upstream-derived claims. Reject rather than allowing policies that cannot
	// resolve their configured claim source.
	if len(vmcp.Spec.AuthServerConfig.UpstreamProviders) == 0 {
		// User-facing message includes full remediation guidance and ends with
		// a period, matching other validator messages. The returned error uses
		// a trimmed form without trailing punctuation to satisfy staticcheck.
		message := "spec.authServerConfig is set but has no upstream providers, and " +
			"spec.incomingAuth.authzConfig references claims. Grant-only token issuance " +
			"does not create the provenance-bound upstream-token entries Cedar needs to " +
			"select upstream-derived claims. Configure spec.authServerConfig.upstreamProviders " +
			"with at least one upstream IDP, or remove authServerConfig if clients will " +
			"present IdP tokens directly."
		return rejectAuthzAdmission(ctx, vmcp, statusManager,
			"authz configured without an upstream IDP; rejecting VirtualMCPServer",
			mcpv1beta1.ConditionReasonAuthzRequiresUpstream,
			message,
			"authz configured without an upstream IDP",
		)
	}

	// If the user has set primaryUpstreamProvider explicitly (either on the
	// canonical spec.authServerConfig location or on the deprecated
	// spec.incomingAuth.authzConfig.inline location), the name must resolve to
	// one of the declared upstreams after normalization on both sides. A
	// mismatch would cause Cedar to deny every request at runtime — fail loudly
	// at admission instead.
	explicitProvider, fromDeprecated := vmcp.ExplicitPrimaryUpstreamProvider()
	if explicitProvider != "" {
		r.emitPrimaryUpstreamProviderDeprecatedEvent(vmcp, fromDeprecated)
	}
	if explicitProvider != "" {
		resolved := authserver.ResolveUpstreamName(explicitProvider)
		matched := slices.ContainsFunc(
			vmcp.Spec.AuthServerConfig.UpstreamProviders,
			func(up mcpv1beta1.UpstreamProviderConfig) bool {
				return authserver.ResolveUpstreamName(up.Name) == resolved
			},
		)
		if !matched {
			message := fmt.Sprintf(
				"primaryUpstreamProvider=%q does not match any upstream declared on "+
					"spec.authServerConfig.upstreamProviders. Set primaryUpstreamProvider "+
					"to one of the configured upstream names, or leave it empty to default "+
					"to the first upstream.",
				explicitProvider,
			)
			return rejectAuthzAdmission(ctx, vmcp, statusManager,
				"authz primaryUpstreamProvider does not match any upstream; rejecting VirtualMCPServer",
				mcpv1beta1.ConditionReasonAuthzUpstreamUnknown,
				message,
				fmt.Sprintf("authz primaryUpstreamProvider %q does not match any configured upstream", explicitProvider),
				"primaryUpstreamProvider", explicitProvider,
			)
		}
	}

	// Valid configuration. When multiple upstreams are declared AND the user has
	// not pinned a choice via primaryUpstreamProvider, surface an advisory naming
	// the auto-selected upstream so the operator can reorder or set the explicit
	// field. Otherwise — single upstream, or an explicit choice that disambiguates
	// the multi-upstream case — ensure any stale warning is cleared.
	if len(vmcp.Spec.AuthServerConfig.UpstreamProviders) > 1 && explicitProvider == "" {
		selected := vmcp.Spec.AuthServerConfig.UpstreamProviders[0].Name
		statusManager.SetCondition(
			mcpv1beta1.ConditionTypeAuthzUpstreamSelectionWarning,
			mcpv1beta1.ConditionReasonAuthzUpstreamAutoSelected,
			fmt.Sprintf(
				"multiple upstreamProviders configured; Cedar policies will evaluate "+
					"claims from the first upstream (%q). If another upstream should be "+
					"authoritative, set spec.incomingAuth.authzConfig.inline."+
					"primaryUpstreamProvider explicitly, or remove or reorder the list.",
				selected,
			),
			metav1.ConditionTrue,
		)
	} else {
		statusManager.RemoveConditionsWithPrefix(mcpv1beta1.ConditionTypeAuthzUpstreamSelectionWarning, []string{})
	}

	return nil
}

// handleSpecValidationError checks whether err is a SpecValidationError (user must fix the spec).
// If so, it applies the already-set status conditions and returns nil (no requeue).
// Otherwise it returns the original error unchanged for normal requeue handling.
func (r *VirtualMCPServerReconciler) handleSpecValidationError(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
	err error,
) error {
	var specErr *SpecValidationError
	if !stderrors.As(err, &specErr) {
		return err
	}
	ctxLogger := log.FromContext(ctx)
	if applyErr := r.applyStatusUpdates(ctx, vmcp, statusManager); applyErr != nil {
		ctxLogger.Error(applyErr, "Failed to apply status updates after spec validation error")
		return applyErr
	}
	return nil
}

// validateGroupRef validates that the referenced MCPGroup exists and is ready
func (r *VirtualMCPServerReconciler) validateGroupRef(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) error {
	ctxLogger := log.FromContext(ctx)

	// Validate GroupRef exists
	mcpGroup := &mcpv1beta1.MCPGroup{}
	err := r.Get(ctx, types.NamespacedName{
		Name:      vmcp.ResolveGroupName(),
		Namespace: vmcp.Namespace,
	}, mcpGroup)

	if errors.IsNotFound(err) {
		message := fmt.Sprintf("Referenced MCPGroup %s not found", vmcp.ResolveGroupName())
		statusManager.SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed)
		statusManager.SetMessage(message)
		statusManager.SetGroupRefValidatedCondition(
			mcpv1beta1.ConditionReasonVirtualMCPServerGroupRefNotFound,
			message,
			metav1.ConditionFalse,
		)
		statusManager.SetObservedGeneration(vmcp.Generation)
		return err
	} else if err != nil {
		ctxLogger.Error(err, "Failed to get MCPGroup")
		return err
	}

	// Check if MCPGroup is ready
	if mcpGroup.Status.Phase != mcpv1beta1.MCPGroupPhaseReady {
		message := fmt.Sprintf("Referenced MCPGroup %s is not ready (phase: %s)",
			vmcp.ResolveGroupName(), mcpGroup.Status.Phase)
		statusManager.SetPhase(mcpv1beta1.VirtualMCPServerPhasePending)
		statusManager.SetMessage(message)
		statusManager.SetGroupRefValidatedCondition(
			mcpv1beta1.ConditionReasonVirtualMCPServerGroupRefNotReady,
			message,
			metav1.ConditionFalse,
		)
		statusManager.SetObservedGeneration(vmcp.Generation)
		// Requeue to check again later
		return fmt.Errorf("MCPGroup %s is not ready", vmcp.ResolveGroupName())
	}

	// GroupRef is valid and ready
	statusManager.SetGroupRefValidatedCondition(
		mcpv1beta1.ConditionReasonVirtualMCPServerGroupRefValid,
		fmt.Sprintf("MCPGroup %s is valid and ready", vmcp.ResolveGroupName()),
		metav1.ConditionTrue,
	)
	statusManager.SetObservedGeneration(vmcp.Generation)

	return nil
}

// validateCompositeToolRefs validates that all referenced VirtualMCPCompositeToolDefinition resources exist
func (r *VirtualMCPServerReconciler) validateCompositeToolRefs(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) error {
	ctxLogger := log.FromContext(ctx)

	// If no composite tool refs, nothing to validate
	if len(vmcp.Spec.Config.CompositeToolRefs) == 0 {
		// Set condition to indicate validation passed (no refs to validate)
		statusManager.SetObservedGeneration(vmcp.Generation)
		statusManager.SetCompositeToolRefsValidatedCondition(
			mcpv1beta1.ConditionReasonCompositeToolRefsValid,
			"No composite tool references to validate",
			metav1.ConditionTrue,
		)
		return nil
	}

	// Validate each referenced composite tool definition exists
	for i := range vmcp.Spec.Config.CompositeToolRefs {
		ref := &vmcp.Spec.Config.CompositeToolRefs[i]
		compositeToolDef := &mcpv1beta1.VirtualMCPCompositeToolDefinition{}
		err := r.Get(ctx, types.NamespacedName{
			Name:      ref.Name,
			Namespace: vmcp.Namespace,
		}, compositeToolDef)

		if errors.IsNotFound(err) {
			message := fmt.Sprintf("Referenced VirtualMCPCompositeToolDefinition %s not found", ref.Name)
			statusManager.SetObservedGeneration(vmcp.Generation)
			statusManager.SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed)
			statusManager.SetMessage(message)
			statusManager.SetCompositeToolRefsValidatedCondition(
				mcpv1beta1.ConditionReasonCompositeToolRefNotFound,
				message,
				metav1.ConditionFalse,
			)
			return err
		} else if err != nil {
			ctxLogger.Error(err, "Failed to get VirtualMCPCompositeToolDefinition", "name", ref.Name)
			return err
		}

		// Check that the composite tool definition is validated and valid. Nested
		// output properties that did not decode are checked here too: the error is
		// lost when the spec is copied into the vMCP config, which would ship the
		// tool with those properties silently dropped.
		decodeErr := vmcpconfig.ValidateOutputDecoded("spec", compositeToolDef.Spec.Output)
		if compositeToolDef.Status.ValidationStatus == mcpv1beta1.ValidationStatusInvalid || decodeErr != nil {
			message := fmt.Sprintf("Referenced VirtualMCPCompositeToolDefinition %s is invalid", ref.Name)
			if len(compositeToolDef.Status.ValidationErrors) > 0 {
				message = fmt.Sprintf("%s: %s", message, strings.Join(compositeToolDef.Status.ValidationErrors, "; "))
			} else if decodeErr != nil {
				message = fmt.Sprintf("%s: %s", message, decodeErr)
			}
			statusManager.SetObservedGeneration(vmcp.Generation)
			statusManager.SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed)
			statusManager.SetMessage(message)
			statusManager.SetCompositeToolRefsValidatedCondition(
				mcpv1beta1.ConditionReasonCompositeToolRefInvalid,
				message,
				metav1.ConditionFalse,
			)
			return fmt.Errorf("referenced VirtualMCPCompositeToolDefinition %s is invalid", ref.Name)
		}

		// If ValidationStatus is Unknown, we still allow it (validation might be in progress)
		// but log a warning
		if compositeToolDef.Status.ValidationStatus == mcpv1beta1.ValidationStatusUnknown {
			ctxLogger.V(1).Info("Referenced composite tool definition validation status is Unknown, proceeding",
				"name", ref.Name, "namespace", vmcp.Namespace)
		}
	}

	// All composite tool refs are valid
	statusManager.SetObservedGeneration(vmcp.Generation)
	statusManager.SetCompositeToolRefsValidatedCondition(
		mcpv1beta1.ConditionReasonCompositeToolRefsValid,
		fmt.Sprintf("All %d composite tool references are valid", len(vmcp.Spec.Config.CompositeToolRefs)),
		metav1.ConditionTrue,
	)

	return nil
}

// validateAndUpdatePodTemplateStatus validates the PodTemplateSpec and uses StatusManager to collect
// status changes. Returns true if validation passes, false otherwise.
// The caller is responsible for applying status updates via applyStatusUpdates().
func (r *VirtualMCPServerReconciler) validateAndUpdatePodTemplateStatus(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) bool {
	ctxLogger := log.FromContext(ctx)

	// Only validate if PodTemplateSpec is provided
	if vmcp.Spec.PodTemplateSpec == nil || vmcp.Spec.PodTemplateSpec.Raw == nil {
		// No PodTemplateSpec provided, validation passes
		return true
	}

	_, err := ctrlutil.NewPodTemplateSpecBuilder(vmcp.Spec.PodTemplateSpec, "vmcp")
	if err != nil {
		// Record event for invalid PodTemplateSpec
		if r.Recorder != nil {
			r.Recorder.Eventf(vmcp, nil, corev1.EventTypeWarning, "InvalidPodTemplateSpec", "ValidatePodTemplateSpec",
				"Failed to parse PodTemplateSpec: %v. Deployment blocked until PodTemplateSpec is fixed.", err)
		}

		// Use StatusManager to collect status changes
		statusManager.SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed)
		statusManager.SetMessage(fmt.Sprintf("Invalid PodTemplateSpec: %v", err))
		statusManager.SetCondition(
			mcpv1beta1.ConditionTypeVirtualMCPServerPodTemplateSpecValid,
			mcpv1beta1.ConditionReasonVirtualMCPServerPodTemplateSpecInvalid,
			fmt.Sprintf("Failed to parse PodTemplateSpec: %v. Deployment blocked until fixed.", err),
			metav1.ConditionFalse,
		)
		statusManager.SetObservedGeneration(vmcp.Generation)

		ctxLogger.Error(err, "PodTemplateSpec validation failed")
		return false
	}

	// Use StatusManager to collect status changes for valid PodTemplateSpec
	statusManager.SetCondition(
		mcpv1beta1.ConditionTypeVirtualMCPServerPodTemplateSpecValid,
		mcpv1beta1.ConditionReasonVirtualMCPServerPodTemplateSpecValid,
		"PodTemplateSpec is valid",
		metav1.ConditionTrue,
	)
	statusManager.SetObservedGeneration(vmcp.Generation)

	return true
}

// ensureAllResources ensures all Kubernetes resources for the VirtualMCPServer.
// telemetryCfg is the already-fetched MCPTelemetryConfig (nil when not referenced),
// passed through from handleConfigRefs to avoid redundant API calls.
// Returns a ctrl.Result with RequeueAfter when the controller should retry later
// (e.g., waiting for EmbeddingServer readiness), and an error for failures.
func (r *VirtualMCPServerReconciler) ensureAllResources(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	telemetryCfg *mcpv1beta1.MCPTelemetryConfig,
	statusManager virtualmcpserverstatus.StatusManager,
) (ctrl.Result, error) {
	ctxLogger := log.FromContext(ctx)

	// Validate secret references before creating resources.
	// This catches configuration errors early, providing faster feedback than waiting for pod startup failures.
	if err := r.ensureAuthSecretsValid(ctx, vmcp, statusManager); err != nil {
		return ctrl.Result{}, err
	}

	// Check EmbeddingServer readiness before proceeding to Deployment.
	// RequeueAfter provides a safety net in case the Watches() events
	// are missed (e.g., EmbeddingServer controller not running).
	esURL, err := r.isEmbeddingServerReady(ctx, vmcp)
	if err != nil {
		return ctrl.Result{}, err
	}
	// EmbeddingServer is configured but not yet ready — requeue
	if esURL == nil && vmcp.Spec.EmbeddingServerRef != nil {
		statusManager.SetPhase(mcpv1beta1.VirtualMCPServerPhasePending)
		statusManager.SetMessage("Waiting for EmbeddingServer to become ready")
		statusManager.SetEmbeddingServerReadyCondition(
			mcpv1beta1.ConditionReasonEmbeddingServerNotReady,
			"EmbeddingServer is not yet ready",
			metav1.ConditionFalse,
		)
		return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
	}

	// If an embedding server is configured and ready, set the condition
	if esURL != nil {
		statusManager.SetEmbeddingServerReadyCondition(
			mcpv1beta1.ConditionReasonEmbeddingServerReady,
			"EmbeddingServer is ready",
			metav1.ConditionTrue,
		)
	}

	// List workloads once and pass to functions that need them
	// This ensures consistency - all functions use the same workload list
	// rather than listing at different times which could yield different results
	// Same-named objects of different kinds are resolved here exactly as the
	// vMCP resolves them, so per-backend config never reaches a skipped object.
	workloadNames, nameConflicts, err := workloads.ListGroupWorkloads(
		ctx, r.Client, vmcp.Namespace, vmcp.ResolveGroupName())
	if err != nil {
		ctxLogger.Error(err, "Failed to list workloads in group")
		return ctrl.Result{}, fmt.Errorf("failed to list workloads in group: %w", err)
	}
	setBackendNameConflictCondition(statusManager, nameConflicts)

	// Ensure RBAC resources
	if err := r.ensureRBACResources(ctx, vmcp); err != nil {
		ctxLogger.Error(err, "Failed to ensure RBAC resources")
		return ctrl.Result{}, err
	}

	// Ensure HMAC secret for session token binding (Session Management V2)
	if err := r.ensureHMACSecret(ctx, vmcp); err != nil {
		ctxLogger.Error(err, "Failed to ensure HMAC secret")
		return ctrl.Result{}, err
	}

	// Ensure vmcp Config ConfigMap.
	// A SpecValidationError is returned as is: reconcileResources applies the
	// status it describes and ends the reconcile without requeue. Do not proceed
	// to ensureDeployment — the ConfigMap was not created/updated.
	if err := r.ensureVmcpConfigConfigMap(ctx, vmcp, workloadNames, telemetryCfg, statusManager); err != nil {
		var specErr *SpecValidationError
		if !stderrors.As(err, &specErr) {
			ctxLogger.Error(err, "Failed to ensure vmcp Config ConfigMap")
		}
		return ctrl.Result{}, err
	}

	// Ensure Deployment
	if result, err := r.ensureDeployment(ctx, vmcp, telemetryCfg, workloadNames); err != nil {
		return ctrl.Result{}, err
	} else if result.RequeueAfter > 0 {
		return result, nil
	}

	// Ensure Service
	if result, err := r.ensureService(ctx, vmcp); err != nil {
		return ctrl.Result{}, err
	} else if result.RequeueAfter > 0 {
		return result, nil
	}

	// Update service URL in status
	r.ensureServiceURL(vmcp, statusManager)
	return ctrl.Result{}, nil
}

// ensureAuthSecretsValid validates secret references and the authz ConfigMap reference
// (when configured), and sets the AuthConfigured condition. Catches configuration errors
// early so the user gets a status-level diagnostic instead of an opaque conversion error
// or, worse, a silently degraded runtime.
func (r *VirtualMCPServerReconciler) ensureAuthSecretsValid(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) error {
	ctxLogger := log.FromContext(ctx)

	if err := r.validateSecretReferences(ctx, vmcp); err != nil {
		ctxLogger.Error(err, "Secret validation failed")
		statusManager.SetAuthConfiguredCondition(
			mcpv1beta1.ConditionReasonAuthInvalid,
			fmt.Sprintf("Authentication configuration is invalid: %v", err),
			metav1.ConditionFalse,
		)
		statusManager.SetObservedGeneration(vmcp.Generation)
		if r.Recorder != nil {
			r.Recorder.Eventf(vmcp, nil, corev1.EventTypeWarning, "SecretValidationFailed", "ValidateSecrets",
				"Secret validation failed: %v", err)
		}
		return err
	}

	if err := r.validateAuthzConfigMapRef(ctx, vmcp); err != nil {
		ctxLogger.Error(err, "Authz ConfigMap validation failed")
		reason := mcpv1beta1.ConditionReasonAuthzConfigMapInvalid
		eventReason := "AuthzConfigMapInvalid"
		if errors.IsNotFound(err) {
			reason = mcpv1beta1.ConditionReasonAuthzConfigMapNotFound
			eventReason = "AuthzConfigMapNotFound"
		}
		statusManager.SetAuthConfiguredCondition(
			reason,
			fmt.Sprintf("Authorization ConfigMap is invalid: %v", err),
			metav1.ConditionFalse,
		)
		statusManager.SetObservedGeneration(vmcp.Generation)
		if r.Recorder != nil {
			r.Recorder.Eventf(vmcp, nil, corev1.EventTypeWarning, eventReason, "ValidateAuthzConfigMap",
				"Authz ConfigMap validation failed: %v", err)
		}
		return err
	}

	statusManager.SetAuthConfiguredCondition(
		mcpv1beta1.ConditionReasonAuthValid,
		"Authentication configuration is valid",
		metav1.ConditionTrue,
	)
	statusManager.SetObservedGeneration(vmcp.Generation)
	return nil
}

// ensureRBACResources ensures RBAC resources for VirtualMCPServer.
// RBAC resources are created in all modes (discovered and inline) to support:
// - Backend discovery (discovered mode only)
// - Status reporting via K8sReporter (all modes)
//
// When a custom ServiceAccount is provided, RBAC creation is skipped.
//
// Uses the RBAC client (pkg/kubernetes/rbac) which creates or updates RBAC resources
// automatically during operator upgrades.
func (r *VirtualMCPServerReconciler) ensureRBACResources(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
) error {
	// If a service account is specified, we don't need to create one
	if vmcp.Spec.ServiceAccount != nil {
		return nil
	}

	rbacClient := rbac.NewClient(r.Client, r.Scheme)
	serviceAccountName := vmcpServiceAccountName(vmcp.Name)

	// Select RBAC rules based on outgoing auth mode
	// - inline mode: Minimal permissions (read own spec + update status)
	// - discovered mode: Full permissions (read secrets, configmaps, MCP resources + update status)
	rules := func() []rbacv1.PolicyRule {
		if outgoingAuthSource(vmcp) == OutgoingAuthSourceInline {
			// inline mode uses minimal permissions (no secret/configmap access)
			return vmcpInlineRBACRules
		}
		// discovered mode (default)
		return vmcpDiscoveredRBACRules
	}()

	// Ensure Role with appropriate permissions based on mode
	_, err := rbacClient.EnsureRBACResources(ctx, rbac.EnsureRBACResourcesParams{
		Name:             serviceAccountName,
		Namespace:        vmcp.Namespace,
		Rules:            rules,
		Owner:            vmcp,
		ImagePullSecrets: r.imagePullSecretsForVMCP(vmcp),
	})
	return err
}

// imagePullSecretsForVMCP returns the image pull secrets the operator will set
// on the workload's PodSpec and ServiceAccount: the merge of cluster-wide
// chart defaults (from r.ImagePullSecretsDefaults) with vmcp.Spec.ImagePullSecrets.
// CR-level entries win on name collisions; chart-level entries are appended
// additively. Returns nil when both inputs are empty.
//
// Note: the live Deployment.Spec.Template.Spec.ImagePullSecrets is the
// strategic-merge union of this list with anything the user supplied under
// spec.podTemplateSpec.spec.imagePullSecrets — see imagePullSecretsNeedsUpdate
// for how drift is detected without comparing the live field directly.
func (r *VirtualMCPServerReconciler) imagePullSecretsForVMCP(
	vmcp *mcpv1beta1.VirtualMCPServer,
) []corev1.LocalObjectReference {
	return r.ImagePullSecretsDefaults.Merge(vmcp.Spec.ImagePullSecrets)
}

// ensureHMACSecret ensures the HMAC secret exists for session token binding.
// This secret is required when Session Management V2 is enabled.
// The secret is automatically generated with a cryptographically secure random value.
//
// The secret follows this naming pattern: {vmcp-name}-hmac-secret
// and contains a single key: hmac-secret with a 32-byte base64-encoded random value.
func (r *VirtualMCPServerReconciler) ensureHMACSecret(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
) error {
	ctxLogger := log.FromContext(ctx)

	secretName := fmt.Sprintf("%s-hmac-secret", vmcp.Name)
	secret := &corev1.Secret{}
	err := r.Get(ctx, types.NamespacedName{Name: secretName, Namespace: vmcp.Namespace}, secret)

	if errors.IsNotFound(err) {
		// Generate a cryptographically secure 32-byte HMAC secret
		hmacSecret, err := generateHMACSecret()
		if err != nil {
			ctxLogger.Error(err, "Failed to generate HMAC secret")
			if r.Recorder != nil {
				r.Recorder.Eventf(vmcp, nil, corev1.EventTypeWarning, "HMACSecretGenerationFailed", "GenerateHMACSecret",
					"Failed to generate HMAC secret: %v", err)
			}
			return fmt.Errorf("failed to generate HMAC secret: %w", err)
		}

		newSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      secretName,
				Namespace: vmcp.Namespace,
				Labels: map[string]string{
					"app.kubernetes.io/name":       "virtualmcpserver",
					"app.kubernetes.io/instance":   vmcp.Name,
					"app.kubernetes.io/component":  "session-security",
					"app.kubernetes.io/managed-by": "toolhive-operator",
				},
				Annotations: map[string]string{
					"toolhive.stacklok.dev/purpose": "hmac-secret-for-session-token-binding",
				},
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{
				"hmac-secret": []byte(hmacSecret),
			},
		}

		// Set VirtualMCPServer as owner so secret is automatically deleted when VMCP is deleted
		if err := controllerutil.SetControllerReference(vmcp, newSecret, r.Scheme); err != nil {
			ctxLogger.Error(err, "Failed to set controller reference for HMAC secret")
			return fmt.Errorf("failed to set controller reference: %w", err)
		}

		ctxLogger.Info("Creating HMAC secret for session token binding", "Secret.Name", secretName)
		if err := r.Create(ctx, newSecret); err != nil {
			ctxLogger.Error(err, "Failed to create HMAC secret")
			if r.Recorder != nil {
				r.Recorder.Eventf(vmcp, nil, corev1.EventTypeWarning, "HMACSecretCreationFailed", "CreateHMACSecret",
					"Failed to create HMAC secret: %v", err)
			}
			return fmt.Errorf("failed to create HMAC secret: %w", err)
		}

		// Record success event
		if r.Recorder != nil {
			r.Recorder.Eventf(vmcp, nil, corev1.EventTypeNormal, "HMACSecretCreated", "CreateHMACSecret",
				"HMAC secret created for session token binding")
		}
		return nil
	} else if err != nil {
		ctxLogger.Error(err, "Failed to get HMAC secret")
		return fmt.Errorf("failed to get HMAC secret: %w", err)
	}

	// Secret exists - validate ownership and structure before accepting it
	if err := r.validateHMACSecret(ctx, vmcp, secret); err != nil {
		ctxLogger.Error(err, "Existing HMAC secret is invalid", "Secret.Name", secretName)
		if r.Recorder != nil {
			r.Recorder.Eventf(vmcp, nil, corev1.EventTypeWarning, "HMACSecretValidationFailed", "ValidateHMACSecret",
				"Existing HMAC secret validation failed: %v", err)
		}
		return fmt.Errorf("existing HMAC secret validation failed: %w", err)
	}

	return nil
}

// validateHMACSecret validates that an existing HMAC secret has the correct ownership,
// structure, and content. This prevents accepting stale, malformed, or attacker-controlled
// secrets that could weaken session token signing or cause pod startup failures.
func (*VirtualMCPServerReconciler) validateHMACSecret(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	secret *corev1.Secret,
) error {
	ctxLogger := log.FromContext(ctx)

	// Verify the secret is owned by this VirtualMCPServer
	// This prevents accepting secrets created by other actors
	isOwned := false
	for _, ownerRef := range secret.OwnerReferences {
		if ownerRef.UID == vmcp.UID &&
			ownerRef.Kind == "VirtualMCPServer" &&
			ownerRef.Name == vmcp.Name {
			isOwned = true
			break
		}
	}
	if !isOwned {
		return fmt.Errorf("secret is not owned by VirtualMCPServer %s/%s", vmcp.Namespace, vmcp.Name)
	}

	// Verify the hmac-secret key exists
	hmacSecretData, exists := secret.Data["hmac-secret"]
	if !exists {
		return fmt.Errorf("secret missing required 'hmac-secret' key")
	}

	// Verify it's valid base64 and decodes to exactly 32 bytes
	hmacSecretBase64 := string(hmacSecretData)
	if hmacSecretBase64 == "" {
		return fmt.Errorf("hmac-secret is empty")
	}

	decoded, err := base64.StdEncoding.DecodeString(hmacSecretBase64)
	if err != nil {
		return fmt.Errorf("hmac-secret is not valid base64: %w", err)
	}

	if len(decoded) != 32 {
		return fmt.Errorf("hmac-secret must be exactly 32 bytes, got %d bytes", len(decoded))
	}

	// Verify it's not all zeros (would indicate a weak/predictable key)
	allZeros := true
	for _, b := range decoded {
		if b != 0 {
			allZeros = false
			break
		}
	}
	if allZeros {
		return fmt.Errorf("hmac-secret is all zeros (weak key)")
	}

	ctxLogger.V(1).Info("HMAC secret validation passed", "Secret.Name", secret.Name)
	return nil
}

// getVmcpConfigChecksum fetches the vmcp Config ConfigMap checksum annotation.
// This is used to trigger deployment rollouts when the configuration changes.
//
// Note: VirtualMCPServer uses a custom ConfigMap naming pattern ("{name}-vmcp-config")
// instead of the standard "{name}-runconfig" pattern, so it cannot use the shared
// checksum.RunConfigChecksumFetcher. However, it follows the same validation logic
// and uses the same annotation constant for consistency.
func (r *VirtualMCPServerReconciler) getVmcpConfigChecksum(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
) (string, error) {
	if vmcp == nil {
		return "", fmt.Errorf("vmcp cannot be nil")
	}

	configMapName := vmcpConfigMapName(vmcp.Name)
	configMap := &corev1.ConfigMap{}
	err := r.Get(ctx, types.NamespacedName{
		Name:      configMapName,
		Namespace: vmcp.Namespace,
	}, configMap)

	if err != nil {
		// Preserve error type for IsNotFound checks
		return "", fmt.Errorf("failed to get vmcp Config ConfigMap %s/%s: %w",
			vmcp.Namespace, configMapName, err)
	}

	// Use the standard checksum annotation constant for consistency
	checksumValue, ok := configMap.Annotations[checksum.ContentChecksumAnnotation]
	if !ok {
		return "", fmt.Errorf("vmcp Config ConfigMap %s/%s missing %s annotation",
			vmcp.Namespace, configMapName, checksum.ContentChecksumAnnotation)
	}

	if checksumValue == "" {
		return "", fmt.Errorf("vmcp Config ConfigMap %s/%s has empty %s annotation",
			vmcp.Namespace, configMapName, checksum.ContentChecksumAnnotation)
	}

	return checksumValue, nil
}

// ensureDeployment ensures the Deployment exists and is up to date
//
//nolint:unparam // ctrl.Result needed for ConfigMap not found case (RequeueAfter)
func (r *VirtualMCPServerReconciler) ensureDeployment(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	telemetryCfg *mcpv1beta1.MCPTelemetryConfig,
	typedWorkloads []workloads.TypedWorkload,
) (ctrl.Result, error) {
	ctxLogger := log.FromContext(ctx)

	// Fetch vmcp Config ConfigMap checksum to include in pod template annotations
	vmcpConfigChecksum, err := r.getVmcpConfigChecksum(ctx, vmcp)
	if err != nil {
		if errors.IsNotFound(err) {
			ctxLogger.Info("vmcp Config ConfigMap not found yet, will retry",
				"vmcp", vmcp.Name, "namespace", vmcp.Namespace)
			return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
		}
		ctxLogger.Error(err, "Failed to get vmcp Config checksum")
		return ctrl.Result{}, err
	}

	// Fetch the selected inline auth-server CA content checksum. This is intentionally
	// computed from the current ConfigMaps so both rollout and drift detection use
	// the same value.
	caBundleChecksum, err := ctrlutil.EmbeddedAuthServerConfigMapChecksumForConfig(
		ctx, r.Client, vmcp.Namespace, vmcp.Spec.AuthServerConfig)
	if err != nil {
		// runAuthValidations gates this path, so a terminal bundle error should
		// not reach here. Stop rather than requeue if one does: retrying cannot
		// fix malformed content, and the validation above has already recorded it.
		var invalidCABundleErr *ctrlutil.InvalidCABundleError
		if stderrors.As(err, &invalidCABundleErr) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	deployment := &appsv1.Deployment{}
	err = r.Get(ctx, types.NamespacedName{Name: vmcp.Name, Namespace: vmcp.Namespace}, deployment)

	if errors.IsNotFound(err) {
		return r.createDeployment(ctx, vmcp, telemetryCfg, typedWorkloads, vmcpConfigChecksum, caBundleChecksum)
	}
	if err != nil {
		ctxLogger.Error(err, "Failed to get Deployment")
		return ctrl.Result{}, err
	}
	if err := ownership.RequireControlledBy(deployment, vmcp); err != nil {
		return ctrl.Result{}, err
	}

	if r.deploymentNeedsUpdate(ctx, deployment, vmcp, vmcpConfigChecksum, caBundleChecksum, telemetryCfg, typedWorkloads) {
		return r.updateDeployment(ctx, vmcp, deployment, telemetryCfg, typedWorkloads, vmcpConfigChecksum, caBundleChecksum)
	}

	return ctrl.Result{}, nil
}

func (r *VirtualMCPServerReconciler) createDeployment(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	telemetryCfg *mcpv1beta1.MCPTelemetryConfig,
	typedWorkloads []workloads.TypedWorkload,
	vmcpConfigChecksum, caBundleChecksum string,
) (ctrl.Result, error) {
	ctxLogger := log.FromContext(ctx)
	dep := r.deploymentForVirtualMCPServer(ctx, vmcp, vmcpConfigChecksum, caBundleChecksum, telemetryCfg, typedWorkloads)
	if dep == nil {
		return ctrl.Result{}, fmt.Errorf("failed to create Deployment object")
	}
	ctxLogger.Info("Creating a new Deployment", "Deployment.Namespace", dep.Namespace, "Deployment.Name", dep.Name)
	if err := r.Create(ctx, dep); err != nil {
		ctxLogger.Error(err, "Failed to create new Deployment")
		if r.Recorder != nil {
			r.Recorder.Eventf(vmcp, nil, corev1.EventTypeWarning, "DeploymentCreationFailed", "CreateDeployment",
				"Failed to create Deployment: %v", err)
		}
		return ctrl.Result{}, err
	}
	if r.Recorder != nil {
		r.Recorder.Eventf(vmcp, nil, corev1.EventTypeNormal, "DeploymentCreated", "CreateDeployment",
			"Deployment created successfully")
	}
	return ctrl.Result{}, nil
}

func (r *VirtualMCPServerReconciler) updateDeployment(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	deployment *appsv1.Deployment,
	telemetryCfg *mcpv1beta1.MCPTelemetryConfig,
	typedWorkloads []workloads.TypedWorkload,
	vmcpConfigChecksum, caBundleChecksum string,
) (ctrl.Result, error) {
	ctxLogger := log.FromContext(ctx)
	newDeployment := r.deploymentForVirtualMCPServer(ctx, vmcp, vmcpConfigChecksum, caBundleChecksum, telemetryCfg, typedWorkloads)
	if newDeployment == nil {
		return ctrl.Result{}, fmt.Errorf("failed to create updated Deployment object")
	}
	newDeployment.Spec.Template.Annotations = ctrlutil.PreserveKubectlRestartedAt(
		newDeployment.Spec.Template.Annotations, deployment.Spec.Template.Annotations)
	deployment.Spec.Template = newDeployment.Spec.Template
	deployment.Labels = newDeployment.Labels
	deployment.Annotations = mergeDeploymentAnnotations(newDeployment.Annotations, deployment.Annotations)
	if newDeployment.Spec.Replicas != nil {
		deployment.Spec.Replicas = newDeployment.Spec.Replicas
	}
	ctxLogger.Info("Updating Deployment", "Deployment.Namespace", deployment.Namespace, "Deployment.Name", deployment.Name)
	if err := r.Update(ctx, deployment); err != nil {
		ctxLogger.Error(err, "Failed to update Deployment")
		if r.Recorder != nil {
			r.Recorder.Eventf(vmcp, nil, corev1.EventTypeWarning, "DeploymentUpdateFailed", "UpdateDeployment",
				"Failed to update Deployment: %v", err)
		}
		return ctrl.Result{}, err
	}
	if r.Recorder != nil {
		r.Recorder.Eventf(vmcp, nil, corev1.EventTypeNormal, "DeploymentUpdated", "UpdateDeployment",
			"Deployment updated, rolling out new configuration")
	}
	return ctrl.Result{}, nil
}

// ensureService ensures the Service exists and is up to date
//
//nolint:unparam // ctrl.Result kept for consistency with ensureDeployment signature
func (r *VirtualMCPServerReconciler) ensureService(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
) (ctrl.Result, error) {
	ctxLogger := log.FromContext(ctx)

	serviceName := vmcpServiceName(vmcp.Name)
	service := &corev1.Service{}
	err := r.Get(ctx, types.NamespacedName{Name: serviceName, Namespace: vmcp.Namespace}, service)

	if errors.IsNotFound(err) {
		svc := r.serviceForVirtualMCPServer(ctx, vmcp)
		if svc == nil {
			return ctrl.Result{}, fmt.Errorf("failed to create Service object")
		}
		ctxLogger.Info("Creating a new Service", "Service.Namespace", svc.Namespace, "Service.Name", svc.Name)
		if err := r.Create(ctx, svc); err != nil {
			ctxLogger.Error(err, "Failed to create new Service")
			// Record event for service creation failure
			if r.Recorder != nil {
				r.Recorder.Eventf(vmcp, nil, corev1.EventTypeWarning, "ServiceCreationFailed", "CreateService",
					"Failed to create Service: %v", err)
			}
			return ctrl.Result{}, err
		}
		// Record event for successful service creation
		if r.Recorder != nil {
			r.Recorder.Eventf(vmcp, nil, corev1.EventTypeNormal, "ServiceCreated", "CreateService",
				"Service %s created successfully", serviceName)
		}
		// Return empty result to continue with rest of reconciliation
		return ctrl.Result{}, nil
	} else if err != nil {
		ctxLogger.Error(err, "Failed to get Service")
		return ctrl.Result{}, err
	}
	if err := ownership.RequireControlledBy(service, vmcp); err != nil {
		return ctrl.Result{}, err
	}

	// Service exists - check if it needs to be updated
	// serviceNeedsUpdate compares ports, type, labels, and annotations
	if r.serviceNeedsUpdate(service, vmcp) {
		newService := r.serviceForVirtualMCPServer(ctx, vmcp)
		if newService == nil {
			return ctrl.Result{}, fmt.Errorf("failed to create updated Service object")
		}

		// Selective field update strategy for Service:
		// - Update Spec.Ports: Modify exposed ports
		// - Update Spec.Type: Change service type (ClusterIP, NodePort, LoadBalancer)
		// - Update Labels: For selectors and queries
		// - Update Annotations: For metadata and tooling
		// - Preserve Spec.ClusterIP: Immutable field, cannot be changed
		// - Preserve Spec.HealthCheckNodePort: Set by cloud provider for LoadBalancer
		// - Preserve ResourceVersion, UID: Required for optimistic concurrency control
		// - Merge (not replace) Labels/Annotations: preserve keys written by external
		//   controllers (e.g. GKE NEG's cloud.google.com/* annotations) while applying
		//   the operator-owned values; a wholesale replace would strip them and race the
		//   concurrent writer.
		service.Spec.Ports = newService.Spec.Ports
		service.Spec.Type = newService.Spec.Type
		service.Spec.SessionAffinity = newService.Spec.SessionAffinity
		service.Labels = ctrlutil.MergeLabels(newService.Labels, service.Labels)
		service.Annotations = ctrlutil.MergeAnnotations(newService.Annotations, service.Annotations)

		ctxLogger.Info("Updating Service", "Service.Namespace", service.Namespace, "Service.Name", service.Name)
		if err := r.Update(ctx, service); err != nil {
			ctxLogger.Error(err, "Failed to update Service")
			return ctrl.Result{}, err
		}
		// Return empty result to continue with rest of reconciliation
		return ctrl.Result{}, nil
	}

	return ctrl.Result{}, nil
}

// ensureServiceURL ensures the service URL is set in the status
func (*VirtualMCPServerReconciler) ensureServiceURL(
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) {
	if vmcp.Status.URL == "" {
		serviceURL := createVmcpServiceURL(vmcp.Name, vmcp.Namespace, vmcpDefaultPort)
		statusManager.SetURL(serviceURL)
	}
}

// deploymentNeedsUpdate checks if the deployment needs to be updated
func (r *VirtualMCPServerReconciler) deploymentNeedsUpdate(
	ctx context.Context,
	deployment *appsv1.Deployment,
	vmcp *mcpv1beta1.VirtualMCPServer,
	vmcpConfigChecksum string,
	caBundleChecksum string,
	telemetryCfg *mcpv1beta1.MCPTelemetryConfig,
	typedWorkloads []workloads.TypedWorkload,
) bool {
	if deployment == nil || vmcp == nil {
		return true
	}

	if len(deployment.Spec.Template.Spec.Containers) == 0 {
		return true
	}

	if r.containerNeedsUpdate(ctx, deployment, vmcp, telemetryCfg, typedWorkloads) {
		return true
	}

	if r.deploymentMetadataNeedsUpdate(deployment, vmcp) {
		return true
	}

	if r.podTemplateMetadataNeedsUpdate(deployment, vmcp, vmcpConfigChecksum, caBundleChecksum) {
		return true
	}

	if r.podTemplateSpecNeedsUpdate(ctx, deployment, vmcp, typedWorkloads) {
		return true
	}

	if r.imagePullSecretsNeedsUpdate(ctx, deployment, vmcp) {
		return true
	}

	_, _, expectedVolumesHash, err := r.buildPodVolumesForVmcp(ctx, vmcp, telemetryCfg, typedWorkloads)
	if err != nil {
		log.FromContext(ctx).Error(err, "Failed to build volumes, assuming update needed")
		return true
	}
	if deployment.Annotations[podVolumesHashAnnotation] != expectedVolumesHash {
		return true
	}

	// Check if spec.replicas has changed. Only compare when spec.replicas is non-nil;
	// nil means hands-off mode (HPA or external controller manages replicas) and the live count is authoritative.
	if vmcp.Spec.Replicas != nil {
		if deployment.Spec.Replicas == nil || *deployment.Spec.Replicas != *vmcp.Spec.Replicas {
			return true
		}
	}

	return false
}

// containerNeedsUpdate checks if the container specification has changed
func (r *VirtualMCPServerReconciler) containerNeedsUpdate(
	ctx context.Context,
	deployment *appsv1.Deployment,
	vmcp *mcpv1beta1.VirtualMCPServer,
	telemetryCfg *mcpv1beta1.MCPTelemetryConfig,
	typedWorkloads []workloads.TypedWorkload,
) bool {
	if deployment == nil || vmcp == nil || len(deployment.Spec.Template.Spec.Containers) == 0 {
		return true
	}

	container, ok := findContainerByName(deployment.Spec.Template.Spec.Containers, vmcpMainContainerName)
	if !ok {
		return true
	}

	// Check if vmcp image has changed
	expectedImage := getVmcpImage()
	if container.Image != expectedImage {
		return true
	}

	// Check if the operator-owned ports have changed
	if ctrlutil.ContainerPortsDrifted(
		container.Ports,
		ctrlutil.ProxyContainerPorts(vmcpDefaultPort, ctrlutil.TLSListenerEnabled(vmcp.Spec.AuthServerConfig)),
		ctrlutil.ProxyContainerPorts(vmcpDefaultPort, true),
	) {
		return true
	}

	// Check if container args have changed (includes --debug flag from logLevel)
	expectedArgs := r.buildContainerArgsForVmcp(vmcp)
	if !reflect.DeepEqual(container.Args, expectedArgs) {
		return true
	}

	// Compare against the fully rendered desired vmcp env (controller env plus
	// spec.podTemplateSpec merges). Semantic equality still treats nil vs
	// pointer-to-zero as different for some API fields, so normalize known
	// defaults before comparing (#6340, #6377).
	expectedEnv, err := r.desiredMainContainerEnv(ctx, vmcp, telemetryCfg, typedWorkloads)
	if err != nil {
		return true // Trigger update to surface the error
	}
	if !envVarsEqual(container.Env, expectedEnv) {
		return true
	}

	// Check if service account has changed
	expectedServiceAccountName := r.serviceAccountNameForVmcp(vmcp)
	currentServiceAccountName := deployment.Spec.Template.Spec.ServiceAccountName
	return currentServiceAccountName != expectedServiceAccountName
}

// deploymentMetadataNeedsUpdate checks if deployment-level metadata has changed
func (*VirtualMCPServerReconciler) deploymentMetadataNeedsUpdate(
	deployment *appsv1.Deployment,
	vmcp *mcpv1beta1.VirtualMCPServer,
) bool {
	if deployment == nil || vmcp == nil {
		return true
	}

	expectedLabels := labelsForVirtualMCPServer(vmcp.Name)
	expectedAnnotations := make(map[string]string)

	// TODO: Add support for ResourceOverrides if needed in the future

	// Check that all expected labels are present with correct values
	// (Allows Kubernetes-managed labels to exist without triggering updates)
	for key, expectedValue := range expectedLabels {
		if actualValue, exists := deployment.Labels[key]; !exists || actualValue != expectedValue {
			return true
		}
	}

	// Check that all expected annotations are present with correct values
	// (Allows Kubernetes-managed annotations like deployment.kubernetes.io/revision to exist)
	for key, expectedValue := range expectedAnnotations {
		if actualValue, exists := deployment.Annotations[key]; !exists || actualValue != expectedValue {
			return true
		}
	}

	return false
}

// podTemplateMetadataNeedsUpdate checks if pod template metadata has changed
func (r *VirtualMCPServerReconciler) podTemplateMetadataNeedsUpdate(
	deployment *appsv1.Deployment,
	vmcp *mcpv1beta1.VirtualMCPServer,
	vmcpConfigChecksum string,
	caBundleChecksum string,
) bool {
	if deployment == nil || vmcp == nil {
		return true
	}

	expectedPodTemplateLabels, expectedPodTemplateAnnotations, err := r.desiredPodTemplateMetadata(
		vmcp, vmcpConfigChecksum, caBundleChecksum,
	)
	if err != nil {
		return true
	}

	// Subset check, not maps.Equal: desired is the fully rendered set
	// (controller labels plus spec.podTemplateSpec merges). Extra live keys
	// such as pod-template-hash or kubectl restartedAt are not drift
	// (statusReportingInterval must not Update, #6340).
	if !ctrlutil.MapIsSubset(expectedPodTemplateLabels, deployment.Spec.Template.Labels) {
		return true
	}

	if !ctrlutil.MapIsSubset(expectedPodTemplateAnnotations, deployment.Spec.Template.Annotations) {
		return true
	}
	if _, expected := expectedPodTemplateAnnotations[ctrlutil.AuthServerConfigMapChecksumAnnotation]; !expected {
		if _, actual := deployment.Spec.Template.Annotations[ctrlutil.AuthServerConfigMapChecksumAnnotation]; actual {
			return true
		}
	}

	return false
}

const vmcpMainContainerName = "vmcp"

// desiredPodTemplateMetadata returns the fully rendered desired pod-template
// labels and annotations: controller-generated metadata plus any keys merged
// from spec.podTemplateSpec. Callers compare this set as a subset of live
// metadata so externally owned extras (pod-template-hash, restartedAt) are
// not treated as drift.
func (r *VirtualMCPServerReconciler) desiredPodTemplateMetadata(
	vmcp *mcpv1beta1.VirtualMCPServer,
	vmcpConfigChecksum string,
	caBundleChecksum string,
) (map[string]string, map[string]string, error) {
	labels, annotations := r.buildPodTemplateMetadata(
		labelsForVirtualMCPServer(vmcp.Name), vmcp, vmcpConfigChecksum, caBundleChecksum,
	)
	// Clone: buildPodTemplateMetadata aliases the caller-owned base label map,
	// and ApplyPodTemplateSpecPatch must not mutate it.
	labels = maps.Clone(labels)
	annotations = maps.Clone(annotations)

	if vmcp.Spec.PodTemplateSpec == nil || len(vmcp.Spec.PodTemplateSpec.Raw) == 0 {
		return labels, annotations, nil
	}

	merged, err := ctrlutil.ApplyPodTemplateSpecPatch(corev1.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{
			Labels:      labels,
			Annotations: annotations,
		},
	}, vmcp.Spec.PodTemplateSpec.Raw)
	if err != nil {
		return nil, nil, err
	}
	return merged.Labels, merged.Annotations, nil
}

// desiredMainContainerEnv returns the fully rendered desired env for the vmcp
// container: buildEnvVarsForVmcp plus any env merged from spec.podTemplateSpec.
func (r *VirtualMCPServerReconciler) desiredMainContainerEnv(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	telemetryCfg *mcpv1beta1.MCPTelemetryConfig,
	typedWorkloads []workloads.TypedWorkload,
) ([]corev1.EnvVar, error) {
	expectedEnv, err := r.buildEnvVarsForVmcp(ctx, vmcp, telemetryCfg, typedWorkloads)
	if err != nil {
		return nil, err
	}

	if vmcp.Spec.PodTemplateSpec == nil || len(vmcp.Spec.PodTemplateSpec.Raw) == 0 {
		return expectedEnv, nil
	}

	merged, err := ctrlutil.ApplyPodTemplateSpecPatch(corev1.PodTemplateSpec{
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name: vmcpMainContainerName,
				Env:  expectedEnv,
			}},
		},
	}, vmcp.Spec.PodTemplateSpec.Raw)
	if err != nil {
		return nil, err
	}

	if container, ok := findContainerByName(merged.Spec.Containers, vmcpMainContainerName); ok {
		return container.Env, nil
	}
	return expectedEnv, nil
}

// envVarsEqual compares container env after normalizing known Kubernetes API
// defaults. equality.Semantic.DeepEqual still treats nil vs pointer-to-zero
// (and "" vs "v1" on ObjectFieldSelector.APIVersion) as different.
func envVarsEqual(live, desired []corev1.EnvVar) bool {
	return equality.Semantic.DeepEqual(normalizeEnvVarsForCompare(live), normalizeEnvVarsForCompare(desired))
}

// normalizeEnvVarsForCompare copies env and collapses known API-server
// defaults so persisted and freshly built representations compare equal.
func normalizeEnvVarsForCompare(env []corev1.EnvVar) []corev1.EnvVar {
	if env == nil {
		return nil
	}
	out := make([]corev1.EnvVar, len(env))
	for i := range env {
		out[i] = *env[i].DeepCopy()
		normalizeEnvVarSource(out[i].ValueFrom)
	}
	return out
}

func normalizeEnvVarSource(src *corev1.EnvVarSource) {
	if src == nil {
		return
	}
	if ref := src.SecretKeyRef; ref != nil && ref.Optional != nil && !*ref.Optional {
		ref.Optional = nil
	}
	if ref := src.ConfigMapKeyRef; ref != nil && ref.Optional != nil && !*ref.Optional {
		ref.Optional = nil
	}
	if ref := src.FileKeyRef; ref != nil && ref.Optional != nil && !*ref.Optional {
		ref.Optional = nil
	}
	if ref := src.FieldRef; ref != nil && ref.APIVersion == "v1" {
		ref.APIVersion = ""
	}
}

// podTemplateSpecNeedsUpdate checks if the user-provided PodTemplateSpec has changed, by
// comparing a SHA256 hash of the raw input against the stored annotation rather than the
// full rendered template (which always differs due to Kubernetes-defaulted fields).
// Symmetric by design (#5818): an absent PodTemplateSpec expects an empty hash, so a stale
// annotation left over after the field is cleared is treated as drift and gets pruned by
// mergeDeploymentAnnotations on the next write, instead of being flagged forever.
func (*VirtualMCPServerReconciler) podTemplateSpecNeedsUpdate(
	ctx context.Context,
	deployment *appsv1.Deployment,
	vmcp *mcpv1beta1.VirtualMCPServer,
	_ []workloads.TypedWorkload,
) bool {
	if deployment == nil || vmcp == nil {
		return true
	}

	expectedHash := ""
	if vmcp.Spec.PodTemplateSpec != nil && len(vmcp.Spec.PodTemplateSpec.Raw) > 0 {
		hash, err := checksum.HashRawJSON(vmcp.Spec.PodTemplateSpec.Raw)
		if err != nil {
			log.FromContext(ctx).Error(err, "Failed to hash PodTemplateSpec, assuming update needed")
			return true
		}
		expectedHash = hash
	}
	return deployment.Annotations[podTemplateSpecHashAnnotation] != expectedHash
}

// mergeDeploymentAnnotations merges desired annotations onto the live ones via
// ctrlutil.MergeAnnotations, then prunes operator-owned hash annotations that
// desired no longer wants — MergeAnnotations otherwise preserves them forever
// once their source field goes empty (#5817, #5818).
//
// ctrlutil.AuthServerConfigMapChecksumAnnotation is included defensively: today
// buildDeploymentMetadataForVmcp only ever writes it onto the pod template
// (see buildPodTemplateMetadata), never onto the Deployment's own annotations,
// so this branch is a no-op in practice. Kept in case that changes.
func mergeDeploymentAnnotations(desired, live map[string]string) map[string]string {
	merged := ctrlutil.MergeAnnotations(desired, live)
	for _, key := range []string{
		imagePullRefsHashAnnotation,
		podTemplateSpecHashAnnotation,
		podVolumesHashAnnotation,
		ctrlutil.AuthServerConfigMapChecksumAnnotation,
	} {
		if _, want := desired[key]; !want {
			delete(merged, key)
		}
	}
	return merged
}

// imagePullSecretsNeedsUpdate detects drift on the desired imagePullSecrets
// list (chart-level defaults merged with vmcp.Spec.ImagePullSecrets) by
// comparing a hash of the desired list against the value stored in
// imagePullRefsHashAnnotation. We cannot compare
// deployment.Spec.Template.Spec.ImagePullSecrets directly because the live
// list is the strategic-merge union with anything the user supplied under
// spec.podTemplateSpec.spec.imagePullSecrets, so a direct equality check
// would either flag spurious drift or miss real changes depending on
// PodTemplateSpec content. PodTemplateSpec drift is covered separately by
// podTemplateSpecNeedsUpdate.
//
// A missing annotation reads as "" via map indexing, which equals an empty
// expected hash — so an absent annotation with an empty desired list is
// correctly the steady state. The write path in ensureDeployment is
// responsible for actually deleting the annotation once it is no longer
// wanted; without that, this comparison would flag drift every reconcile.
func (r *VirtualMCPServerReconciler) imagePullSecretsNeedsUpdate(
	ctx context.Context,
	deployment *appsv1.Deployment,
	vmcp *mcpv1beta1.VirtualMCPServer,
) bool {
	if deployment == nil || vmcp == nil {
		return true
	}

	expectedHash, err := imagePullSecretsHash(r.imagePullSecretsForVMCP(vmcp))
	if err != nil {
		log.FromContext(ctx).Error(err, "Failed to hash imagePullSecrets, assuming update needed")
		return true
	}
	return deployment.Annotations[imagePullRefsHashAnnotation] != expectedHash
}

// serviceNeedsUpdate checks if the service needs to be updated
func (*VirtualMCPServerReconciler) serviceNeedsUpdate(
	service *corev1.Service,
	vmcp *mcpv1beta1.VirtualMCPServer,
) bool {
	if service == nil || vmcp == nil {
		return true
	}

	// Check if the operator-owned ports have changed
	if ctrlutil.ServicePortsDrifted(
		service.Spec.Ports,
		ctrlutil.ProxyServicePorts(vmcpDefaultPort, ctrlutil.TLSListenerEnabled(vmcp.Spec.AuthServerConfig)),
		ctrlutil.ProxyOwnedPortNames(),
	) {
		return true
	}

	// Check if service type has changed
	expectedServiceType := corev1.ServiceTypeClusterIP
	if vmcp.Spec.ServiceType != "" {
		expectedServiceType = corev1.ServiceType(vmcp.Spec.ServiceType)
	}
	if service.Spec.Type != expectedServiceType {
		return true
	}

	// Check if session affinity has drifted from spec
	expectedAffinity := func() corev1.ServiceAffinity {
		if vmcp.Spec.SessionAffinity != "" {
			return corev1.ServiceAffinity(vmcp.Spec.SessionAffinity)
		}
		return corev1.ServiceAffinityClientIP
	}()
	if service.Spec.SessionAffinity != expectedAffinity {
		return true
	}

	// Check if service metadata has changed. Use a subset check rather than exact
	// equality: the Service is co-owned by external controllers (e.g. GKE NEG/Gateway
	// writes cloud.google.com/* annotations), so only the operator-owned keys must
	// match. Comparing with maps.Equal would treat those external annotations as drift
	// and hot-loop Update against the concurrent writer.
	expectedLabels := labelsForVirtualMCPServer(vmcp.Name)
	expectedAnnotations := make(map[string]string)

	// TODO: Add support for ResourceOverrides if needed in the future

	if !ctrlutil.MapIsSubset(expectedLabels, service.Labels) {
		return true
	}

	if !ctrlutil.MapIsSubset(expectedAnnotations, service.Annotations) {
		return true
	}

	return false
}

// updateVirtualMCPServerStatus updates the status of the VirtualMCPServer based on pod and backend health.
//
// Status Update Pattern and Conflict Handling:
//
// This controller follows the status update pattern established by MCPGroup controller in this codebase.
// Status updates occur at multiple points during reconciliation:
//
//  1. Early Error States: Status updates happen immediately when validation or discovery fails
//     (e.g., GroupRef not found, GroupRef not ready, backend discovery failed)
//
// 2. Mid-Reconciliation: Status fields like URL are set when resources are created
//
// 3. Final Status: This function performs the comprehensive final status update by:
//   - Listing all pods for the deployment
//   - Checking backend health status
//   - Computing overall phase (Ready, Degraded, Pending, Failed)
//   - Setting appropriate conditions
//   - Updating ObservedGeneration to track which spec version was reconciled
//
// Conflict Handling Strategy:
// All Status().Update() calls now include explicit conflict detection using errors.IsConflict().
// When conflicts occur:
// - The error is returned to the controller runtime
// - Controller runtime automatically requeues the reconciliation
// - Next reconcile loop will GET the latest resource version and retry
//
// This implements Kubernetes' optimistic concurrency control pattern and prevents lost updates
// when multiple controllers or processes modify the same resource. The MCPGroup controller
// demonstrates this pattern is the established best practice in this codebase.
//
// Why Not a Separate Status Reconciler?
// This codebase does not use separate status-only reconcile loops. Status and spec reconciliation
// happen in the same loop, which is appropriate for this use case because:
// - Status depends on spec reconciliation (need deployment/service to exist first)
// - Status updates are not frequent enough to warrant separate reconciliation
// - Single reconcile loop is simpler and matches existing codebase patterns

// statusDecision encapsulates the status update decision to reduce branching and repetition
type statusDecision struct {
	phase          mcpv1beta1.VirtualMCPServerPhase
	message        string
	reason         string
	conditionMsg   string
	conditionState metav1.ConditionStatus
}

// countBackendHealth counts routable and unhealthy backends.
// Unauthenticated backends are routable — they are reachable but require per-request
// user auth (e.g., upstream OAuth). Health probes lack user tokens, but real requests
// with valid OAuth tokens will be served.
func countBackendHealth(ctx context.Context, backends []mcpv1beta1.DiscoveredBackend) (routable, unhealthy int) {
	ctxLogger := log.FromContext(ctx)

	for _, backend := range backends {
		switch backend.Status {
		case mcpv1beta1.BackendStatusReady, mcpv1beta1.BackendStatusUnauthenticated:
			routable++
		case mcpv1beta1.BackendStatusUnavailable,
			mcpv1beta1.BackendStatusDegraded,
			mcpv1beta1.BackendStatusUnknown:
			unhealthy++
		default:
			ctxLogger.V(1).Info("Unexpected backend status, treating as unhealthy",
				"backend", backend.Name, "status", backend.Status)
			unhealthy++
		}
	}
	return routable, unhealthy
}

// runtimeDiscoveredBackends returns the freshest backend observations available on vmcp.
// Status.Runtime is the vMCP process's own snapshot; the top-level DiscoveredBackends is
// only a projection of it that the operator writes once per reconcile, so a vmcp fetched
// mid-reconcile can have a current Runtime snapshot alongside a top-level field still
// reflecting the previous reconcile's patch. Preferring Runtime keeps phase decisions
// from acting on that stale projection.
func runtimeDiscoveredBackends(vmcp *mcpv1beta1.VirtualMCPServer) []mcpv1beta1.DiscoveredBackend {
	if vmcp.Status.Runtime != nil {
		return vmcp.Status.Runtime.DiscoveredBackends
	}
	return vmcp.Status.DiscoveredBackends
}

// determineStatusFromBackends evaluates backend health to determine status
func (*VirtualMCPServerReconciler) determineStatusFromBackends(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
) statusDecision {
	ctxLogger := log.FromContext(ctx)

	backends := runtimeDiscoveredBackends(vmcp)
	routable, unhealthy := countBackendHealth(ctx, backends)
	total := routable + unhealthy

	// All backends unhealthy
	if routable == 0 && unhealthy > 0 {
		return statusDecision{
			phase:          mcpv1beta1.VirtualMCPServerPhaseDegraded,
			message:        fmt.Sprintf("Virtual MCP server is running but all %d backends are unhealthy", unhealthy),
			reason:         "BackendsUnavailable",
			conditionMsg:   "All backends are unhealthy",
			conditionState: metav1.ConditionFalse,
		}
	}

	// Some backends unhealthy
	if unhealthy > 0 {
		return statusDecision{
			phase:          mcpv1beta1.VirtualMCPServerPhaseDegraded,
			message:        fmt.Sprintf("Virtual MCP server is running with %d/%d backends available", routable, total),
			reason:         "BackendsDegraded",
			conditionMsg:   "Some backends are unhealthy",
			conditionState: metav1.ConditionFalse,
		}
	}

	// All backends routable
	if routable > 0 {
		return statusDecision{
			phase:          mcpv1beta1.VirtualMCPServerPhaseReady,
			message:        "Virtual MCP server is running",
			reason:         "DeploymentReady",
			conditionMsg:   "Deployment is ready",
			conditionState: metav1.ConditionTrue,
		}
	}

	// Edge case: backends exist but none counted
	ctxLogger.V(1).Info("No backends were counted, treating as degraded",
		"discoveredBackendsCount", len(backends))
	return statusDecision{
		phase:          mcpv1beta1.VirtualMCPServerPhaseDegraded,
		message:        "Virtual MCP server is running but backend status cannot be determined",
		reason:         "BackendsUnknown",
		conditionMsg:   "Backend status unknown",
		conditionState: metav1.ConditionFalse,
	}
}

// determineStatusFromPods determines the appropriate status based on pod states.
// The 'ready' parameter counts pods that have passed their readiness probes (PodReady condition is True),
// not just pods in Running phase. This ensures the VirtualMCPServer is only marked Ready when
// the underlying pods are actually ready to serve traffic.
func (r *VirtualMCPServerReconciler) determineStatusFromPods(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	ready, pending, failed int,
) statusDecision {
	// Handle non-ready states first (early returns reduce nesting)
	if ready == 0 {
		if failed > 0 {
			return statusDecision{
				phase:          mcpv1beta1.VirtualMCPServerPhaseFailed,
				message:        "Virtual MCP server failed to start",
				reason:         "DeploymentFailed",
				conditionMsg:   "Deployment failed",
				conditionState: metav1.ConditionFalse,
			}
		}
		// pending > 0 or no pods at all
		msg := "Virtual MCP server is starting"
		if pending == 0 {
			msg = "No pods found for Virtual MCP server"
		}
		return statusDecision{
			phase:          mcpv1beta1.VirtualMCPServerPhasePending,
			message:        msg,
			reason:         "DeploymentNotReady",
			conditionMsg:   "Deployment is not yet ready",
			conditionState: metav1.ConditionFalse,
		}
	}

	// Pods are ready (passed readiness probes) - check backend health if backends exist
	if len(runtimeDiscoveredBackends(vmcp)) == 0 {
		// No backends discovered yet - pods ready is sufficient for Ready
		return statusDecision{
			phase:          mcpv1beta1.VirtualMCPServerPhaseReady,
			message:        "Virtual MCP server is running",
			reason:         "DeploymentReady",
			conditionMsg:   "Deployment is ready",
			conditionState: metav1.ConditionTrue,
		}
	}

	// Backends exist - determine health status
	return r.determineStatusFromBackends(ctx, vmcp)
}

func (r *VirtualMCPServerReconciler) updateVirtualMCPServerStatus(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) error {
	// List the pods for this VirtualMCPServer's deployment
	podList := &corev1.PodList{}
	listOpts := []client.ListOption{
		client.InNamespace(vmcp.Namespace),
		client.MatchingLabels(labelsForVirtualMCPServer(vmcp.Name)),
	}
	if err := r.List(ctx, podList, listOpts...); err != nil {
		return err
	}

	// Count pod states based on actual readiness, not just phase.
	// A pod in Running phase may not be ready to serve traffic if it hasn't
	// passed its readiness probe yet. We must check the PodReady condition.
	var ready, pending, failed int
	for _, pod := range podList.Items {
		// Check for terminal failure states first
		if pod.Status.Phase == corev1.PodFailed {
			failed++
			continue
		}

		// Check if pod is actually ready to serve traffic (passed readiness probes)
		// This is the authoritative signal that the pod can handle requests
		isPodReady := false
		for _, condition := range pod.Status.Conditions {
			if condition.Type == corev1.PodReady && condition.Status == corev1.ConditionTrue {
				isPodReady = true
				break
			}
		}

		if isPodReady {
			ready++
		} else {
			// Pod exists but isn't ready yet (still starting, or readiness probe failing)
			pending++
		}
	}

	// Determine status in one place (no branching/repetition)
	decision := r.determineStatusFromPods(ctx, vmcp, ready, pending, failed)

	// Apply all status updates at once.
	//
	// SetReadyCondition here deliberately overwrites the runtime's own Ready condition
	// (reason AllBackendsRoutable, projected from Status.Runtime). The operator's
	// decision already folds in the runtime's backend health via
	// determineStatusFromBackends, plus pod/deployment readiness the runtime cannot
	// observe, so it is the more complete verdict and stays authoritative for Ready.
	statusManager.SetPhase(decision.phase)
	statusManager.SetMessage(decision.message)
	statusManager.SetReadyCondition(decision.reason, decision.conditionMsg, decision.conditionState)
	statusManager.SetObservedGeneration(vmcp.Generation)

	return nil
}

// labelsForVirtualMCPServer returns the labels for selecting the resources belonging to the given VirtualMCPServer CR name
func labelsForVirtualMCPServer(name string) map[string]string {
	return map[string]string{
		"app":                        "virtualmcpserver",
		"app.kubernetes.io/name":     "virtualmcpserver",
		"app.kubernetes.io/instance": name,
		"toolhive":                   "true",
		"toolhive-name":              name,
	}
}

// vmcpServiceAccountName returns the service account name for the vmcp server
// Uses "-vmcp" suffix to avoid conflicts with MCPServer or MCPRemoteProxy resources of the same name.
// This allows VirtualMCPServer, MCPServer, and MCPRemoteProxy to coexist in the same namespace
// with the same base name (e.g., "foo-vmcp", "foo-proxy-runner", "foo-remote-proxy-runner").
func vmcpServiceAccountName(vmcpName string) string {
	return fmt.Sprintf("%s-vmcp", vmcpName)
}

// outgoingAuthSource returns the outgoing auth source mode with default fallback.
// Returns OutgoingAuthSourceDiscovered if not specified.
func outgoingAuthSource(vmcp *mcpv1beta1.VirtualMCPServer) string {
	if vmcp.Spec.OutgoingAuth != nil && vmcp.Spec.OutgoingAuth.Source != "" {
		return vmcp.Spec.OutgoingAuth.Source
	}
	return OutgoingAuthSourceDiscovered
}

// serviceAccountNameForVmcp returns the service account name for a VirtualMCPServer.
// - User-provided service account: Returns the user-specified service account name
// - All other modes: Returns the dedicated service account name (for status reporting)
func (*VirtualMCPServerReconciler) serviceAccountNameForVmcp(vmcp *mcpv1beta1.VirtualMCPServer) string {
	// If a service account is specified, use it
	if vmcp.Spec.ServiceAccount != nil {
		return *vmcp.Spec.ServiceAccount
	}

	// Use dedicated service account with K8s API permissions for status reporting
	// (required in all modes - discovered and inline)
	return vmcpServiceAccountName(vmcp.Name)
}

// vmcpServiceName generates the service name for a VirtualMCPServer
// Uses "vmcp-" prefix to distinguish from MCPServer's "mcp-{name}-proxy" pattern.
// This allows VirtualMCPServer and MCPServer to coexist with the same base name.
//
// Design Note: Each controller has its own service naming functions rather than using a shared utility
// because naming conventions are intentionally different to prevent conflicts:
// - MCPServer: "mcp-{name}-proxy"
// - MCPRemoteProxy: "mcp-{name}-remote-proxy"
// - VirtualMCPServer: "vmcp-{name}"
//
// This pattern is controller-specific by design. Moving to controllerutil would not add value since
// there's no shared logic - just different prefixes/suffixes for each resource type.
func vmcpServiceName(vmcpName string) string {
	return fmt.Sprintf("vmcp-%s", vmcpName)
}

// vmcpConfigMapName generates the ConfigMap name for a VirtualMCPServer's vmcp configuration
// Uses "-vmcp-config" suffix pattern.
func vmcpConfigMapName(vmcpName string) string {
	return fmt.Sprintf("%s-vmcp-config", vmcpName)
}

// createVmcpServiceURL generates the full cluster-local service URL for a VirtualMCPServer
// While the URL pattern (http://{service}.{namespace}.svc.cluster.local:{port}) is standard,
// each controller has different service naming requirements (see vmcpServiceName comment).
func createVmcpServiceURL(vmcpName, namespace string, port int32) string {
	serviceName := vmcpServiceName(vmcpName)
	return fmt.Sprintf("http://%s.%s.svc.cluster.local:%d", serviceName, namespace, port)
}

// convertExternalAuthConfigToStrategy converts an MCPExternalAuthConfig to a BackendAuthStrategy.
// This uses the converter registry to support all auth types (token exchange, header injection, etc.).
// For ConfigMap mode (inline), secrets are referenced as environment variables that will be
// mounted in the deployment. Each ExternalAuthConfig gets a unique env var name to avoid conflicts.
func (*VirtualMCPServerReconciler) convertExternalAuthConfigToStrategy(
	externalAuthConfig *mcpv1beta1.MCPExternalAuthConfig,
) (*authtypes.BackendAuthStrategy, error) {
	if err := externalauthsupport.Validate(
		externalauthsupport.ConsumerVirtualMCPServer,
		externalAuthConfig.Spec.Type,
	); err != nil {
		return nil, err
	}

	// Use the converter registry to convert to typed strategy
	registry := converters.DefaultRegistry()
	converter, err := registry.GetConverter(externalAuthConfig.Spec.Type)
	if err != nil {
		return nil, err
	}

	// Convert to typed BackendAuthStrategy (this will use env var references for secrets)
	strategy, err := converter.ConvertToStrategy(externalAuthConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to convert external auth config to strategy: %w", err)
	}

	// Set unique env var names per ExternalAuthConfig to avoid conflicts
	// when multiple configs of the same type reference different secrets
	ctrlutil.SetUniqueSecretEnvNames(strategy, externalAuthConfig)

	return strategy, nil
}

// convertBackendAuthConfigToVMCP converts a BackendAuthConfig from CRD to vmcp config.
func (r *VirtualMCPServerReconciler) convertBackendAuthConfigToVMCP(
	ctx context.Context,
	namespace string,
	crdConfig *mcpv1beta1.BackendAuthConfig,
) (*authtypes.BackendAuthStrategy, error) {
	// For type="discovered", return a minimal strategy (will be populated by discovery)
	if crdConfig.Type == mcpv1beta1.BackendAuthTypeDiscovered {
		return &authtypes.BackendAuthStrategy{
			Type: crdConfig.Type,
		}, nil
	}

	// For type="externalAuthConfigRef", fetch and convert the referenced config
	if crdConfig.ExternalAuthConfigRef != nil {
		// Fetch the MCPExternalAuthConfig and convert it
		externalAuthConfig, err := ctrlutil.GetExternalAuthConfigByName(
			ctx, r.Client, namespace, crdConfig.ExternalAuthConfigRef.Name)
		if err != nil {
			return nil, fmt.Errorf("failed to get MCPExternalAuthConfig %s: %w", crdConfig.ExternalAuthConfigRef.Name, err)
		}

		// Mirror the source's Valid=False condition before attempting conversion
		// so the per-backend condition surfaces with the same reason taxonomy.
		if mirrored := mirroredExternalAuthConfigInvalid(externalAuthConfig); mirrored != nil {
			return nil, mirrored
		}

		// Convert the external auth config to strategy
		return r.convertExternalAuthConfigToStrategy(externalAuthConfig)
	}

	// Fallback: return minimal strategy
	return &authtypes.BackendAuthStrategy{
		Type: crdConfig.Type,
	}, nil
}

// listMCPServersAsMap lists all MCPServers in the namespace and returns a map by name.
func (r *VirtualMCPServerReconciler) listMCPServersAsMap(
	ctx context.Context,
	namespace string,
) (map[string]*mcpv1beta1.MCPServer, error) {
	mcpServerList := &mcpv1beta1.MCPServerList{}
	if err := r.List(ctx, mcpServerList, client.InNamespace(namespace)); err != nil {
		return nil, err
	}
	mcpServerMap := make(map[string]*mcpv1beta1.MCPServer, len(mcpServerList.Items))
	for i := range mcpServerList.Items {
		mcpServerMap[mcpServerList.Items[i].Name] = &mcpServerList.Items[i]
	}
	return mcpServerMap, nil
}

// listMCPRemoteProxiesAsMap lists all MCPRemoteProxies in the namespace and returns a map by name.
func (r *VirtualMCPServerReconciler) listMCPRemoteProxiesAsMap(
	ctx context.Context,
	namespace string,
) (map[string]*mcpv1beta1.MCPRemoteProxy, error) {
	mcpRemoteProxyList := &mcpv1beta1.MCPRemoteProxyList{}
	if err := r.List(ctx, mcpRemoteProxyList, client.InNamespace(namespace)); err != nil {
		return nil, err
	}
	mcpRemoteProxyMap := make(map[string]*mcpv1beta1.MCPRemoteProxy, len(mcpRemoteProxyList.Items))
	for i := range mcpRemoteProxyList.Items {
		mcpRemoteProxyMap[mcpRemoteProxyList.Items[i].Name] = &mcpRemoteProxyList.Items[i]
	}
	return mcpRemoteProxyMap, nil
}

// listMCPServerEntriesAsMap lists all MCPServerEntries in the namespace and returns a map by name.
func (r *VirtualMCPServerReconciler) listMCPServerEntriesAsMap(
	ctx context.Context,
	namespace string,
) (map[string]*mcpv1beta1.MCPServerEntry, error) {
	mcpServerEntryList := &mcpv1beta1.MCPServerEntryList{}
	if err := r.List(ctx, mcpServerEntryList, client.InNamespace(namespace)); err != nil {
		return nil, err
	}
	mcpServerEntryMap := make(map[string]*mcpv1beta1.MCPServerEntry, len(mcpServerEntryList.Items))
	for i := range mcpServerEntryList.Items {
		mcpServerEntryMap[mcpServerEntryList.Items[i].Name] = &mcpServerEntryList.Items[i]
	}
	return mcpServerEntryMap, nil
}

// discoverExternalAuthConfigs discovers ExternalAuthConfig from workloads and adds them to the outgoing config.
// Returns a list of non-fatal errors that should be reported via status conditions.
// The controller should continue in degraded mode even if some auth configs fail.
func (r *VirtualMCPServerReconciler) discoverExternalAuthConfigs(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	typedWorkloads []workloads.TypedWorkload,
	outgoing *vmcpconfig.OutgoingAuthConfig,
) ([]string, []AuthConfigError) {
	ctxLogger := log.FromContext(ctx)
	var authErrors []AuthConfigError
	var backendsWithAuthConfig []string

	mcpServerMap, err := r.listMCPServersAsMap(ctx, vmcp.Namespace)
	if err != nil {
		ctxLogger.Error(err, "Failed to list MCPServers")
		return backendsWithAuthConfig, authErrors
	}

	mcpRemoteProxyMap, err := r.listMCPRemoteProxiesAsMap(ctx, vmcp.Namespace)
	if err != nil {
		ctxLogger.Error(err, "Failed to list MCPRemoteProxies")
		return backendsWithAuthConfig, authErrors
	}

	mcpServerEntryMap, err := r.listMCPServerEntriesAsMap(ctx, vmcp.Namespace)
	if err != nil {
		ctxLogger.Error(err, "Failed to list MCPServerEntries")
		return backendsWithAuthConfig, authErrors
	}

	for _, workloadInfo := range typedWorkloads {
		externalAuthConfigName := r.getExternalAuthConfigNameFromWorkload(
			workloadInfo, mcpServerMap, mcpRemoteProxyMap, mcpServerEntryMap)
		if externalAuthConfigName == "" {
			continue
		}

		// Track that this backend has an auth config (will attempt discovery)
		backendsWithAuthConfig = append(backendsWithAuthConfig, workloadInfo.Name)

		// Fetch the MCPExternalAuthConfig
		externalAuthConfig, err := ctrlutil.GetExternalAuthConfigByName(
			ctx, r.Client, vmcp.Namespace, externalAuthConfigName)
		if err != nil {
			ctxLogger.V(1).Info("Failed to get MCPExternalAuthConfig for backend",
				"backend", workloadInfo.Name,
				"externalAuthConfig", externalAuthConfigName,
				"error", err)
			authErrors = append(authErrors, AuthConfigError{
				Context:     fmt.Sprintf("%s%s", authContextDiscoveredPrefix, workloadInfo.Name),
				BackendName: workloadInfo.Name,
				Error:       fmt.Errorf("failed to get MCPExternalAuthConfig %s: %w", externalAuthConfigName, err),
			})
			continue
		}

		// Mirror the source's Valid=False condition (e.g. InvalidConfig for a
		// malformed obo config) onto the per-backend condition so the failure
		// surfaces with the same reason taxonomy.
		if mirrored := mirroredExternalAuthConfigInvalid(externalAuthConfig); mirrored != nil {
			authErrors = append(authErrors, AuthConfigError{
				Context:     fmt.Sprintf("%s%s", authContextDiscoveredPrefix, workloadInfo.Name),
				BackendName: workloadInfo.Name,
				Error:       mirrored,
				Reason:      mirrored.Reason,
			})
			continue
		}

		// Convert MCPExternalAuthConfig to BackendAuthStrategy
		strategy, err := r.convertExternalAuthConfigToStrategy(externalAuthConfig)
		if err != nil {
			ctxLogger.V(1).Info("Failed to convert MCPExternalAuthConfig to strategy",
				"backend", workloadInfo.Name,
				"externalAuthConfig", externalAuthConfig.Name,
				"error", err)
			authErrors = append(authErrors, AuthConfigError{
				Context:     fmt.Sprintf("%s%s", authContextDiscoveredPrefix, workloadInfo.Name),
				BackendName: workloadInfo.Name,
				Error:       fmt.Errorf("failed to convert MCPExternalAuthConfig: %w", err),
				Reason:      externalAuthReasonFromError(err),
			})
			continue
		}

		// Only add if not overridden by a spec.outgoingAuth.backends entry. A
		// "discovered" entry defers to the workload's auth, so it is kept here.
		if !hasBackendAuthOverride(vmcp, workloadInfo.Name) {
			injected, err := injectSubjectProviderIfNeeded(strategy, vmcp.Spec.AuthServerConfig)
			if err != nil {
				authErrors = append(authErrors, AuthConfigError{
					Context:     fmt.Sprintf("%s%s", authContextDiscoveredPrefix, workloadInfo.Name),
					BackendName: workloadInfo.Name,
					Error:       fmt.Errorf("failed to inject subject provider name: %w", err),
					Reason:      subjectProviderErrorReason(err),
				})
			} else {
				outgoing.Backends[workloadInfo.Name] = injected
			}
		}
	}

	return backendsWithAuthConfig, authErrors
}

// setBackendNameConflictCondition reports group members that are not served
// because an object of a higher-precedence kind in the group has the same name
// (see workloads.ResolveNameConflicts), and clears the condition once every
// name is unique.
func setBackendNameConflictCondition(
	statusManager virtualmcpserverstatus.StatusManager,
	conflicts []workloads.NameConflict,
) {
	if len(conflicts) == 0 {
		statusManager.RemoveConditionsWithPrefix(mcpv1beta1.ConditionTypeVirtualMCPServerBackendNameConflict, nil)
		return
	}
	skipped := make([]string, 0, len(conflicts))
	for _, conflict := range conflicts {
		skipped = append(skipped, fmt.Sprintf("%s %q (name used by %s)", conflict.Skipped, conflict.Name, conflict.Kept))
	}
	statusManager.SetCondition(
		mcpv1beta1.ConditionTypeVirtualMCPServerBackendNameConflict,
		mcpv1beta1.ConditionReasonVirtualMCPServerBackendNameConflict,
		fmt.Sprintf("backend names must be unique across MCPServer, MCPRemoteProxy and MCPServerEntry "+
			"in the group; the first kind in that order is served and these are skipped: %s. "+
			"Rename a skipped object to serve it.", strings.Join(skipped, ", ")),
		metav1.ConditionTrue,
	)
}

// hasBackendAuthOverride reports whether spec.outgoingAuth.backends holds an
// entry for backendName that replaces the auth its workload references. An entry
// of type "discovered" defers to the workload's own auth, so it is not an override.
func hasBackendAuthOverride(vmcp *mcpv1beta1.VirtualMCPServer, backendName string) bool {
	if vmcp.Spec.OutgoingAuth == nil {
		return false
	}
	entry, exists := vmcp.Spec.OutgoingAuth.Backends[backendName]
	return exists && entry.Type != mcpv1beta1.BackendAuthTypeDiscovered
}

// getExternalAuthConfigNameFromWorkload extracts the ExternalAuthConfigRef name from a workload.
func (*VirtualMCPServerReconciler) getExternalAuthConfigNameFromWorkload(
	workloadInfo workloads.TypedWorkload,
	mcpServerMap map[string]*mcpv1beta1.MCPServer,
	mcpRemoteProxyMap map[string]*mcpv1beta1.MCPRemoteProxy,
	mcpServerEntryMap map[string]*mcpv1beta1.MCPServerEntry,
) string {
	switch workloadInfo.Type {
	case workloads.WorkloadTypeMCPServer:
		mcpServer, found := mcpServerMap[workloadInfo.Name]
		if !found || mcpServer.Spec.ExternalAuthConfigRef == nil {
			return ""
		}
		return mcpServer.Spec.ExternalAuthConfigRef.Name

	case workloads.WorkloadTypeMCPRemoteProxy:
		mcpRemoteProxy, found := mcpRemoteProxyMap[workloadInfo.Name]
		if !found || mcpRemoteProxy.Spec.ExternalAuthConfigRef == nil {
			return ""
		}
		return mcpRemoteProxy.Spec.ExternalAuthConfigRef.Name

	case workloads.WorkloadTypeMCPServerEntry:
		mcpServerEntry, found := mcpServerEntryMap[workloadInfo.Name]
		if !found || mcpServerEntry.Spec.ExternalAuthConfigRef == nil {
			return ""
		}
		return mcpServerEntry.Spec.ExternalAuthConfigRef.Name

	default:
		return ""
	}
}

// buildOutgoingAuthConfig builds an OutgoingAuthConfig from the VirtualMCPServer spec,
// discovering ExternalAuthConfig from MCPServers when source is "discovered".
// Returns the config with partial auth (if some configs fail), backends with auth config,
// and all collected auth errors (non-fatal).
//
// All three types of auth config errors are collected but don't fail reconciliation:
// - Default auth config errors
// - Backend-specific auth config errors (inline overrides)
// - Discovered auth config errors (from ExternalAuthConfigRef)
//
// This allows the system to continue operating in degraded mode with partial auth configuration.
func (r *VirtualMCPServerReconciler) buildOutgoingAuthConfig(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	typedWorkloads []workloads.TypedWorkload,
) (*vmcpconfig.OutgoingAuthConfig, []string, []AuthConfigError) {
	// Determine source - default to "discovered" if not specified
	source := outgoingAuthSource(vmcp)

	outgoing := &vmcpconfig.OutgoingAuthConfig{
		Source:   source,
		Backends: make(map[string]*authtypes.BackendAuthStrategy),
	}

	// Collect all auth config errors (non-fatal)
	var allAuthErrors []AuthConfigError

	// Convert Default if specified
	if vmcp.Spec.OutgoingAuth != nil && vmcp.Spec.OutgoingAuth.Default != nil {
		defaultStrategy, err := r.convertBackendAuthConfigToVMCP(ctx, vmcp.Namespace, vmcp.Spec.OutgoingAuth.Default)
		if err != nil {
			// Collect error but continue (degraded mode)
			allAuthErrors = append(allAuthErrors, AuthConfigError{
				Context:     authContextDefault,
				BackendName: "",
				Error:       fmt.Errorf("failed to convert default auth config: %w", err),
				Reason:      externalAuthReasonFromError(err),
			})
		} else if injected, injectErr := injectSubjectProviderIfNeeded(defaultStrategy, vmcp.Spec.AuthServerConfig); injectErr != nil {
			allAuthErrors = append(allAuthErrors, AuthConfigError{
				Context:     authContextDefault,
				BackendName: "",
				Error:       fmt.Errorf("failed to inject subject provider name: %w", injectErr),
				Reason:      subjectProviderErrorReason(injectErr),
			})
		} else {
			outgoing.Default = injected
		}
	}

	// Discover ExternalAuthConfig from MCPServers to populate backend auth configs.
	// This function is called from processOutgoingAuth for both inline and discovered modes:
	// - Inline/static mode: Full backend auth details are embedded in the ConfigMap
	// - Discovered/dynamic mode: Auth configs are validated and errors reported via conditions
	//
	// Discovered errors are collected but don't fail reconciliation (degraded mode).
	backendsWithAuthConfig, discoveredErrors := r.discoverExternalAuthConfigs(ctx, vmcp, typedWorkloads, outgoing)
	allAuthErrors = append(allAuthErrors, discoveredErrors...)

	// Apply inline overrides (works for all source modes)
	if vmcp.Spec.OutgoingAuth != nil && vmcp.Spec.OutgoingAuth.Backends != nil {
		for backendName, backendAuth := range vmcp.Spec.OutgoingAuth.Backends {
			if backendAuth.Type == mcpv1beta1.BackendAuthTypeDiscovered {
				// A "discovered" entry keeps the strategy discoverExternalAuthConfigs
				// resolved from the workload. A workload that references no auth gets
				// no credential, matching the vMCP's discovered-mode resolution
				// (vmcpconfig.OutgoingAuthConfig.ApplyToBackend). A workload whose
				// reference failed to resolve keeps no entry, so the backend stays
				// excluded instead of falling back to unauthenticated.
				if _, resolved := outgoing.Backends[backendName]; !resolved &&
					!slices.Contains(backendsWithAuthConfig, backendName) {
					outgoing.Backends[backendName] = &authtypes.BackendAuthStrategy{
						Type: authtypes.StrategyTypeUnauthenticated,
					}
				}
				continue
			}
			strategy, err := r.convertBackendAuthConfigToVMCP(ctx, vmcp.Namespace, &backendAuth)
			if err != nil {
				// Collect error but continue (degraded mode)
				allAuthErrors = append(allAuthErrors, AuthConfigError{
					Context:     fmt.Sprintf("%s%s", authContextBackendPrefix, backendName),
					BackendName: backendName,
					Error:       fmt.Errorf("failed to convert backend auth config: %w", err),
					Reason:      externalAuthReasonFromError(err),
				})
			} else if injected, injectErr := injectSubjectProviderIfNeeded(strategy, vmcp.Spec.AuthServerConfig); injectErr != nil {
				allAuthErrors = append(allAuthErrors, AuthConfigError{
					Context:     fmt.Sprintf("%s%s", authContextBackendPrefix, backendName),
					BackendName: backendName,
					Error:       fmt.Errorf("failed to inject subject provider name: %w", injectErr),
					Reason:      subjectProviderErrorReason(injectErr),
				})
			} else {
				outgoing.Backends[backendName] = injected
			}
		}
	}

	return outgoing, backendsWithAuthConfig, allAuthErrors
}

// injectSubjectProviderIfNeeded auto-populates the upstream provider name on
// token_exchange, aws_sts, xaa, and obo strategies when the field is empty and
// an embedded auth server is configured on the VirtualMCPServer. All four
// strategies use the field (SubjectTokenProviderName for obo) for the same
// concept: which upstream provider's token to pull from Identity.UpstreamTokens.
//
// The same first-upstream-name extraction appears in pkg/runner/middleware.go
// and pkg/vmcp/config/defaults.go, which share the authserver.UpstreamRunConfig
// type and are candidates for a shared authserver helper (tracked as follow-up
// work). This function operates on the CRD-specific EmbeddedAuthServerConfig
// type and is intentionally kept separate.
//
// Delegates the actual defaulting to authtypes.DefaultSubjectProviderName.
// Returns strategy unchanged when it is nil or no embedded auth server is
// configured. Can return authtypes.ErrAmbiguousSubjectProvider when strategy
// is xaa or obo, its subject provider name is empty, and more than one
// upstream provider is configured.
func injectSubjectProviderIfNeeded(
	strategy *authtypes.BackendAuthStrategy,
	embeddedCfg *mcpv1beta1.EmbeddedAuthServerConfig,
) (*authtypes.BackendAuthStrategy, error) {
	if strategy == nil || embeddedCfg == nil {
		return strategy, nil
	}
	if len(embeddedCfg.UpstreamProviders) == 0 {
		return strategy, nil
	}
	return authtypes.DefaultSubjectProviderName(
		strategy,
		resolveFirstUpstreamProvider(embeddedCfg),
		len(embeddedCfg.UpstreamProviders) > 1,
	)
}

// resolveFirstUpstreamProvider returns the resolved name of the first upstream
// provider configured on the embedded auth server. It is total and returns the
// default provider name when there are no upstreams; callers guard that case to
// avoid injecting a default-provider reference where no provider exists.
func resolveFirstUpstreamProvider(embeddedCfg *mcpv1beta1.EmbeddedAuthServerConfig) string {
	names := make([]string, len(embeddedCfg.UpstreamProviders))
	for i, p := range embeddedCfg.UpstreamProviders {
		names[i] = p.Name
	}
	return authserver.ResolveFirstUpstreamName(names)
}

// convertBackendsToStaticBackends converts Backend objects to StaticBackendConfig for ConfigMap embedding.
// Preserves metadata except transient workload status and uses transport types from workload Specs.
// Logs warnings when backends are skipped due to missing URL or transport information.
// caBundlePathMap maps backend names to their CA bundle mount paths (populated for MCPServerEntry backends).
// excludedBackends names backends whose outgoing auth strategy failed to build (see
// backendsWithFailedAuth); they are dropped from the served set entirely rather than
// left to fall through to the Default strategy at runtime.
func convertBackendsToStaticBackends(
	ctx context.Context,
	backends []vmcptypes.Backend,
	transportMap map[string]string,
	caBundlePathMap map[string]string,
	excludedBackends map[string]struct{},
) []vmcpconfig.StaticBackendConfig {
	logger := log.FromContext(ctx)
	static := make([]vmcpconfig.StaticBackendConfig, 0, len(backends))
	for _, backend := range backends {
		if _, excluded := excludedBackends[backend.Name]; excluded {
			logger.V(1).Info("Skipping backend with failed outgoing auth configuration",
				"backend", backend.Name)
			continue
		}

		if backend.BaseURL == "" {
			logger.V(1).Info("Skipping backend without URL in static mode",
				"backend", backend.Name)
			continue
		}

		transport := transportMap[backend.Name]
		if transport == "" {
			logger.V(1).Info("Skipping backend without transport information in static mode",
				"backend", backend.Name)
			continue
		}

		// Backend phase is runtime state and must not change the configuration checksum that triggers rollouts.
		metadata := maps.Clone(backend.Metadata)
		delete(metadata, "workload_status")

		cfg := vmcpconfig.StaticBackendConfig{
			Name:      backend.Name,
			URL:       backend.BaseURL,
			Transport: transport,
			Metadata:  metadata,
		}

		if caBundlePath, ok := caBundlePathMap[backend.Name]; ok {
			cfg.CABundlePath = caBundlePath
		}

		static = append(static, cfg)
	}
	return static
}

// validateEmbeddingServerRef validates that the referenced EmbeddingServer exists.
// Readiness gating is handled by isEmbeddingServerReady (called from ensureAllResources),
// ensuring consistent retry behavior (fixed-interval requeue instead of exponential backoff).
func (r *VirtualMCPServerReconciler) validateEmbeddingServerRef(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) error {
	ctxLogger := log.FromContext(ctx)

	if vmcp.Spec.EmbeddingServerRef == nil {
		return nil
	}

	refName := vmcp.Spec.EmbeddingServerRef.Name
	es := &mcpv1beta1.EmbeddingServer{}
	err := r.Get(ctx, types.NamespacedName{
		Name:      refName,
		Namespace: vmcp.Namespace,
	}, es)

	if errors.IsNotFound(err) {
		message := fmt.Sprintf("Referenced EmbeddingServer %s not found", refName)
		statusManager.SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed)
		statusManager.SetMessage(message)
		statusManager.SetEmbeddingServerReadyCondition(
			mcpv1beta1.ConditionReasonEmbeddingServerNotFound,
			message,
			metav1.ConditionFalse,
		)
		statusManager.SetObservedGeneration(vmcp.Generation)
		if r.Recorder != nil {
			r.Recorder.Eventf(vmcp, nil, corev1.EventTypeWarning, "EmbeddingServerRefNotFound", "ValidateEmbeddingServerRef",
				"Referenced EmbeddingServer %s not found", refName)
		}
		return err
	} else if err != nil {
		ctxLogger.Error(err, "Failed to get referenced EmbeddingServer", "name", refName)
		return err
	}

	// Existence validated — readiness is checked later by isEmbeddingServerReady
	return nil
}

// mapEmbeddingServerToVirtualMCPServer maps EmbeddingServer changes to VirtualMCPServer
// reconciliation requests. This triggers reconciliation when a referenced EmbeddingServer's
// status changes (e.g., becomes ready or fails).
func (r *VirtualMCPServerReconciler) mapEmbeddingServerToVirtualMCPServer(
	ctx context.Context,
	obj client.Object,
) []reconcile.Request {
	es, ok := obj.(*mcpv1beta1.EmbeddingServer)
	if !ok {
		return nil
	}

	vmcpList := &mcpv1beta1.VirtualMCPServerList{}
	if err := r.List(ctx, vmcpList, client.InNamespace(es.Namespace)); err != nil {
		log.FromContext(ctx).Error(err, "Failed to list VirtualMCPServers for EmbeddingServer watch")
		return nil
	}

	var requests []reconcile.Request
	for _, vmcp := range vmcpList.Items {
		// Only match VirtualMCPServers that reference this EmbeddingServer by name
		if vmcp.Spec.EmbeddingServerRef != nil && vmcp.Spec.EmbeddingServerRef.Name == es.Name {
			requests = append(requests, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Name:      vmcp.Name,
					Namespace: vmcp.Namespace,
				},
			})
		}
	}

	return requests
}

// SetupWithManager sets up the controller with the Manager
func (r *VirtualMCPServerReconciler) SetupWithManager(mgr ctrl.Manager) error {
	// Index the CA dependency; the mapper's vMCP -> OIDC config lookup reuses
	// vmcpOIDCConfigRefIndexKey, registered by MCPOIDCConfigReconciler.
	if err := mgr.GetFieldIndexer().IndexField(
		context.Background(), &mcpv1beta1.MCPOIDCConfig{},
		oidcConfigCABundleConfigMapIndex, indexOIDCConfigByCABundleConfigMap,
	); err != nil {
		return fmt.Errorf("failed to set up OIDC CA bundle ConfigMap index: %w", err)
	}
	if err := mgr.GetFieldIndexer().IndexField(
		context.Background(), &mcpv1beta1.VirtualMCPServer{},
		virtualMCPServerConfigMapIndex, indexVirtualMCPServerConfigMaps,
	); err != nil {
		return fmt.Errorf("failed to set up VirtualMCPServer ConfigMap reference index: %w", err)
	}

	return ctrl.NewControllerManagedBy(mgr).
		For(&mcpv1beta1.VirtualMCPServer{}).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.ConfigMap{}).
		Watches(&mcpv1beta1.MCPGroup{}, handler.EnqueueRequestsFromMapFunc(r.mapMCPGroupToVirtualMCPServer)).
		Watches(&mcpv1beta1.MCPServer{}, handler.EnqueueRequestsFromMapFunc(r.mapMCPServerToVirtualMCPServer)).
		Watches(&mcpv1beta1.MCPRemoteProxy{}, handler.EnqueueRequestsFromMapFunc(r.mapMCPRemoteProxyToVirtualMCPServer)).
		Watches(&mcpv1beta1.MCPServerEntry{}, handler.EnqueueRequestsFromMapFunc(r.mapMCPServerEntryToVirtualMCPServer)).
		Watches(&mcpv1beta1.MCPExternalAuthConfig{}, handler.EnqueueRequestsFromMapFunc(r.mapExternalAuthConfigToVirtualMCPServer)).
		Watches(&mcpv1beta1.MCPToolConfig{}, handler.EnqueueRequestsFromMapFunc(r.mapToolConfigToVirtualMCPServer)).
		Watches(
			&mcpv1beta1.VirtualMCPCompositeToolDefinition{},
			handler.EnqueueRequestsFromMapFunc(r.mapCompositeToolDefinitionToVirtualMCPServer),
		).
		// Watch referenced EmbeddingServers so that readiness/status changes
		// trigger VirtualMCPServer reconciliation.
		Watches(
			&mcpv1beta1.EmbeddingServer{},
			handler.EnqueueRequestsFromMapFunc(r.mapEmbeddingServerToVirtualMCPServer),
		).
		// Watch referenced MCPOIDCConfigs so that validity/hash changes
		// trigger VirtualMCPServer reconciliation.
		Watches(
			&mcpv1beta1.MCPOIDCConfig{},
			handler.EnqueueRequestsFromMapFunc(r.mapOIDCConfigToVirtualMCPServer),
		).
		// Watch referenced MCPAuthzConfigs so that validity/hash changes
		// trigger VirtualMCPServer reconciliation.
		Watches(
			&mcpv1beta1.MCPAuthzConfig{},
			handler.EnqueueRequestsFromMapFunc(r.mapAuthzConfigToVirtualMCPServer),
		).
		// Watch referenced MCPTelemetryConfigs so that validity/hash changes
		// trigger VirtualMCPServer reconciliation.
		Watches(
			&mcpv1beta1.MCPTelemetryConfig{},
			handler.EnqueueRequestsFromMapFunc(r.mapTelemetryConfigToVirtualMCPServer),
		).
		// Watch ConfigMaps referenced via spec.incomingAuth.authzConfig.configMap so that
		// policy changes trigger reconciliation. The predicate filters out metadata-only
		// updates; the mapper narrows to VirtualMCPServers that actually reference the
		// changed ConfigMap. See #5270.
		Watches(
			&corev1.ConfigMap{},
			handler.EnqueueRequestsFromMapFunc(r.mapAuthzConfigMapToVirtualMCPServer),
			builder.WithPredicates(configMapDataChangedPredicate()),
		).
		// Incoming OIDC CA references live in the shared MCPOIDCConfig rather
		// than on vMCP itself, so follow both indexed reference edges.
		Watches(
			&corev1.ConfigMap{},
			handler.EnqueueRequestsFromMapFunc(r.mapOIDCCABundleConfigMapToVirtualMCPServer),
			builder.WithPredicates(configMapDataChangedPredicate()),
		).
		Complete(r)
}

// mapMCPGroupToVirtualMCPServer maps MCPGroup changes to VirtualMCPServer reconciliation requests
func (r *VirtualMCPServerReconciler) mapMCPGroupToVirtualMCPServer(ctx context.Context, obj client.Object) []reconcile.Request {
	mcpGroup, ok := obj.(*mcpv1beta1.MCPGroup)
	if !ok {
		return nil
	}

	vmcpList := &mcpv1beta1.VirtualMCPServerList{}
	if err := r.List(ctx, vmcpList, client.InNamespace(mcpGroup.Namespace)); err != nil {
		log.FromContext(ctx).Error(err, "Failed to list VirtualMCPServers for MCPGroup watch")
		return nil
	}

	var requests []reconcile.Request
	for _, vmcp := range vmcpList.Items {
		if vmcp.ResolveGroupName() == mcpGroup.Name {
			requests = append(requests, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Name:      vmcp.Name,
					Namespace: vmcp.Namespace,
				},
			})
		}
	}

	return requests
}

// mapMCPServerToVirtualMCPServer maps MCPServer changes to VirtualMCPServer reconciliation requests.
// This function implements an optimization to only reconcile VirtualMCPServers that are actually
// affected by the MCPServer change, rather than reconciling all VirtualMCPServers in the namespace.
//
// The optimization works by:
// 1. Finding all MCPGroups that include the changed MCPServer (via Status.Servers)
// 2. Finding all VirtualMCPServers that reference those MCPGroups
// 3. Only reconciling those specific VirtualMCPServers
//
// This significantly reduces unnecessary reconciliations in large clusters with many VirtualMCPServers.
func (r *VirtualMCPServerReconciler) mapMCPServerToVirtualMCPServer(ctx context.Context, obj client.Object) []reconcile.Request {
	mcpServer, ok := obj.(*mcpv1beta1.MCPServer)
	if !ok {
		return nil
	}

	ctxLogger := log.FromContext(ctx)

	// Step 1: Find all MCPGroups that include this MCPServer
	// MCPGroups track their member servers in Status.Servers (populated by MCPGroup controller)
	mcpGroupList := &mcpv1beta1.MCPGroupList{}
	if err := r.List(ctx, mcpGroupList, client.InNamespace(mcpServer.Namespace)); err != nil {
		ctxLogger.Error(err, "Failed to list MCPGroups for MCPServer watch")
		return nil
	}

	// Track which MCPGroups include this MCPServer
	affectedGroups := make(map[string]bool)
	for _, group := range mcpGroupList.Items {
		// Check if this MCPServer is in the group's server list
		for _, serverName := range group.Status.Servers {
			if serverName == mcpServer.Name {
				affectedGroups[group.Name] = true
				ctxLogger.V(1).Info("MCPServer is member of MCPGroup",
					"mcpServer", mcpServer.Name,
					"mcpGroup", group.Name)
				break // No need to check other servers in this group
			}
		}
	}

	// If no groups include this MCPServer, no VirtualMCPServers need reconciliation
	if len(affectedGroups) == 0 {
		ctxLogger.V(1).Info("MCPServer not a member of any MCPGroup, skipping VirtualMCPServer reconciliation",
			"mcpServer", mcpServer.Name)
		return nil
	}

	// Step 2: Find VirtualMCPServers that reference the affected MCPGroups
	vmcpList := &mcpv1beta1.VirtualMCPServerList{}
	if err := r.List(ctx, vmcpList, client.InNamespace(mcpServer.Namespace)); err != nil {
		ctxLogger.Error(err, "Failed to list VirtualMCPServers for MCPServer watch")
		return nil
	}

	var requests []reconcile.Request
	for _, vmcp := range vmcpList.Items {
		// Only reconcile if this VirtualMCPServer references an affected MCPGroup
		if affectedGroups[vmcp.ResolveGroupName()] {
			requests = append(requests, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Name:      vmcp.Name,
					Namespace: vmcp.Namespace,
				},
			})
			ctxLogger.V(1).Info("Queuing VirtualMCPServer for reconciliation due to MCPServer change",
				"virtualMCPServer", vmcp.Name,
				"mcpGroup", vmcp.ResolveGroupName(),
				"mcpServer", mcpServer.Name)
		}
	}

	ctxLogger.V(1).Info("Mapped MCPServer to VirtualMCPServers",
		"mcpServer", mcpServer.Name,
		"affectedGroups", len(affectedGroups),
		"virtualMCPServers", len(requests))

	return requests
}

// mapMCPRemoteProxyToVirtualMCPServer maps MCPRemoteProxy changes to VirtualMCPServer reconciliation requests.
// This function implements the same optimization as mapMCPServerToVirtualMCPServer to only reconcile
// VirtualMCPServers that are actually affected by the MCPRemoteProxy change.
//
// The optimization works by:
// 1. Finding all MCPGroups that include the changed MCPRemoteProxy (via Status.RemoteProxies)
// 2. Finding all VirtualMCPServers that reference those MCPGroups
// 3. Only reconciling those specific VirtualMCPServers
func (r *VirtualMCPServerReconciler) mapMCPRemoteProxyToVirtualMCPServer(
	ctx context.Context,
	obj client.Object,
) []reconcile.Request {
	mcpRemoteProxy, ok := obj.(*mcpv1beta1.MCPRemoteProxy)
	if !ok {
		return nil
	}

	ctxLogger := log.FromContext(ctx)

	// Step 1: Find all MCPGroups that include this MCPRemoteProxy
	// MCPGroups track their member remote proxies in Status.RemoteProxies (populated by MCPGroup controller)
	mcpGroupList := &mcpv1beta1.MCPGroupList{}
	if err := r.List(ctx, mcpGroupList, client.InNamespace(mcpRemoteProxy.Namespace)); err != nil {
		ctxLogger.Error(err, "Failed to list MCPGroups for MCPRemoteProxy watch")
		return nil
	}

	// Track which MCPGroups include this MCPRemoteProxy
	affectedGroups := make(map[string]bool)
	for _, group := range mcpGroupList.Items {
		// Check if this MCPRemoteProxy is in the group's remote proxy list
		for _, proxyName := range group.Status.RemoteProxies {
			if proxyName == mcpRemoteProxy.Name {
				affectedGroups[group.Name] = true
				ctxLogger.V(1).Info("MCPRemoteProxy is member of MCPGroup",
					"mcpRemoteProxy", mcpRemoteProxy.Name,
					"mcpGroup", group.Name)
				break // No need to check other proxies in this group
			}
		}
	}

	// If no groups include this MCPRemoteProxy, no VirtualMCPServers need reconciliation
	if len(affectedGroups) == 0 {
		ctxLogger.V(1).Info("MCPRemoteProxy not a member of any MCPGroup, skipping VirtualMCPServer reconciliation",
			"mcpRemoteProxy", mcpRemoteProxy.Name)
		return nil
	}

	// Step 2: Find VirtualMCPServers that reference the affected MCPGroups
	vmcpList := &mcpv1beta1.VirtualMCPServerList{}
	if err := r.List(ctx, vmcpList, client.InNamespace(mcpRemoteProxy.Namespace)); err != nil {
		ctxLogger.Error(err, "Failed to list VirtualMCPServers for MCPRemoteProxy watch")
		return nil
	}

	var requests []reconcile.Request
	for _, vmcp := range vmcpList.Items {
		// Only reconcile if this VirtualMCPServer references an affected MCPGroup
		if affectedGroups[vmcp.ResolveGroupName()] {
			requests = append(requests, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Name:      vmcp.Name,
					Namespace: vmcp.Namespace,
				},
			})
			ctxLogger.V(1).Info("Queuing VirtualMCPServer for reconciliation due to MCPRemoteProxy change",
				"virtualMCPServer", vmcp.Name,
				"mcpGroup", vmcp.ResolveGroupName(),
				"mcpRemoteProxy", mcpRemoteProxy.Name)
		}
	}

	ctxLogger.V(1).Info("Mapped MCPRemoteProxy to VirtualMCPServers",
		"mcpRemoteProxy", mcpRemoteProxy.Name,
		"affectedGroups", len(affectedGroups),
		"virtualMCPServers", len(requests))

	return requests
}

// mapMCPServerEntryToVirtualMCPServer maps MCPServerEntry changes to VirtualMCPServer reconciliation requests.
// This function implements the same optimization as mapMCPServerToVirtualMCPServer to only reconcile
// VirtualMCPServers that are actually affected by the MCPServerEntry change.
//
// The optimization works by:
// 1. Finding all MCPGroups that include the changed MCPServerEntry (via Status.Entries)
// 2. Finding all VirtualMCPServers that reference those MCPGroups
// 3. Only reconciling those specific VirtualMCPServers
func (r *VirtualMCPServerReconciler) mapMCPServerEntryToVirtualMCPServer(
	ctx context.Context,
	obj client.Object,
) []reconcile.Request {
	mcpServerEntry, ok := obj.(*mcpv1beta1.MCPServerEntry)
	if !ok {
		return nil
	}

	ctxLogger := log.FromContext(ctx)

	// Step 1: Find all MCPGroups that include this MCPServerEntry
	mcpGroupList := &mcpv1beta1.MCPGroupList{}
	if err := r.List(ctx, mcpGroupList, client.InNamespace(mcpServerEntry.Namespace)); err != nil {
		ctxLogger.Error(err, "Failed to list MCPGroups for MCPServerEntry watch")
		return nil
	}

	affectedGroups := make(map[string]bool)
	for _, group := range mcpGroupList.Items {
		for _, entryName := range group.Status.Entries {
			if entryName == mcpServerEntry.Name {
				affectedGroups[group.Name] = true
				ctxLogger.V(1).Info("MCPServerEntry is member of MCPGroup",
					"mcpServerEntry", mcpServerEntry.Name,
					"mcpGroup", group.Name)
				break
			}
		}
	}

	if len(affectedGroups) == 0 {
		ctxLogger.V(1).Info("MCPServerEntry not a member of any MCPGroup, skipping VirtualMCPServer reconciliation",
			"mcpServerEntry", mcpServerEntry.Name)
		return nil
	}

	// Step 2: Find VirtualMCPServers that reference the affected MCPGroups
	vmcpList := &mcpv1beta1.VirtualMCPServerList{}
	if err := r.List(ctx, vmcpList, client.InNamespace(mcpServerEntry.Namespace)); err != nil {
		ctxLogger.Error(err, "Failed to list VirtualMCPServers for MCPServerEntry watch")
		return nil
	}

	var requests []reconcile.Request
	for _, vmcp := range vmcpList.Items {
		if affectedGroups[vmcp.ResolveGroupName()] {
			requests = append(requests, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Name:      vmcp.Name,
					Namespace: vmcp.Namespace,
				},
			})
			ctxLogger.V(1).Info("Queuing VirtualMCPServer for reconciliation due to MCPServerEntry change",
				"virtualMCPServer", vmcp.Name,
				"mcpGroup", vmcp.ResolveGroupName(),
				"mcpServerEntry", mcpServerEntry.Name)
		}
	}

	ctxLogger.V(1).Info("Mapped MCPServerEntry to VirtualMCPServers",
		"mcpServerEntry", mcpServerEntry.Name,
		"affectedGroups", len(affectedGroups),
		"virtualMCPServers", len(requests))

	return requests
}

// mapExternalAuthConfigToVirtualMCPServer maps MCPExternalAuthConfig changes to VirtualMCPServer reconciliation requests
func (r *VirtualMCPServerReconciler) mapExternalAuthConfigToVirtualMCPServer(
	ctx context.Context,
	obj client.Object,
) []reconcile.Request {
	externalAuthConfig, ok := obj.(*mcpv1beta1.MCPExternalAuthConfig)
	if !ok {
		return nil
	}

	vmcpList := &mcpv1beta1.VirtualMCPServerList{}
	if err := r.List(ctx, vmcpList, client.InNamespace(externalAuthConfig.Namespace)); err != nil {
		log.FromContext(ctx).Error(err, "Failed to list VirtualMCPServers for MCPExternalAuthConfig watch")
		return nil
	}

	var requests []reconcile.Request
	for _, vmcp := range vmcpList.Items {
		// Only reconcile VirtualMCPServers that actually reference this ExternalAuthConfig
		// This includes both inline references and discovered references (via MCPServers)
		if r.vmcpReferencesExternalAuthConfig(ctx, &vmcp, externalAuthConfig.Name) {
			requests = append(requests, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Name:      vmcp.Name,
					Namespace: vmcp.Namespace,
				},
			})
		}
	}

	return requests
}

// mapToolConfigToVirtualMCPServer maps MCPToolConfig changes to VirtualMCPServer reconciliation requests
func (r *VirtualMCPServerReconciler) mapToolConfigToVirtualMCPServer(ctx context.Context, obj client.Object) []reconcile.Request {
	toolConfig, ok := obj.(*mcpv1beta1.MCPToolConfig)
	if !ok {
		return nil
	}

	vmcpList := &mcpv1beta1.VirtualMCPServerList{}
	if err := r.List(ctx, vmcpList, client.InNamespace(toolConfig.Namespace)); err != nil {
		log.FromContext(ctx).Error(err, "Failed to list VirtualMCPServers for MCPToolConfig watch")
		return nil
	}

	var requests []reconcile.Request
	for _, vmcp := range vmcpList.Items {
		if r.vmcpReferencesToolConfig(&vmcp, toolConfig.Name) {
			requests = append(requests, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Name:      vmcp.Name,
					Namespace: vmcp.Namespace,
				},
			})
		}
	}

	return requests
}

// vmcpReferencesToolConfig checks if a VirtualMCPServer references the given MCPToolConfig
func (*VirtualMCPServerReconciler) vmcpReferencesToolConfig(vmcp *mcpv1beta1.VirtualMCPServer, toolConfigName string) bool {
	if vmcp.Spec.Config.Aggregation == nil || len(vmcp.Spec.Config.Aggregation.Tools) == 0 {
		return false
	}

	for _, tc := range vmcp.Spec.Config.Aggregation.Tools {
		if tc.ToolConfigRef != nil && tc.ToolConfigRef.Name == toolConfigName {
			return true
		}
	}

	return false
}

// vmcpReferencesExternalAuthConfig checks if a VirtualMCPServer references the given MCPExternalAuthConfig.
// It checks authServerConfigRef, inline references (in outgoingAuth spec), and discovered references
// (via MCPServers in the group).
func (r *VirtualMCPServerReconciler) vmcpReferencesExternalAuthConfig(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	authConfigName string,
) bool {
	// Note: AuthServerConfig is inline (not a ref), so it doesn't reference
	// MCPExternalAuthConfig resources. Only outgoing auth refs are checked here.

	if vmcp.Spec.OutgoingAuth == nil {
		return false
	}

	// Check inline references in outgoing auth configuration
	// Check default backend auth configuration
	if vmcp.Spec.OutgoingAuth.Default != nil &&
		vmcp.Spec.OutgoingAuth.Default.ExternalAuthConfigRef != nil &&
		vmcp.Spec.OutgoingAuth.Default.ExternalAuthConfigRef.Name == authConfigName {
		return true
	}

	// Check per-backend auth configurations
	for _, backendAuth := range vmcp.Spec.OutgoingAuth.Backends {
		if backendAuth.ExternalAuthConfigRef != nil &&
			backendAuth.ExternalAuthConfigRef.Name == authConfigName {
			return true
		}
	}

	// Check discovered references when source is "discovered"
	// When using discovered mode, auth configs are referenced through MCPServers, not inline
	if vmcp.Spec.OutgoingAuth.Source == OutgoingAuthSourceDiscovered {
		if r.mcpGroupBackendsReferenceExternalAuthConfig(ctx, vmcp, authConfigName) {
			return true
		}
	}

	return false
}

// mcpGroupBackendsReferenceExternalAuthConfig checks if any MCPServers or MCPRemoteProxies
// in the VirtualMCPServer's group reference the given MCPExternalAuthConfig
func (r *VirtualMCPServerReconciler) mcpGroupBackendsReferenceExternalAuthConfig(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	authConfigName string,
) bool {
	ctxLogger := log.FromContext(ctx)

	// Get the MCPGroup to verify it exists
	mcpGroup := &mcpv1beta1.MCPGroup{}
	err := r.Get(ctx, types.NamespacedName{
		Name:      vmcp.ResolveGroupName(),
		Namespace: vmcp.Namespace,
	}, mcpGroup)
	if err != nil {
		// If we can't get the group, we can't determine if it references the auth config
		// Return false to avoid false positives
		ctxLogger.Error(err, "Failed to get MCPGroup for ExternalAuthConfig reference check",
			"group", vmcp.ResolveGroupName(),
			"vmcp", vmcp.Name)
		return false
	}

	listOpts := []client.ListOption{
		client.InNamespace(vmcp.Namespace),
		client.MatchingFields{"spec.groupRef": mcpGroup.Name},
	}

	// List all MCPServers in the group using field selector (same as MCPGroup controller)
	mcpServerList := &mcpv1beta1.MCPServerList{}
	err = r.List(ctx, mcpServerList, listOpts...)
	if err != nil {
		ctxLogger.Error(err, "Failed to list MCPServers for ExternalAuthConfig reference check",
			"group", mcpGroup.Name)
		return false
	}

	// Check if any MCPServer references the ExternalAuthConfig
	for _, mcpServer := range mcpServerList.Items {
		if mcpServer.Spec.ExternalAuthConfigRef != nil &&
			mcpServer.Spec.ExternalAuthConfigRef.Name == authConfigName {
			return true
		}
	}

	// List all MCPRemoteProxies in the group
	mcpRemoteProxyList := &mcpv1beta1.MCPRemoteProxyList{}
	err = r.List(ctx, mcpRemoteProxyList, listOpts...)
	if err != nil {
		ctxLogger.Error(err, "Failed to list MCPRemoteProxies for ExternalAuthConfig reference check",
			"group", mcpGroup.Name)
		return false
	}

	// Check if any MCPRemoteProxy references the ExternalAuthConfig
	for _, mcpRemoteProxy := range mcpRemoteProxyList.Items {
		if mcpRemoteProxy.Spec.ExternalAuthConfigRef != nil &&
			mcpRemoteProxy.Spec.ExternalAuthConfigRef.Name == authConfigName {
			return true
		}
	}

	return false
}

// mapCompositeToolDefinitionToVirtualMCPServer maps VirtualMCPCompositeToolDefinition changes to
// VirtualMCPServer reconciliation requests
func (r *VirtualMCPServerReconciler) mapCompositeToolDefinitionToVirtualMCPServer(
	ctx context.Context,
	obj client.Object,
) []reconcile.Request {
	compositeToolDef, ok := obj.(*mcpv1beta1.VirtualMCPCompositeToolDefinition)
	if !ok {
		return nil
	}

	vmcpList := &mcpv1beta1.VirtualMCPServerList{}
	if err := r.List(ctx, vmcpList, client.InNamespace(compositeToolDef.Namespace)); err != nil {
		log.FromContext(ctx).Error(err, "Failed to list VirtualMCPServers for VirtualMCPCompositeToolDefinition watch")
		return nil
	}

	var requests []reconcile.Request
	for _, vmcp := range vmcpList.Items {
		if r.vmcpReferencesCompositeToolDefinition(&vmcp, compositeToolDef.Name) {
			requests = append(requests, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Name:      vmcp.Name,
					Namespace: vmcp.Namespace,
				},
			})
		}
	}

	return requests
}

// vmcpReferencesCompositeToolDefinition checks if a VirtualMCPServer references the given VirtualMCPCompositeToolDefinition
func (*VirtualMCPServerReconciler) vmcpReferencesCompositeToolDefinition(
	vmcp *mcpv1beta1.VirtualMCPServer,
	compositeToolDefName string,
) bool {
	if len(vmcp.Spec.Config.CompositeToolRefs) == 0 {
		return false
	}

	for i := range vmcp.Spec.Config.CompositeToolRefs {
		if vmcp.Spec.Config.CompositeToolRefs[i].Name == compositeToolDefName {
			return true
		}
	}

	return false
}

// setAuthConfigConditions sets status conditions for all auth config types.
// This ensures conditions reflect the current state by setting:
// - True (ConversionSucceeded) for valid auth configs
// - False (ConversionFailed) for auth config errors
//
// Handles three types of auth config conditions:
// 1. DefaultAuthConfig - for default auth config in OutgoingAuth.Default
// 2. BackendAuthConfig-<name> - for inline backend-specific auth configs in OutgoingAuth.Backends
// 3. DiscoveredAuthConfig-<name> - for discovered auth configs via ExternalAuthConfigRef
//
// This allows users to see the current auth config state for each component via kubectl
// and ensures stale failure conditions are cleared when auth configs are fixed or backends removed.
//
// All auth config errors are non-fatal - the system continues operating in degraded mode.
func setAuthConfigConditions(
	statusManager virtualmcpserverstatus.StatusManager,
	backendsWithAuthConfig []string,
	inlineBackendNames []string,
	hasValidDefaultAuth bool,
	validInlineBackends []string,
	allAuthErrors []AuthConfigError,
) {
	// Build error maps by context for quick lookup
	var defaultAuthError *AuthConfigError
	backendAuthErrors := make(map[string]*AuthConfigError)
	discoveredAuthErrors := make(map[string]*AuthConfigError)

	for i := range allAuthErrors {
		authError := &allAuthErrors[i]
		switch {
		case authError.Context == authContextDefault:
			defaultAuthError = authError
		case strings.HasPrefix(authError.Context, authContextBackendPrefix):
			backendAuthErrors[authError.BackendName] = authError
		case strings.HasPrefix(authError.Context, authContextDiscoveredPrefix):
			discoveredAuthErrors[authError.BackendName] = authError
		}
	}

	// Handle DefaultAuthConfig condition
	if defaultAuthError != nil {
		// Default auth has error - set False condition. When the source's
		// MCPExternalAuthConfig surfaced a Valid=False condition we propagate
		// the source's reason (e.g. InvalidConfig); otherwise we report
		// ConversionFailed.
		statusManager.SetAuthConfigCondition(
			"DefaultAuthConfig",
			authConfigErrorReason(defaultAuthError),
			fmt.Sprintf("Failed to convert default auth config: %v", defaultAuthError.Error),
			metav1.ConditionFalse,
		)
	} else if hasValidDefaultAuth {
		// Default auth is valid - set True condition
		statusManager.SetAuthConfigCondition(
			"DefaultAuthConfig",
			"ConversionSucceeded",
			"Default auth config is valid",
			metav1.ConditionTrue,
		)
	} else {
		// No default auth configured - remove the condition if it exists
		// This handles cases where:
		// - Auth is completely disabled
		// - Default auth was removed from the spec
		statusManager.RemoveConditionsWithPrefix("DefaultAuthConfig", []string{})
	}

	// Build list of current DiscoveredAuthConfig conditions to preserve
	currentDiscoveredConditions := make([]string, len(backendsWithAuthConfig))
	for i, backendName := range backendsWithAuthConfig {
		currentDiscoveredConditions[i] = fmt.Sprintf("DiscoveredAuthConfig-%s", backendName)
	}

	// Build list of current BackendAuthConfig conditions to preserve
	currentBackendConditions := make([]string, len(inlineBackendNames))
	for i, backendName := range inlineBackendNames {
		currentBackendConditions[i] = fmt.Sprintf("BackendAuthConfig-%s", backendName)
	}

	// Remove stale conditions for backends that no longer exist in the spec
	statusManager.RemoveConditionsWithPrefix("DiscoveredAuthConfig-", currentDiscoveredConditions)
	statusManager.RemoveConditionsWithPrefix("BackendAuthConfig-", currentBackendConditions)

	// Set DiscoveredAuthConfig conditions for backends with ExternalAuthConfigRef
	for _, backendName := range backendsWithAuthConfig {
		conditionType := fmt.Sprintf("DiscoveredAuthConfig-%s", backendName)

		if authErr, hasError := discoveredAuthErrors[backendName]; hasError {
			// Backend has discovered auth config error - set False condition.
			// Propagate the source's reason when the underlying
			// MCPExternalAuthConfig surfaced Valid=False; otherwise report
			// ConversionFailed.
			statusManager.SetAuthConfigCondition(
				conditionType,
				authConfigErrorReason(authErr),
				fmt.Sprintf("Failed to convert discovered auth config: %v", authErr.Error),
				metav1.ConditionFalse,
			)
		} else {
			// Backend has valid discovered auth config - set True condition
			statusManager.SetAuthConfigCondition(
				conditionType,
				"ConversionSucceeded",
				"Discovered auth config is valid",
				metav1.ConditionTrue,
			)
		}
	}

	// Set BackendAuthConfig conditions for inline backend-specific auth configs.
	// First, set error conditions. Propagate the source's reason when the
	// underlying MCPExternalAuthConfig surfaced Valid=False; otherwise report
	// ConversionFailed.
	for backendName, authErr := range backendAuthErrors {
		conditionType := fmt.Sprintf("BackendAuthConfig-%s", backendName)
		statusManager.SetAuthConfigCondition(
			conditionType,
			authConfigErrorReason(authErr),
			fmt.Sprintf("Failed to convert backend auth config: %v", authErr.Error),
			metav1.ConditionFalse,
		)
	}
	// Then, set success conditions for valid backends
	for _, backendName := range validInlineBackends {
		// Skip if this backend has an error (already set above)
		if _, hasError := backendAuthErrors[backendName]; hasError {
			continue
		}
		conditionType := fmt.Sprintf("BackendAuthConfig-%s", backendName)
		statusManager.SetAuthConfigCondition(
			conditionType,
			"ConversionSucceeded",
			"Backend auth config is valid",
			metav1.ConditionTrue,
		)
	}

	// Note: We don't modify the overall AuthConfigured condition here because
	// auth config errors are non-fatal. The system can continue operating with
	// the auth configs that are valid.
}

// generateHMACSecret generates a cryptographically secure 32-byte HMAC secret
// encoded as base64. This secret is used for session token binding in Session Management V2.
//
// Returns a base64-encoded string suitable for use as VMCP_SESSION_HMAC_SECRET.
func generateHMACSecret() (string, error) {
	// Generate 32 bytes of cryptographically secure random data
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", fmt.Errorf("failed to generate random bytes: %w", err)
	}

	// Encode as base64 for safe storage and environment variable use
	return base64.StdEncoding.EncodeToString(secret), nil
}

// handleConfigRefs validates shared config references (OIDC, Authz, Telemetry) before resource creation.
// Each handler is a no-op when its respective ref is nil.
// Returns the fetched MCPTelemetryConfig (may be nil) so callers can thread it through
// to downstream functions without redundant API calls.
func (r *VirtualMCPServerReconciler) handleConfigRefs(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) (*mcpv1beta1.MCPTelemetryConfig, error) {
	if err := r.handleOIDCConfig(ctx, vmcp, statusManager); err != nil {
		return nil, err
	}
	if err := r.handleAuthzConfig(ctx, vmcp, statusManager); err != nil {
		return nil, err
	}
	return r.handleTelemetryConfig(ctx, vmcp, statusManager)
}

// handleAuthzConfig validates the referenced MCPAuthzConfig
// (spec.incomingAuth.authzConfigRef), tracks its hash on the VirtualMCPServer
// status, and sets the AuthzConfigRefValidated condition. When the ref is
// cleared it removes both the hash and the condition so a stale "valid" signal
// does not linger. The MCPAuthzConfig's status is owned by the MCPAuthzConfig
// controller (#5511); this controller never writes it.
//
// Revocation semantics (fail-stale, not fail-open): if a previously-valid ref
// later becomes invalid or missing, this returns an error and Reconcile stops
// before updating the deployment, so an already-running workload keeps enforcing
// its last-applied authz policy while the VirtualMCPServer is marked
// Failed/Ready=False. It is not torn down and does not revert to no-authz. This
// matches the OIDC/ExternalAuth/Telemetry ref handlers; hard
// fail-closed-on-revocation would require a separate, product-signed-off mechanism.
func (r *VirtualMCPServerReconciler) handleAuthzConfig(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) error {
	ctxLogger := log.FromContext(ctx)

	if vmcp.Spec.IncomingAuth == nil || vmcp.Spec.IncomingAuth.AuthzConfigRef == nil {
		// No MCPAuthzConfig referenced: clear any stored hash and remove the
		// condition so it does not remain stale-True after the ref is removed.
		if vmcp.Status.AuthzConfigHash != "" {
			statusManager.SetAuthzConfigHash("")
		}
		statusManager.RemoveConditionsWithPrefix(mcpv1beta1.ConditionAuthzConfigRefValidated, nil)
		return nil
	}

	ref := vmcp.Spec.IncomingAuth.AuthzConfigRef

	authzConfig, err := ctrlutil.GetAuthzConfigForWorkload(ctx, r.Client, vmcp.Namespace, ref)
	if err != nil {
		statusManager.SetCondition(
			mcpv1beta1.ConditionAuthzConfigRefValidated,
			mcpv1beta1.ConditionReasonAuthzConfigRefNotFound,
			fmt.Sprintf("MCPAuthzConfig %s not found: %v", ref.Name, err),
			metav1.ConditionFalse,
		)
		return err
	}

	if authzConfig == nil {
		statusManager.SetCondition(
			mcpv1beta1.ConditionAuthzConfigRefValidated,
			mcpv1beta1.ConditionReasonAuthzConfigRefNotFound,
			fmt.Sprintf("MCPAuthzConfig %s not found", ref.Name),
			metav1.ConditionFalse,
		)
		return fmt.Errorf("MCPAuthzConfig %s not found", ref.Name)
	}

	if err := ctrlutil.ValidateAuthzConfigReady(authzConfig); err != nil {
		statusManager.SetCondition(
			mcpv1beta1.ConditionAuthzConfigRefValidated,
			mcpv1beta1.ConditionReasonAuthzConfigRefNotValid,
			fmt.Sprintf("MCPAuthzConfig %s is not valid: %v", ref.Name, err),
			metav1.ConditionFalse,
		)
		return err
	}

	// vMCP's incoming-auth middleware is Cedar-only, so a non-Cedar reference
	// cannot be enforced. Reject it here (in addition to the converter's
	// defense-in-depth check) so the condition reflects reality instead of
	// reporting Valid on a workload that fails to render a config. Fail fast with
	// a message naming the unsupported type.
	if authzConfig.Spec.Type != operatorvmcpconfig.AuthzConfigTypeCedarV1 {
		msg := fmt.Sprintf("MCPAuthzConfig %s has unsupported type %q for VirtualMCPServer; only %s is supported",
			ref.Name, authzConfig.Spec.Type, operatorvmcpconfig.AuthzConfigTypeCedarV1)
		statusManager.SetCondition(
			mcpv1beta1.ConditionAuthzConfigRefValidated,
			mcpv1beta1.ConditionReasonAuthzConfigRefNotValid,
			msg,
			metav1.ConditionFalse,
		)
		return fmt.Errorf("%s", msg)
	}

	statusManager.SetCondition(
		mcpv1beta1.ConditionAuthzConfigRefValidated,
		mcpv1beta1.ConditionReasonAuthzConfigRefValid,
		fmt.Sprintf("MCPAuthzConfig %s is valid and ready", ref.Name),
		metav1.ConditionTrue,
	)

	if vmcp.Status.AuthzConfigHash != authzConfig.Status.ConfigHash {
		ctxLogger.V(1).Info("MCPAuthzConfig has changed, updating VirtualMCPServer",
			"vmcp", vmcp.Name,
			"authzConfig", authzConfig.Name,
			"oldHash", vmcp.Status.AuthzConfigHash,
			"newHash", authzConfig.Status.ConfigHash)
		statusManager.SetAuthzConfigHash(authzConfig.Status.ConfigHash)
	}

	return nil
}

// mapAuthzConfigToVirtualMCPServer maps MCPAuthzConfig changes to VirtualMCPServer reconciliation requests.
func (r *VirtualMCPServerReconciler) mapAuthzConfigToVirtualMCPServer(
	ctx context.Context, obj client.Object,
) []reconcile.Request {
	authzConfig, ok := obj.(*mcpv1beta1.MCPAuthzConfig)
	if !ok {
		return nil
	}

	vmcpList := &mcpv1beta1.VirtualMCPServerList{}
	if err := r.List(ctx, vmcpList, client.InNamespace(authzConfig.Namespace)); err != nil {
		log.FromContext(ctx).Error(err, "Failed to list VirtualMCPServers for MCPAuthzConfig watch")
		return nil
	}

	var requests []reconcile.Request
	for _, vmcp := range vmcpList.Items {
		if vmcp.Spec.IncomingAuth != nil &&
			vmcp.Spec.IncomingAuth.AuthzConfigRef != nil &&
			vmcp.Spec.IncomingAuth.AuthzConfigRef.Name == authzConfig.Name {
			requests = append(requests, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Name:      vmcp.Name,
					Namespace: vmcp.Namespace,
				},
			})
		}
	}

	return requests
}

// handleOIDCConfig validates and tracks the hash of the referenced MCPOIDCConfig.
// It sets the OIDCConfigRefValidated condition and triggers reconciliation when
// the OIDC configuration changes.
func (r *VirtualMCPServerReconciler) handleOIDCConfig(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
) error {
	ctxLogger := log.FromContext(ctx)

	if vmcp.Spec.IncomingAuth == nil || vmcp.Spec.IncomingAuth.OIDCConfigRef == nil {
		// No MCPOIDCConfig referenced, clear any stored hash
		if vmcp.Status.OIDCConfigHash != "" {
			statusManager.SetOIDCConfigHash("")
		}
		return nil
	}

	ref := vmcp.Spec.IncomingAuth.OIDCConfigRef

	// Get the referenced MCPOIDCConfig
	oidcConfig, err := ctrlutil.GetOIDCConfigForServer(ctx, r.Client, vmcp.Namespace, ref)
	if err != nil {
		statusManager.SetCondition(
			mcpv1beta1.ConditionOIDCConfigRefValidated,
			mcpv1beta1.ConditionReasonOIDCConfigRefNotFound,
			fmt.Sprintf("MCPOIDCConfig %s not found: %v", ref.Name, err),
			metav1.ConditionFalse,
		)
		return err
	}

	if oidcConfig == nil {
		statusManager.SetCondition(
			mcpv1beta1.ConditionOIDCConfigRefValidated,
			mcpv1beta1.ConditionReasonOIDCConfigRefNotFound,
			fmt.Sprintf("MCPOIDCConfig %s not found", ref.Name),
			metav1.ConditionFalse,
		)
		return fmt.Errorf("MCPOIDCConfig %s not found", ref.Name)
	}

	// Check that the MCPOIDCConfig is valid
	validCondition := meta.FindStatusCondition(oidcConfig.Status.Conditions, mcpv1beta1.ConditionTypeOIDCConfigValid)
	if validCondition == nil || validCondition.Status != metav1.ConditionTrue {
		msg := fmt.Sprintf("MCPOIDCConfig %s is not valid", ref.Name)
		if validCondition != nil {
			msg = fmt.Sprintf("MCPOIDCConfig %s is not valid: %s", ref.Name, validCondition.Message)
		}
		statusManager.SetCondition(
			mcpv1beta1.ConditionOIDCConfigRefValidated,
			mcpv1beta1.ConditionReasonOIDCConfigRefNotValid,
			msg,
			metav1.ConditionFalse,
		)
		return fmt.Errorf("%s", msg)
	}

	// The VirtualMCPServer controller must not write the MCPOIDCConfig's status:
	// that status is owned by the MCPOIDCConfig controller, and a full
	// r.Status().Update here would clobber conditions it owns. The config
	// controller no longer tracks referencing workloads in its status; deletion
	// protection recomputes referrers on demand in its finalizer. See #5511.

	// Set valid condition
	statusManager.SetCondition(
		mcpv1beta1.ConditionOIDCConfigRefValidated,
		mcpv1beta1.ConditionReasonOIDCConfigRefValid,
		fmt.Sprintf("MCPOIDCConfig %s is valid and ready", ref.Name),
		metav1.ConditionTrue,
	)

	// Check if the MCPOIDCConfig hash has changed
	if vmcp.Status.OIDCConfigHash != oidcConfig.Status.ConfigHash {
		ctxLogger.Info("MCPOIDCConfig has changed, updating VirtualMCPServer",
			"vmcp", vmcp.Name,
			"oidcConfig", oidcConfig.Name,
			"oldHash", vmcp.Status.OIDCConfigHash,
			"newHash", oidcConfig.Status.ConfigHash)

		statusManager.SetOIDCConfigHash(oidcConfig.Status.ConfigHash)
	}

	return nil
}

// mapOIDCConfigToVirtualMCPServer maps MCPOIDCConfig changes to VirtualMCPServer reconciliation requests.
func (r *VirtualMCPServerReconciler) mapOIDCConfigToVirtualMCPServer(
	ctx context.Context, obj client.Object,
) []reconcile.Request {
	oidcConfig, ok := obj.(*mcpv1beta1.MCPOIDCConfig)
	if !ok {
		return nil
	}

	vmcpList := &mcpv1beta1.VirtualMCPServerList{}
	if err := r.List(ctx, vmcpList, client.InNamespace(oidcConfig.Namespace)); err != nil {
		log.FromContext(ctx).Error(err, "Failed to list VirtualMCPServers for MCPOIDCConfig watch")
		return nil
	}

	var requests []reconcile.Request
	for _, vmcp := range vmcpList.Items {
		if vmcp.Spec.IncomingAuth != nil &&
			vmcp.Spec.IncomingAuth.OIDCConfigRef != nil &&
			vmcp.Spec.IncomingAuth.OIDCConfigRef.Name == oidcConfig.Name {
			requests = append(requests, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Name:      vmcp.Name,
					Namespace: vmcp.Namespace,
				},
			})
		}
	}

	return requests
}
