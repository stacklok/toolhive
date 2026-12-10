// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package controllers contains the reconciliation logic for the MCPServer custom resource.
// It handles the creation, update, and deletion of MCP servers in Kubernetes.
package controllers

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"maps"
	"os"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	equality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	mcpv1alpha1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1alpha1"
	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	ctrlutil "github.com/stacklok/toolhive/cmd/thv-operator/pkg/controllerutil"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/externalauthsupport"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/imagepullsecrets"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/kubernetes/ownership"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/kubernetes/rbac"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/runconfig/configmap/checksum"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/validation"
	"github.com/stacklok/toolhive/pkg/auth/obo"
	"github.com/stacklok/toolhive/pkg/container/kubernetes"
	"github.com/stacklok/toolhive/pkg/transport"
	"github.com/stacklok/toolhive/pkg/transport/session"
)

// MCPServerReconciler reconciles a MCPServer object
type MCPServerReconciler struct {
	client.Client
	Scheme           *runtime.Scheme
	Recorder         events.EventRecorder
	PlatformDetector *ctrlutil.SharedPlatformDetector
	// DefaultRedisConfig is the read-only global Redis snapshot loaded at startup.
	// Nil means no global fallback is configured.
	DefaultRedisConfig *ctrlutil.DefaultRedisConfig
	// ImagePullSecretsDefaults are cluster-wide defaults sourced from the
	// operator chart that are merged with the per-CR imagePullSecrets when
	// constructing workloads. The zero value is a usable empty Defaults.
	ImagePullSecretsDefaults imagepullsecrets.Defaults
	// APIReader reads from the API server, bypassing the informer cache. It
	// confirms that a workload object is really missing before the operator
	// creates it. Nil falls back to the cached client.
	APIReader client.Reader
}

// proxyRunnerRBACRules returns the Role rules for an MCPServer's proxy runner.
//
// The proxy runner server-side applies the workload StatefulSet and Services
// that ensureWorkloadObjects creates, so it gets get, watch and patch on those
// objects by name and no create: RBAC cannot limit create by resourceNames, so a
// create grant would cover every StatefulSet and Service in the namespace.
//
// The two Services also get delete, still by name. The runner's apply sets each
// Service's owner reference to the current StatefulSet, and with the
// OwnerReferencesPermissionEnforcement admission plugin any change to an owner
// reference needs delete on the object. Without it the runner cannot re-own a
// Service whose owner reference is stale or gone, for example after the
// StatefulSet was deleted with --cascade=orphan and recreated. The runner never
// deletes either Service. The StatefulSet's owner reference is set by the
// operator, so the StatefulSet gets no delete.
//
// Pods stay read-only and unnamed, because the runner finds its pod by label. The
// runner reads its RunConfig from a mounted volume and never reads pod logs
// (it looks up pods by the StatefulSet name, which matches no pod), so it gets
// no ConfigMap, Secret or pods/log access.
//
// pods/attach is granted for stdio only, on the StatefulSet's single pod. The
// proxy runner attaches to the MCP server's stdio (Client.AttachToWorkload) only
// for the stdio transport; the HTTP transports speak to the pod over the network.
// An empty transport is treated as stdio: the CRD defaults the field to stdio,
// so an object can only reach here with an empty value if it predates that
// default or was built in Go.
func proxyRunnerRBACRules(name, mcpTransport string) []rbacv1.PolicyRule {
	rules := []rbacv1.PolicyRule{
		{
			APIGroups:     []string{"apps"},
			Resources:     []string{"statefulsets"},
			ResourceNames: []string{name},
			Verbs:         []string{"get", "watch", "patch"},
		},
		{
			APIGroups:     []string{""},
			Resources:     []string{"services"},
			ResourceNames: []string{workloadServiceName(name), workloadHeadlessServiceName(name)},
			Verbs:         []string{"get", "patch", "delete"},
		},
		{
			APIGroups: []string{""},
			Resources: []string{"pods"},
			Verbs:     []string{"get", "list", "watch"},
		},
	}
	if mcpTransport == stdioTransport || mcpTransport == "" {
		rules = append(rules, rbacv1.PolicyRule{
			APIGroups:     []string{""},
			Resources:     []string{"pods/attach"},
			ResourceNames: []string{name + "-0"},
			Verbs:         []string{"create", "get"},
		})
	}
	return rules
}

// remoteProxyRBACRules is empty: an MCPRemoteProxy makes no Kubernetes API
// calls. Its RunConfig is a mounted ConfigMap volume and the Secrets it uses
// reach it as secretKeyRef environment variables, both resolved by the kubelet.
// The Role is still created so that a Role left by an earlier version loses its
// rules on upgrade.
var remoteProxyRBACRules []rbacv1.PolicyRule

// mcpContainerName is the name of the mcp container used in pod templates
const mcpContainerName = "mcp"

// MCPServerFinalizerName is the name of the finalizer for MCPServer
const MCPServerFinalizerName = "mcpserver.toolhive.stacklok.dev/finalizer"

// Restart annotation keys for triggering pod restart
const (
	RestartedAtAnnotationKey          = "mcpserver.toolhive.stacklok.dev/restarted-at"
	RestartStrategyAnnotationKey      = "mcpserver.toolhive.stacklok.dev/restart-strategy"
	LastProcessedRestartAnnotationKey = "mcpserver.toolhive.stacklok.dev/last-processed-restart"
)

// Restart strategy constants
const (
	RestartStrategyRolling   = "rolling"
	RestartStrategyImmediate = "immediate"
)

// Authorization ConfigMap label constants
const (
	// authzLabelKey is the label key for authorization configuration type
	authzLabelKey = "toolhive.stacklok.io/authz"

	// authzLabelValueInline is the label value for inline authorization configuration
	authzLabelValueInline = "inline"
)

const defaultTerminationGracePeriodSeconds = int64(30)

const stdioTransport = "stdio"

const (
	permissionProfileUnsupportedEventReason = "PermissionProfileUnsupported"
	permissionProfileUnsupportedEventAction = "IgnorePermissionProfile"
)

// detectPlatform detects the Kubernetes platform type (Kubernetes vs OpenShift)
// It uses the shared platform detector to ensure detection is only performed once and cached
func (r *MCPServerReconciler) detectPlatform(ctx context.Context) (kubernetes.Platform, error) {
	return r.PlatformDetector.DetectPlatform(ctx)
}

// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=mcpservers,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=mcpservers/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=mcpservers/finalizers,verbs=update
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=mcptoolconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=mcpoidcconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=mcpauthzconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups=toolhive.stacklok.dev,resources=mcptelemetryconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=create;delete;get;list;patch;update;watch
// +kubebuilder:rbac:groups="",resources=services,verbs=create;delete;get;list;patch;update;watch
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=roles,verbs=create;delete;get;list;patch;update;watch
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=rolebindings,verbs=create;delete;get;list;patch;update;watch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=create;delete;get;list;patch;update;watch
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=create;delete;get;list;patch;update;watch
// +kubebuilder:rbac:groups=apps,resources=statefulsets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=pods/attach,verbs=create;get
// +kubebuilder:rbac:groups="",resources=pods/log,verbs=get

// handleInvalidEmbeddedAuthServerConfig records an invalid embedded auth server
// configuration as terminal. Failures to persist status remain retryable.
func (r *MCPServerReconciler) handleInvalidEmbeddedAuthServerConfig(
	ctx context.Context,
	mcpServer *mcpv1beta1.MCPServer,
	invalidConfigErr *ctrlutil.InvalidEmbeddedAuthServerConfigError,
) error {
	return ctrlutil.MutateAndPatchStatus(ctx, r.Client, mcpServer, func(server *mcpv1beta1.MCPServer) {
		server.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
		server.Status.Message = fmt.Sprintf("Failed to build configuration: %s", invalidConfigErr)
		server.Status.ObservedGeneration = server.Generation
		setReadyCondition(server, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, server.Status.Message)

		if invalidConfigErr.Source == ctrlutil.EmbeddedAuthServerConfigSourceAuthServerRef {
			meta.SetStatusCondition(&server.Status.Conditions, metav1.Condition{
				Type:               mcpv1beta1.ConditionTypeAuthServerRefValidated,
				Status:             metav1.ConditionFalse,
				ObservedGeneration: server.Generation,
				Reason:             mcpv1beta1.ConditionReasonAuthServerRefInvalidConfig,
				Message:            invalidConfigErr.Error(),
			})
		}
		if invalidConfigErr.Source == ctrlutil.EmbeddedAuthServerConfigSourceExternalAuthConfigRef {
			meta.SetStatusCondition(&server.Status.Conditions, metav1.Condition{
				Type:               mcpv1beta1.ConditionTypeExternalAuthConfigValidated,
				Status:             metav1.ConditionFalse,
				ObservedGeneration: server.Generation,
				Reason:             mcpv1beta1.ConditionReasonInvalidConfig,
				Message:            invalidConfigErr.Error(),
			})
		}
	})
}

// handleInvalidCABundle records an invalid CA bundle as terminal
// on conditionType, which the caller picks because it knows which reference the
// bundle was reached through. err must be the full error returned by the
// caller's validation call (not the unwrapped *InvalidCABundleError), so the
// field-path prefix added by ValidateEmbeddedAuthServerCABundles (e.g.
// "trustedIssuers[0] (...) caBundleRef:") reaches the status message. Failures
// to persist status remain retryable.
func (r *MCPServerReconciler) handleInvalidCABundle(
	ctx context.Context,
	mcpServer *mcpv1beta1.MCPServer,
	conditionType string,
	err error,
) error {
	return ctrlutil.MutateAndPatchStatus(ctx, r.Client, mcpServer, func(server *mcpv1beta1.MCPServer) {
		server.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
		server.Status.Message = fmt.Sprintf("Failed to build configuration: %s", err)
		server.Status.ObservedGeneration = server.Generation
		setReadyCondition(server, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, server.Status.Message)
		meta.SetStatusCondition(&server.Status.Conditions, metav1.Condition{
			Type:               conditionType,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: server.Generation,
			Reason:             mcpv1beta1.ConditionReasonInvalidCABundle,
			Message:            ctrlutil.InvalidCABundleMessage(err),
		})
	})
}

// markExternalAuthConfigFailed records a handleExternalAuthConfig failure as
// Phase=Failed / Ready=False, alongside the ExternalAuthConfigValidated
// condition the handler already set in memory. It keeps the full-object status
// Update the other MCPServer config handlers use, so the in-memory conditions
// are persisted with it. The write is skipped when the status is unchanged from
// originalStatus, so a terminal failure that is not requeued does not rewrite
// the same status on every reconcile.
func (r *MCPServerReconciler) markExternalAuthConfigFailed(
	ctx context.Context,
	mcpServer *mcpv1beta1.MCPServer,
	originalStatus mcpv1beta1.MCPServerStatus,
	err error,
) error {
	mcpServer.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
	setReadyCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, err.Error())
	if equality.Semantic.DeepEqual(originalStatus, mcpServer.Status) {
		return nil
	}
	return r.Status().Update(ctx, mcpServer)
}

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
//
//nolint:gocyclo
func (r *MCPServerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	ctxLogger := log.FromContext(ctx)

	// Fetch the MCPServer instance
	mcpServer := &mcpv1beta1.MCPServer{}
	err := r.Get(ctx, req.NamespacedName, mcpServer)
	if err != nil {
		if errors.IsNotFound(err) {
			// Request object not found, could have been deleted after reconcile request.
			// Return and don't requeue
			ctxLogger.Info("MCPServer resource not found. Ignoring since object must be deleted")
			return ctrl.Result{}, nil
		}
		// Error reading the object - requeue the request.
		ctxLogger.Error(err, "Failed to get MCPServer")
		return ctrl.Result{}, err
	}
	originalStatus := mcpServer.DeepCopy().Status

	// Check if the MCPServer instance is marked to be deleted — do this before
	// any validation or external API calls to avoid unnecessary work during deletion
	if mcpServer.GetDeletionTimestamp() != nil {
		if controllerutil.ContainsFinalizer(mcpServer, MCPServerFinalizerName) {
			if err := r.finalizeMCPServer(ctx, mcpServer); err != nil {
				return ctrl.Result{}, err
			}

			if err := ctrlutil.MutateAndPatchSpec(ctx, r.Client, mcpServer, func(m *mcpv1beta1.MCPServer) {
				controllerutil.RemoveFinalizer(m, MCPServerFinalizerName)
			}); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}

	r.emitPermissionProfileUnsupportedEvent(mcpServer)

	// Add finalizer for this CR
	if !controllerutil.ContainsFinalizer(mcpServer, MCPServerFinalizerName) {
		if err := ctrlutil.MutateAndPatchSpec(ctx, r.Client, mcpServer, func(m *mcpv1beta1.MCPServer) {
			controllerutil.AddFinalizer(m, MCPServerFinalizerName)
		}); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Check if the restart annotation has been updated and trigger a rolling restart if needed
	if shouldTriggerRestart, err := r.handleRestartAnnotation(ctx, mcpServer); err != nil {
		if ownership.IsNotControlled(err) {
			return r.handleResourceNotOwned(ctx, mcpServer, err)
		}
		ctxLogger.Error(err, "Failed to handle restart annotation")
		return ctrl.Result{}, err
	} else if shouldTriggerRestart {
		// Return and requeue to avoid double-processing after triggering restart
		//nolint:staticcheck // Requeue preserves the controller's existing rate-limited update behavior.
		return ctrl.Result{Requeue: true}, nil
	}

	// Check if the GroupRef is valid if specified
	r.validateGroupRef(ctx, mcpServer)

	// Validate CABundleRef if specified
	r.validateCABundleRef(ctx, mcpServer)

	// Surface advisory condition when primaryUpstreamProvider is set but ignored
	r.validateAuthzPrimaryUpstreamProviderIgnored(mcpServer)

	// Validate stdio replica cap, session storage, and rate limit config
	r.validateStdioReplicaCap(ctx, mcpServer)
	r.validateSessionStorageForReplicas(ctx, mcpServer)
	r.validateRateLimitConfig(ctx, mcpServer)

	// Validate PodTemplateSpec early - before other validations
	// This ensures we fail fast if the spec is invalid
	if !r.validateAndUpdatePodTemplateStatus(ctx, mcpServer) {
		// Invalid PodTemplateSpec - return without error to avoid infinite retries
		// The user must fix the spec and the next reconciliation will retry
		return ctrl.Result{}, nil
	}

	// Check if MCPToolConfig is referenced and handle it
	if err := r.handleToolConfig(ctx, mcpServer); err != nil {
		ctxLogger.Error(err, "Failed to handle MCPToolConfig")
		// Update status to reflect the error
		mcpServer.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
		setReadyCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, err.Error())
		if statusErr := r.Status().Update(ctx, mcpServer); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update MCPServer status after MCPToolConfig error")
		}
		return ctrl.Result{}, err
	}

	// Check if MCPTelemetryConfig is referenced and handle it
	if err := r.handleTelemetryConfig(ctx, mcpServer); err != nil {
		ctxLogger.Error(err, "Failed to handle MCPTelemetryConfig")
		mcpServer.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
		setReadyCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, err.Error())
		if statusErr := r.Status().Update(ctx, mcpServer); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update MCPServer status after MCPTelemetryConfig error")
		}
		return ctrl.Result{}, err
	}

	// Check if MCPExternalAuthConfig is referenced and handle it
	if err := r.handleExternalAuthConfig(ctx, mcpServer); err != nil {
		var invalidCABundleErr *ctrlutil.InvalidCABundleError
		if stderrors.As(err, &invalidCABundleErr) {
			if statusErr := r.handleInvalidCABundle(
				ctx, mcpServer, mcpv1beta1.ConditionTypeExternalAuthConfigValidated, err); statusErr != nil {
				ctxLogger.Error(statusErr, "Failed to update MCPServer status after invalid CA bundle")
				return ctrl.Result{}, statusErr
			}
			return ctrl.Result{}, nil
		}

		// A spec defect the user must fix (e.g. obo without incoming OIDC) is
		// recorded on status and not requeued; only a failed status write is
		// retried.
		var validationErr *obo.ValidationError
		if stderrors.As(err, &validationErr) {
			if statusErr := r.markExternalAuthConfigFailed(ctx, mcpServer, originalStatus, err); statusErr != nil {
				ctxLogger.Error(statusErr, "Failed to update MCPServer status after MCPExternalAuthConfig error")
				return ctrl.Result{}, statusErr
			}
			return ctrl.Result{}, nil
		}

		ctxLogger.Error(err, "Failed to handle MCPExternalAuthConfig")
		if statusErr := r.markExternalAuthConfigFailed(ctx, mcpServer, originalStatus, err); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update MCPServer status after MCPExternalAuthConfig error")
			return ctrl.Result{}, statusErr
		}
		if isTerminalExternalAuthError(err) {
			// A consumer/type incompatibility is a configuration error. A spec or
			// referenced-config change will enqueue reconciliation; retrying the
			// same generation cannot heal the resource.
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	// Check if MCPWebhookConfig is referenced and handle it
	if err := r.handleWebhookConfig(ctx, mcpServer); err != nil {
		ctxLogger.Error(err, "Failed to handle MCPWebhookConfig")
		// Update status to reflect the error
		mcpServer.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
		setReadyCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, err.Error())
		if statusErr := r.Status().Update(ctx, mcpServer); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update MCPServer status after MCPWebhookConfig error")
		}
		return ctrl.Result{}, err
	}

	// Check if authServerRef is referenced and handle config hash tracking
	if err := r.handleAuthServerRef(ctx, mcpServer); err != nil {
		var invalidCABundleErr *ctrlutil.InvalidCABundleError
		if stderrors.As(err, &invalidCABundleErr) {
			if statusErr := r.handleInvalidCABundle(
				ctx, mcpServer, mcpv1beta1.ConditionTypeAuthServerRefValidated, err); statusErr != nil {
				ctxLogger.Error(statusErr, "Failed to update MCPServer status after invalid CA bundle")
				return ctrl.Result{}, statusErr
			}
			return ctrl.Result{}, nil
		}

		ctxLogger.Error(err, "Failed to handle authServerRef")
		mcpServer.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
		setReadyCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, err.Error())
		if statusErr := r.Status().Update(ctx, mcpServer); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update MCPServer status after authServerRef error")
		}
		return ctrl.Result{}, err
	}

	// Check if MCPOIDCConfig is referenced and handle it
	if err := r.handleOIDCConfig(ctx, mcpServer); err != nil {
		ctxLogger.Error(err, "Failed to handle MCPOIDCConfig")
		mcpServer.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
		setReadyCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, err.Error())
		if statusErr := r.Status().Update(ctx, mcpServer); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update MCPServer status after MCPOIDCConfig error")
		}
		return ctrl.Result{}, err
	}

	// Check if MCPAuthzConfig is referenced and handle it
	if err := r.handleAuthzConfig(ctx, mcpServer); err != nil {
		ctxLogger.Error(err, "Failed to handle MCPAuthzConfig")
		mcpServer.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
		setReadyCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, err.Error())
		if statusErr := r.Status().Update(ctx, mcpServer); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update MCPServer status after MCPAuthzConfig error")
		}
		return ctrl.Result{}, err
	}

	// Every ownership check (the workload children here; RBAC objects and
	// ConfigMaps below) runs before the pod-based status pass, so a conflict is
	// reported by a single status write instead of alternating with the phase
	// that pass computes.
	if err := r.checkWorkloadOwnership(ctx, mcpServer); ownership.IsNotControlled(err) {
		return r.handleResourceNotOwned(ctx, mcpServer, err)
	} else if err != nil {
		return ctrl.Result{}, err
	}

	// check if the RBAC resources are in place for the MCP server
	if err := r.ensureRBACResources(ctx, mcpServer); err != nil {
		if ownership.IsNotControlled(err) {
			return r.handleResourceNotOwned(ctx, mcpServer, err)
		}
		ctxLogger.Error(err, "Failed to ensure RBAC resources")
		mcpServer.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
		mcpServer.Status.Message = fmt.Sprintf("Failed to ensure RBAC resources: %s", err.Error())
		setReadyCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, mcpServer.Status.Message)
		if statusErr := r.Status().Update(ctx, mcpServer); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update MCPServer status after RBAC error")
		}
		return ctrl.Result{}, err
	}

	// Ensure authorization ConfigMap for inline configuration
	if err := r.ensureAuthzConfigMap(ctx, mcpServer); err != nil {
		if ownership.IsNotControlled(err) {
			return r.handleResourceNotOwned(ctx, mcpServer, err)
		}
		ctxLogger.Error(err, "Failed to ensure authorization ConfigMap")
		mcpServer.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
		mcpServer.Status.Message = fmt.Sprintf("Failed to ensure authorization ConfigMap: %s", err.Error())
		setReadyCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, mcpServer.Status.Message)
		if statusErr := r.Status().Update(ctx, mcpServer); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update MCPServer status after authz ConfigMap error")
		}
		return ctrl.Result{}, err
	}

	// Ensure RunConfig ConfigMap exists and is up to date
	if err := r.ensureRunConfigConfigMap(ctx, mcpServer); err != nil {
		if ownership.IsNotControlled(err) {
			return r.handleResourceNotOwned(ctx, mcpServer, err)
		}
		var invalidConfigErr *ctrlutil.InvalidEmbeddedAuthServerConfigError
		if stderrors.As(err, &invalidConfigErr) {
			if statusErr := r.handleInvalidEmbeddedAuthServerConfig(ctx, mcpServer, invalidConfigErr); statusErr != nil {
				ctxLogger.Error(statusErr, "Failed to update MCPServer status after invalid embedded auth server configuration")
				return ctrl.Result{}, statusErr
			}
			return ctrl.Result{}, nil
		}

		ctxLogger.Error(err, "Failed to ensure RunConfig ConfigMap")
		mcpServer.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
		mcpServer.Status.Message = fmt.Sprintf("Failed to build configuration: %s", err.Error())
		setReadyCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, mcpServer.Status.Message)
		if statusErr := r.Status().Update(ctx, mcpServer); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update MCPServer status after RunConfig error")
		}
		return ctrl.Result{}, err
	}

	// Update the MCPServer status with the pod status
	if err := r.updateMCPServerStatus(ctx, mcpServer); err != nil {
		ctxLogger.Error(err, "Failed to update MCPServer status")
		return ctrl.Result{}, err
	}

	// Fetch RunConfig ConfigMap checksum to include in pod template annotations
	runConfigChecksum, err := r.getRunConfigChecksum(ctx, mcpServer)
	if err != nil {
		if errors.IsNotFound(err) {
			// ConfigMap doesn't exist yet - requeue with a short delay to allow
			// API server propagation.
			ctxLogger.Info("RunConfig ConfigMap not found yet, will retry",
				"server", mcpServer.Name, "namespace", mcpServer.Namespace)
			return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
		}
		ctxLogger.Error(err, "Failed to get RunConfig checksum")
		mcpServer.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
		mcpServer.Status.Message = fmt.Sprintf("Failed to build configuration: %s", err.Error())
		setReadyCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, mcpServer.Status.Message)
		if statusErr := r.Status().Update(ctx, mcpServer); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update MCPServer status after RunConfig checksum error")
		}
		return ctrl.Result{}, err
	}

	// Check if the deployment already exists, if not create a new one
	deployment := &appsv1.Deployment{}
	err = r.Get(ctx, types.NamespacedName{Name: mcpServer.Name, Namespace: mcpServer.Namespace}, deployment)
	if err != nil && errors.IsNotFound(err) {
		// Define a new deployment
		dep, err := r.deploymentForMCPServer(ctx, mcpServer, runConfigChecksum)
		if err != nil {
			ctxLogger.Error(err, "Failed to build Deployment object")
			mcpServer.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
			mcpServer.Status.Message = fmt.Sprintf("Failed to build Deployment: %s", err.Error())
			setReadyCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, mcpServer.Status.Message)
			if statusErr := r.Status().Update(ctx, mcpServer); statusErr != nil {
				ctxLogger.Error(statusErr, "Failed to update MCPServer status after Deployment build failure")
			}
			return ctrl.Result{}, err
		}
		// Create the workload objects before the proxy-runner starts: it can
		// apply onto them but not create them.
		if _, _, err := r.ensureWorkloadObjects(ctx, mcpServer); err != nil {
			ctxLogger.Error(err, "Failed to create workload objects")
			mcpServer.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
			mcpServer.Status.Message = fmt.Sprintf("Failed to create workload objects: %s", err.Error())
			setReadyCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, mcpServer.Status.Message)
			if statusErr := r.Status().Update(ctx, mcpServer); statusErr != nil {
				ctxLogger.Error(statusErr, "Failed to update MCPServer status after workload object creation failure")
			}
			return ctrl.Result{}, err
		}
		ctxLogger.Info("Creating a new Deployment", "Deployment.Namespace", dep.Namespace, "Deployment.Name", dep.Name)
		err = r.Create(ctx, dep)
		if err != nil {
			ctxLogger.Error(err, "Failed to create new Deployment", "Deployment.Namespace", dep.Namespace, "Deployment.Name", dep.Name)
			mcpServer.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
			mcpServer.Status.Message = fmt.Sprintf("Failed to create Deployment: %s", err.Error())
			setReadyCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, mcpServer.Status.Message)
			if statusErr := r.Status().Update(ctx, mcpServer); statusErr != nil {
				ctxLogger.Error(statusErr, "Failed to update MCPServer status after Deployment creation failure")
			}
			return ctrl.Result{}, err
		}
		// Deployment created successfully - return and requeue
		//nolint:staticcheck // Requeue preserves the controller's existing rate-limited update behavior.
		return ctrl.Result{Requeue: true}, nil
	} else if err != nil {
		ctxLogger.Error(err, "Failed to get Deployment")
		return ctrl.Result{}, err
	}
	// Every update below writes this Deployment, so check the object actually read.
	if err := ownership.RequireControlledBy(deployment, mcpServer); err != nil {
		return r.handleResourceNotOwned(ctx, mcpServer, err)
	}

	// Enforce stdio transport replica cap: stdio requires 1:1 proxy-to-backend
	// connections and cannot scale beyond 1. Other transports are hands-off
	// to allow HPAs, KEDA, or manual kubectl scale to manage replicas freely.
	if mcpServer.Spec.Transport == stdioTransport &&
		deployment.Spec.Replicas != nil && *deployment.Spec.Replicas > 1 {
		deployment.Spec.Replicas = int32Ptr(1)
		err = r.Update(ctx, deployment)
		if err != nil {
			ctxLogger.Error(err, "Failed to cap stdio deployment replicas",
				"Deployment.Namespace", deployment.Namespace,
				"Deployment.Name", deployment.Name)
			return ctrl.Result{}, err
		}
		// Spec updated - return and requeue
		//nolint:staticcheck // Requeue preserves the controller's existing rate-limited update behavior.
		return ctrl.Result{Requeue: true}, nil
	}

	// Check if the Service already exists, if not create a new one
	serviceName := ctrlutil.CreateProxyServiceName(mcpServer.Name)
	tlsListener, err := ctrlutil.ResolveTLSListenerEnabled(
		ctx, r.Client, mcpServer.Namespace, mcpServer.Spec.ExternalAuthConfigRef, mcpServer.Spec.AuthServerRef,
	)
	if err != nil {
		return ctrl.Result{}, err
	}

	service := &corev1.Service{}
	err = r.Get(ctx, types.NamespacedName{Name: serviceName, Namespace: mcpServer.Namespace}, service)
	if err != nil && errors.IsNotFound(err) {
		// Define a new service
		svc := r.serviceForMCPServer(ctx, mcpServer, tlsListener)
		if svc == nil {
			ctxLogger.Error(nil, "Failed to create Service object")
			return ctrl.Result{}, fmt.Errorf("failed to create Service object")
		}
		ctxLogger.Info("Creating a new Service", "Service.Namespace", svc.Namespace, "Service.Name", svc.Name)
		err = r.Create(ctx, svc)
		if err != nil {
			ctxLogger.Error(err, "Failed to create new Service", "Service.Namespace", svc.Namespace, "Service.Name", svc.Name)
			return ctrl.Result{}, err
		}
		// Service created successfully - return and requeue
		//nolint:staticcheck // Requeue preserves the controller's existing rate-limited create behavior.
		return ctrl.Result{Requeue: true}, nil
	} else if err != nil {
		ctxLogger.Error(err, "Failed to get Service")
		return ctrl.Result{}, err
	}
	if err := ownership.RequireControlledBy(service, mcpServer); err != nil {
		return r.handleResourceNotOwned(ctx, mcpServer, err)
	}

	// Update the MCPServer status with the service URL including transport-specific path
	if mcpServer.Status.URL == "" {
		host := fmt.Sprintf("%s.%s.svc.cluster.local", serviceName, mcpServer.Namespace)
		mcpServer.Status.URL = transport.GenerateMCPServerURL(
			mcpServer.Spec.Transport,
			mcpServer.Spec.ProxyMode,
			host,
			int(mcpServer.GetProxyPort()),
			mcpServer.Name,
			"", // empty remoteUrl for MCPServer (not remote proxy)
		)
		err = r.Status().Update(ctx, mcpServer)
		if err != nil {
			ctxLogger.Error(err, "Failed to update MCPServer status")
			return ctrl.Result{}, err
		}
	}

	// Check if the deployment spec changed
	if r.deploymentNeedsUpdate(ctx, deployment, mcpServer, runConfigChecksum) {
		// Update template and metadata. Also sync Spec.Replicas when spec.replicas is
		// explicitly set — this makes the operator authoritative for spec-driven scaling.
		// When spec.replicas is nil, preserve the live count so HPAs, KEDA, and manual
		// kubectl scale remain in control.
		newDeployment, err := r.deploymentForMCPServer(ctx, mcpServer, runConfigChecksum)
		if err != nil {
			ctxLogger.Error(err, "Failed to build updated Deployment object")
			mcpServer.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
			mcpServer.Status.Message = fmt.Sprintf("Failed to build Deployment: %s", err.Error())
			setReadyCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, mcpServer.Status.Message)
			if statusErr := r.Status().Update(ctx, mcpServer); statusErr != nil {
				ctxLogger.Error(statusErr, "Failed to update MCPServer status after Deployment build failure")
			}
			return ctrl.Result{}, err
		}
		newDeployment.Spec.Template.Annotations = ctrlutil.PreserveKubectlRestartedAt(
			newDeployment.Spec.Template.Annotations, deployment.Spec.Template.Annotations)
		deployment.Spec.Template = newDeployment.Spec.Template
		deployment.Spec.Selector = newDeployment.Spec.Selector
		deployment.Labels = newDeployment.Labels
		deployment.Annotations = ctrlutil.MergeAnnotations(newDeployment.Annotations, deployment.Annotations)
		if newDeployment.Spec.Replicas != nil {
			deployment.Spec.Replicas = newDeployment.Spec.Replicas
		}
		err = r.Update(ctx, deployment)
		if err != nil {
			ctxLogger.Error(err, "Failed to update Deployment",
				"Deployment.Namespace", deployment.Namespace,
				"Deployment.Name", deployment.Name)
			return ctrl.Result{}, err
		}
		// Spec updated - return and requeue
		//nolint:staticcheck // Requeue preserves the controller's existing rate-limited update behavior.
		return ctrl.Result{Requeue: true}, nil
	}

	// Check if the service spec changed
	if serviceNeedsUpdate(service, mcpServer, tlsListener) {
		// Update the service
		newService := r.serviceForMCPServer(ctx, mcpServer, tlsListener)
		service.Spec.Ports = newService.Spec.Ports
		service.Spec.SessionAffinity = newService.Spec.SessionAffinity
		// Merge (not replace) Labels/Annotations so keys written by external controllers
		// (e.g. GKE NEG's cloud.google.com/* annotations) are preserved while the
		// operator-owned values are applied.
		service.Labels = ctrlutil.MergeLabels(newService.Labels, service.Labels)
		service.Annotations = ctrlutil.MergeAnnotations(newService.Annotations, service.Annotations)
		err = r.Update(ctx, service)
		if err != nil {
			ctxLogger.Error(err, "Failed to update Service", "Service.Namespace", service.Namespace, "Service.Name", service.Name)
			return ctrl.Result{}, err
		}
		// Spec updated - return and requeue
		//nolint:staticcheck // Requeue preserves the controller's existing rate-limited update behavior.
		return ctrl.Result{Requeue: true}, nil
	}

	if result, err := r.ensureWorkloadStatefulSet(ctx, mcpServer, deployment); ownership.IsNotControlled(err) {
		return r.handleResourceNotOwned(ctx, mcpServer, err)
	} else if err != nil {
		ctxLogger.Error(err, "Failed to ensure workload StatefulSet")
		return ctrl.Result{}, err
	} else if result.RequeueAfter > 0 {
		return result, nil
	}

	return ctrl.Result{}, nil
}

// emitPermissionProfileUnsupportedEvent emits a Warning when an MCPServer
// configures the deprecated spec.permissionProfile field. The operator keeps
// the field for API compatibility but does not apply it to Kubernetes
// workloads.
//
// The generation==observedGeneration guard suppresses the event after a
// successful reconcile advances status. Retries that fail before
// observedGeneration is updated can re-emit; Kubernetes event aggregation
// is the practical dedupe in that window.
func (r *MCPServerReconciler) emitPermissionProfileUnsupportedEvent(mcpServer *mcpv1beta1.MCPServer) {
	if mcpServer.Spec.PermissionProfile == nil || r.Recorder == nil {
		return
	}
	if mcpServer.Generation == mcpServer.Status.ObservedGeneration {
		return
	}
	r.Recorder.Eventf(mcpServer, nil, corev1.EventTypeWarning,
		permissionProfileUnsupportedEventReason, permissionProfileUnsupportedEventAction,
		"spec.permissionProfile is deprecated and unsupported by the Kubernetes operator; it has no effect")
}

func (r *MCPServerReconciler) validateGroupRef(ctx context.Context, mcpServer *mcpv1beta1.MCPServer) {
	if mcpServer.Spec.GroupRef == nil {
		// No group reference, nothing to validate
		return
	}

	ctxLogger := log.FromContext(ctx)
	groupName := mcpServer.Spec.GroupRef.Name

	// Find the referenced MCPGroup
	group := &mcpv1beta1.MCPGroup{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: mcpServer.Namespace, Name: groupName}, group); err != nil {
		ctxLogger.Error(err, "Failed to validate GroupRef")
		meta.SetStatusCondition(&mcpServer.Status.Conditions, metav1.Condition{
			Type:               mcpv1beta1.ConditionGroupRefValidated,
			Status:             metav1.ConditionFalse,
			Reason:             mcpv1beta1.ConditionReasonGroupRefNotFound,
			Message:            fmt.Sprintf("MCPGroup '%s' not found in namespace '%s'", groupName, mcpServer.Namespace),
			ObservedGeneration: mcpServer.Generation,
		})
	} else if group.Status.Phase != mcpv1beta1.MCPGroupPhaseReady {
		meta.SetStatusCondition(&mcpServer.Status.Conditions, metav1.Condition{
			Type:               mcpv1beta1.ConditionGroupRefValidated,
			Status:             metav1.ConditionFalse,
			Reason:             mcpv1beta1.ConditionReasonGroupRefNotReady,
			Message:            fmt.Sprintf("MCPGroup '%s' is not ready (current phase: %s)", groupName, group.Status.Phase),
			ObservedGeneration: mcpServer.Generation,
		})
	} else {
		meta.SetStatusCondition(&mcpServer.Status.Conditions, metav1.Condition{
			Type:               mcpv1beta1.ConditionGroupRefValidated,
			Status:             metav1.ConditionTrue,
			Reason:             mcpv1beta1.ConditionReasonGroupRefValidated,
			Message:            fmt.Sprintf("MCPGroup '%s' is valid and ready", groupName),
			ObservedGeneration: mcpServer.Generation,
		})
	}

	if err := r.Status().Update(ctx, mcpServer); err != nil {
		ctxLogger.Error(err, "Failed to update MCPServer status after GroupRef validation")
	}

}

// setCABundleRefCondition sets the CA bundle validation status condition
func setCABundleRefCondition(mcpServer *mcpv1beta1.MCPServer, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&mcpServer.Status.Conditions, metav1.Condition{
		Type:               mcpv1beta1.ConditionCABundleRefValidated,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: mcpServer.Generation,
	})
}

// validateCABundleRef validates the CABundleRef ConfigMap reference if specified.
// Checks the MCPOIDCConfig path for CA bundle references.
func (r *MCPServerReconciler) validateCABundleRef(ctx context.Context, mcpServer *mcpv1beta1.MCPServer) {
	var caBundleRef *mcpv1beta1.CABundleSource

	// Check MCPOIDCConfig inline CA bundle if using the reference path
	if mcpServer.Spec.OIDCConfigRef != nil {
		oidcCfg, err := ctrlutil.GetOIDCConfigForServer(ctx, r.Client, mcpServer.Namespace, mcpServer.Spec.OIDCConfigRef)
		if err == nil && oidcCfg != nil &&
			oidcCfg.Spec.Type == mcpv1beta1.MCPOIDCConfigTypeInline &&
			oidcCfg.Spec.Inline != nil {
			caBundleRef = oidcCfg.Spec.Inline.CABundleRef
		}
	}

	if caBundleRef == nil || caBundleRef.ConfigMapRef == nil {
		return
	}

	ctxLogger := log.FromContext(ctx)

	// Validate the CABundleRef configuration
	if err := validation.ValidateCABundleSource(caBundleRef); err != nil {
		ctxLogger.Error(err, "Invalid CABundleRef configuration")
		setCABundleRefCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonCABundleRefInvalid, err.Error())
		r.updateCABundleStatus(ctx, mcpServer)
		return
	}

	// Check if the referenced ConfigMap exists
	cmName := caBundleRef.ConfigMapRef.Name
	configMap := &corev1.ConfigMap{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: mcpServer.Namespace, Name: cmName}, configMap); err != nil {
		ctxLogger.Error(err, "Failed to find CA bundle ConfigMap", "configMap", cmName)
		setCABundleRefCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonCABundleRefNotFound,
			fmt.Sprintf("CA bundle ConfigMap '%s' not found in namespace '%s'", cmName, mcpServer.Namespace))
		r.updateCABundleStatus(ctx, mcpServer)
		return
	}

	// Verify the key exists in the ConfigMap
	key := caBundleKey(caBundleRef)
	if _, exists := configMap.Data[key]; !exists {
		ctxLogger.Error(nil, "CA bundle key not found in ConfigMap", "configMap", cmName, "key", key)
		setCABundleRefCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonCABundleRefInvalid,
			fmt.Sprintf("Key '%s' not found in ConfigMap '%s'", key, cmName))
		r.updateCABundleStatus(ctx, mcpServer)
		return
	}

	// Validation passed
	setCABundleRefCondition(mcpServer, metav1.ConditionTrue, mcpv1beta1.ConditionReasonCABundleRefValid,
		fmt.Sprintf("CA bundle ConfigMap '%s' is valid (key: %s)", cmName, key))
	r.updateCABundleStatus(ctx, mcpServer)
}

// updateCABundleStatus updates the MCPServer status after CA bundle validation
func (r *MCPServerReconciler) updateCABundleStatus(ctx context.Context, mcpServer *mcpv1beta1.MCPServer) {
	ctxLogger := log.FromContext(ctx)
	if err := r.Status().Update(ctx, mcpServer); err != nil {
		ctxLogger.Error(err, "Failed to update MCPServer status after CABundleRef validation")
	}
}

// validateAuthzPrimaryUpstreamProviderIgnored surfaces an advisory condition
// when spec.authzConfig.inline.primaryUpstreamProvider is set on an MCPServer.
// MCPServer has no embedded auth server, so the field has no runtime effect —
// the condition gives operators a kubectl-visible signal that a configured
// value is being silently ignored.
//
// Mirrors the validateGroupRef convention: this only sets/removes the
// condition; the caller is responsible for persisting status.
func (*MCPServerReconciler) validateAuthzPrimaryUpstreamProviderIgnored(mcpServer *mcpv1beta1.MCPServer) {
	provider := mcpServer.Spec.AuthzConfig.DeprecatedInlinePrimaryUpstreamProvider()
	conditionType := mcpv1beta1.ConditionTypeAuthzPrimaryUpstreamProviderIgnored
	if provider == "" {
		meta.RemoveStatusCondition(&mcpServer.Status.Conditions, conditionType)
		return
	}
	meta.SetStatusCondition(&mcpServer.Status.Conditions, metav1.Condition{
		Type:   conditionType,
		Status: metav1.ConditionTrue,
		Reason: mcpv1beta1.ConditionReasonAuthzPrimaryUpstreamProviderIgnored,
		Message: fmt.Sprintf("spec.authzConfig.inline.primaryUpstreamProvider=%q has no effect on MCPServer; "+
			"the field only takes effect on VirtualMCPServer with an embedded auth server", provider),
		ObservedGeneration: mcpServer.Generation,
	})
}

// setReadyCondition sets the top-level Ready status condition.
func setReadyCondition(mcpServer *mcpv1beta1.MCPServer, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&mcpServer.Status.Conditions, metav1.Condition{
		Type:               mcpv1beta1.ConditionTypeReady,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: mcpServer.Generation,
	})
}

// validateAndUpdatePodTemplateStatus validates the PodTemplateSpec and updates the MCPServer status
// with appropriate conditions and events
func (r *MCPServerReconciler) validateAndUpdatePodTemplateStatus(ctx context.Context, mcpServer *mcpv1beta1.MCPServer) bool {
	ctxLogger := log.FromContext(ctx)

	// Only validate if PodTemplateSpec is provided
	if mcpServer.Spec.PodTemplateSpec == nil || mcpServer.Spec.PodTemplateSpec.Raw == nil {
		// No PodTemplateSpec provided, validation passes
		return true
	}

	_, err := ctrlutil.NewPodTemplateSpecBuilder(mcpServer.Spec.PodTemplateSpec, mcpContainerName)
	if err != nil {
		// Record event for invalid PodTemplateSpec
		if r.Recorder != nil {
			r.Recorder.Eventf(mcpServer, nil, corev1.EventTypeWarning, "InvalidPodTemplateSpec", "ValidatePodTemplateSpec",
				"Failed to parse PodTemplateSpec: %v. Deployment blocked until PodTemplateSpec is fixed.", err)
		}

		// Set phase and message
		mcpServer.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
		mcpServer.Status.Message = fmt.Sprintf("Invalid PodTemplateSpec: %v", err)

		// Set condition for invalid PodTemplateSpec
		meta.SetStatusCondition(&mcpServer.Status.Conditions, metav1.Condition{
			Type:               mcpv1beta1.ConditionPodTemplateValid,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: mcpServer.Generation,
			Reason:             mcpv1beta1.ConditionReasonPodTemplateInvalid,
			Message:            fmt.Sprintf("Failed to parse PodTemplateSpec: %v. Deployment blocked until fixed.", err),
		})

		setReadyCondition(mcpServer, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady,
			fmt.Sprintf("Invalid PodTemplateSpec: %v", err))

		// Update status with the condition
		if statusErr := r.Status().Update(ctx, mcpServer); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update MCPServer status with PodTemplateSpec validation")
			return false
		}

		ctxLogger.Error(err, "PodTemplateSpec validation failed")
		return false
	}

	// Set condition for valid PodTemplateSpec
	meta.SetStatusCondition(&mcpServer.Status.Conditions, metav1.Condition{
		Type:               mcpv1beta1.ConditionPodTemplateValid,
		Status:             metav1.ConditionTrue,
		ObservedGeneration: mcpServer.Generation,
		Reason:             mcpv1beta1.ConditionReasonPodTemplateValid,
		Message:            "PodTemplateSpec is valid",
	})

	// Update status with the condition
	if statusErr := r.Status().Update(ctx, mcpServer); statusErr != nil {
		ctxLogger.Error(statusErr, "Failed to update MCPServer status with PodTemplateSpec validation")
	}

	return true
}

// handleRestartAnnotation checks if the restart annotation has been updated and triggers a restart if needed
// Returns true if a restart was triggered and the reconciliation should be requeued
func (r *MCPServerReconciler) handleRestartAnnotation(ctx context.Context, mcpServer *mcpv1beta1.MCPServer) (bool, error) {
	ctxLogger := log.FromContext(ctx)

	// Get the current restarted-at annotation value from the CR
	currentRestartedAt := ""
	if mcpServer.Annotations != nil {
		currentRestartedAt = mcpServer.Annotations[RestartedAtAnnotationKey]
	}

	// Skip if no restart annotation is present
	if currentRestartedAt == "" {
		return false, nil
	}

	// Parse the timestamp from the annotation
	requestTime, err := time.Parse(time.RFC3339, currentRestartedAt)
	if err != nil {
		ctxLogger.Error(err, "Invalid timestamp format in restart annotation",
			"annotation", RestartedAtAnnotationKey,
			"value", currentRestartedAt)
		return false, nil
	}

	// Check if we've already processed this restart request
	lastProcessedRestart := ""
	if mcpServer.Annotations != nil {
		lastProcessedRestart = mcpServer.Annotations[LastProcessedRestartAnnotationKey]
	}

	if lastProcessedRestart != "" {
		lastProcessedTime, err := time.Parse(time.RFC3339, lastProcessedRestart)
		if err == nil && !requestTime.After(lastProcessedTime) {
			// This request has already been processed
			return false, nil
		}
	}

	// Get restart strategy (default to rolling)
	strategy := RestartStrategyRolling
	if mcpServer.Annotations != nil {
		if strategyValue, exists := mcpServer.Annotations[RestartStrategyAnnotationKey]; exists {
			strategy = strategyValue
		}
	}

	ctxLogger.Info("Processing restart request",
		"annotation", RestartedAtAnnotationKey,
		"timestamp", currentRestartedAt,
		"strategy", strategy)

	// Perform the restart based on strategy
	err = r.performRestart(ctx, mcpServer, strategy)
	if err != nil {
		return false, fmt.Errorf("failed to perform restart: %w", err)
	}

	// Update the last processed restart timestamp in annotations.
	if err := ctrlutil.MutateAndPatchSpec(ctx, r.Client, mcpServer, func(m *mcpv1beta1.MCPServer) {
		if m.Annotations == nil {
			m.Annotations = make(map[string]string)
		}
		m.Annotations[LastProcessedRestartAnnotationKey] = currentRestartedAt
	}); err != nil {
		return false, fmt.Errorf("failed to update MCPServer with last processed restart annotation: %w", err)
	}

	return true, nil
}

// performRestart executes the restart based on the specified strategy
func (r *MCPServerReconciler) performRestart(ctx context.Context, mcpServer *mcpv1beta1.MCPServer, strategy string) error {
	switch strategy {
	case RestartStrategyRolling:
		return r.performRollingRestart(ctx, mcpServer)
	case RestartStrategyImmediate:
		return r.performImmediateRestart(ctx, mcpServer)
	default:
		ctxLogger := log.FromContext(ctx)
		ctxLogger.Info("Unknown restart strategy, defaulting to rolling", "strategy", strategy)
		return r.performRollingRestart(ctx, mcpServer)
	}
}

// getRunConfigChecksum fetches the RunConfig ConfigMap checksum annotation for this server.
// Uses the shared RunConfigChecksumFetcher to maintain consistency with MCPRemoteProxy.
func (r *MCPServerReconciler) getRunConfigChecksum(
	ctx context.Context, mcpServer *mcpv1beta1.MCPServer,
) (string, error) {
	if mcpServer == nil {
		return "", fmt.Errorf("mcpServer cannot be nil")
	}

	fetcher := checksum.NewRunConfigChecksumFetcher(r.Client)
	return fetcher.GetRunConfigChecksum(ctx, mcpServer.Namespace, mcpServer.Name)
}

// performRollingRestart triggers a rolling restart by updating the deployment's pod template annotation
func (r *MCPServerReconciler) performRollingRestart(ctx context.Context, mcpServer *mcpv1beta1.MCPServer) error {
	ctxLogger := log.FromContext(ctx)
	deployment := &appsv1.Deployment{}
	err := r.Get(ctx, types.NamespacedName{Name: mcpServer.Name, Namespace: mcpServer.Namespace}, deployment)
	if err != nil {
		if errors.IsNotFound(err) {
			ctxLogger.Info("Deployment not found, skipping rolling restart")
			return nil
		}
		return fmt.Errorf("failed to get deployment for rolling restart: %w", err)
	}
	if err := ownership.RequireControlledBy(deployment, mcpServer); err != nil {
		return err
	}

	// Update the deployment's pod template annotation to trigger a rolling restart
	if deployment.Spec.Template.Annotations == nil {
		deployment.Spec.Template.Annotations = map[string]string{}
	}
	deployment.Spec.Template.Annotations[RestartedAtAnnotationKey] = time.Now().Format(time.RFC3339)

	err = r.Update(ctx, deployment)
	if err != nil {
		return fmt.Errorf("failed to update deployment for rolling restart: %w", err)
	}

	ctxLogger.Info("Successfully triggered rolling restart of deployment", "deployment", deployment.Name)
	return nil
}

// performImmediateRestart triggers an immediate restart by deleting the pods directly
func (r *MCPServerReconciler) performImmediateRestart(ctx context.Context, mcpServer *mcpv1beta1.MCPServer) error {
	ctxLogger := log.FromContext(ctx)

	// List pods belonging to this MCPServer
	podList := &corev1.PodList{}
	listOpts := []client.ListOption{
		client.InNamespace(mcpServer.Namespace),
		client.MatchingLabels(labelsForMCPServer(mcpServer.Name)),
	}

	err := r.List(ctx, podList, listOpts...)
	if err != nil {
		return fmt.Errorf("failed to list pods for immediate restart: %w", err)
	}

	// Delete each pod to trigger immediate restart
	for _, pod := range podList.Items {
		ctxLogger.Info("Deleting pod for immediate restart", "pod", pod.Name)
		err = r.Delete(ctx, &pod)
		if err != nil && !errors.IsNotFound(err) {
			return fmt.Errorf("failed to delete pod %s for immediate restart: %w", pod.Name, err)
		}
	}

	ctxLogger.Info("Successfully triggered immediate restart", "podsDeleted", len(podList.Items))
	return nil
}

// handleToolConfig handles MCPToolConfig reference for an MCPServer
func (r *MCPServerReconciler) handleToolConfig(ctx context.Context, m *mcpv1beta1.MCPServer) error {
	ctxLogger := log.FromContext(ctx)
	if m.Spec.ToolConfigRef == nil {
		// No MCPToolConfig referenced, clear any stored hash
		if m.Status.ToolConfigHash != "" {
			m.Status.ToolConfigHash = ""
			if err := r.Status().Update(ctx, m); err != nil {
				return fmt.Errorf("failed to clear MCPToolConfig hash from status: %w", err)
			}
		}
		return nil
	}

	// Get the referenced MCPToolConfig
	toolConfig, err := ctrlutil.GetToolConfigForMCPServer(ctx, r.Client, m)
	if err != nil {
		return err
	}

	if toolConfig == nil {
		return fmt.Errorf("MCPToolConfig %s not found", m.Spec.ToolConfigRef.Name)
	}

	// Check if the MCPToolConfig hash has changed
	if m.Status.ToolConfigHash != toolConfig.Status.ConfigHash {
		ctxLogger.Info("MCPToolConfig has changed, updating MCPServer",
			"mcpserver", m.Name,
			"toolconfig", toolConfig.Name,
			"oldHash", m.Status.ToolConfigHash,
			"newHash", toolConfig.Status.ConfigHash)

		// Update the stored hash
		m.Status.ToolConfigHash = toolConfig.Status.ConfigHash
		if err := r.Status().Update(ctx, m); err != nil {
			return fmt.Errorf("failed to update MCPToolConfig hash in status: %w", err)
		}

		// The change in hash will trigger a reconciliation of the RunConfig
		// which will pick up the new tool configuration
	}

	return nil
}
func (r *MCPServerReconciler) ensureRBACResources(ctx context.Context, mcpServer *mcpv1beta1.MCPServer) error {
	rbacClient := rbac.NewClient(r.Client, r.Scheme)
	proxyRunnerNameForRBAC := ctrlutil.ProxyRunnerServiceAccountName(mcpServer.Name)

	imagePullSecrets := r.imagePullSecretsForMCPServer(mcpServer)

	// Ensure RBAC resources for proxy runner
	if _, err := rbacClient.EnsureRBACResources(ctx, rbac.EnsureRBACResourcesParams{
		Name:             proxyRunnerNameForRBAC,
		Namespace:        mcpServer.Namespace,
		Rules:            proxyRunnerRBACRules(mcpServer.Name, mcpServer.Spec.Transport),
		Owner:            mcpServer,
		ImagePullSecrets: imagePullSecrets,
	}); err != nil {
		return err
	}

	// If a service account is specified, we don't need to create one
	if mcpServer.Spec.ServiceAccount != nil {
		return nil
	}

	// Otherwise, create a service account for the MCP server
	mcpServerSAName := mcpServerServiceAccountName(mcpServer.Name)
	mcpServerSA := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:      mcpServerSAName,
			Namespace: mcpServer.Namespace,
		},
		ImagePullSecrets: imagePullSecrets,
	}
	_, err := rbacClient.UpsertServiceAccountWithOwnerReference(ctx, mcpServerSA, mcpServer)
	return err
}

// imagePullSecretsForMCPServer returns the image pull secrets the operator
// will set on the proxy runner Deployment, the proxy runner ServiceAccount,
// and the auto-created MCP server ServiceAccount. The list is the merge of
// cluster-wide chart defaults (from r.ImagePullSecretsDefaults) with the
// per-CR list from spec.resourceOverrides.proxyDeployment.imagePullSecrets.
// CR-level entries win on name collisions; chart-level entries are appended
// additively. Returns nil when both inputs are empty.
//
// All sites that read or compare ImagePullSecrets — including
// deploymentNeedsUpdate's drift check — must call this helper so the desired
// list is computed identically and reconciliation reaches a fixed point.
func (r *MCPServerReconciler) imagePullSecretsForMCPServer(
	mcpServer *mcpv1beta1.MCPServer,
) []corev1.LocalObjectReference {
	var crLevel []corev1.LocalObjectReference
	if mcpServer.Spec.ResourceOverrides != nil &&
		mcpServer.Spec.ResourceOverrides.ProxyDeployment != nil {
		crLevel = mcpServer.Spec.ResourceOverrides.ProxyDeployment.ImagePullSecrets
	}
	return r.ImagePullSecretsDefaults.Merge(crLevel)
}

// logOBOSecretEnvVarError logs an error from OBO secret env var generation
// without leaking sensitive detail. Only *obo.ValidationError.Message is
// guaranteed safe to surface; other errors (e.g. "secret obo-secret/client-secret
// not found") carry no such guarantee, so anything that is not a
// ValidationError is logged generically with a pointer to the
// MCPExternalAuthConfig status, which its reconciler populates with the triaged
// detail. Shared by the MCPServer and MCPRemoteProxy proxy-env builders.
func logOBOSecretEnvVarError(ctx context.Context, err error) {
	logger := log.FromContext(ctx)
	var validationErr *obo.ValidationError
	if stderrors.As(err, &validationErr) {
		logger.Error(err, "Failed to generate OBO secret environment variables")
		return
	}
	logger.Error(nil,
		"Failed to generate OBO secret environment variables; "+
			"see the referenced MCPExternalAuthConfig status for details")
}

// proxyDeploymentScheduling returns the scheduling constraints for the proxy pod
// from resourceOverrides.proxyDeployment. Takes ResourceOverrides directly because
// MCPServer and MCPRemoteProxy share that type, so both get identical behaviour
// from one implementation.
//
// The operator sets no proxy scheduling of its own, so these are authoritative
// rather than merged. Used by both the deployment builders and their
// deploymentNeedsUpdate drift checks so construction and comparison cannot
// diverge.
func proxyDeploymentScheduling(
	overrides *mcpv1beta1.ResourceOverrides,
) (map[string]string, []corev1.Toleration, *corev1.Affinity) {
	if overrides == nil || overrides.ProxyDeployment == nil {
		return nil, nil, nil
	}
	o := overrides.ProxyDeployment
	return o.NodeSelector, o.Tolerations, o.Affinity
}

// proxySchedulingNeedsUpdate reports whether the Deployment's proxy pod scheduling
// has drifted from what resourceOverrides.proxyDeployment asks for. Shared by both
// controllers' drift checks; equality.Semantic treats nil and empty as equal so an
// unset override does not read as perpetual drift.
func proxySchedulingNeedsUpdate(
	deployment *appsv1.Deployment,
	overrides *mcpv1beta1.ResourceOverrides,
) bool {
	wantNodeSelector, wantTolerations, wantAffinity := proxyDeploymentScheduling(overrides)
	podSpec := deployment.Spec.Template.Spec
	return !equality.Semantic.DeepEqual(podSpec.NodeSelector, wantNodeSelector) ||
		!equality.Semantic.DeepEqual(podSpec.Tolerations, wantTolerations) ||
		!equality.Semantic.DeepEqual(podSpec.Affinity, wantAffinity)
}

// deploymentForMCPServer returns a MCPServer Deployment object
//
//nolint:gocyclo
func (r *MCPServerReconciler) deploymentForMCPServer(
	ctx context.Context, m *mcpv1beta1.MCPServer, runConfigChecksum string,
) (*appsv1.Deployment, error) {
	ls := labelsForMCPServer(m.Name)
	tlsListener, err := ctrlutil.ResolveTLSListenerEnabled(
		ctx, r.Client, m.Namespace, m.Spec.ExternalAuthConfigRef, m.Spec.AuthServerRef,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve auth server TLS listener: %w", err)
	}

	// Prepare container args
	args := []string{"run"}

	// Prepare container volume mounts
	volumeMounts := []corev1.VolumeMount{}
	volumes := []corev1.Volume{}

	// Using ConfigMap mode for all configuration
	// Pod template patch for secrets and service account
	podTemplatePatch, err := mcpServerPodTemplatePatch(m)
	if err != nil {
		return nil, err
	}
	if podTemplatePatch != "" {
		args = append(args, fmt.Sprintf("--k8s-pod-patch=%s", podTemplatePatch))
	}

	// Add volume mount for ConfigMap
	configMapName := fmt.Sprintf("%s-runconfig", m.Name)
	volumeMounts = append(volumeMounts, corev1.VolumeMount{
		Name:      "runconfig",
		MountPath: "/etc/runconfig",
		ReadOnly:  true,
	})

	volumes = append(volumes, corev1.Volume{
		Name: "runconfig",
		VolumeSource: corev1.VolumeSource{
			ConfigMap: &corev1.ConfigMapVolumeSource{
				LocalObjectReference: corev1.LocalObjectReference{
					Name: configMapName,
				},
			},
		},
	})

	// Pod template patch, OIDC, authorization, audit, environment variables,
	// tools filter, and telemetry configuration are all included in the ConfigMap
	// so we don't need to add them as individual flags

	// Always add the image as it's required by proxy runner command signature
	// When using ConfigMap, the image from ConfigMap takes precedence, but we still need
	// to provide this as a positional argument to satisfy the command requirements
	args = append(args, m.Spec.Image)

	// Prepare container env vars for the proxy container
	env := []corev1.EnvVar{}

	// Add OpenTelemetry environment variables: prefer TelemetryConfigRef over deprecated inline.
	// handleTelemetryConfig already validated this ref earlier in the reconcile loop;
	// a failure here means a transient issue, so we log a warning and proceed without
	// telemetry env vars rather than blocking the entire deployment creation.
	if m.Spec.TelemetryConfigRef != nil {
		telCfg, telErr := getTelemetryConfigForMCPServer(ctx, r.Client, m)
		if telErr != nil {
			ctxLogger := log.FromContext(ctx)
			ctxLogger.V(0).Info("MCPTelemetryConfig fetch failed after prior validation; deployment may lack telemetry env vars",
				"telemetryConfig", m.Spec.TelemetryConfigRef.Name, "error", telErr)
		} else if telCfg != nil {
			env = append(env, ctrlutil.GenerateOpenTelemetryEnvVarsFromRef(telCfg, m.Spec.TelemetryConfigRef, m.Name, m.Namespace)...)
		}
	}

	// Add token exchange environment variables
	if m.Spec.ExternalAuthConfigRef != nil {
		tokenExchangeEnvVars, err := ctrlutil.GenerateTokenExchangeEnvVars(
			ctx, r.Client, m.Namespace, m.Spec.ExternalAuthConfigRef, ctrlutil.GetExternalAuthConfigByName,
		)
		if err != nil {
			ctxLogger := log.FromContext(ctx)
			ctxLogger.Error(err, "Failed to generate token exchange environment variables")
		} else {
			env = append(env, tokenExchangeEnvVars...)
		}

		// Add OBO secret environment variables. Must mirror
		// deploymentNeedsUpdate exactly to avoid reconcile drift.
		oboEnvVars, err := ctrlutil.AddOBOSecretEnvVars(
			ctx, r.Client, m.Namespace, m.Spec.ExternalAuthConfigRef,
		)
		if err != nil {
			logOBOSecretEnvVarError(ctx, err)
		} else {
			env = append(env, oboEnvVars...)
		}
	}

	// Validate webhook config and add mounted webhook secrets.
	if m.Spec.WebhookConfigRef != nil {
		webhookEnvVars, err := ctrlutil.GenerateWebhookEnvVars(ctx, r.Client, m.Namespace, m.Spec.WebhookConfigRef)
		if err != nil {
			return nil, fmt.Errorf("failed to validate webhook config: %w", err)
		}
		env = append(env, webhookEnvVars...)

		webhookVolumes, webhookMounts, err := ctrlutil.GenerateWebhookVolumes(ctx, r.Client, m.Namespace, m.Spec.WebhookConfigRef)
		if err != nil {
			return nil, fmt.Errorf("failed to generate webhook secret volumes: %w", err)
		}
		volumes = append(volumes, webhookVolumes...)
		volumeMounts = append(volumeMounts, webhookMounts...)
	}

	// Add OIDC client secret environment variable if using MCPOIDCConfigRef with inline config
	if m.Spec.OIDCConfigRef != nil {
		// Check MCPOIDCConfig inline config for client secret
		oidcCfg, err := ctrlutil.GetOIDCConfigForServer(ctx, r.Client, m.Namespace, m.Spec.OIDCConfigRef)
		if err == nil && oidcCfg != nil &&
			oidcCfg.Spec.Type == mcpv1beta1.MCPOIDCConfigTypeInline &&
			oidcCfg.Spec.Inline != nil {
			oidcClientSecretEnvVar, err := ctrlutil.GenerateOIDCClientSecretEnvVar(
				ctx, r.Client, m.Namespace, oidcCfg.Spec.Inline.ClientSecretRef,
			)
			if err != nil {
				ctxLogger := log.FromContext(ctx)
				ctxLogger.Error(err, "Failed to generate OIDC client secret environment variable from MCPOIDCConfig")
			} else if oidcClientSecretEnvVar != nil {
				env = append(env, *oidcClientSecretEnvVar)
			}
		}
	}

	// Add user-specified proxy environment variables from ResourceOverrides
	if m.Spec.ResourceOverrides != nil && m.Spec.ResourceOverrides.ProxyDeployment != nil {
		for _, envVar := range m.Spec.ResourceOverrides.ProxyDeployment.Env {
			env = append(env, corev1.EnvVar{
				Name:  envVar.Name,
				Value: envVar.Value,
			})
		}
	}

	// Mount Redis password secret when session storage provider is Redis.
	// Appended after user overrides so the secretRef-backed env wins on
	// name collision (ResourceOverrides.Env only accepts plain strings).
	env = append(env, r.buildRedisPasswordEnvVar(m)...)

	// Project the MCPServer generation pod-template annotation into the
	// proxyrunner container via the downward API. The proxyrunner uses this
	// to override the value read from the live-mounted RunConfig ConfigMap,
	// freezing it per pod at creation time. See #5360.
	//
	// APIVersion must be explicitly "v1" — the API server defaults it on
	// persistence and equality.Semantic.DeepEqual treats "" != "v1" as drift,
	// which would otherwise force a Deployment update on every reconcile.
	env = append(env, corev1.EnvVar{
		Name: kubernetes.EnvVarMCPServerGeneration,
		ValueFrom: &corev1.EnvVarSource{
			FieldRef: &corev1.ObjectFieldSelector{
				APIVersion: "v1",
				FieldPath: fmt.Sprintf("metadata.annotations['%s']",
					kubernetes.RunConfigMCPServerGenerationAnnotation),
			},
		},
	})

	// Add volume mounts for user-defined volumes
	for _, v := range m.Spec.Volumes {
		volumeMounts = append(volumeMounts, corev1.VolumeMount{
			Name:      v.Name,
			MountPath: v.MountPath,
			ReadOnly:  v.ReadOnly,
		})

		volumes = append(volumes, corev1.Volume{
			Name: v.Name,
			VolumeSource: corev1.VolumeSource{
				HostPath: &corev1.HostPathVolumeSource{
					Path: v.HostPath,
				},
			},
		})
	}

	// Add volume mounts for authorization configuration (inline spec.authzConfig).
	// A referenced MCPAuthzConfig (spec.authzConfigRef) is not mounted: it is
	// enforced via the authz config embedded in the RunConfig, not a file mount.
	authzVolumeMount, authzVolume := ctrlutil.GenerateAuthzVolumeConfig(m.Spec.AuthzConfig, m.Name)
	if authzVolumeMount != nil {
		volumeMounts = append(volumeMounts, *authzVolumeMount)
		volumes = append(volumes, *authzVolume)
	}

	// Add OIDC CA bundle volume if configured via MCPOIDCConfigRef
	if m.Spec.OIDCConfigRef != nil {
		oidcCfg, err := ctrlutil.GetOIDCConfigForServer(ctx, r.Client, m.Namespace, m.Spec.OIDCConfigRef)
		if err == nil && oidcCfg != nil {
			caVolumes, caMounts := ctrlutil.AddOIDCConfigRefCABundleVolumes(oidcCfg)
			volumes = append(volumes, caVolumes...)
			volumeMounts = append(volumeMounts, caMounts...)
		}
	}

	// Add telemetry CA bundle volume if configured via MCPTelemetryConfig
	if m.Spec.TelemetryConfigRef != nil {
		telCfg, err := getTelemetryConfigForMCPServer(ctx, r.Client, m)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch MCPTelemetryConfig for CA bundle volume: %w", err)
		}
		if telCfg != nil {
			caVolumes, caMounts := ctrlutil.AddTelemetryCABundleVolumes(telCfg)
			volumes = append(volumes, caVolumes...)
			volumeMounts = append(volumeMounts, caMounts...)
		}
	}

	// Mount the session storage Redis CA bundle when TLS references one.
	sessionTLSVolumes, sessionTLSMounts := ctrlutil.SessionRedisTLSVolumesWithDefault(m.Spec.SessionStorage, r.DefaultRedisConfig)
	volumes = append(volumes, sessionTLSVolumes...)
	volumeMounts = append(volumeMounts, sessionTLSMounts...)

	// Add embedded auth server volumes and env vars. AuthServerRef takes precedence;
	// externalAuthConfigRef is used as a fallback (legacy path).
	if configName := ctrlutil.EmbeddedAuthServerConfigName(m.Spec.ExternalAuthConfigRef, m.Spec.AuthServerRef); configName != "" {
		authServerVolumes, authServerMounts, authServerEnvVars, err := ctrlutil.GenerateAuthServerConfigByName(
			ctx, r.Client, m.Namespace, configName,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to generate auth server configuration: %w", err)
		}
		volumes = append(volumes, authServerVolumes...)
		volumeMounts = append(volumeMounts, authServerMounts...)
		env = append(env, authServerEnvVars...)
	}

	// Prepare container resources
	resources := corev1.ResourceRequirements{}
	if m.Spec.Resources.Limits.CPU != "" || m.Spec.Resources.Limits.Memory != "" {
		resources.Limits = corev1.ResourceList{}
		if m.Spec.Resources.Limits.CPU != "" {
			resources.Limits[corev1.ResourceCPU] = resource.MustParse(m.Spec.Resources.Limits.CPU)
		}
		if m.Spec.Resources.Limits.Memory != "" {
			resources.Limits[corev1.ResourceMemory] = resource.MustParse(m.Spec.Resources.Limits.Memory)
		}
	}
	if m.Spec.Resources.Requests.CPU != "" || m.Spec.Resources.Requests.Memory != "" {
		resources.Requests = corev1.ResourceList{}
		if m.Spec.Resources.Requests.CPU != "" {
			resources.Requests[corev1.ResourceCPU] = resource.MustParse(m.Spec.Resources.Requests.CPU)
		}
		if m.Spec.Resources.Requests.Memory != "" {
			resources.Requests[corev1.ResourceMemory] = resource.MustParse(m.Spec.Resources.Requests.Memory)
		}
	}

	// Prepare deployment metadata with overrides
	deploymentLabels := ls
	deploymentAnnotations := make(map[string]string)

	deploymentTemplateLabels := ls
	deploymentTemplateAnnotations := make(map[string]string)

	// Add RunConfig checksum annotation to trigger pod rollout when config changes
	deploymentTemplateAnnotations = checksum.AddRunConfigChecksumToPodTemplate(deploymentTemplateAnnotations, runConfigChecksum)
	if configName := ctrlutil.EmbeddedAuthServerConfigName(m.Spec.ExternalAuthConfigRef, m.Spec.AuthServerRef); configName != "" {
		caChecksum, err := ctrlutil.EmbeddedAuthServerConfigMapChecksum(ctx, r.Client, m.Namespace, configName)
		if err != nil {
			return nil, fmt.Errorf("failed to calculate auth server CA checksum: %w", err)
		}
		if caChecksum != "" {
			deploymentTemplateAnnotations[ctrlutil.AuthServerConfigMapChecksumAnnotation] = caChecksum
		}
	}

	// Stamp the MCPServer generation on the proxy Deployment's pod template so the
	// downward-API env var below resolves to a value that is frozen at pod creation
	// time, not live-updated like the runconfig.json ConfigMap mount. See #5360.
	deploymentTemplateAnnotations[kubernetes.RunConfigMCPServerGenerationAnnotation] =
		strconv.FormatInt(m.Generation, 10)

	if m.Spec.ResourceOverrides != nil && m.Spec.ResourceOverrides.ProxyDeployment != nil {
		if m.Spec.ResourceOverrides.ProxyDeployment.Labels != nil {
			deploymentLabels = ctrlutil.MergeLabels(ls, m.Spec.ResourceOverrides.ProxyDeployment.Labels)
		}
		if m.Spec.ResourceOverrides.ProxyDeployment.Annotations != nil {
			deploymentAnnotations = ctrlutil.MergeAnnotations(
				make(map[string]string),
				m.Spec.ResourceOverrides.ProxyDeployment.Annotations,
			)
		}

		if m.Spec.ResourceOverrides.ProxyDeployment.PodTemplateMetadataOverrides != nil {
			if m.Spec.ResourceOverrides.ProxyDeployment.PodTemplateMetadataOverrides.Labels != nil {
				deploymentTemplateLabels = ctrlutil.MergeLabels(ls,
					m.Spec.ResourceOverrides.ProxyDeployment.PodTemplateMetadataOverrides.Labels)
			}
			if m.Spec.ResourceOverrides.ProxyDeployment.PodTemplateMetadataOverrides.Annotations != nil {
				deploymentTemplateAnnotations = ctrlutil.MergeAnnotations(deploymentTemplateAnnotations,
					m.Spec.ResourceOverrides.ProxyDeployment.PodTemplateMetadataOverrides.Annotations)
			}
		}
	}

	// Vault Agent Injection is handled via the runconfig.json in ConfigMap mode

	// Detect platform and prepare ProxyRunner's pod and container security context
	detectedPlatform, err := r.detectPlatform(ctx)
	if err != nil {
		ctxLogger := log.FromContext(ctx)
		ctxLogger.Error(err, "Failed to detect platform, defaulting to Kubernetes", "mcpserver", m.Name)
		detectedPlatform = kubernetes.PlatformKubernetes // Default to Kubernetes on error
	}

	// Use SecurityContextBuilder for platform-aware security context
	securityBuilder := kubernetes.NewSecurityContextBuilder(detectedPlatform)
	proxyRunnerPodSecurityContext := securityBuilder.BuildPodSecurityContext()
	proxyRunnerContainerSecurityContext := securityBuilder.BuildContainerSecurityContext()

	env = ctrlutil.EnsureRequiredEnvVars(ctx, env)

	imagePullSecrets := r.imagePullSecretsForMCPServer(m)
	proxyNodeSelector, proxyTolerations, proxyAffinity := proxyDeploymentScheduling(m.Spec.ResourceOverrides)

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:        m.Name,
			Namespace:   m.Namespace,
			Labels:      deploymentLabels,
			Annotations: deploymentAnnotations,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: resolveDeploymentReplicas(m.Spec.Transport, m.Spec.Replicas),
			Selector: &metav1.LabelSelector{
				MatchLabels: ls, // Keep original labels for selector
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      deploymentTemplateLabels,
					Annotations: deploymentTemplateAnnotations,
				},
				Spec: corev1.PodSpec{
					ServiceAccountName:            ctrlutil.ProxyRunnerServiceAccountName(m.Name),
					ImagePullSecrets:              imagePullSecrets,
					NodeSelector:                  proxyNodeSelector,
					Tolerations:                   proxyTolerations,
					Affinity:                      proxyAffinity,
					TerminationGracePeriodSeconds: int64Ptr(defaultTerminationGracePeriodSeconds),
					Containers: []corev1.Container{{
						Image:        getToolhiveRunnerImage(),
						Name:         "toolhive",
						Args:         args,
						Env:          env,
						VolumeMounts: volumeMounts,
						Resources:    resources,
						Ports:        ctrlutil.ProxyContainerPorts(m.GetProxyPort(), tlsListener),
						StartupProbe: &corev1.Probe{
							ProbeHandler: corev1.ProbeHandler{
								HTTPGet: &corev1.HTTPGetAction{
									Path: "/health",
									Port: intstr.FromString("http"),
								},
							},
							PeriodSeconds:    5,
							TimeoutSeconds:   3,
							FailureThreshold: 18,
						},
						LivenessProbe: &corev1.Probe{
							ProbeHandler: corev1.ProbeHandler{
								HTTPGet: &corev1.HTTPGetAction{
									Path: "/health",
									Port: intstr.FromString("http"),
								},
							},
							InitialDelaySeconds: 30,
							PeriodSeconds:       10,
							TimeoutSeconds:      5,
							FailureThreshold:    3,
						},
						ReadinessProbe: &corev1.Probe{
							ProbeHandler: corev1.ProbeHandler{
								HTTPGet: &corev1.HTTPGetAction{
									Path: "/health",
									Port: intstr.FromString("http"),
								},
							},
							InitialDelaySeconds: 5,
							PeriodSeconds:       5,
							TimeoutSeconds:      3,
							FailureThreshold:    3,
						},
						SecurityContext: proxyRunnerContainerSecurityContext,
					}},
					Volumes:         volumes,
					SecurityContext: proxyRunnerPodSecurityContext,
				},
			},
		},
	}

	// Set MCPServer instance as the owner and controller
	if err := controllerutil.SetControllerReference(m, dep, r.Scheme); err != nil {
		return nil, fmt.Errorf("failed to set controller reference for Deployment: %w", err)
	}
	return dep, nil
}

// serviceForMCPServer returns a MCPServer Service object
func (r *MCPServerReconciler) serviceForMCPServer(
	ctx context.Context, m *mcpv1beta1.MCPServer, tlsListener bool,
) *corev1.Service {
	ls := labelsForMCPServer(m.Name)

	// we want to generate a service name that is unique for the proxy service
	// to avoid conflicts with the headless service
	svcName := ctrlutil.CreateProxyServiceName(m.Name)

	// Prepare service metadata with overrides
	serviceLabels := ls
	serviceAnnotations := make(map[string]string)

	if m.Spec.ResourceOverrides != nil && m.Spec.ResourceOverrides.ProxyService != nil {
		if m.Spec.ResourceOverrides.ProxyService.Labels != nil {
			serviceLabels = ctrlutil.MergeLabels(ls, m.Spec.ResourceOverrides.ProxyService.Labels)
		}
		if m.Spec.ResourceOverrides.ProxyService.Annotations != nil {
			serviceAnnotations = ctrlutil.MergeAnnotations(make(map[string]string), m.Spec.ResourceOverrides.ProxyService.Annotations)
		}
	}

	sessionAffinity := func() corev1.ServiceAffinity {
		if m.Spec.SessionAffinity != "" {
			return corev1.ServiceAffinity(m.Spec.SessionAffinity)
		}
		return corev1.ServiceAffinityClientIP
	}()

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:        svcName,
			Namespace:   m.Namespace,
			Labels:      serviceLabels,
			Annotations: serviceAnnotations,
		},
		Spec: corev1.ServiceSpec{
			Selector:        ls, // Keep original labels for selector
			SessionAffinity: sessionAffinity,
			Ports:           ctrlutil.ProxyServicePorts(m.GetProxyPort(), tlsListener),
		},
	}

	// Set MCPServer instance as the owner and controller
	if err := controllerutil.SetControllerReference(m, svc, r.Scheme); err != nil {
		ctxLogger := log.FromContext(ctx)
		ctxLogger.Error(err, "Failed to set controller reference for Service")
		return nil
	}
	return svc
}

// checkContainerError checks if a container is in an error state and returns the error reason.
func checkContainerError(containerStatus corev1.ContainerStatus) (bool, string) {
	if containerStatus.State.Waiting != nil {
		reason := containerStatus.State.Waiting.Reason
		// These reasons indicate definitive failures (not transient)
		// Note: ImagePullBackOff and ErrImagePull are treated as pending conditions
		// because they are often transient (network issues, temporary registry unavailability)
		// and Kubernetes will keep retrying
		if reason == "CrashLoopBackOff" || reason == "CreateContainerError" ||
			reason == "InvalidImageName" {
			return true, reason
		}
	}
	if containerStatus.State.Terminated != nil && containerStatus.State.Terminated.ExitCode != 0 {
		return true, "ContainerTerminated"
	}
	return false, ""
}

// areAllContainersReady checks if all containers in the pod are ready.
func areAllContainersReady(containerStatuses []corev1.ContainerStatus) bool {
	if len(containerStatuses) == 0 {
		return false
	}
	for _, containerStatus := range containerStatuses {
		if !containerStatus.Ready {
			return false
		}
	}
	return true
}

// categorizePodStatus categorizes a pod into running, pending, or failed and returns the failure reason.
func categorizePodStatus(pod corev1.Pod) (running, pending, failed int, failureReason string) {
	// Exclude terminating pods from status counts to avoid inflated ReadyReplicas
	// during rolling updates (see https://github.com/stacklok/toolhive/issues/4498)
	if pod.DeletionTimestamp != nil {
		return 0, 0, 0, ""
	}

	// Check container statuses for failures (CrashLoopBackOff, CreateContainerError, etc.)
	for _, containerStatus := range pod.Status.ContainerStatuses {
		if hasError, reason := checkContainerError(containerStatus); hasError {
			return 0, 0, 1, reason
		}
	}

	// Check pod phase if containers are not in error state
	switch pod.Status.Phase {
	case corev1.PodRunning:
		if areAllContainersReady(pod.Status.ContainerStatuses) {
			return 1, 0, 0, ""
		}
		return 0, 1, 0, ""
	case corev1.PodPending:
		return 0, 1, 0, ""
	case corev1.PodFailed:
		return 0, 0, 1, "PodFailed"
	case corev1.PodSucceeded:
		return 1, 0, 0, ""
	case corev1.PodUnknown:
		return 0, 1, 0, ""
	}
	return 0, 0, 0, ""
}

// updateMCPServerStatus updates the status of the MCPServer
func (r *MCPServerReconciler) updateMCPServerStatus(ctx context.Context, m *mcpv1beta1.MCPServer) error {
	// Update ObservedGeneration to reflect that we've processed this generation
	m.Status.ObservedGeneration = m.Generation

	// Handle scale-to-zero: if deployment exists with 0 replicas, report Stopped
	deployment := &appsv1.Deployment{}
	if err := r.Get(ctx, types.NamespacedName{Name: m.Name, Namespace: m.Namespace}, deployment); err == nil {
		if deployment.Spec.Replicas != nil && *deployment.Spec.Replicas == 0 {
			m.Status.Phase = mcpv1beta1.MCPServerPhaseStopped
			m.Status.Message = "MCP server is stopped (scaled to zero)"
			m.Status.ReadyReplicas = 0
			setReadyCondition(m, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, "MCP server is stopped (scaled to zero)")
			return r.Status().Update(ctx, m)
		}
	}

	// List pods for the MCPServer Deployment only (not proxy pods)
	// The Deployment pods are labeled with "app": "mcpserver"
	podList := &corev1.PodList{}
	listOpts := []client.ListOption{
		client.InNamespace(m.Namespace),
		client.MatchingLabels(labelsForMCPServer(m.Name)),
	}
	if err := r.List(ctx, podList, listOpts...); err != nil {
		return err
	}

	if len(podList.Items) == 0 {
		// No Deployment pods found yet. If a previous reconciliation already set Phase=Failed
		// (e.g. due to a RunConfig or RBAC error), preserve that status so the failure
		// reason remains visible. Only reset to Pending when the phase is not Failed.
		if m.Status.Phase != mcpv1beta1.MCPServerPhaseFailed {
			m.Status.Phase = mcpv1beta1.MCPServerPhasePending
			m.Status.Message = "MCP server is being created"
			m.Status.ReadyReplicas = 0
			setReadyCondition(m, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, "MCP server is being created")
			return r.Status().Update(ctx, m)
		}
		return nil
	}

	// Check pod and container statuses
	var running, pending, failed int
	var failureReason string

	for _, pod := range podList.Items {
		r, p, f, reason := categorizePodStatus(pod)
		running += r
		pending += p
		failed += f
		if reason != "" && failureReason == "" {
			failureReason = reason
		}
	}

	// Set ReadyReplicas to the count of running pods
	m.Status.ReadyReplicas = int32(running)

	// Proxy pods alone are not enough: stdio (and other) transports run the
	// real MCP process in a sibling StatefulSet created by the proxy-runner.
	// If that STS is gone, clients hit a dead backend while Ready stays true
	// (#6343). Surface the gap instead of claiming the server is running.
	if running > 0 {
		updated, stsErr := r.statusIfWorkloadStatefulSetMissing(ctx, m)
		if stsErr != nil {
			return stsErr
		}
		if updated {
			return nil
		}
	}
	applyMCPServerPhaseFromCounts(m, running, pending, failed, failureReason)

	// Update the status
	return r.Status().Update(ctx, m)
}

func applyMCPServerPhaseFromCounts(m *mcpv1beta1.MCPServer, running, pending, failed int, failureReason string) {
	switch {
	case running > 0:
		m.Status.Phase = mcpv1beta1.MCPServerPhaseReady
		m.Status.Message = "MCP server is running"
	case failed > 0:
		m.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
		if failureReason != "" {
			m.Status.Message = fmt.Sprintf("MCP server pod failed: %s", failureReason)
		} else {
			m.Status.Message = "MCP server pod failed"
		}
	case pending > 0:
		m.Status.Phase = mcpv1beta1.MCPServerPhasePending
		m.Status.Message = "MCP server is starting"
	default:
		m.Status.Phase = mcpv1beta1.MCPServerPhasePending
		m.Status.Message = "No healthy pods found"
	}
	if m.Status.Phase == mcpv1beta1.MCPServerPhaseReady {
		setReadyCondition(m, metav1.ConditionTrue, mcpv1beta1.ConditionReasonReady, "MCP server is running")
	} else {
		setReadyCondition(m, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, m.Status.Message)
	}
}

// statusIfWorkloadStatefulSetMissing sets Pending when the proxy is up but the
// sibling workload STS is gone (#6343). Returns true if status was written.
func (r *MCPServerReconciler) statusIfWorkloadStatefulSetMissing(ctx context.Context, m *mcpv1beta1.MCPServer) (bool, error) {
	missing, err := r.statefulSetMissing(ctx, m)
	if err != nil {
		return false, err
	}
	if !missing {
		return false, nil
	}
	m.Status.Phase = mcpv1beta1.MCPServerPhasePending
	m.Status.Message = "MCP server proxy is running; recreating missing workload StatefulSet"
	setReadyCondition(m, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, m.Status.Message)
	return true, r.Status().Update(ctx, m)
}

// deleteIfExists deletes the object of the given name in m's namespace if it
// belongs to m: m controls it, or it is a workload StatefulSet or backend
// Service with no controller and the runner labels for m
// (isUnownedRunnerObject). Child names derive from the MCPServer name, which
// the namespace user chooses, so an object of that name that belongs to
// anything else is left alone. Objects the workload StatefulSet controls, such
// as the backend Services the runner applies, are left to garbage collection,
// which removes them with the StatefulSet.
// Returns nil if the object was not found, was left alone, or was deleted.
func (r *MCPServerReconciler) deleteIfExists(
	ctx context.Context, m *mcpv1beta1.MCPServer, obj client.Object, name, kind string,
) error {
	ctxLogger := log.FromContext(ctx)
	err := r.Get(ctx, types.NamespacedName{Name: name, Namespace: m.Namespace}, obj)
	if errors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to check %s %s: %w", kind, name, err)
	}
	if isControlledByWorkloadStatefulSet(obj, m) {
		ctxLogger.V(1).Info("Leaving resource to garbage collection with the workload StatefulSet",
			"kind", kind, "name", name, "namespace", m.Namespace)
		return nil
	}
	if !metav1.IsControlledBy(obj, m) && !isUnownedRunnerObject(obj, m) {
		ctxLogger.Info("Not deleting resource that does not belong to the MCPServer",
			"kind", kind, "name", name, "namespace", m.Namespace)
		return nil
	}
	// The UID precondition stops a same-named object created after the Get
	// from being deleted.
	uid := obj.GetUID()
	if err := r.Delete(ctx, obj, client.Preconditions{UID: &uid}); err != nil && !errors.IsNotFound(err) {
		return fmt.Errorf("failed to delete %s %s: %w", kind, name, err)
	}
	ctxLogger.V(1).Info("deleted resource", "kind", kind, "name", name, "namespace", m.Namespace)
	return nil
}

// finalizeMCPServer performs the finalizer logic for the MCPServer
func (r *MCPServerReconciler) finalizeMCPServer(ctx context.Context, m *mcpv1beta1.MCPServer) error {
	// Update the MCPServer status
	m.Status.Phase = mcpv1beta1.MCPServerPhaseTerminating
	m.Status.Message = "MCP server is being terminated"
	setReadyCondition(m, metav1.ConditionFalse, mcpv1beta1.ConditionReasonNotReady, "MCP server is being terminated")
	if err := r.Status().Update(ctx, m); err != nil {
		return err
	}

	// Delete associated StatefulSet
	if err := r.deleteIfExists(ctx, m, &appsv1.StatefulSet{}, m.Name, "StatefulSet"); err != nil {
		return err
	}

	// Delete associated services
	if err := r.deleteIfExists(ctx, m, &corev1.Service{}, fmt.Sprintf("mcp-%s-headless", m.Name), "Service"); err != nil {
		return err
	}
	if err := r.deleteIfExists(ctx, m, &corev1.Service{}, fmt.Sprintf("mcp-%s", m.Name), "Service"); err != nil {
		return err
	}

	// Delete associated RunConfig ConfigMap
	return r.deleteIfExists(ctx, m, &corev1.ConfigMap{}, fmt.Sprintf("%s-runconfig", m.Name), "ConfigMap")
}

// deploymentNeedsUpdate checks if the deployment needs to be updated
//
//nolint:gocyclo
func (r *MCPServerReconciler) deploymentNeedsUpdate(
	ctx context.Context,
	deployment *appsv1.Deployment,
	mcpServer *mcpv1beta1.MCPServer,
	runConfigChecksum string,
) bool {
	if deployment == nil || mcpServer == nil {
		return true
	}
	tlsListener, err := ctrlutil.ResolveTLSListenerEnabled(
		ctx, r.Client, mcpServer.Namespace, mcpServer.Spec.ExternalAuthConfigRef, mcpServer.Spec.AuthServerRef,
	)
	if err != nil {
		return true
	}
	// Check if the container args have changed
	if len(deployment.Spec.Template.Spec.Containers) > 0 {
		container := deployment.Spec.Template.Spec.Containers[0]

		// Check if the toolhive runner image has changed
		if container.Image != getToolhiveRunnerImage() {
			return true
		}

		// Check if the args contain the correct image
		imageArg := mcpServer.Spec.Image
		found := false
		for _, arg := range container.Args {
			if arg == imageArg {
				found = true
				break
			}
		}
		if !found {
			return true
		}

		// Check if the operator-owned ports have changed
		if ctrlutil.ContainerPortsDrifted(
			container.Ports,
			ctrlutil.ProxyContainerPorts(mcpServer.GetProxyPort(), tlsListener),
			ctrlutil.ProxyContainerPorts(mcpServer.GetProxyPort(), true),
		) {
			return true
		}

		// Check if the proxy environment variables have changed
		expectedProxyEnv := []corev1.EnvVar{}

		// Add OpenTelemetry environment variables: prefer TelemetryConfigRef over deprecated inline
		if mcpServer.Spec.TelemetryConfigRef != nil {
			telCfg, telErr := getTelemetryConfigForMCPServer(ctx, r.Client, mcpServer)
			if telErr != nil {
				// Can't determine expected env vars; assume deployment needs update.
				// The actual error will surface during deployment creation.
				return true
			}
			if telCfg != nil {
				otelEnvVars := ctrlutil.GenerateOpenTelemetryEnvVarsFromRef(
					telCfg, mcpServer.Spec.TelemetryConfigRef, mcpServer.Name, mcpServer.Namespace,
				)
				expectedProxyEnv = append(expectedProxyEnv, otelEnvVars...)
			}
		}

		// Add token exchange environment variables
		if mcpServer.Spec.ExternalAuthConfigRef != nil {
			tokenExchangeEnvVars, err := ctrlutil.GenerateTokenExchangeEnvVars(
				ctx, r.Client, mcpServer.Namespace, mcpServer.Spec.ExternalAuthConfigRef, ctrlutil.GetExternalAuthConfigByName,
			)
			if err != nil {
				// If we can't generate env vars, consider the deployment needs update
				// The actual error will be caught during reconciliation
				return true
			}
			expectedProxyEnv = append(expectedProxyEnv, tokenExchangeEnvVars...)

			// Add OBO secret environment variables. Must mirror
			// deploymentForMCPServer exactly (same call, same position) so a
			// correctly-configured resource does not look perpetually drifted.
			// An error returns true here while the builder logs and continues,
			// so as long as it keeps erroring the operator re-applies an
			// identical (OBO-env-less) Deployment each reconcile; it stops once
			// the config is fixed. This mirrors the token-exchange
			// block above; unifying both (requeue on genuine error so neither side
			// acts) is out of scope for this change.
			oboEnvVars, err := ctrlutil.AddOBOSecretEnvVars(
				ctx, r.Client, mcpServer.Namespace, mcpServer.Spec.ExternalAuthConfigRef,
			)
			if err != nil {
				return true
			}
			expectedProxyEnv = append(expectedProxyEnv, oboEnvVars...)
		}

		// Validate webhook config. Webhook secrets are mounted as files when the deployment is built.
		if mcpServer.Spec.WebhookConfigRef != nil {
			webhookEnvVars, err := ctrlutil.GenerateWebhookEnvVars(
				ctx, r.Client, mcpServer.Namespace, mcpServer.Spec.WebhookConfigRef,
			)
			if err != nil {
				return true
			}
			expectedProxyEnv = append(expectedProxyEnv, webhookEnvVars...)
		}

		// Add OIDC client secret environment variable if using MCPOIDCConfigRef with inline config
		if mcpServer.Spec.OIDCConfigRef != nil {
			oidcCfg, err := ctrlutil.GetOIDCConfigForServer(ctx, r.Client, mcpServer.Namespace, mcpServer.Spec.OIDCConfigRef)
			if err != nil {
				return true
			}
			if oidcCfg != nil &&
				oidcCfg.Spec.Type == mcpv1beta1.MCPOIDCConfigTypeInline &&
				oidcCfg.Spec.Inline != nil {
				oidcClientSecretEnvVar, err := ctrlutil.GenerateOIDCClientSecretEnvVar(
					ctx, r.Client, mcpServer.Namespace, oidcCfg.Spec.Inline.ClientSecretRef,
				)
				if err != nil {
					return true
				}
				if oidcClientSecretEnvVar != nil {
					expectedProxyEnv = append(expectedProxyEnv, *oidcClientSecretEnvVar)
				}
			}
		}

		// Add user-specified environment variables
		if mcpServer.Spec.ResourceOverrides != nil && mcpServer.Spec.ResourceOverrides.ProxyDeployment != nil {
			for _, envVar := range mcpServer.Spec.ResourceOverrides.ProxyDeployment.Env {
				expectedProxyEnv = append(expectedProxyEnv, corev1.EnvVar{
					Name:  envVar.Name,
					Value: envVar.Value,
				})
			}
		}

		// Mount Redis password secret when session storage provider is Redis.
		// Must mirror deploymentForMCPServer exactly (same call, same position)
		// so a correctly-configured resource does not look perpetually drifted.
		expectedProxyEnv = append(expectedProxyEnv, r.buildRedisPasswordEnvVar(mcpServer)...)

		// Project the MCPServer generation pod-template annotation into the
		// proxyrunner container via the downward API. Position must come
		// before the embedded-auth env vars below so the slice order matches
		// deploymentForMCPServer and equality.Semantic.DeepEqual against
		// container.Env succeeds.
		//
		// APIVersion must mirror the construction site at "v1" — the API
		// server defaults it on persistence and an empty string here would
		// produce false drift on every reconcile. See #5360.
		expectedProxyEnv = append(expectedProxyEnv, corev1.EnvVar{
			Name: kubernetes.EnvVarMCPServerGeneration,
			ValueFrom: &corev1.EnvVarSource{
				FieldRef: &corev1.ObjectFieldSelector{
					APIVersion: "v1",
					FieldPath: fmt.Sprintf("metadata.annotations['%s']",
						kubernetes.RunConfigMCPServerGenerationAnnotation),
				},
			},
		})

		// Add embedded auth server environment variables. AuthServerRef takes precedence;
		// externalAuthConfigRef is used as a fallback (legacy path).
		var wantAuthServerVolumes []corev1.Volume
		if configName := ctrlutil.EmbeddedAuthServerConfigName(
			mcpServer.Spec.ExternalAuthConfigRef, mcpServer.Spec.AuthServerRef,
		); configName != "" {
			authServerVolumes, _, authServerEnvVars, err := ctrlutil.GenerateAuthServerConfigByName(
				ctx, r.Client, mcpServer.Namespace, configName,
			)
			if err != nil {
				return true
			}
			wantAuthServerVolumes = authServerVolumes
			expectedProxyEnv = append(expectedProxyEnv, authServerEnvVars...)
		}
		// Add default environment variables that are always injected
		expectedProxyEnv = ctrlutil.EnsureRequiredEnvVars(ctx, expectedProxyEnv)
		if !equality.Semantic.DeepEqual(container.Env, expectedProxyEnv) {
			return true
		}

		wantSessionTLSVolumes, _ := ctrlutil.SessionRedisTLSVolumesWithDefault(mcpServer.Spec.SessionStorage, r.DefaultRedisConfig)
		if ctrlutil.SessionRedisTLSVolumeNeedsUpdate(deployment.Spec.Template.Spec.Volumes, wantSessionTLSVolumes) {
			return true
		}

		if ctrlutil.AuthServerVolumesNeedUpdate(deployment.Spec.Template.Spec.Volumes, wantAuthServerVolumes) {
			return true
		}

		// Check if the pod template spec has changed (including secrets)
		// If service account is not specified, use the default MCP server service account
		serviceAccount := mcpServer.Spec.ServiceAccount
		if serviceAccount == nil {
			defaultSA := mcpServerServiceAccountName(mcpServer.Name)
			serviceAccount = &defaultSA
		}

		podTemplateBuilder, err := ctrlutil.NewPodTemplateSpecBuilder(mcpServer.Spec.PodTemplateSpec, mcpContainerName)
		if err != nil {
			// If we can't parse the PodTemplateSpec, consider it as needing update
			return true
		}

		expectedPodTemplateSpec := podTemplateBuilder.
			WithServiceAccount(serviceAccount).
			WithSecrets(mcpServer.Spec.Secrets).
			Build()

		// Find the current pod template patch in the container args
		var currentPodTemplatePatch string
		for _, arg := range container.Args {
			if strings.HasPrefix(arg, "--k8s-pod-patch=") {
				currentPodTemplatePatch = arg[16:] // Remove "--k8s-pod-patch=" prefix
				break
			}
		}

		// Compare expected vs current pod template spec
		if expectedPodTemplateSpec != nil {
			expectedPatch, err := json.Marshal(expectedPodTemplateSpec)
			if err != nil {
				ctxLogger := log.FromContext(ctx)
				ctxLogger.Error(err, "Failed to marshal expected pod template spec")
				return true // Assume change if we can't marshal
			}
			expectedPatchString := string(expectedPatch)

			if currentPodTemplatePatch != expectedPatchString {
				return true
			}
		} else if currentPodTemplatePatch != "" {
			// Expected no patch but current has one
			return true
		}

		// Check if image pull secrets have changed.
		// Must mirror the construction site (deploymentForMCPServer) which sets
		// the merge of chart-level defaults with the per-CR list. Comparing
		// against the CR-only field would flag perpetual drift whenever any
		// chart default is configured. Uses equality.Semantic.DeepEqual so
		// nil and empty slices are treated as equal.
		expectedPullSecrets := r.imagePullSecretsForMCPServer(mcpServer)
		if !equality.Semantic.DeepEqual(deployment.Spec.Template.Spec.ImagePullSecrets, expectedPullSecrets) {
			return true
		}

		// Check if the proxy pod scheduling overrides have changed.
		if proxySchedulingNeedsUpdate(deployment, mcpServer.Spec.ResourceOverrides) {
			return true
		}

		// Check if the resource requirements have changed
		if !equality.Semantic.DeepEqual(container.Resources, resourceRequirementsForMCPServer(mcpServer)) {
			return true
		}
	}

	// Check if the service account name has changed
	// ServiceAccountName: treat empty (not yet set) as equal to the expected default
	expectedServiceAccountName := ctrlutil.ProxyRunnerServiceAccountName(mcpServer.Name)
	currentServiceAccountName := deployment.Spec.Template.Spec.ServiceAccountName
	if currentServiceAccountName != "" && currentServiceAccountName != expectedServiceAccountName {
		return true
	}

	// Check if the deployment metadata (labels/annotations) have changed due to resource overrides
	expectedLabels := labelsForMCPServer(mcpServer.Name)
	expectedAnnotations := make(map[string]string)

	if mcpServer.Spec.ResourceOverrides != nil && mcpServer.Spec.ResourceOverrides.ProxyDeployment != nil {
		if mcpServer.Spec.ResourceOverrides.ProxyDeployment.Labels != nil {
			expectedLabels = ctrlutil.MergeLabels(
				expectedLabels,
				mcpServer.Spec.ResourceOverrides.ProxyDeployment.Labels,
			)
		}
		if mcpServer.Spec.ResourceOverrides.ProxyDeployment.Annotations != nil {
			expectedAnnotations = ctrlutil.MergeAnnotations(
				make(map[string]string),
				mcpServer.Spec.ResourceOverrides.ProxyDeployment.Annotations,
			)
		}
	}

	if !maps.Equal(deployment.Labels, expectedLabels) {
		return true
	}

	if !ctrlutil.MapIsSubset(expectedAnnotations, deployment.Annotations) {
		return true
	}

	// Check if pod template annotations have changed (including runconfig checksum)
	expectedPodTemplateAnnotations := make(map[string]string)
	expectedPodTemplateAnnotations = checksum.AddRunConfigChecksumToPodTemplate(expectedPodTemplateAnnotations, runConfigChecksum)
	configName := ctrlutil.EmbeddedAuthServerConfigName(
		mcpServer.Spec.ExternalAuthConfigRef, mcpServer.Spec.AuthServerRef)
	if configName != "" {
		caChecksum, err := ctrlutil.EmbeddedAuthServerConfigMapChecksum(ctx, r.Client, mcpServer.Namespace, configName)
		if err != nil {
			return true
		}
		if caChecksum != "" {
			expectedPodTemplateAnnotations[ctrlutil.AuthServerConfigMapChecksumAnnotation] = caChecksum
		}
	}
	// Mirrors deploymentForMCPServer: stamp the MCPServer generation so the
	// downward-API env var injected into the proxyrunner container resolves
	// to a frozen-per-pod value (#5360).
	expectedPodTemplateAnnotations[kubernetes.RunConfigMCPServerGenerationAnnotation] =
		strconv.FormatInt(mcpServer.Generation, 10)

	if mcpServer.Spec.ResourceOverrides != nil &&
		mcpServer.Spec.ResourceOverrides.ProxyDeployment != nil &&
		mcpServer.Spec.ResourceOverrides.ProxyDeployment.PodTemplateMetadataOverrides != nil &&
		mcpServer.Spec.ResourceOverrides.ProxyDeployment.PodTemplateMetadataOverrides.Annotations != nil {
		expectedPodTemplateAnnotations = ctrlutil.MergeAnnotations(
			expectedPodTemplateAnnotations,
			mcpServer.Spec.ResourceOverrides.ProxyDeployment.PodTemplateMetadataOverrides.Annotations,
		)
	}

	// Subset check so kubectl.kubernetes.io/restartedAt (and other
	// externally-written keys) are not treated as drift and reverted (#6344).
	if !ctrlutil.MapIsSubset(expectedPodTemplateAnnotations, deployment.Spec.Template.Annotations) {
		return true
	}

	const caChecksumKey = ctrlutil.AuthServerConfigMapChecksumAnnotation
	actualCAChecksum, actualCAChecksumSet := deployment.Spec.Template.Annotations[caChecksumKey]
	expectedCAChecksum, expectedCAChecksumSet := expectedPodTemplateAnnotations[caChecksumKey]
	if actualCAChecksumSet != expectedCAChecksumSet || actualCAChecksum != expectedCAChecksum {
		return true
	}

	// Check if spec.replicas has changed. Only compare when spec.replicas is non-nil;
	// nil means hands-off mode (HPA/KEDA manages replicas) and the live count is authoritative.
	expectedReplicas := resolveDeploymentReplicas(mcpServer.Spec.Transport, mcpServer.Spec.Replicas)
	if expectedReplicas != nil {
		if deployment.Spec.Replicas == nil || *deployment.Spec.Replicas != *expectedReplicas {
			return true
		}
	}

	return false
}

// serviceNeedsUpdate checks if the service needs to be updated
func serviceNeedsUpdate(
	service *corev1.Service, mcpServer *mcpv1beta1.MCPServer, tlsListener bool,
) bool {
	// Check if the operator-owned ports have changed
	if ctrlutil.ServicePortsDrifted(
		service.Spec.Ports,
		ctrlutil.ProxyServicePorts(mcpServer.GetProxyPort(), tlsListener),
		ctrlutil.ProxyOwnedPortNames(),
	) {
		return true
	}

	// Check if session affinity has drifted from spec
	expectedAffinity := func() corev1.ServiceAffinity {
		if mcpServer.Spec.SessionAffinity != "" {
			return corev1.ServiceAffinity(mcpServer.Spec.SessionAffinity)
		}
		return corev1.ServiceAffinityClientIP
	}()
	if service.Spec.SessionAffinity != expectedAffinity {
		return true
	}

	// Check if the service metadata (labels/annotations) have changed due to resource overrides
	expectedLabels := labelsForMCPServer(mcpServer.Name)
	expectedAnnotations := make(map[string]string)

	if mcpServer.Spec.ResourceOverrides != nil && mcpServer.Spec.ResourceOverrides.ProxyService != nil {
		if mcpServer.Spec.ResourceOverrides.ProxyService.Labels != nil {
			expectedLabels = ctrlutil.MergeLabels(expectedLabels, mcpServer.Spec.ResourceOverrides.ProxyService.Labels)
		}
		if mcpServer.Spec.ResourceOverrides.ProxyService.Annotations != nil {
			expectedAnnotations = ctrlutil.MergeAnnotations(
				make(map[string]string),
				mcpServer.Spec.ResourceOverrides.ProxyService.Annotations,
			)
		}
	}

	// Subset check rather than exact equality: the Service is co-owned by external
	// controllers (e.g. GKE NEG/Gateway writes cloud.google.com/* annotations), so only
	// the operator-owned keys must match. maps.Equal would treat those external
	// annotations as drift and hot-loop Update against the concurrent writer.
	if !ctrlutil.MapIsSubset(expectedLabels, service.Labels) {
		return true
	}

	if !ctrlutil.MapIsSubset(expectedAnnotations, service.Annotations) {
		return true
	}

	return false
}

// mcpServerPodTemplatePatch returns the pod template patch the operator passes
// to the proxy-runner with --k8s-pod-patch: the MCPServer's podTemplateSpec
// plus the backend service account and the secret environment variables. It is
// empty when there is nothing to patch.
func mcpServerPodTemplatePatch(m *mcpv1beta1.MCPServer) (string, error) {
	podTemplateBuilder, err := ctrlutil.NewPodTemplateSpecBuilder(m.Spec.PodTemplateSpec, mcpContainerName)
	if err != nil {
		return "", fmt.Errorf("failed to build PodTemplateSpec: %w", err)
	}
	// If service account is not specified, use the default MCP server service account
	serviceAccount := m.Spec.ServiceAccount
	if serviceAccount == nil {
		defaultSA := mcpServerServiceAccountName(m.Name)
		serviceAccount = &defaultSA
	}
	finalPodTemplateSpec := podTemplateBuilder.
		WithServiceAccount(serviceAccount).
		WithSecrets(m.Spec.Secrets).
		Build()
	if finalPodTemplateSpec == nil {
		return "", nil
	}
	podTemplatePatch, err := json.Marshal(finalPodTemplateSpec)
	if err != nil {
		return "", fmt.Errorf("failed to marshal PodTemplateSpec: %w", err)
	}
	return string(podTemplatePatch), nil
}

// resourceRequirementsForMCPServer returns the resource requirements for the MCPServer
func resourceRequirementsForMCPServer(m *mcpv1beta1.MCPServer) corev1.ResourceRequirements {
	resources := corev1.ResourceRequirements{}
	if m.Spec.Resources.Limits.CPU != "" || m.Spec.Resources.Limits.Memory != "" {
		resources.Limits = corev1.ResourceList{}
		if m.Spec.Resources.Limits.CPU != "" {
			resources.Limits[corev1.ResourceCPU] = resource.MustParse(m.Spec.Resources.Limits.CPU)
		}
		if m.Spec.Resources.Limits.Memory != "" {
			resources.Limits[corev1.ResourceMemory] = resource.MustParse(m.Spec.Resources.Limits.Memory)
		}
	}
	if m.Spec.Resources.Requests.CPU != "" || m.Spec.Resources.Requests.Memory != "" {
		resources.Requests = corev1.ResourceList{}
		if m.Spec.Resources.Requests.CPU != "" {
			resources.Requests[corev1.ResourceCPU] = resource.MustParse(m.Spec.Resources.Requests.CPU)
		}
		if m.Spec.Resources.Requests.Memory != "" {
			resources.Requests[corev1.ResourceMemory] = resource.MustParse(m.Spec.Resources.Requests.Memory)
		}
	}
	return resources
}

// mcpServerServiceAccountName returns the service account name for the mcp server
func mcpServerServiceAccountName(mcpServerName string) string {
	return fmt.Sprintf("%s-sa", mcpServerName)
}

// labelsForMCPServer returns the labels for selecting the resources
// belonging to the given MCPServer CR name.
func labelsForMCPServer(name string) map[string]string {
	return map[string]string{
		"app":                        "mcpserver",
		"app.kubernetes.io/name":     "mcpserver",
		"app.kubernetes.io/instance": name,
		"toolhive":                   "true",
		"toolhive-name":              name,
	}
}

// labelsForInlineAuthzConfig returns the labels for inline authorization ConfigMaps
// belonging to the given MCPServer CR name.
func labelsForInlineAuthzConfig(name string) map[string]string {
	labels := labelsForMCPServer(name)
	labels[authzLabelKey] = authzLabelValueInline
	return labels
}

// getToolhiveRunnerImage returns the image to use for the toolhive runner container
func getToolhiveRunnerImage() string {
	// Get the image from the environment variable or use a default
	image := os.Getenv("TOOLHIVE_RUNNER_IMAGE")
	if image == "" {
		// Default to the published image
		image = "ghcr.io/stacklok/toolhive/proxyrunner:latest"
	}
	return image
}

// handleExternalAuthConfig validates and tracks the hash of the referenced MCPExternalAuthConfig.
// It updates the MCPServer status when the external auth configuration changes.
func (r *MCPServerReconciler) handleExternalAuthConfig(ctx context.Context, m *mcpv1beta1.MCPServer) error {
	ctxLogger := log.FromContext(ctx)
	if m.Spec.ExternalAuthConfigRef == nil {
		// No MCPExternalAuthConfig referenced. Clear any stale mirror written
		// while the ref was set so the condition doesn't outlive its cause.
		meta.RemoveStatusCondition(&m.Status.Conditions, mcpv1beta1.ConditionTypeExternalAuthConfigValidated)
		if m.Status.ExternalAuthConfigHash != "" {
			m.Status.ExternalAuthConfigHash = ""
			if err := r.Status().Update(ctx, m); err != nil {
				return fmt.Errorf("failed to clear MCPExternalAuthConfig hash from status: %w", err)
			}
		}
		return nil
	}

	// Get the referenced MCPExternalAuthConfig
	externalAuthConfig, err := GetExternalAuthConfigForMCPServer(ctx, r.Client, m)
	if err != nil {
		// Source lookup failed (e.g. NotFound). Clear any stale mirror — the
		// referenced source no longer exists, so the previous mirror is no
		// longer load-bearing. Pre-existing behavior surfaces the lookup
		// error through Phase=Failed at the caller.
		meta.RemoveStatusCondition(&m.Status.Conditions, mcpv1beta1.ConditionTypeExternalAuthConfigValidated)
		return err
	}

	if externalAuthConfig == nil {
		meta.RemoveStatusCondition(&m.Status.Conditions, mcpv1beta1.ConditionTypeExternalAuthConfigValidated)
		return fmt.Errorf("MCPExternalAuthConfig %s not found", m.Spec.ExternalAuthConfigRef.Name)
	}

	// Mirror the referenced MCPExternalAuthConfig's Valid=False condition onto
	// the MCPServer so the failure is visible on the consumer CR without the
	// user having to inspect the referenced MCPExternalAuthConfig.
	if mirrored, err := mirrorInvalidOnMCPServer(m, externalAuthConfig); mirrored {
		return err
	}

	if err := validateMCPServerExternalAuthConsumer(m, externalAuthConfig); err != nil {
		return err
	}

	// Resolve upstream CA dependencies before allowing any workload changes.
	if embeddedCfg := externalAuthConfig.Spec.EmbeddedAuthServer; embeddedCfg != nil {
		if err := ctrlutil.ValidateEmbeddedAuthServerCABundles(ctx, r.Client, m.Namespace, embeddedCfg); err != nil {
			// Only a content error is terminal. A failed ConfigMap read may be
			// transient, and must requeue rather than be recorded as a spec defect.
			var invalidCABundleErr *ctrlutil.InvalidCABundleError
			if !stderrors.As(err, &invalidCABundleErr) {
				return err
			}
			meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{
				Type: mcpv1beta1.ConditionTypeExternalAuthConfigValidated, Status: metav1.ConditionFalse,
				Reason: mcpv1beta1.ConditionReasonInvalidCABundle, Message: ctrlutil.InvalidCABundleMessage(err),
				ObservedGeneration: m.Generation,
			})
			return err
		}
	}

	// MCPServer supports only single-upstream embedded auth server configs.
	// Multi-upstream requires VirtualMCPServer.
	if embeddedCfg := externalAuthConfig.Spec.EmbeddedAuthServer; embeddedCfg != nil && len(embeddedCfg.UpstreamProviders) > 1 {
		meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{
			Type:   mcpv1beta1.ConditionTypeExternalAuthConfigValidated,
			Status: metav1.ConditionFalse,
			Reason: mcpv1beta1.ConditionReasonExternalAuthConfigMultiUpstream,
			Message: fmt.Sprintf(
				"MCPServer supports only one upstream provider (found %d); "+
					"use VirtualMCPServer for multi-upstream",
				len(embeddedCfg.UpstreamProviders)),
			ObservedGeneration: m.Generation,
		})
		return fmt.Errorf(
			"MCPServer %s/%s: embedded auth server has %d upstream providers, "+
				"but only 1 is supported; use VirtualMCPServer",
			m.Namespace, m.Name, len(embeddedCfg.UpstreamProviders))
	}

	setMCPServerExternalAuthConfigValidCondition(
		m, externalAuthConfig.Name, externalAuthConfig.Status.ConfigHash, externalAuthConfig.Spec.Type)

	// Check if the MCPExternalAuthConfig hash has changed
	if m.Status.ExternalAuthConfigHash != externalAuthConfig.Status.ConfigHash {
		ctxLogger.Info("MCPExternalAuthConfig has changed, updating MCPServer",
			"mcpserver", m.Name,
			"externalAuthConfig", externalAuthConfig.Name,
			"oldHash", m.Status.ExternalAuthConfigHash,
			"newHash", externalAuthConfig.Status.ConfigHash)

		// Update the stored hash
		m.Status.ExternalAuthConfigHash = externalAuthConfig.Status.ConfigHash
		if err := r.Status().Update(ctx, m); err != nil {
			return fmt.Errorf("failed to update MCPExternalAuthConfig hash in status: %w", err)
		}

		// The change in hash will trigger a reconciliation of the RunConfig
		// which will pick up the new external auth configuration
	}

	return nil
}

// validateMCPServerExternalAuthConsumer checks that an MCPServer can consume
// externalAuthConfig: the type must be one MCPServer supports, and obo needs
// incoming OIDC authentication so there is a user token to exchange. A failure
// is recorded on the ExternalAuthConfigValidated condition and returned; both
// are terminal, and the caller records them without requeueing.
func validateMCPServerExternalAuthConsumer(
	m *mcpv1beta1.MCPServer,
	externalAuthConfig *mcpv1beta1.MCPExternalAuthConfig,
) error {
	if err := externalauthsupport.Validate(
		externalauthsupport.ConsumerMCPServer,
		externalAuthConfig.Spec.Type,
	); err != nil {
		meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{
			Type:               mcpv1beta1.ConditionTypeExternalAuthConfigValidated,
			Status:             metav1.ConditionFalse,
			Reason:             mcpv1beta1.ConditionReasonUnsupportedAuthType,
			Message:            err.Error(),
			ObservedGeneration: m.Generation,
		})
		return fmt.Errorf("MCPExternalAuthConfig %s/%s: %w", m.Namespace, externalAuthConfig.Name, err)
	}

	if err := ctrlutil.ValidateOBOIncomingAuth(externalAuthConfig, m.Spec.OIDCConfigRef != nil); err != nil {
		meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{
			Type:               mcpv1beta1.ConditionTypeExternalAuthConfigValidated,
			Status:             metav1.ConditionFalse,
			Reason:             mcpv1beta1.ConditionReasonInvalidConfig,
			Message:            err.Error(),
			ObservedGeneration: m.Generation,
		})
		return err
	}

	return nil
}

// setMCPServerExternalAuthConfigValidCondition preserves a terminal RunConfig validation failure
// until its referenced configuration or this resource generation changes.
//
// A CA bundle failure (ConditionReasonInvalidCABundle) is deliberately not
// preserved here: its failing input is ConfigMap content, which neither
// generation nor configHash tracks, and the check that records it re-runs
// earlier in handleExternalAuthConfig. Holding it would make the failure permanent.
// Neither is an InvalidConfig mirrored from the referenced
// MCPExternalAuthConfig (see isLocalValidationFailure): the source can heal
// back to an unchanged ConfigHash, and holding it would then be permanent too.
// The obo incoming-auth rejection (ctrlutil.MsgOBORequiresIncomingAuth) is not
// held either: it re-runs earlier in handleExternalAuthConfig and returns before the
// stored hash advances, so a source that reverts from obo to its earlier spec
// matches the stored hash, and holding it would keep a stale False.
//
// The True condition names a type the MCPServer accepts without applying it
// (see externalAuthValidCondition), so a standalone MCPServer does not read as
// protected by a config that only a VirtualMCPServer applies.
func setMCPServerExternalAuthConfigValidCondition(
	m *mcpv1beta1.MCPServer,
	configName, configHash string,
	authType mcpv1beta1.ExternalAuthType,
) {
	previousCondition := meta.FindStatusCondition(
		m.Status.Conditions, mcpv1beta1.ConditionTypeExternalAuthConfigValidated,
	)
	if isLocalValidationFailure(previousCondition) &&
		previousCondition.Reason == mcpv1beta1.ConditionReasonInvalidConfig &&
		previousCondition.Message != ctrlutil.MsgOBORequiresIncomingAuth &&
		previousCondition.ObservedGeneration == m.Generation &&
		m.Status.ExternalAuthConfigHash == configHash {
		return
	}

	reason, message := externalAuthValidCondition(
		externalauthsupport.ConsumerMCPServer,
		mcpv1beta1.ConditionReasonExternalAuthConfigValid,
		configName, authType,
	)
	meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{
		Type:               mcpv1beta1.ConditionTypeExternalAuthConfigValidated,
		Status:             metav1.ConditionTrue,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: m.Generation,
	})
}

// handleAuthServerRef validates and tracks the hash of the referenced authServerRef config.
// It updates the MCPServer status when the auth server configuration changes and sets
// the AuthServerRefValidated condition.
func (r *MCPServerReconciler) handleAuthServerRef(ctx context.Context, m *mcpv1beta1.MCPServer) error {
	ctxLogger := log.FromContext(ctx)
	if m.Spec.AuthServerRef == nil {
		meta.RemoveStatusCondition(&m.Status.Conditions, mcpv1beta1.ConditionTypeAuthServerRefValidated)
		if m.Status.AuthServerConfigHash != "" {
			m.Status.AuthServerConfigHash = ""
			if err := r.Status().Update(ctx, m); err != nil {
				return fmt.Errorf("failed to clear authServerRef hash from status: %w", err)
			}
		}
		return nil
	}

	// Only MCPExternalAuthConfig kind is supported
	if m.Spec.AuthServerRef.Kind != "MCPExternalAuthConfig" {
		meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{
			Type:   mcpv1beta1.ConditionTypeAuthServerRefValidated,
			Status: metav1.ConditionFalse,
			Reason: mcpv1beta1.ConditionReasonAuthServerRefInvalidKind,
			Message: fmt.Sprintf("unsupported authServerRef kind %q: only MCPExternalAuthConfig is supported",
				m.Spec.AuthServerRef.Kind),
			ObservedGeneration: m.Generation,
		})
		return fmt.Errorf("unsupported authServerRef kind %q: only MCPExternalAuthConfig is supported", m.Spec.AuthServerRef.Kind)
	}

	// Fetch the referenced MCPExternalAuthConfig
	authConfig, err := ctrlutil.GetExternalAuthConfigByName(ctx, r.Client, m.Namespace, m.Spec.AuthServerRef.Name)
	if err != nil {
		if errors.IsNotFound(err) {
			meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{
				Type:   mcpv1beta1.ConditionTypeAuthServerRefValidated,
				Status: metav1.ConditionFalse,
				Reason: mcpv1beta1.ConditionReasonAuthServerRefNotFound,
				Message: fmt.Sprintf("MCPExternalAuthConfig '%s' not found in namespace '%s'",
					m.Spec.AuthServerRef.Name, m.Namespace),
				ObservedGeneration: m.Generation,
			})
			return fmt.Errorf("MCPExternalAuthConfig '%s' not found in namespace '%s'",
				m.Spec.AuthServerRef.Name, m.Namespace)
		}
		meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{
			Type:               mcpv1beta1.ConditionTypeAuthServerRefValidated,
			Status:             metav1.ConditionFalse,
			Reason:             mcpv1beta1.ConditionReasonAuthServerRefFetchError,
			Message:            fmt.Sprintf("Failed to fetch MCPExternalAuthConfig '%s'", m.Spec.AuthServerRef.Name),
			ObservedGeneration: m.Generation,
		})
		return fmt.Errorf("failed to get authServerRef MCPExternalAuthConfig %s: %w", m.Spec.AuthServerRef.Name, err)
	}

	// Validate the config type is embeddedAuthServer
	if authConfig.Spec.Type != mcpv1beta1.ExternalAuthTypeEmbeddedAuthServer {
		meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{
			Type:   mcpv1beta1.ConditionTypeAuthServerRefValidated,
			Status: metav1.ConditionFalse,
			Reason: mcpv1beta1.ConditionReasonAuthServerRefInvalidType,
			Message: fmt.Sprintf("authServerRef '%s' has type %q, but only embeddedAuthServer is supported",
				m.Spec.AuthServerRef.Name, authConfig.Spec.Type),
			ObservedGeneration: m.Generation,
		})
		return fmt.Errorf("authServerRef '%s' has type %q, but only embeddedAuthServer is supported",
			m.Spec.AuthServerRef.Name, authConfig.Spec.Type)
	}

	// MCPServer supports only single-upstream embedded auth server configs
	if embeddedCfg := authConfig.Spec.EmbeddedAuthServer; embeddedCfg != nil && len(embeddedCfg.UpstreamProviders) > 1 {
		meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{
			Type:   mcpv1beta1.ConditionTypeAuthServerRefValidated,
			Status: metav1.ConditionFalse,
			Reason: mcpv1beta1.ConditionReasonAuthServerRefMultiUpstream,
			Message: fmt.Sprintf("MCPServer supports only one upstream provider (found %d); "+
				"use VirtualMCPServer for multi-upstream",
				len(embeddedCfg.UpstreamProviders)),
			ObservedGeneration: m.Generation,
		})
		return fmt.Errorf("MCPServer %s/%s: embedded auth server has %d upstream providers, "+
			"but only 1 is supported; use VirtualMCPServer",
			m.Namespace, m.Name, len(embeddedCfg.UpstreamProviders))
	}

	// Resolve upstream CA dependencies before allowing any workload changes.
	// Mirrors handleExternalAuthConfig: without this the first notice of a bad
	// bundle is Deployment construction, which reports a generic build failure
	// and requeues instead of recording a terminal condition here.
	if embeddedCfg := authConfig.Spec.EmbeddedAuthServer; embeddedCfg != nil {
		if err := ctrlutil.ValidateEmbeddedAuthServerCABundles(ctx, r.Client, m.Namespace, embeddedCfg); err != nil {
			// Only a content error is terminal. A failed ConfigMap read may be
			// transient, and must requeue rather than be recorded as a spec defect.
			var invalidCABundleErr *ctrlutil.InvalidCABundleError
			if !stderrors.As(err, &invalidCABundleErr) {
				return err
			}
			meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{
				Type:               mcpv1beta1.ConditionTypeAuthServerRefValidated,
				Status:             metav1.ConditionFalse,
				Reason:             mcpv1beta1.ConditionReasonInvalidCABundle,
				Message:            ctrlutil.InvalidCABundleMessage(err),
				ObservedGeneration: m.Generation,
			})
			return err
		}
	}

	setMCPServerAuthServerRefValidCondition(m, authConfig.Name, authConfig.Status.ConfigHash)

	// Check if the config hash has changed
	if m.Status.AuthServerConfigHash != authConfig.Status.ConfigHash {
		ctxLogger.Info("authServerRef config has changed, updating MCPServer",
			"mcpserver", m.Name,
			"authServerRef", authConfig.Name,
			"oldHash", m.Status.AuthServerConfigHash,
			"newHash", authConfig.Status.ConfigHash)

		m.Status.AuthServerConfigHash = authConfig.Status.ConfigHash
		if err := r.Status().Update(ctx, m); err != nil {
			return fmt.Errorf("failed to update authServerRef hash in status: %w", err)
		}
	}

	return nil
}

// setMCPServerAuthServerRefValidCondition preserves a terminal RunConfig validation failure
// until its referenced configuration or this resource generation changes.
func setMCPServerAuthServerRefValidCondition(m *mcpv1beta1.MCPServer, configName, configHash string) {
	previousCondition := meta.FindStatusCondition(m.Status.Conditions, mcpv1beta1.ConditionTypeAuthServerRefValidated)
	if previousCondition != nil &&
		previousCondition.Status == metav1.ConditionFalse &&
		previousCondition.Reason == mcpv1beta1.ConditionReasonAuthServerRefInvalidConfig &&
		previousCondition.ObservedGeneration == m.Generation &&
		m.Status.AuthServerConfigHash == configHash {
		return
	}

	meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{
		Type:               mcpv1beta1.ConditionTypeAuthServerRefValidated,
		Status:             metav1.ConditionTrue,
		Reason:             mcpv1beta1.ConditionReasonAuthServerRefValid,
		Message:            fmt.Sprintf("AuthServerRef '%s' is valid", configName),
		ObservedGeneration: m.Generation,
	})
}

// handleOIDCConfig validates and tracks the hash of the referenced MCPOIDCConfig.
// It updates the MCPServer status when the OIDC configuration changes and sets
// the OIDCConfigRefValidated condition.
func (r *MCPServerReconciler) handleOIDCConfig(ctx context.Context, m *mcpv1beta1.MCPServer) error {
	ctxLogger := log.FromContext(ctx)

	if m.Spec.OIDCConfigRef == nil {
		// No MCPOIDCConfig referenced, clear any stored hash
		if m.Status.OIDCConfigHash != "" {
			m.Status.OIDCConfigHash = ""
			if err := r.Status().Update(ctx, m); err != nil {
				return fmt.Errorf("failed to clear MCPOIDCConfig hash from status: %w", err)
			}
		}
		return nil
	}

	// Fetch and validate the referenced MCPOIDCConfig
	oidcConfig, err := r.fetchAndValidateOIDCConfig(ctx, m)
	if err != nil {
		return err
	}

	// The MCPServer controller must not write the MCPOIDCConfig's status: that
	// status is owned by the MCPOIDCConfig controller, and a full
	// r.Status().Update here would clobber conditions it owns. The config
	// controller no longer tracks referencing workloads in its status; deletion
	// protection recomputes referrers on demand in its finalizer. See #5511.

	// Detect whether the condition is transitioning to True (e.g. recovering from
	// a transient error). Without this check the status update is skipped when the
	// hash is unchanged, leaving a stale False condition (#4511).
	prevCondition := meta.FindStatusCondition(m.Status.Conditions, mcpv1beta1.ConditionOIDCConfigRefValidated)
	needsUpdate := prevCondition == nil || prevCondition.Status != metav1.ConditionTrue

	setOIDCConfigRefCondition(m, metav1.ConditionTrue,
		mcpv1beta1.ConditionReasonOIDCConfigRefValid,
		fmt.Sprintf("MCPOIDCConfig %s is valid and ready", m.Spec.OIDCConfigRef.Name))

	if m.Status.OIDCConfigHash != oidcConfig.Status.ConfigHash {
		ctxLogger.Info("MCPOIDCConfig has changed, updating MCPServer",
			"mcpserver", m.Name,
			"oidcConfig", oidcConfig.Name,
			"oldHash", m.Status.OIDCConfigHash,
			"newHash", oidcConfig.Status.ConfigHash)
		m.Status.OIDCConfigHash = oidcConfig.Status.ConfigHash
		needsUpdate = true
	}

	if needsUpdate {
		if err := r.Status().Update(ctx, m); err != nil {
			return fmt.Errorf("failed to update MCPOIDCConfig status: %w", err)
		}
	}

	return nil
}

// fetchAndValidateOIDCConfig fetches the referenced MCPOIDCConfig, validates it is
// ready, and sets appropriate failure conditions on the MCPServer if not.
func (r *MCPServerReconciler) fetchAndValidateOIDCConfig(
	ctx context.Context, m *mcpv1beta1.MCPServer,
) (*mcpv1beta1.MCPOIDCConfig, error) {
	ctxLogger := log.FromContext(ctx)

	oidcConfig, err := ctrlutil.GetOIDCConfigForServer(ctx, r.Client, m.Namespace, m.Spec.OIDCConfigRef)
	if err != nil {
		setOIDCConfigRefCondition(m, metav1.ConditionFalse,
			mcpv1beta1.ConditionReasonOIDCConfigRefNotFound,
			fmt.Sprintf("MCPOIDCConfig %s not found: %v", m.Spec.OIDCConfigRef.Name, err))
		if statusErr := r.Status().Update(ctx, m); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update status after MCPOIDCConfig lookup error")
		}
		return nil, err
	}

	if oidcConfig == nil {
		setOIDCConfigRefCondition(m, metav1.ConditionFalse,
			mcpv1beta1.ConditionReasonOIDCConfigRefNotFound,
			fmt.Sprintf("MCPOIDCConfig %s not found", m.Spec.OIDCConfigRef.Name))
		if statusErr := r.Status().Update(ctx, m); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update status after MCPOIDCConfig not found")
		}
		return nil, fmt.Errorf("MCPOIDCConfig %s not found", m.Spec.OIDCConfigRef.Name)
	}

	validCondition := meta.FindStatusCondition(oidcConfig.Status.Conditions, mcpv1beta1.ConditionTypeOIDCConfigValid)
	if validCondition == nil || validCondition.Status != metav1.ConditionTrue {
		msg := fmt.Sprintf("MCPOIDCConfig %s is not valid", m.Spec.OIDCConfigRef.Name)
		if validCondition != nil {
			msg = fmt.Sprintf("MCPOIDCConfig %s is not valid: %s", m.Spec.OIDCConfigRef.Name, validCondition.Message)
		}
		setOIDCConfigRefCondition(m, metav1.ConditionFalse,
			mcpv1beta1.ConditionReasonOIDCConfigRefNotValid, msg)
		if statusErr := r.Status().Update(ctx, m); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update status after MCPOIDCConfig validation check")
		}
		return nil, fmt.Errorf("%s", msg)
	}

	return oidcConfig, nil
}

// setOIDCConfigRefCondition sets the OIDCConfigRefValidated status condition
func setOIDCConfigRefCondition(m *mcpv1beta1.MCPServer, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{
		Type:               mcpv1beta1.ConditionOIDCConfigRefValidated,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: m.Generation,
	})
}

// handleAuthzConfig validates the referenced MCPAuthzConfig, tracks its hash on
// the MCPServer status, and sets the AuthzConfigRefValidated condition. When the
// ref is cleared it removes both the hash and the condition so a stale "valid"
// signal does not linger. The MCPAuthzConfig's status is owned by the
// MCPAuthzConfig controller (#5511); this controller never writes it.
//
// Revocation semantics (fail-stale, not fail-open): if a previously-valid ref
// later becomes invalid or missing, this returns an error and Reconcile stops
// before updating the deployment, so an already-running workload keeps enforcing
// its last-applied authz policy while the MCPServer is marked Failed/Ready=False.
// It is not torn down and does not revert to no-authz. This matches the
// OIDC/ExternalAuth/Telemetry ref handlers; hard fail-closed-on-revocation would
// require a separate, product-signed-off mechanism.
func (r *MCPServerReconciler) handleAuthzConfig(ctx context.Context, m *mcpv1beta1.MCPServer) error {
	if m.Spec.AuthzConfigRef == nil {
		// No MCPAuthzConfig referenced: clear any stored hash and remove the
		// condition so it does not remain stale-True after the ref is removed.
		changed := false
		if m.Status.AuthzConfigHash != "" {
			m.Status.AuthzConfigHash = ""
			changed = true
		}
		if meta.RemoveStatusCondition(&m.Status.Conditions, mcpv1beta1.ConditionAuthzConfigRefValidated) {
			changed = true
		}
		if changed {
			if err := r.Status().Update(ctx, m); err != nil {
				return fmt.Errorf("failed to clear MCPAuthzConfig hash from MCPServer status: %w", err)
			}
		}
		return nil
	}

	authzConfig, err := r.fetchAndValidateAuthzConfig(ctx, m)
	if err != nil {
		return err
	}

	prevCondition := meta.FindStatusCondition(m.Status.Conditions, mcpv1beta1.ConditionAuthzConfigRefValidated)
	needsUpdate := prevCondition == nil || prevCondition.Status != metav1.ConditionTrue

	setAuthzConfigRefCondition(m, metav1.ConditionTrue,
		mcpv1beta1.ConditionReasonAuthzConfigRefValid,
		fmt.Sprintf("MCPAuthzConfig %s is valid and ready", m.Spec.AuthzConfigRef.Name))

	if m.Status.AuthzConfigHash != authzConfig.Status.ConfigHash {
		m.Status.AuthzConfigHash = authzConfig.Status.ConfigHash
		needsUpdate = true
	}

	if needsUpdate {
		if err := r.Status().Update(ctx, m); err != nil {
			return fmt.Errorf("failed to update MCPServer status after validating MCPAuthzConfig: %w", err)
		}
	}

	return nil
}

// fetchAndValidateAuthzConfig fetches the referenced MCPAuthzConfig, validates it
// is ready, and sets the appropriate failure condition on the MCPServer if not.
func (r *MCPServerReconciler) fetchAndValidateAuthzConfig(
	ctx context.Context, m *mcpv1beta1.MCPServer,
) (*mcpv1beta1.MCPAuthzConfig, error) {
	ctxLogger := log.FromContext(ctx)

	authzConfig, err := ctrlutil.GetAuthzConfigForWorkload(ctx, r.Client, m.Namespace, m.Spec.AuthzConfigRef)
	if err != nil {
		setAuthzConfigRefCondition(m, metav1.ConditionFalse,
			mcpv1beta1.ConditionReasonAuthzConfigRefNotFound,
			fmt.Sprintf("MCPAuthzConfig %s not found: %v", m.Spec.AuthzConfigRef.Name, err))
		if statusErr := r.Status().Update(ctx, m); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update status after MCPAuthzConfig lookup error")
		}
		return nil, err
	}

	if authzConfig == nil {
		setAuthzConfigRefCondition(m, metav1.ConditionFalse,
			mcpv1beta1.ConditionReasonAuthzConfigRefNotFound,
			fmt.Sprintf("MCPAuthzConfig %s not found", m.Spec.AuthzConfigRef.Name))
		if statusErr := r.Status().Update(ctx, m); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update status after MCPAuthzConfig not found")
		}
		return nil, fmt.Errorf("MCPAuthzConfig %s not found", m.Spec.AuthzConfigRef.Name)
	}

	if err := ctrlutil.ValidateAuthzConfigReady(authzConfig); err != nil {
		setAuthzConfigRefCondition(m, metav1.ConditionFalse,
			mcpv1beta1.ConditionReasonAuthzConfigRefNotValid,
			fmt.Sprintf("MCPAuthzConfig %s is not valid: %v", m.Spec.AuthzConfigRef.Name, err))
		if statusErr := r.Status().Update(ctx, m); statusErr != nil {
			ctxLogger.Error(statusErr, "Failed to update status after MCPAuthzConfig validation check")
		}
		return nil, err
	}

	return authzConfig, nil
}

// setAuthzConfigRefCondition sets the AuthzConfigRefValidated status condition
func setAuthzConfigRefCondition(m *mcpv1beta1.MCPServer, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{
		Type:               mcpv1beta1.ConditionAuthzConfigRefValidated,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: m.Generation,
	})
}

// handleWebhookConfig validates and tracks the hash of the referenced MCPWebhookConfig.
func (r *MCPServerReconciler) handleWebhookConfig(ctx context.Context, m *mcpv1beta1.MCPServer) error {
	ctxLogger := log.FromContext(ctx)
	if m.Spec.WebhookConfigRef == nil {
		if m.Status.WebhookConfigHash != "" {
			m.Status.WebhookConfigHash = ""
			if err := r.Status().Update(ctx, m); err != nil {
				return fmt.Errorf("failed to clear MCPWebhookConfig hash from status: %w", err)
			}
		}
		return nil
	}

	webhookConfig, err := ctrlutil.GetWebhookConfigForMCPServer(ctx, r.Client, m)
	if err != nil {
		return err
	}

	if webhookConfig == nil {
		return fmt.Errorf("MCPWebhookConfig %s not found", m.Spec.WebhookConfigRef.Name)
	}

	if err := ctrlutil.ValidateMCPWebhookConfigSpec(webhookConfig.Spec); err != nil {
		return fmt.Errorf("invalid MCPWebhookConfig %s: %w", webhookConfig.Name, err)
	}

	if m.Status.WebhookConfigHash != webhookConfig.Status.ConfigHash {
		ctxLogger.Info("MCPWebhookConfig has changed, updating MCPServer",
			"mcpserver", m.Name,
			"webhookConfig", webhookConfig.Name,
			"oldHash", m.Status.WebhookConfigHash,
			"newHash", webhookConfig.Status.ConfigHash)

		m.Status.WebhookConfigHash = webhookConfig.Status.ConfigHash
		if err := r.Status().Update(ctx, m); err != nil {
			return fmt.Errorf("failed to update MCPWebhookConfig hash in status: %w", err)
		}
	}

	return nil
}

// ensureAuthzConfigMap ensures the authorization ConfigMap exists for inline
// configuration (spec.authzConfig). A referenced MCPAuthzConfig
// (spec.authzConfigRef) is not materialized into a ConfigMap: it is enforced by
// embedding the resolved authz config directly in the RunConfig (see
// AddAuthzConfigRefOptions), which is the path the proxy actually reads.
func (r *MCPServerReconciler) ensureAuthzConfigMap(ctx context.Context, m *mcpv1beta1.MCPServer) error {
	return ctrlutil.EnsureAuthzConfigMap(
		ctx, r.Client, r.Scheme, m, m.Namespace, m.Name, m.Spec.AuthzConfig, labelsForInlineAuthzConfig(m.Name),
	)
}

// int32Ptr returns a pointer to an int32
func int32Ptr(i int32) *int32 {
	return &i
}

// int64Ptr returns a pointer to an int64
func int64Ptr(i int64) *int64 {
	return &i
}

// resolveDeploymentReplicas returns the replica count to set on Deployment.Spec.Replicas.
// Returns nil when spec.replicas is nil (hands-off mode for HPA/KEDA).
// Enforces stdio cap at 1 as defense-in-depth (reconciler also enforces this via status condition).
func resolveDeploymentReplicas(mcpTransport string, specReplicas *int32) *int32 {
	if specReplicas == nil {
		return nil
	}
	if mcpTransport == stdioTransport && *specReplicas > 1 {
		return int32Ptr(1)
	}
	return specReplicas
}

// setStdioReplicaCappedCondition sets the StdioReplicaCapped status condition
func setStdioReplicaCappedCondition(mcpServer *mcpv1beta1.MCPServer, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&mcpServer.Status.Conditions, metav1.Condition{
		Type:               mcpv1beta1.ConditionStdioReplicaCapped,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: mcpServer.Generation,
	})
}

// validateStdioReplicaCap checks if spec.replicas > 1 for stdio transport and sets a warning condition.
// The deployment builder enforces the cap at 1 as defense-in-depth.
// Clears the condition when transport or replica count no longer violates the cap.
func (r *MCPServerReconciler) validateStdioReplicaCap(ctx context.Context, mcpServer *mcpv1beta1.MCPServer) {
	if mcpServer.Spec.Transport == stdioTransport && mcpServer.Spec.Replicas != nil && *mcpServer.Spec.Replicas > 1 {
		setStdioReplicaCappedCondition(mcpServer, metav1.ConditionTrue,
			mcpv1beta1.ConditionReasonStdioReplicaCapped,
			"stdio transport requires exactly 1 replica; deployment will use 1 regardless of spec.replicas")
	} else {
		setStdioReplicaCappedCondition(mcpServer, metav1.ConditionFalse,
			mcpv1beta1.ConditionReasonStdioReplicaCapNotActive,
			"stdio replica cap is not active")
	}
	if err := r.Status().Update(ctx, mcpServer); err != nil {
		log.FromContext(ctx).Error(err, "Failed to update MCPServer status after stdio replica cap validation")
	}
}

// setSessionStorageCondition sets the SessionStorageWarning status condition
func setSessionStorageCondition(mcpServer *mcpv1beta1.MCPServer, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&mcpServer.Status.Conditions, metav1.Condition{
		Type:               mcpv1beta1.ConditionSessionStorageWarning,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: mcpServer.Generation,
	})
}

// validateSessionStorageForReplicas emits a Warning condition when replicas > 1 but session storage
// is not configured with a Redis backend. The deployment still proceeds; this is advisory only.
// Clears the condition when replicas drop back to nil or <= 1.
func (r *MCPServerReconciler) validateSessionStorageForReplicas(ctx context.Context, mcpServer *mcpv1beta1.MCPServer) {
	if mcpServer.Spec.Replicas != nil && *mcpServer.Spec.Replicas > 1 {
		if mcpServer.Spec.SessionStorage == nil || mcpServer.Spec.SessionStorage.Provider != mcpv1beta1.SessionStorageProviderRedis {
			setSessionStorageCondition(mcpServer, metav1.ConditionTrue,
				mcpv1beta1.ConditionReasonSessionStorageMissing,
				"replicas > 1 but sessionStorage.provider is not redis; sessions are not shared across replicas")
		} else {
			setSessionStorageCondition(mcpServer, metav1.ConditionFalse,
				mcpv1beta1.ConditionReasonSessionStorageConfigured,
				"Redis session storage is configured")
		}
	} else {
		setSessionStorageCondition(mcpServer, metav1.ConditionFalse,
			mcpv1beta1.ConditionReasonSessionStorageNotApplicable,
			"session storage warning is not active")
	}
	if err := r.Status().Update(ctx, mcpServer); err != nil {
		log.FromContext(ctx).Error(err, "Failed to update MCPServer status after session storage validation")
	}
}

// buildRedisPasswordEnvVar returns the THV_SESSION_REDIS_PASSWORD env var when
// sessionStorage.provider == "redis" and passwordRef is set, or when
// spec.sessionStorage is unset and the injected global default references a
// password Secret; returns nil otherwise.
func (r *MCPServerReconciler) buildRedisPasswordEnvVar(m *mcpv1beta1.MCPServer) []corev1.EnvVar {
	if m.Spec.SessionStorage != nil {
		if m.Spec.SessionStorage.Provider == mcpv1beta1.SessionStorageProviderRedis &&
			m.Spec.SessionStorage.PasswordRef != nil {
			return []corev1.EnvVar{{
				Name: session.RedisPasswordEnvVar,
				ValueFrom: &corev1.EnvVarSource{
					SecretKeyRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{
							Name: m.Spec.SessionStorage.PasswordRef.Name,
						},
						Key: m.Spec.SessionStorage.PasswordRef.Key,
					},
				},
			}}
		}
		// spec.sessionStorage was set explicitly — never fall through to the
		// global default regardless of provider.
		return nil
	}

	def := r.DefaultRedisConfig
	if def == nil || def.SecretName == "" {
		return nil
	}
	return []corev1.EnvVar{{
		Name: session.RedisPasswordEnvVar,
		ValueFrom: &corev1.EnvVarSource{
			SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{
					Name: def.SecretName,
				},
				Key: def.SecretKey,
			},
		},
	}}
}

// setRateLimitConfigCondition sets the RateLimitConfigValid status condition.
func setRateLimitConfigCondition(mcpServer *mcpv1beta1.MCPServer, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&mcpServer.Status.Conditions, metav1.Condition{
		Type:               mcpv1beta1.ConditionRateLimitConfigValid,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: mcpServer.Generation,
	})
}

// validateRateLimitConfig validates that per-user rate limiting has authentication enabled.
// Sets the RateLimitConfigValid condition. This is defense-in-depth only; CEL admission
// validation is the primary gate. Reconciliation continues even when the condition is False
// because per-user buckets are silently skipped when userID is empty (graceful degradation).
func (r *MCPServerReconciler) validateRateLimitConfig(ctx context.Context, mcpServer *mcpv1beta1.MCPServer) {
	rl := mcpServer.Spec.RateLimiting
	if rl == nil {
		setRateLimitConfigCondition(mcpServer, metav1.ConditionTrue,
			mcpv1beta1.ConditionReasonRateLimitNotApplicable,
			"rate limiting is not configured")
		if err := r.Status().Update(ctx, mcpServer); err != nil {
			log.FromContext(ctx).Error(err, "Failed to update MCPServer status after rate limit validation")
		}
		return
	}

	authEnabled := mcpServer.Spec.OIDCConfigRef != nil ||
		mcpServer.Spec.ExternalAuthConfigRef != nil

	hasPerUser := rl.PerUser != nil
	if !hasPerUser {
		for _, t := range rl.Tools {
			if t.PerUser != nil {
				hasPerUser = true
				break
			}
		}
	}

	if hasPerUser && !authEnabled {
		setRateLimitConfigCondition(mcpServer, metav1.ConditionFalse,
			mcpv1beta1.ConditionReasonRateLimitPerUserRequiresAuth,
			"perUser rate limiting requires authentication to be enabled (oidcConfigRef or externalAuthConfigRef)")
	} else {
		setRateLimitConfigCondition(mcpServer, metav1.ConditionTrue,
			mcpv1beta1.ConditionReasonRateLimitConfigValid,
			"rate limit configuration is valid")
	}
	if err := r.Status().Update(ctx, mcpServer); err != nil {
		log.FromContext(ctx).Error(err, "Failed to update MCPServer status after rate limit validation")
	}
}

// mapAuthzConfigToServers maps MCPAuthzConfig changes to reconciliation requests
// for the MCPServers that reference it via spec.authzConfigRef.
func (r *MCPServerReconciler) mapAuthzConfigToServers(
	ctx context.Context, obj client.Object,
) []reconcile.Request {
	authzConfig, ok := obj.(*mcpv1beta1.MCPAuthzConfig)
	if !ok {
		return nil
	}

	mcpServerList := &mcpv1beta1.MCPServerList{}
	if err := r.List(ctx, mcpServerList, client.InNamespace(authzConfig.Namespace)); err != nil {
		log.FromContext(ctx).Error(err, "Failed to list MCPServers for MCPAuthzConfig watch")
		return nil
	}

	var requests []reconcile.Request
	for _, server := range mcpServerList.Items {
		if server.Spec.AuthzConfigRef != nil &&
			server.Spec.AuthzConfigRef.Name == authzConfig.Name {
			requests = append(requests, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Name:      server.Name,
					Namespace: server.Namespace,
				},
			})
		}
	}

	return requests
}

// mapWebhookConfigToServers maps MCPWebhookConfig changes to MCPServer reconciliation requests.
func (r *MCPServerReconciler) mapWebhookConfigToServers(
	ctx context.Context, obj client.Object,
) []reconcile.Request {
	webhookConfig, ok := obj.(*mcpv1alpha1.MCPWebhookConfig)
	if !ok {
		return nil
	}

	// List all MCPServers in the same namespace
	mcpServerList := &mcpv1beta1.MCPServerList{}
	if err := r.List(ctx, mcpServerList, client.InNamespace(webhookConfig.Namespace)); err != nil {
		log.FromContext(ctx).Error(err, "Failed to list MCPServers for MCPWebhookConfig watch")
		return nil
	}

	// Find MCPServers that reference this MCPWebhookConfig
	var requests []reconcile.Request
	for _, server := range mcpServerList.Items {
		if server.Spec.WebhookConfigRef != nil &&
			server.Spec.WebhookConfigRef.Name == webhookConfig.Name {
			requests = append(requests, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Name:      server.Name,
					Namespace: server.Namespace,
				},
			})
		}
	}

	return requests
}

// mapToolConfigToServers maps MCPToolConfig changes to MCPServer reconciliation requests.
func (r *MCPServerReconciler) mapToolConfigToServers(
	ctx context.Context, obj client.Object,
) []reconcile.Request {
	toolConfig, ok := obj.(*mcpv1beta1.MCPToolConfig)
	if !ok {
		return nil
	}

	mcpServerList := &mcpv1beta1.MCPServerList{}
	if err := r.List(ctx, mcpServerList, client.InNamespace(toolConfig.Namespace)); err != nil {
		log.FromContext(ctx).Error(err, "Failed to list MCPServers for MCPToolConfig watch")
		return nil
	}

	var requests []reconcile.Request
	for _, server := range mcpServerList.Items {
		if server.Spec.ToolConfigRef != nil &&
			server.Spec.ToolConfigRef.Name == toolConfig.Name {
			requests = append(requests, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Name:      server.Name,
					Namespace: server.Namespace,
				},
			})
		}
	}

	return requests
}

// SetupWithManager sets up the controller with the Manager.
func (r *MCPServerReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.GetFieldIndexer().IndexField(
		context.Background(), &mcpv1beta1.MCPServer{},
		EmbeddedAuthConfigIndex, indexMCPServerEmbeddedAuthConfig); err != nil {
		return fmt.Errorf("index MCPServer embedded auth references: %w", err)
	}
	// Create a handler that maps MCPExternalAuthConfig changes to MCPServer reconciliation requests
	externalAuthConfigHandler := handler.EnqueueRequestsFromMapFunc(
		func(ctx context.Context, obj client.Object) []reconcile.Request {
			externalAuthConfig, ok := obj.(*mcpv1beta1.MCPExternalAuthConfig)
			if !ok {
				return nil
			}

			// List all MCPServers in the same namespace
			mcpServerList := &mcpv1beta1.MCPServerList{}
			if err := r.List(ctx, mcpServerList, client.InNamespace(externalAuthConfig.Namespace)); err != nil {
				log.FromContext(ctx).Error(err, "Failed to list MCPServers for MCPExternalAuthConfig watch")
				return nil
			}

			// Find MCPServers that reference this MCPExternalAuthConfig
			var requests []reconcile.Request
			for _, server := range mcpServerList.Items {
				if (server.Spec.ExternalAuthConfigRef != nil &&
					server.Spec.ExternalAuthConfigRef.Name == externalAuthConfig.Name) ||
					(server.Spec.AuthServerRef != nil &&
						server.Spec.AuthServerRef.Name == externalAuthConfig.Name) {
					requests = append(requests, reconcile.Request{
						NamespacedName: types.NamespacedName{
							Name:      server.Name,
							Namespace: server.Namespace,
						},
					})
				}
			}

			return requests
		},
	)

	// Create a handler that maps MCPOIDCConfig changes to MCPServer reconciliation requests
	oidcConfigHandler := handler.EnqueueRequestsFromMapFunc(
		func(ctx context.Context, obj client.Object) []reconcile.Request {
			oidcConfig, ok := obj.(*mcpv1beta1.MCPOIDCConfig)
			if !ok {
				return nil
			}

			mcpServerList := &mcpv1beta1.MCPServerList{}
			if err := r.List(ctx, mcpServerList, client.InNamespace(oidcConfig.Namespace)); err != nil {
				log.FromContext(ctx).Error(err, "Failed to list MCPServers for MCPOIDCConfig watch")
				return nil
			}

			var requests []reconcile.Request
			for _, server := range mcpServerList.Items {
				if server.Spec.OIDCConfigRef != nil &&
					server.Spec.OIDCConfigRef.Name == oidcConfig.Name {
					requests = append(requests, reconcile.Request{
						NamespacedName: types.NamespacedName{
							Name:      server.Name,
							Namespace: server.Namespace,
						},
					})
				}
			}

			return requests
		},
	)

	// Create a handler that maps MCPAuthzConfig changes to MCPServer reconciliation requests
	authzConfigHandler := handler.EnqueueRequestsFromMapFunc(r.mapAuthzConfigToServers)

	telemetryConfigHandler := handler.EnqueueRequestsFromMapFunc(r.mapTelemetryConfigToServers)
	webhookConfigHandler := handler.EnqueueRequestsFromMapFunc(r.mapWebhookConfigToServers)
	toolConfigHandler := handler.EnqueueRequestsFromMapFunc(r.mapToolConfigToServers)

	return ctrl.NewControllerManagedBy(mgr).
		For(&mcpv1beta1.MCPServer{}).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&appsv1.StatefulSet{}).
		Watches(
			&appsv1.StatefulSet{},
			handler.EnqueueRequestsFromMapFunc(r.mapStatefulSetToMCPServer),
			builder.WithPredicates(predicate.NewPredicateFuncs(isToolhiveStatefulSet)),
		).
		Watches(&mcpv1beta1.MCPExternalAuthConfig{}, externalAuthConfigHandler).
		Watches(&mcpv1beta1.MCPOIDCConfig{}, oidcConfigHandler).
		Watches(&mcpv1beta1.MCPAuthzConfig{}, authzConfigHandler).
		Watches(&mcpv1beta1.MCPTelemetryConfig{}, telemetryConfigHandler).
		Watches(&mcpv1alpha1.MCPWebhookConfig{}, webhookConfigHandler).
		Watches(&mcpv1beta1.MCPToolConfig{}, toolConfigHandler).
		Watches(
			&corev1.ConfigMap{},
			handler.EnqueueRequestsFromMapFunc(r.mapAuthServerConfigMapToMCPServer),
			builder.WithPredicates(configMapDataChangedPredicate()),
		).
		Complete(r)
}
