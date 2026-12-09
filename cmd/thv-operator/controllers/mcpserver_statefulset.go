// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	appsv1apply "k8s.io/client-go/applyconfigurations/apps/v1"
	corev1apply "k8s.io/client-go/applyconfigurations/core/v1"
	metav1apply "k8s.io/client-go/applyconfigurations/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/pkg/container/kubernetes"
	transporttypes "github.com/stacklok/toolhive/pkg/transport/types"
)

// statefulSetHealCooldown is how long we wait after bouncing the proxy
// Deployment before bouncing again while the workload StatefulSet is still
// a placeholder. The proxy-runner applies the StatefulSet on start; a tight
// loop would just restart it forever.
const statefulSetHealCooldown = 2 * time.Minute

// workloadPlaceholderAnnotation marks a workload StatefulSet the operator
// created and the proxy-runner has not applied yet. The runner's apply drops it,
// because the runner applies under the same field manager and does not set it.
const workloadPlaceholderAnnotation = "mcpserver.toolhive.stacklok.dev/workload-placeholder"

// ensureWorkloadStatefulSet makes sure the proxy-runner's backend StatefulSet
// and Services exist. The operator does not build their spec (the runner does
// via server-side apply), but it creates them and owns their lifecycle: if the
// StatefulSet is deleted, the next reconcile recreates it as a placeholder and
// bounces the proxy until the runner has applied it (#6343).
//
// When the StatefulSet exists, we adopt it with a controller owner-reference
// so Kubernetes GC and owner-based watches work, and so "orphan" cleanup
// scripts stop treating it as leftover.
func (r *MCPServerReconciler) ensureWorkloadStatefulSet(
	ctx context.Context,
	mcpServer *mcpv1beta1.MCPServer,
	deployment *appsv1.Deployment,
) (ctrl.Result, error) {
	ctxLogger := log.FromContext(ctx)

	sts, created, err := r.ensureWorkloadObjects(ctx, mcpServer)
	if err != nil {
		return ctrl.Result{}, err
	}

	if created || isWorkloadPlaceholder(sts) {
		ctxLogger.Info("Workload StatefulSet is a placeholder; waiting for the proxy-runner to apply it",
			"MCPServer", mcpServer.Name, "namespace", mcpServer.Namespace)

		// The runner applies the StatefulSet on start. Bounce the proxy only
		// once it is already Available — otherwise we interrupt the first boot.
		if deployment != nil && deployment.Status.AvailableReplicas > 0 {
			if err := r.bounceProxyForMissingStatefulSet(ctx, deployment); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}

	if err := r.adoptWorkloadStatefulSet(ctx, mcpServer, sts); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// ensureWorkloadObjects creates the workload StatefulSet and, for the HTTP
// transports, its two backend Services when they do not exist. It never
// changes an existing object. It returns the existing StatefulSet, or reports
// that it created one.
//
// The proxy-runner builds these objects' spec and server-side applies it onto
// them, but its Role has no create (see proxyRunnerRBACRules). So the operator
// creates each one first as a minimal valid placeholder, under the runner's own
// field manager: the runner's first apply then replaces the placeholder fields
// rather than merging with them. Fields the runner does not set are dropped,
// such as the StatefulSet's zero replicas (so no pod runs before the runner
// applies; it then defaults to 1) and the placeholder annotation.
//
// The runner's apply must not change owner references: with the
// OwnerReferencesPermissionEnforcement admission plugin (on by default on
// OpenShift) that needs delete on the object, which the runner's Role lacks.
// So the StatefulSet's MCPServer owner reference is set by a separate patch,
// outside the runner's field manager, which the runner's apply leaves alone,
// and the Services carry exactly the StatefulSet owner reference the runner
// sets.
func (r *MCPServerReconciler) ensureWorkloadObjects(
	ctx context.Context,
	mcpServer *mcpv1beta1.MCPServer,
) (*appsv1.StatefulSet, bool, error) {
	sts := &appsv1.StatefulSet{}
	sts.Name, sts.Namespace = mcpServer.Name, mcpServer.Namespace
	created, err := r.createWorkloadObjectIfMissing(
		ctx, sts, workloadStatefulSetPlaceholder(mcpServer, r.placeholderPlatform(ctx)))
	if err != nil {
		return nil, false, err
	}
	if created {
		base := sts.DeepCopy()
		if err := controllerutil.SetControllerReference(mcpServer, sts, r.Scheme); err != nil {
			return nil, false, fmt.Errorf("failed to set MCPServer owner on StatefulSet: %w", err)
		}
		// The patch response fills sts, including the UID the Services need.
		if err := r.Patch(ctx, sts, client.MergeFrom(base)); err != nil {
			return nil, false, fmt.Errorf("failed to set MCPServer owner on workload StatefulSet: %w", err)
		}
	}

	transport := mcpServer.Spec.Transport
	if transport != string(transporttypes.TransportTypeSSE) &&
		transport != string(transporttypes.TransportTypeStreamableHTTP) {
		return sts, created, nil
	}
	for _, svcApply := range workloadServicePlaceholders(mcpServer, sts.UID) {
		svc := &corev1.Service{}
		svc.Name, svc.Namespace = *svcApply.Name, mcpServer.Namespace
		if _, err := r.createWorkloadObjectIfMissing(ctx, svc, svcApply); err != nil {
			return nil, false, err
		}
	}
	return sts, created, nil
}

// createWorkloadObjectIfMissing reads obj by its name and namespace and, only
// when it does not exist, creates it by applying placeholder. It reports
// whether it created the object.
//
// A cache miss is confirmed against the API server first. The placeholder is
// applied under the runner's field manager, so applying it over an object the
// runner has already applied would reset the runner's spec.
func (r *MCPServerReconciler) createWorkloadObjectIfMissing(
	ctx context.Context,
	obj client.Object,
	placeholder runtime.ApplyConfiguration,
) (bool, error) {
	key := client.ObjectKeyFromObject(obj)
	err := r.Get(ctx, key, obj)
	if err != nil && errors.IsNotFound(err) && r.APIReader != nil {
		err = r.APIReader.Get(ctx, key, obj)
	}
	if err == nil {
		return false, nil
	}
	if !errors.IsNotFound(err) {
		return false, fmt.Errorf("failed to get workload %T %s: %w", obj, key.Name, err)
	}
	// Server-side apply is required here, as a named exception to the operator's
	// merge-patch rule (.claude/rules/operator.md): the placeholder only works if
	// it is written under the runner's field manager, so that the runner's own
	// apply takes over its fields and drops the ones it does not set (replicas: 0,
	// the placeholder annotation). A merge patch cannot write under another
	// manager's name.
	if err := r.Apply(ctx, placeholder, client.FieldOwner(kubernetes.WorkloadFieldManager)); err != nil {
		return false, fmt.Errorf("failed to create workload %T %s: %w", obj, key.Name, err)
	}
	return true, nil
}

// workloadStatefulSetPlaceholder is the StatefulSet the operator creates for
// the proxy-runner to apply onto. The selector and serviceName are immutable
// and match what the runner applies. Zero replicas keep the placeholder
// container from running.
//
// The pod template carries what the runner's own spec has for the fields that
// admission policies on StatefulSet pod templates (Kyverno, Gatekeeper) check
// most: the pod and MCP container security contexts, merged with the platform
// defaults the same way the runner merges them, and the MCP container's
// resources and the image pull secrets from the MCPServer's podTemplateSpec,
// which the runner applies from its pod template patch. The runner's apply
// replaces all of these fields.
func workloadStatefulSetPlaceholder(
	m *mcpv1beta1.MCPServer,
	platform kubernetes.Platform,
) *appsv1apply.StatefulSetApplyConfiguration {
	selector := map[string]string{"app": m.Name}
	container := corev1apply.Container().WithName(mcpContainerName).WithImage(m.Spec.Image)
	podSpec := corev1apply.PodSpec()

	if user := userPodTemplate(m); user != nil && user.Spec != nil {
		podSpec.SecurityContext = user.Spec.SecurityContext
		podSpec.ImagePullSecrets = user.Spec.ImagePullSecrets
		for i := range user.Spec.Containers {
			if c := &user.Spec.Containers[i]; c.Name != nil && *c.Name == mcpContainerName {
				container.SecurityContext = c.SecurityContext
				container.Resources = c.Resources
			}
		}
	}

	securityBuilder := kubernetes.NewSecurityContextBuilder(platform)
	podSpec.SecurityContext = securityBuilder.MergePodSecurityContextApplyConfiguration(podSpec.SecurityContext)
	container.SecurityContext = securityBuilder.MergeContainerSecurityContextApplyConfiguration(container.SecurityContext)

	return appsv1apply.StatefulSet(m.Name, m.Namespace).
		WithLabels(workloadPlaceholderLabels(m.Name)).
		WithAnnotations(map[string]string{workloadPlaceholderAnnotation: "true"}).
		WithSpec(appsv1apply.StatefulSetSpec().
			WithReplicas(0).
			WithSelector(metav1apply.LabelSelector().WithMatchLabels(selector)).
			WithServiceName(m.Name).
			WithTemplate(corev1apply.PodTemplateSpec().
				WithLabels(selector).
				WithSpec(podSpec.WithContainers(container))))
}

// userPodTemplate parses the MCPServer's podTemplateSpec the way the runner
// reads its pod template patch, or returns nil when it is unset or cannot be
// parsed. An invalid template is reported by the controller's own validation,
// so the placeholder just leaves it out.
func userPodTemplate(m *mcpv1beta1.MCPServer) *corev1apply.PodTemplateSpecApplyConfiguration {
	if m.Spec.PodTemplateSpec == nil || m.Spec.PodTemplateSpec.Raw == nil {
		return nil
	}
	var tmpl corev1apply.PodTemplateSpecApplyConfiguration
	if err := json.Unmarshal(m.Spec.PodTemplateSpec.Raw, &tmpl); err != nil {
		return nil
	}
	return &tmpl
}

// placeholderPlatform returns the detected platform for the placeholder's
// security context, defaulting to Kubernetes when detection is unavailable.
func (r *MCPServerReconciler) placeholderPlatform(ctx context.Context) kubernetes.Platform {
	if r.PlatformDetector == nil {
		return kubernetes.PlatformKubernetes
	}
	platform, err := r.detectPlatform(ctx)
	if err != nil {
		return kubernetes.PlatformKubernetes
	}
	return platform
}

// workloadServicePlaceholders are the backend Services the operator creates
// for the proxy-runner to apply onto: the ClusterIP Service the proxy targets
// and the headless Service for DNS discovery, both selecting the workload pods
// on the MCP port. Like the runner's, they are owned by the StatefulSet with
// stsUID, without blockOwnerDeletion, so they are garbage-collected with it.
func workloadServicePlaceholders(
	m *mcpv1beta1.MCPServer,
	stsUID types.UID,
) []*corev1apply.ServiceApplyConfiguration {
	port := m.GetMCPPort()
	build := func(name string) *corev1apply.ServiceApplyConfiguration {
		return corev1apply.Service(name, m.Namespace).
			WithLabels(workloadPlaceholderLabels(m.Name)).
			WithOwnerReferences(metav1apply.OwnerReference().
				WithAPIVersion(appsv1.SchemeGroupVersion.String()).
				WithKind("StatefulSet").
				WithName(m.Name).
				WithUID(stsUID).
				WithController(true)).
			WithSpec(corev1apply.ServiceSpec().
				WithSelector(map[string]string{"app": m.Name}).
				WithPorts(corev1apply.ServicePort().
					WithName(fmt.Sprintf("port-%d", port)).
					WithPort(port).
					WithTargetPort(intstr.FromInt32(port)).
					WithProtocol(corev1.ProtocolTCP)))
	}
	headless := build(workloadHeadlessServiceName(m.Name))
	headless.Spec.WithClusterIP(corev1.ClusterIPNone)
	return []*corev1apply.ServiceApplyConfiguration{build(workloadServiceName(m.Name)), headless}
}

// workloadServiceName is the backend ClusterIP Service the proxy-runner targets.
func workloadServiceName(name string) string {
	return fmt.Sprintf("mcp-%s", name)
}

// workloadHeadlessServiceName is the backend headless Service of the workload.
func workloadHeadlessServiceName(name string) string {
	return fmt.Sprintf("mcp-%s-headless", name)
}

// workloadPlaceholderLabels are the labels the proxy-runner sets on its
// workload objects that the operator relies on to map them to the MCPServer.
func workloadPlaceholderLabels(name string) map[string]string {
	return map[string]string{
		"app":           name,
		"toolhive":      "true",
		"toolhive-name": name,
	}
}

// bounceProxyForMissingStatefulSet triggers a rolling restart of the proxy
// Deployment so the runner re-runs DeployWorkload and recreates the STS.
func (r *MCPServerReconciler) bounceProxyForMissingStatefulSet(
	ctx context.Context,
	deployment *appsv1.Deployment,
) error {
	ctxLogger := log.FromContext(ctx)

	if recentlyBounced(deployment) {
		ctxLogger.V(1).Info("Proxy already bounced recently; waiting for StatefulSet to reappear",
			"Deployment", deployment.Name)
		return nil
	}

	if deployment.Spec.Template.Annotations == nil {
		deployment.Spec.Template.Annotations = map[string]string{}
	}
	deployment.Spec.Template.Annotations[RestartedAtAnnotationKey] = time.Now().UTC().Format(time.RFC3339)
	if err := r.Update(ctx, deployment); err != nil {
		return fmt.Errorf("failed to bounce proxy Deployment to recreate StatefulSet: %w", err)
	}
	ctxLogger.Info("Bounced proxy Deployment so the runner can recreate the missing StatefulSet",
		"Deployment", deployment.Name)
	return nil
}

func recentlyBounced(deployment *appsv1.Deployment) bool {
	if deployment.Spec.Template.Annotations == nil {
		return false
	}
	raw := deployment.Spec.Template.Annotations[RestartedAtAnnotationKey]
	if raw == "" {
		return false
	}
	ts, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return false
	}
	return time.Since(ts) < statefulSetHealCooldown
}

// adoptWorkloadStatefulSet sets a controller owner-reference from the
// MCPServer onto the runner-created StatefulSet when missing.
func (r *MCPServerReconciler) adoptWorkloadStatefulSet(
	ctx context.Context,
	mcpServer *mcpv1beta1.MCPServer,
	sts *appsv1.StatefulSet,
) error {
	for _, ref := range sts.OwnerReferences {
		if ref.UID == mcpServer.UID && ref.Controller != nil && *ref.Controller {
			return nil
		}
	}
	if err := controllerutil.SetControllerReference(mcpServer, sts, r.Scheme); err != nil {
		return fmt.Errorf("failed to set MCPServer owner on StatefulSet: %w", err)
	}
	if err := r.Update(ctx, sts); err != nil {
		return fmt.Errorf("failed to adopt workload StatefulSet: %w", err)
	}
	log.FromContext(ctx).Info("Adopted workload StatefulSet under MCPServer",
		"StatefulSet", sts.Name, "MCPServer", mcpServer.Name)
	return nil
}

// mapStatefulSetToMCPServer enqueues the MCPServer that owns a toolhive
// StatefulSet, including ones the runner created without an owner-reference.
func (*MCPServerReconciler) mapStatefulSetToMCPServer(_ context.Context, obj client.Object) []reconcile.Request {
	sts, ok := obj.(*appsv1.StatefulSet)
	if !ok {
		return nil
	}
	name := sts.Labels["toolhive-name"]
	if name == "" {
		name = sts.Name
	}
	return []reconcile.Request{{
		NamespacedName: types.NamespacedName{Name: name, Namespace: sts.Namespace},
	}}
}

// statefulSetMissing reports whether the runner-managed backend StatefulSet
// is absent or still a placeholder the runner has not applied. Used by status
// so Ready is not claimed on a proxy-only stack.
func (r *MCPServerReconciler) statefulSetMissing(ctx context.Context, m *mcpv1beta1.MCPServer) (bool, error) {
	sts := &appsv1.StatefulSet{}
	err := r.Get(ctx, types.NamespacedName{Name: m.Name, Namespace: m.Namespace}, sts)
	if err != nil {
		if errors.IsNotFound(err) {
			return true, nil
		}
		return false, err
	}
	return isWorkloadPlaceholder(sts), nil
}

// isWorkloadPlaceholder reports whether sts is a placeholder the operator
// created and the proxy-runner has not applied yet.
func isWorkloadPlaceholder(sts *appsv1.StatefulSet) bool {
	return sts.Annotations[workloadPlaceholderAnnotation] == "true"
}

// workloadStatefulSetOwnerPredicate keeps the STS watch on ToolHive-labeled
// objects so we do not enqueue on unrelated StatefulSets in the namespace.
func isToolhiveStatefulSet(obj client.Object) bool {
	if obj == nil {
		return false
	}
	labels := obj.GetLabels()
	if labels == nil {
		return false
	}
	return labels["toolhive"] == "true"
}
