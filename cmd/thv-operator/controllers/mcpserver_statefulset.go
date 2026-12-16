// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"fmt"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
	ctrlutil "github.com/stacklok/toolhive/cmd/thv-operator/pkg/controllerutil"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/kubernetes/ownership"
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
			if err := r.bounceProxyForMissingStatefulSet(ctx, mcpServer, deployment); err != nil {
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
// The runner's apply should not change owner references in the normal flow:
// with the OwnerReferencesPermissionEnforcement admission plugin (on by default
// on OpenShift) that needs delete on the object, which the runner's Role grants
// only on the two Services. So the StatefulSet's MCPServer owner reference is
// set by a separate patch, outside the runner's field manager, which the
// runner's apply leaves alone, and the Services carry exactly the StatefulSet
// owner reference the runner sets.
func (r *MCPServerReconciler) ensureWorkloadObjects(
	ctx context.Context,
	mcpServer *mcpv1beta1.MCPServer,
) (*appsv1.StatefulSet, bool, error) {
	sts := &appsv1.StatefulSet{}
	sts.Name, sts.Namespace = mcpServer.Name, mcpServer.Namespace
	created, err := r.createWorkloadObjectIfMissing(ctx, sts, func() (runtime.ApplyConfiguration, error) {
		return workloadStatefulSetPlaceholder(mcpServer, r.placeholderPlatform(ctx))
	})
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
		placeholder := func() (runtime.ApplyConfiguration, error) { return svcApply, nil }
		if _, err := r.createWorkloadObjectIfMissing(ctx, svc, placeholder); err != nil {
			return nil, false, err
		}
	}
	return sts, created, nil
}

// createWorkloadObjectIfMissing reads obj by its name and namespace and, only
// when it does not exist, builds the placeholder and creates it by applying
// it. It reports whether it created the object. The placeholder is built only
// then, so a reconcile of an existing workload does no placeholder work.
//
// A cache miss is confirmed against the API server first. The placeholder is
// applied under the runner's field manager, so applying it over an object the
// runner has already applied would reset the runner's spec.
func (r *MCPServerReconciler) createWorkloadObjectIfMissing(
	ctx context.Context,
	obj client.Object,
	buildPlaceholder func() (runtime.ApplyConfiguration, error),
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
	// merge-patch rule (the forbidigo exclusion in .golangci.yml names this
	// file): the placeholder only works if it is written under the runner's
	// field manager, so that the runner's own apply takes over its fields and
	// drops the ones it does not set (replicas: 0, the placeholder annotation).
	// A merge patch cannot write under another manager's name.
	placeholder, err := buildPlaceholder()
	if err != nil {
		return false, fmt.Errorf("failed to build workload %T %s: %w", obj, key.Name, err)
	}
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
// The pod template is built by the runner's own code
// (kubernetes.WorkloadPodTemplate) from the same pod template patch the
// operator passes the runner, so it matches the runner's template for every
// field the patch sets (labels, annotations, service account, probes,
// security contexts, resources, image pull secrets, and so on), and an
// admission policy that checks StatefulSet pod templates (Kyverno,
// Gatekeeper) accepts the placeholder as it accepts the runner's own spec.
// Only the MCP container's command, environment and ports, which come from
// the RunConfig, are left out. The runner's apply replaces all of these
// fields.
func workloadStatefulSetPlaceholder(
	m *mcpv1beta1.MCPServer,
	platform kubernetes.Platform,
) (*appsv1apply.StatefulSetApplyConfiguration, error) {
	podTemplatePatch, err := mcpServerPodTemplatePatch(m)
	if err != nil {
		return nil, err
	}
	template, err := kubernetes.WorkloadPodTemplate(
		podTemplatePatch, workloadPlaceholderLabels(m.Name), m.Spec.Image, platform)
	if err != nil {
		return nil, err
	}
	return appsv1apply.StatefulSet(m.Name, m.Namespace).
		WithLabels(workloadPlaceholderLabels(m.Name)).
		WithAnnotations(map[string]string{workloadPlaceholderAnnotation: "true"}).
		WithSpec(appsv1apply.StatefulSetSpec().
			WithReplicas(0).
			WithSelector(metav1apply.LabelSelector().WithMatchLabels(map[string]string{"app": m.Name})).
			WithServiceName(m.Name).
			WithTemplate(template)), nil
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
// Deployment so the runner re-runs DeployWorkload and recreates the STS. It
// returns an *ownership.NotControlledError, without updating, when mcpServer
// does not control the Deployment.
func (r *MCPServerReconciler) bounceProxyForMissingStatefulSet(
	ctx context.Context,
	mcpServer *mcpv1beta1.MCPServer,
	deployment *appsv1.Deployment,
) error {
	ctxLogger := log.FromContext(ctx)

	if err := ownership.RequireControlledBy(deployment, mcpServer); err != nil {
		return err
	}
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
//
// The proxy-runner creates the StatefulSet without an owner reference, so an
// un-owned StatefulSet is adopted, but only when it carries the labels the
// runner sets for this MCPServer (toolhive=true, toolhive-name=<name>). A
// StatefulSet controlled by something else, or an un-owned one without those
// labels, is neither updated nor adopted: an *ownership.NotControlledError is
// returned instead.
func (r *MCPServerReconciler) adoptWorkloadStatefulSet(
	ctx context.Context,
	mcpServer *mcpv1beta1.MCPServer,
	sts *appsv1.StatefulSet,
) error {
	if metav1.IsControlledBy(sts, mcpServer) {
		return nil
	}
	if !isUnownedRunnerObject(sts, mcpServer) {
		return ownership.RequireControlledBy(sts, mcpServer)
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

// isUnownedRunnerObject reports whether obj is a workload StatefulSet or
// backend Service the proxy-runner created for mcpServer without an owner
// reference: it has no controller and carries the runner's toolhive=true and
// toolhive-name=<name> labels. Such a StatefulSet is adopted, such a Service is
// accepted as the workload's, and finalizeMCPServer deletes such objects.
//
// Only those two kinds qualify. The runner never creates the RunConfig
// ConfigMap or any other child, so those are recognised by their MCPServer
// controller reference alone.
//
// The labels are the only signal: anyone who can create objects in the
// namespace can set them, so an object named for mcpServer and labelled this
// way is treated as the runner's. That is narrower than deleting children by
// name alone, which finalization did before ownership was checked. The
// runner's field manager would be no stronger, since any client can claim it.
func isUnownedRunnerObject(obj client.Object, mcpServer *mcpv1beta1.MCPServer) bool {
	switch obj.(type) {
	case *appsv1.StatefulSet, *corev1.Service:
	default:
		return false
	}
	return metav1.GetControllerOf(obj) == nil && isToolhiveStatefulSet(obj) &&
		obj.GetLabels()["toolhive-name"] == mcpServer.Name
}

// isControlledByWorkloadStatefulSet reports whether obj's controller is a
// StatefulSet named after mcpServer, which is how the proxy-runner, and the
// operator's placeholders, own the backend Services. The UID is not compared:
// the StatefulSet itself is checked on its own, and a reference to an earlier
// StatefulSet of that name lasts only until the garbage collector removes the
// Service.
func isControlledByWorkloadStatefulSet(obj client.Object, mcpServer *mcpv1beta1.MCPServer) bool {
	ref := metav1.GetControllerOf(obj)
	return ref != nil && ref.Kind == "StatefulSet" &&
		ref.APIVersion == appsv1.SchemeGroupVersion.String() && ref.Name == mcpServer.Name
}

// checkWorkloadOwnership returns an *ownership.NotControlledError when the
// Deployment, proxy Service or workload StatefulSet named for mcpServer exists
// but is not controlled by it, or, for the HTTP transports, when a backend
// Service (mcp-<name>, mcp-<name>-headless) exists that is not the workload's.
//
// The runner-created StatefulSet the operator adopts in
// adoptWorkloadStatefulSet is accepted. A backend Service is the workload's
// when the workload StatefulSet controls it, or when it has no controller and
// carries the runner labels. The proxy-runner force-applies both Services and
// sets the StatefulSet as their controller, so any other Service of those names
// is refused here, before the Deployment that runs the runner is created or
// updated.
func (r *MCPServerReconciler) checkWorkloadOwnership(ctx context.Context, mcpServer *mcpv1beta1.MCPServer) error {
	type child struct {
		obj        client.Object
		name       string
		runnerKind bool
	}
	children := []child{
		{obj: &appsv1.Deployment{}, name: mcpServer.Name},
		{obj: &corev1.Service{}, name: ctrlutil.CreateProxyServiceName(mcpServer.Name)},
		{obj: &appsv1.StatefulSet{}, name: mcpServer.Name, runnerKind: true},
	}
	if transport := mcpServer.Spec.Transport; transport == string(transporttypes.TransportTypeSSE) ||
		transport == string(transporttypes.TransportTypeStreamableHTTP) {
		children = append(children,
			child{obj: &corev1.Service{}, name: workloadServiceName(mcpServer.Name), runnerKind: true},
			child{obj: &corev1.Service{}, name: workloadHeadlessServiceName(mcpServer.Name), runnerKind: true},
		)
	}
	for _, c := range children {
		key := types.NamespacedName{Name: c.name, Namespace: mcpServer.Namespace}
		if err := r.Get(ctx, key, c.obj); err != nil {
			if errors.IsNotFound(err) {
				continue
			}
			return fmt.Errorf("failed to get %s: %w", key, err)
		}
		if c.runnerKind && isUnownedRunnerObject(c.obj, mcpServer) {
			continue
		}
		if _, isService := c.obj.(*corev1.Service); c.runnerKind && isService &&
			isControlledByWorkloadStatefulSet(c.obj, mcpServer) {
			continue
		}
		if err := ownership.RequireControlledBy(c.obj, mcpServer); err != nil {
			return err
		}
	}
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
