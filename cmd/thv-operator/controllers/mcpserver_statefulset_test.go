// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	appsv1apply "k8s.io/client-go/applyconfigurations/apps/v1"
	"k8s.io/utils/ptr"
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

func TestEnsureWorkloadStatefulSet_BouncesWhenMissingAndProxyReady(t *testing.T) {
	t.Parallel()
	scheme := testutil.NewScheme(t)

	mcpServer := &mcpv1beta1.MCPServer{
		ObjectMeta: metav1.ObjectMeta{Name: "fetch", Namespace: "default", UID: "uid-fetch"},
	}
	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name: "fetch", Namespace: "default", OwnerReferences: controlledBy(mcpServer, "MCPServer"),
		},
		Status: appsv1.DeploymentStatus{AvailableReplicas: 1},
	}

	k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(mcpServer, deployment).Build()
	r := &MCPServerReconciler{Client: k8sClient, Scheme: scheme}

	result, err := r.ensureWorkloadStatefulSet(context.Background(), mcpServer, deployment)
	require.NoError(t, err)
	assert.Equal(t, 10*time.Second, result.RequeueAfter)

	updated := &appsv1.Deployment{}
	require.NoError(t, k8sClient.Get(context.Background(), types.NamespacedName{Name: "fetch", Namespace: "default"}, updated))
	require.NotEmpty(t, updated.Spec.Template.Annotations[RestartedAtAnnotationKey],
		"missing StatefulSet with a ready proxy must bounce the Deployment")

	sts := &appsv1.StatefulSet{}
	require.NoError(t, k8sClient.Get(context.Background(), types.NamespacedName{Name: "fetch", Namespace: "default"}, sts))
	assert.True(t, isWorkloadPlaceholder(sts), "the operator recreates the missing StatefulSet as a placeholder")
}

func TestEnsureWorkloadStatefulSet_BouncesWhilePlaceholder(t *testing.T) {
	t.Parallel()
	scheme := testutil.NewScheme(t)

	mcpServer := &mcpv1beta1.MCPServer{
		ObjectMeta: metav1.ObjectMeta{Name: "fetch", Namespace: "default", UID: "uid-fetch"},
	}
	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "fetch",
			Namespace:   "default",
			Annotations: map[string]string{workloadPlaceholderAnnotation: "true"},
		},
	}
	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name: "fetch", Namespace: "default", OwnerReferences: controlledBy(mcpServer, "MCPServer"),
		},
		Status: appsv1.DeploymentStatus{AvailableReplicas: 1},
	}

	k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(mcpServer, deployment, sts).Build()
	r := &MCPServerReconciler{Client: k8sClient, Scheme: scheme}

	result, err := r.ensureWorkloadStatefulSet(context.Background(), mcpServer, deployment)
	require.NoError(t, err)
	assert.Equal(t, 10*time.Second, result.RequeueAfter)

	updated := &appsv1.Deployment{}
	require.NoError(t, k8sClient.Get(context.Background(), types.NamespacedName{Name: "fetch", Namespace: "default"}, updated))
	assert.NotEmpty(t, updated.Spec.Template.Annotations[RestartedAtAnnotationKey],
		"a placeholder the running proxy has not applied must bounce the Deployment")
}

// TestBounceProxyForMissingStatefulSet_RefusesUnownedDeployment verifies the
// bounce does not write a Deployment the MCPServer does not control.
func TestBounceProxyForMissingStatefulSet_RefusesUnownedDeployment(t *testing.T) {
	t.Parallel()
	scheme := testutil.NewScheme(t)

	mcpServer := &mcpv1beta1.MCPServer{
		ObjectMeta: metav1.ObjectMeta{Name: "fetch", Namespace: "default", UID: "uid-fetch"},
	}
	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "fetch", Namespace: "default"},
		Status:     appsv1.DeploymentStatus{AvailableReplicas: 1},
	}
	k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(mcpServer, deployment).Build()
	r := &MCPServerReconciler{Client: k8sClient, Scheme: scheme}

	err := r.bounceProxyForMissingStatefulSet(context.Background(), mcpServer, deployment.DeepCopy())
	require.True(t, ownership.IsNotControlled(err), "want NotControlledError, got %v", err)

	updated := &appsv1.Deployment{}
	require.NoError(t, k8sClient.Get(context.Background(), types.NamespacedName{Name: "fetch", Namespace: "default"}, updated))
	assert.Empty(t, updated.Spec.Template.Annotations[RestartedAtAnnotationKey])
}

// TestCheckWorkloadOwnership_BackendServices verifies which existing backend
// Services the ownership check accepts for the HTTP transports: none, ones the
// workload StatefulSet controls (as the runner and the placeholders set them),
// and un-owned ones with the runner labels. Anything else is refused, and the
// Services are not checked for stdio, which has none.
func TestCheckWorkloadOwnership_BackendServices(t *testing.T) {
	t.Parallel()

	runnerLabels := map[string]string{"app": "fetch", "toolhive": "true", "toolhive-name": "fetch"}
	controlledBySTS := func(name string) []metav1.OwnerReference {
		return []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: "StatefulSet", Name: name, UID: "any-sts-uid", Controller: ptr.To(true),
		}}
	}

	tests := []struct {
		name      string
		transport string
		services  []*corev1.Service
		wantErr   bool
	}{
		{name: "no backend Services", transport: "sse"},
		{
			name:      "Services controlled by the workload StatefulSet",
			transport: "streamable-http",
			services: []*corev1.Service{
				{ObjectMeta: metav1.ObjectMeta{Name: "mcp-fetch", OwnerReferences: controlledBySTS("fetch")}},
				{ObjectMeta: metav1.ObjectMeta{Name: "mcp-fetch-headless", OwnerReferences: controlledBySTS("fetch")}},
			},
		},
		{
			name:      "un-owned Services with the runner labels",
			transport: "sse",
			services: []*corev1.Service{
				{ObjectMeta: metav1.ObjectMeta{Name: "mcp-fetch", Labels: runnerLabels}},
				{ObjectMeta: metav1.ObjectMeta{Name: "mcp-fetch-headless", Labels: runnerLabels}},
			},
		},
		{
			name:      "un-owned Service without the runner labels",
			transport: "sse",
			services:  []*corev1.Service{{ObjectMeta: metav1.ObjectMeta{Name: "mcp-fetch"}}},
			wantErr:   true,
		},
		{
			name:      "Service controlled by another StatefulSet",
			transport: "sse",
			services: []*corev1.Service{
				{ObjectMeta: metav1.ObjectMeta{Name: "mcp-fetch-headless", OwnerReferences: controlledBySTS("other")}},
			},
			wantErr: true,
		},
		{
			name:      "stdio does not check backend Services",
			transport: "stdio",
			services:  []*corev1.Service{{ObjectMeta: metav1.ObjectMeta{Name: "mcp-fetch"}}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			scheme := testutil.NewScheme(t)

			mcpServer := v1beta1test.NewMCPServer("fetch", "default", v1beta1test.WithTransport(tt.transport))
			mcpServer.UID = "uid-fetch"
			objs := []client.Object{mcpServer}
			for _, svc := range tt.services {
				svc.Namespace = "default"
				objs = append(objs, svc)
			}
			k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
			r := &MCPServerReconciler{Client: k8sClient, Scheme: scheme}

			err := r.checkWorkloadOwnership(context.Background(), mcpServer)
			if tt.wantErr {
				assert.True(t, ownership.IsNotControlled(err), "want NotControlledError, got %v", err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestEnsureWorkloadObjects_CreatesPlaceholders(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		transport    string
		wantServices bool
	}{
		{name: "stdio has no backend Services", transport: "stdio", wantServices: false},
		{name: "streamable-http", transport: "streamable-http", wantServices: true},
		{name: "sse", transport: "sse", wantServices: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			scheme := testutil.NewScheme(t)
			ctx := context.Background()

			mcpServer := &mcpv1beta1.MCPServer{
				ObjectMeta: metav1.ObjectMeta{Name: "fetch", Namespace: "default", UID: "uid-fetch"},
				Spec: mcpv1beta1.MCPServerSpec{
					Image:     "example/fetch:1",
					Transport: tt.transport,
					MCPPort:   9090,
				},
			}
			k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(mcpServer).
				WithReturnManagedFields().Build()
			r := &MCPServerReconciler{Client: k8sClient, Scheme: scheme}

			_, created, err := r.ensureWorkloadObjects(ctx, mcpServer)
			require.NoError(t, err)
			assert.True(t, created)

			sts := &appsv1.StatefulSet{}
			require.NoError(t, k8sClient.Get(ctx, types.NamespacedName{Name: "fetch", Namespace: "default"}, sts))
			assert.Equal(t, ptr.To(int32(0)), sts.Spec.Replicas, "no pod may run before the runner applies")
			assert.True(t, isWorkloadPlaceholder(sts))
			assert.Equal(t, map[string]string{"app": "fetch"}, sts.Spec.Selector.MatchLabels)
			assert.Equal(t, "fetch", sts.Spec.ServiceName)
			// The runner labels its pods app and toolhive; the selector must match.
			assert.Equal(t, workloadPlaceholderLabels("fetch"), sts.Spec.Template.Labels)
			assert.Equal(t, "true", sts.Labels["toolhive"])
			assert.Equal(t, "fetch", sts.Labels["toolhive-name"])
			owner := metav1.GetControllerOf(sts)
			require.NotNil(t, owner)
			assert.Equal(t, "MCPServer", owner.Kind)
			assert.Equal(t, mcpServer.UID, owner.UID)
			assertRunnerApplyOwnsPlaceholder(t, sts, false)

			for _, name := range []string{"mcp-fetch", "mcp-fetch-headless"} {
				svc := &corev1.Service{}
				err := k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: "default"}, svc)
				if !tt.wantServices {
					assert.True(t, apierrors.IsNotFound(err), "service %s: %v", name, err)
					continue
				}
				require.NoError(t, err, "service %s", name)
				assert.Equal(t, map[string]string{"app": "fetch"}, svc.Spec.Selector)
				assert.Equal(t, []corev1.ServicePort{{
					Name:       "port-9090",
					Port:       9090,
					TargetPort: intstr.FromInt32(9090),
					Protocol:   corev1.ProtocolTCP,
				}}, svc.Spec.Ports)
				if name == "mcp-fetch-headless" {
					assert.Equal(t, corev1.ClusterIPNone, svc.Spec.ClusterIP)
				} else {
					assert.Empty(t, svc.Spec.ClusterIP)
				}
				// Owned by the StatefulSet exactly as the runner sets it, so the
				// runner's apply leaves the owner references unchanged.
				require.Len(t, svc.OwnerReferences, 1)
				assert.Equal(t, metav1.OwnerReference{
					APIVersion: "apps/v1",
					Kind:       "StatefulSet",
					Name:       "fetch",
					UID:        sts.UID,
					Controller: ptr.To(true),
				}, svc.OwnerReferences[0])
				assertRunnerApplyOwnsPlaceholder(t, svc, true)
			}

			// A second call finds everything in place and creates nothing.
			_, created, err = r.ensureWorkloadObjects(ctx, mcpServer)
			require.NoError(t, err)
			assert.False(t, created)
		})
	}
}

// TestEnsureWorkloadObjects_PlaceholderPassesPodTemplatePolicies pins that the
// placeholder's pod template carries the security context and the user's
// resources and image pull secrets, so an admission policy that checks
// StatefulSet pod templates accepts it like the runner's own spec.
func TestEnsureWorkloadObjects_PlaceholderPassesPodTemplatePolicies(t *testing.T) {
	t.Parallel()
	scheme := testutil.NewScheme(t)
	ctx := context.Background()

	mcpServer := &mcpv1beta1.MCPServer{
		ObjectMeta: metav1.ObjectMeta{Name: "fetch", Namespace: "default", UID: "uid-fetch"},
		Spec: mcpv1beta1.MCPServerSpec{
			Image:     "example/fetch:1",
			Transport: "stdio",
			PodTemplateSpec: &runtime.RawExtension{Raw: []byte(`{"spec":{` +
				`"imagePullSecrets":[{"name":"regcred"}],` +
				`"containers":[{"name":"mcp","resources":{` +
				`"limits":{"cpu":"500m","memory":"128Mi"},"requests":{"cpu":"100m","memory":"64Mi"}}}]}}`)},
		},
	}
	k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(mcpServer).Build()
	r := &MCPServerReconciler{Client: k8sClient, Scheme: scheme}

	_, created, err := r.ensureWorkloadObjects(ctx, mcpServer)
	require.NoError(t, err)
	require.True(t, created)

	sts := &appsv1.StatefulSet{}
	require.NoError(t, k8sClient.Get(ctx, types.NamespacedName{Name: "fetch", Namespace: "default"}, sts))
	podSpec := sts.Spec.Template.Spec

	require.NotNil(t, podSpec.SecurityContext)
	assert.Equal(t, ptr.To(true), podSpec.SecurityContext.RunAsNonRoot)
	require.NotNil(t, podSpec.SecurityContext.SeccompProfile)
	assert.Equal(t, corev1.SeccompProfileTypeRuntimeDefault, podSpec.SecurityContext.SeccompProfile.Type)
	assert.Equal(t, []corev1.LocalObjectReference{{Name: "regcred"}}, podSpec.ImagePullSecrets)

	require.Len(t, podSpec.Containers, 1)
	container := podSpec.Containers[0]
	require.NotNil(t, container.SecurityContext)
	assert.Equal(t, ptr.To(false), container.SecurityContext.AllowPrivilegeEscalation)
	assert.Equal(t, ptr.To(true), container.SecurityContext.RunAsNonRoot)
	require.NotNil(t, container.SecurityContext.Capabilities)
	assert.Equal(t, []corev1.Capability{"ALL"}, container.SecurityContext.Capabilities.Drop)
	assert.Equal(t, "500m", container.Resources.Limits.Cpu().String())
	assert.Equal(t, "64Mi", container.Resources.Requests.Memory().String())
}

// TestWorkloadStatefulSetPlaceholder_CarriesPodTemplateSpec pins that the
// placeholder's pod template is built the way the runner builds its own from
// the MCPServer's podTemplateSpec: pod labels, annotations, probes, the
// service account settings and the security contexts all appear (the service
// account name being the one the operator's patch sets), the
// podTemplateSpec security settings win over the platform defaults, which
// fill the rest, and on OpenShift the user and group IDs are left to the
// platform.
func TestWorkloadStatefulSetPlaceholder_CarriesPodTemplateSpec(t *testing.T) {
	t.Parallel()

	mcpServer := &mcpv1beta1.MCPServer{
		ObjectMeta: metav1.ObjectMeta{Name: "fetch", Namespace: "default"},
		Spec: mcpv1beta1.MCPServerSpec{
			Image: "example/fetch:1",
			PodTemplateSpec: &runtime.RawExtension{Raw: []byte(`{` +
				`"metadata":{"labels":{"team":"search"},"annotations":{"example.com/owner":"search"}},` +
				`"spec":{"serviceAccountName":"fetch-backend","automountServiceAccountToken":false,` +
				`"securityContext":{"runAsUser":20000,"fsGroup":20000},` +
				`"containers":[{"name":"mcp",` +
				`"livenessProbe":{"tcpSocket":{"port":8080},"periodSeconds":15},` +
				`"securityContext":{"runAsUser":20000,"readOnlyRootFilesystem":false}}]}}`)},
		},
	}

	tests := []struct {
		name          string
		platform      kubernetes.Platform
		wantRunAsUser *int64
		wantFSGroup   *int64
	}{
		{name: "kubernetes", platform: kubernetes.PlatformKubernetes,
			wantRunAsUser: ptr.To(int64(20000)), wantFSGroup: ptr.To(int64(20000))},
		{name: "openshift", platform: kubernetes.PlatformOpenShift},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			placeholder, err := workloadStatefulSetPlaceholder(mcpServer, tt.platform)
			require.NoError(t, err)
			template := placeholder.Spec.Template

			assert.Equal(t, "search", template.Labels["team"])
			assert.Equal(t, "fetch", template.Labels["app"], "selector label")
			assert.Equal(t, "search", template.Annotations["example.com/owner"])

			podSpec := template.Spec
			// The operator's patch sets the backend service account (spec.serviceAccount
			// or <name>-sa) over podTemplateSpec's, for the runner and the placeholder alike.
			assert.Equal(t, ptr.To(mcpServerServiceAccountName("fetch")), podSpec.ServiceAccountName)
			assert.Equal(t, ptr.To(false), podSpec.AutomountServiceAccountToken)
			require.NotNil(t, podSpec.SecurityContext)
			assert.Equal(t, tt.wantRunAsUser, podSpec.SecurityContext.RunAsUser)
			assert.Equal(t, tt.wantFSGroup, podSpec.SecurityContext.FSGroup)
			assert.Equal(t, ptr.To(true), podSpec.SecurityContext.RunAsNonRoot, "default fills an unset field")

			require.Len(t, podSpec.Containers, 1)
			container := podSpec.Containers[0]
			assert.Equal(t, ptr.To("example/fetch:1"), container.Image)
			require.NotNil(t, container.LivenessProbe)
			assert.Equal(t, ptr.To(int32(15)), container.LivenessProbe.PeriodSeconds)
			sc := container.SecurityContext
			require.NotNil(t, sc)
			assert.Equal(t, tt.wantRunAsUser, sc.RunAsUser)
			assert.Equal(t, ptr.To(false), sc.ReadOnlyRootFilesystem, "the podTemplateSpec setting wins")
			assert.Equal(t, ptr.To(false), sc.AllowPrivilegeEscalation, "default fills an unset field")
		})
	}
}

// TestCreateWorkloadObjectIfMissing_BuildsOnlyWhenMissing pins that the
// placeholder is not built, so no podTemplateSpec is parsed and no security
// context is logged, when the workload object already exists.
func TestCreateWorkloadObjectIfMissing_BuildsOnlyWhenMissing(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	scheme := testutil.NewScheme(t)

	existing := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "mcp-fetch", Namespace: "default"}}
	k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(existing).Build()
	r := &MCPServerReconciler{Client: k8sClient, Scheme: scheme}

	built := false
	created, err := r.createWorkloadObjectIfMissing(ctx,
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "mcp-fetch", Namespace: "default"}},
		func() (runtime.ApplyConfiguration, error) {
			built = true
			return nil, errors.New("must not be built")
		})
	require.NoError(t, err)
	assert.False(t, created)
	assert.False(t, built, "placeholder built for an existing object")
}

// TestReconcile_WorkloadObjectFailureSetsFailedStatus pins that when the
// operator cannot create the placeholder StatefulSet, for example because an
// admission policy rejects it, the MCPServer reports it as Failed and not
// Ready instead of only logging it.
func TestReconcile_WorkloadObjectFailureSetsFailedStatus(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	scheme := testutil.NewScheme(t)

	mcpServer := v1beta1test.NewMCPServer("fetch", "default")
	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(mcpServer).
		WithStatusSubresource(mcpServer).
		WithInterceptorFuncs(interceptor.Funcs{
			Apply: func(
				ctx context.Context, c client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption,
			) error {
				if _, ok := obj.(*appsv1apply.StatefulSetApplyConfiguration); ok {
					return apierrors.NewForbidden(schema.GroupResource{Group: "apps", Resource: "statefulsets"},
						"fetch", errors.New("denied by policy"))
				}
				return c.Apply(ctx, obj, opts...)
			},
		}).
		Build()
	r := newTestMCPServerReconciler(k8sClient, scheme, kubernetes.PlatformKubernetes)

	_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(mcpServer)})
	require.Error(t, err)

	got := &mcpv1beta1.MCPServer{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(mcpServer), got))
	assert.Equal(t, mcpv1beta1.MCPServerPhaseFailed, got.Status.Phase)
	assert.Contains(t, got.Status.Message, "denied by policy")
	ready := meta.FindStatusCondition(got.Status.Conditions, mcpv1beta1.ConditionTypeReady)
	require.NotNil(t, ready)
	assert.Equal(t, metav1.ConditionFalse, ready.Status)

	err = k8sClient.Get(ctx, client.ObjectKeyFromObject(mcpServer), &appsv1.Deployment{})
	assert.True(t, apierrors.IsNotFound(err), "no proxy Deployment without the workload objects")
}

// TestEnsureWorkloadObjects_LeavesExistingObjectsAlone pins that the operator
// only creates workload objects: an existing StatefulSet or Service of that
// name, whoever made it, is neither changed nor adopted here.
func TestEnsureWorkloadObjects_LeavesExistingObjectsAlone(t *testing.T) {
	t.Parallel()
	scheme := testutil.NewScheme(t)
	ctx := context.Background()

	mcpServer := &mcpv1beta1.MCPServer{
		ObjectMeta: metav1.ObjectMeta{Name: "fetch", Namespace: "default", UID: "uid-fetch"},
		Spec:       mcpv1beta1.MCPServerSpec{Image: "example/fetch:1", Transport: "streamable-http"},
	}
	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "fetch", Namespace: "default", Labels: map[string]string{"owner": "someone"}},
		Spec:       appsv1.StatefulSetSpec{Replicas: ptr.To(int32(3)), ServiceName: "other"},
	}
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "mcp-fetch", Namespace: "default"},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{"app": "other"},
			Ports:    []corev1.ServicePort{{Name: "http", Port: 80}},
		},
	}
	k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(mcpServer, sts, svc).Build()
	r := &MCPServerReconciler{Client: k8sClient, Scheme: scheme}

	got, created, err := r.ensureWorkloadObjects(ctx, mcpServer)
	require.NoError(t, err)
	assert.False(t, created)
	require.NotNil(t, got)
	assert.Equal(t, sts.UID, got.UID)

	gotSTS := &appsv1.StatefulSet{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(sts), gotSTS))
	assert.Equal(t, sts.Spec, gotSTS.Spec)
	assert.Equal(t, sts.Labels, gotSTS.Labels)
	assert.Empty(t, gotSTS.OwnerReferences)

	gotSvc := &corev1.Service{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(svc), gotSvc))
	assert.Equal(t, svc.Spec, gotSvc.Spec)
	assert.Empty(t, gotSvc.OwnerReferences)

	// The missing headless Service is still created.
	require.NoError(t, k8sClient.Get(ctx, types.NamespacedName{Name: "mcp-fetch-headless", Namespace: "default"}, &corev1.Service{}))
}

// assertRunnerApplyOwnsPlaceholder pins that the placeholder fields are
// applied under the proxy-runner's field manager, so the runner's own apply
// replaces them. withOwnerRefs says whether the owner references are among
// them: the Services' StatefulSet owner is the one the runner sets, but the
// StatefulSet's MCPServer owner must stay outside the runner's field manager.
func assertRunnerApplyOwnsPlaceholder(t *testing.T, obj metav1.Object, withOwnerRefs bool) {
	t.Helper()
	var applied bool
	for _, entry := range obj.GetManagedFields() {
		if entry.Manager != kubernetes.WorkloadFieldManager {
			continue
		}
		applied = true
		assert.Equal(t, metav1.ManagedFieldsOperationApply, entry.Operation)
		require.NotNil(t, entry.FieldsV1)
		assert.Equal(t, withOwnerRefs, strings.Contains(entry.FieldsV1.GetRawString(), "ownerReferences"),
			"%s: owner references under the runner's field manager", obj.GetName())
	}
	assert.True(t, applied, "%s must be applied by %s", obj.GetName(), kubernetes.WorkloadFieldManager)
}

func TestEnsureWorkloadStatefulSet_DoesNotBounceBeforeProxyIsAvailable(t *testing.T) {
	t.Parallel()
	scheme := testutil.NewScheme(t)

	mcpServer := &mcpv1beta1.MCPServer{
		ObjectMeta: metav1.ObjectMeta{Name: "fetch", Namespace: "default"},
	}
	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "fetch", Namespace: "default"},
		Status:     appsv1.DeploymentStatus{AvailableReplicas: 0},
	}

	k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(mcpServer, deployment).Build()
	r := &MCPServerReconciler{Client: k8sClient, Scheme: scheme}

	_, err := r.ensureWorkloadStatefulSet(context.Background(), mcpServer, deployment)
	require.NoError(t, err)

	updated := &appsv1.Deployment{}
	require.NoError(t, k8sClient.Get(context.Background(), types.NamespacedName{Name: "fetch", Namespace: "default"}, updated))
	assert.Empty(t, updated.Spec.Template.Annotations[RestartedAtAnnotationKey],
		"first boot must not bounce the proxy before it has created the StatefulSet")
}

// TestEnsureWorkloadStatefulSet_Adoption verifies the operator adopts only the
// StatefulSet the proxy-runner created for this MCPServer (no controller, with
// the runner's toolhive labels) and leaves any other StatefulSet alone.
func TestEnsureWorkloadStatefulSet_Adoption(t *testing.T) {
	t.Parallel()

	runnerLabels := map[string]string{"toolhive": "true", "toolhive-name": "fetch"}
	other := &mcpv1beta1.MCPServer{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "default", UID: "uid-other"}}

	tests := []struct {
		name          string
		labels        map[string]string
		ownerRefs     []metav1.OwnerReference
		wantAdopted   bool
		wantOwnerRefs int
	}{
		{name: "runner-created StatefulSet is adopted", labels: runnerLabels, wantAdopted: true, wantOwnerRefs: 1},
		{name: "un-owned StatefulSet without runner labels is refused", labels: map[string]string{"app": "fetch"}},
		{
			name:   "runner labels for another MCPServer are refused",
			labels: map[string]string{"toolhive": "true", "toolhive-name": "other"},
		},
		{
			name:          "StatefulSet controlled by another object is refused",
			labels:        runnerLabels,
			ownerRefs:     controlledBy(other, "MCPServer"),
			wantOwnerRefs: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			scheme := testutil.NewScheme(t)

			mcpServer := &mcpv1beta1.MCPServer{
				ObjectMeta: metav1.ObjectMeta{Name: "fetch", Namespace: "default", UID: "uid-fetch"},
			}
			sts := &appsv1.StatefulSet{
				ObjectMeta: metav1.ObjectMeta{
					Name: "fetch", Namespace: "default", Labels: tt.labels, OwnerReferences: tt.ownerRefs,
				},
			}
			deployment := &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{Name: "fetch", Namespace: "default"},
				Status:     appsv1.DeploymentStatus{AvailableReplicas: 1},
			}

			k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(mcpServer, deployment, sts).Build()
			r := &MCPServerReconciler{Client: k8sClient, Scheme: scheme}

			result, err := r.ensureWorkloadStatefulSet(context.Background(), mcpServer, deployment)
			if tt.wantAdopted {
				require.NoError(t, err)
				assert.Zero(t, result.RequeueAfter)
			} else {
				require.True(t, ownership.IsNotControlled(err), "want NotControlledError, got %v", err)
			}

			updated := &appsv1.StatefulSet{}
			require.NoError(t, k8sClient.Get(context.Background(), types.NamespacedName{Name: "fetch", Namespace: "default"}, updated))
			require.Len(t, updated.OwnerReferences, tt.wantOwnerRefs)
			if tt.wantAdopted {
				assert.Equal(t, mcpServer.UID, updated.OwnerReferences[0].UID)
				assert.Equal(t, ptr.To(true), updated.OwnerReferences[0].Controller)
			} else if tt.wantOwnerRefs > 0 {
				assert.Equal(t, other.UID, updated.OwnerReferences[0].UID)
			}
		})
	}
}

func TestMapStatefulSetToMCPServer(t *testing.T) {
	t.Parallel()
	r := &MCPServerReconciler{}
	reqs := r.mapStatefulSetToMCPServer(context.Background(), &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "fetch",
			Namespace: "tools",
			Labels:    map[string]string{"toolhive-name": "fetch"},
		},
	})
	require.Len(t, reqs, 1)
	assert.Equal(t, "fetch", reqs[0].Name)
	assert.Equal(t, "tools", reqs[0].Namespace)
}

func TestRecentlyBounced(t *testing.T) {
	t.Parallel()
	assert.False(t, recentlyBounced(&appsv1.Deployment{}))

	fresh := &appsv1.Deployment{}
	fresh.Spec.Template.Annotations = map[string]string{
		RestartedAtAnnotationKey: time.Now().UTC().Format(time.RFC3339),
	}
	assert.True(t, recentlyBounced(fresh))

	stale := &appsv1.Deployment{}
	stale.Spec.Template.Annotations = map[string]string{
		RestartedAtAnnotationKey: time.Now().UTC().Add(-3 * time.Minute).Format(time.RFC3339),
	}
	assert.False(t, recentlyBounced(stale))
}
