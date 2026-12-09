// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package ownerrefadmission

import (
	"context"
	"fmt"
	"os"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	ctrlutil "github.com/stacklok/toolhive/cmd/thv-operator/pkg/controllerutil"
	k8sruntime "github.com/stacklok/toolhive/pkg/container/kubernetes"
	"github.com/stacklok/toolhive/pkg/container/runtime"
)

// On OpenShift the OwnerReferencesPermissionEnforcement admission plugin
// rejects an ownerReference with blockOwnerDeletion: true unless the caller
// may "update" the owner's finalizers subresource. The proxy-runner used to set
// blockOwnerDeletion on the Services it owns by its StatefulSet, so it needed
// "update" on apps/statefulsets/finalizers (#6835). #6836 removed the flag
// instead of granting the verb: it only affects foreground cascading deletion,
// which ToolHive never uses.
//
// The proxy-runner Role has no create on StatefulSets or Services and limits
// its writes to the workload's own objects by name, so the operator creates the
// StatefulSet and Services as placeholders and the runner applies onto them.
// The plugin also rejects any change to an owner reference by a caller that
// cannot delete the object, so the Role grants delete on the two Services, by
// name, for the runner's apply to re-own them.
//
// This test proves, against an API server with the plugin enabled:
//
//   - The runner's real code path (pkg/container/kubernetes Client.DeployWorkload),
//     running as the proxy-runner ServiceAccount with the Role the operator really
//     generates, applies onto the operator's placeholders. The StatefulSet ends
//     up with the default single replica and without the placeholder marker,
//     still controlled by the MCPServer, and each Service is owned by the
//     StatefulSet alone. This fails if the runner sets blockOwnerDeletion again.
//   - The same ServiceAccount can neither create a Service nor patch or delete
//     one that is not the workload's.
//   - Negative control: the same ServiceAccount setting blockOwnerDeletion on
//     its Service's owner reference is rejected with the plugin's message. That
//     proves the plugin is active, so the positive cases cannot pass vacuously.
//     The case also pins that the Role has delete on the workload's Service
//     only, and no update on statefulsets/finalizers.
//   - When the StatefulSet is recreated while its Services still carry the old
//     StatefulSet's owner reference, or none, the runner's apply moves them to
//     the new StatefulSet.
var _ = Describe("Proxy-runner under OwnerReferencesPermissionEnforcement", Ordered, func() {
	const (
		timeout  = 30 * time.Second
		interval = 250 * time.Millisecond
	)

	var (
		namespace     string
		mcpServerName string
		runnerSA      string
		// headlessName and mcpName are the Service names the runner creates.
		headlessName string
		mcpName      string
	)

	// impersonate returns a copy of the envtest config that acts as the given
	// ServiceAccount, so RBAC and admission see that identity, not the admin.
	impersonate := func(serviceAccount string) *rest.Config {
		impersonated := rest.CopyConfig(cfg)
		impersonated.Impersonate = rest.ImpersonationConfig{
			UserName: fmt.Sprintf("system:serviceaccount:%s:%s", namespace, serviceAccount),
		}
		return impersonated
	}

	// waitForRBAC blocks until the API server's authorizer lets the
	// ServiceAccount patch the named object. The operator creates the Role and
	// RoleBinding asynchronously and the authorizer learns about them through an
	// informer, so until then every request is denied for a reason unrelated to
	// the admission plugin under test.
	waitForRBAC := func(serviceAccount, group, resource, name string) {
		admin, err := kubernetes.NewForConfig(cfg)
		Expect(err).NotTo(HaveOccurred())
		Eventually(func() bool {
			review, err := admin.AuthorizationV1().SubjectAccessReviews().Create(ctx,
				&authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{
					User: fmt.Sprintf("system:serviceaccount:%s:%s", namespace, serviceAccount),
					ResourceAttributes: &authorizationv1.ResourceAttributes{
						Namespace: namespace, Verb: "patch", Group: group, Resource: resource, Name: name,
					},
				}}, metav1.CreateOptions{})
			return err == nil && review.Status.Allowed
		}, timeout, interval).Should(BeTrue(), "%s should be allowed to patch %s %s", serviceAccount, resource, name)
	}

	// markStatefulSetReady plays the StatefulSet controller, which envtest does
	// not run: DeployWorkload blocks until the StatefulSet reports ready, and it
	// does so only after it has created the Services. It returns when ctx ends.
	markStatefulSetReady := func(ctx context.Context) {
		defer GinkgoRecover()
		for ctx.Err() == nil {
			current := &appsv1.StatefulSet{}
			key := types.NamespacedName{Name: mcpServerName, Namespace: namespace}
			if err := k8sClient.Get(ctx, key, current); err == nil && current.Status.ReadyReplicas == 0 {
				current.Status.ObservedGeneration = current.Generation
				current.Status.Replicas = ptr.Deref(current.Spec.Replicas, 1)
				current.Status.UpdatedReplicas = current.Status.Replicas
				current.Status.ReadyReplicas = current.Status.Replicas
				_ = k8sClient.Status().Update(ctx, current) // conflicts retry on the next tick
			}
			select {
			case <-ctx.Done():
			case <-time.After(interval):
			}
		}
	}

	BeforeAll(func() {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "test-ownerref-admission-"}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())
		namespace = ns.Name
		mcpServerName = "ownerref-admission"
		runnerSA = ctrlutil.ProxyRunnerServiceAccountName(mcpServerName)
		headlessName = "mcp-" + mcpServerName + "-headless"
		mcpName = "mcp-" + mcpServerName

		// The runner learns its namespace from POD_NAMESPACE, which the operator
		// sets on the proxy-runner Deployment.
		previous, hadPrevious := os.LookupEnv("POD_NAMESPACE")
		Expect(os.Setenv("POD_NAMESPACE", namespace)).To(Succeed())
		DeferCleanup(func() {
			if hadPrevious {
				Expect(os.Setenv("POD_NAMESPACE", previous)).To(Succeed())
			} else {
				Expect(os.Unsetenv("POD_NAMESPACE")).To(Succeed())
			}
		})

		// SSE is a transport that makes the runner apply the Services; stdio
		// does not. The MCPServer makes the operator generate the proxy-runner
		// ServiceAccount, Role and RoleBinding under test, and the placeholders.
		Expect(k8sClient.Create(ctx, &mcpv1beta1.MCPServer{
			ObjectMeta: metav1.ObjectMeta{Name: mcpServerName, Namespace: namespace},
			Spec: mcpv1beta1.MCPServerSpec{
				Image:     "example/mcp-server:latest",
				Transport: "sse",
				ProxyPort: 8080,
			},
		})).To(Succeed())

		Eventually(func() error {
			return k8sClient.Get(ctx, types.NamespacedName{Name: runnerSA, Namespace: namespace}, &corev1.ServiceAccount{})
		}, timeout, interval).Should(Succeed())
		waitForRBAC(runnerSA, "apps", "statefulsets", mcpServerName)
		waitForRBAC(runnerSA, "", "services", mcpName)
		waitForRBAC(runnerSA, "", "services", headlessName)

		// The runner can only apply onto objects that already exist.
		for _, obj := range []client.Object{
			&appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: mcpServerName, Namespace: namespace}},
			&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: mcpName, Namespace: namespace}},
			&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: headlessName, Namespace: namespace}},
		} {
			Eventually(func() error {
				return k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)
			}, timeout, interval).Should(Succeed(), "operator should create %s", obj.GetName())
		}
	})

	AfterAll(func() {
		Expect(k8sClient.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
	})

	// deployAsRunner runs the runner's real DeployWorkload as the proxy-runner
	// ServiceAccount, playing the StatefulSet controller while it waits.
	deployAsRunner := func() error {
		clientset, err := kubernetes.NewForConfig(impersonate(runnerSA))
		Expect(err).NotTo(HaveOccurred())
		runner := k8sruntime.NewClientWithConfig(clientset, impersonate(runnerSA))

		options := runtime.NewDeployWorkloadOptions()
		options.PortBindings = map[string][]runtime.PortBinding{"8080/tcp": {{HostPort: "8080"}}}

		deployCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		go markStatefulSetReady(deployCtx)

		_, err = runner.DeployWorkload(
			deployCtx,
			"example/mcp-server:latest",
			mcpServerName,
			nil,
			nil,
			map[string]string{},
			nil,
			"sse",
			options,
			false,
		)
		return err
	}

	// expectServicesOwnedBy checks that each workload Service has exactly one
	// owner reference: the given StatefulSet, without blockOwnerDeletion.
	expectServicesOwnedBy := func(sts *appsv1.StatefulSet) {
		for _, name := range []string{headlessName, mcpName} {
			svc := &corev1.Service{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: namespace}, svc)).To(Succeed())
			Expect(svc.OwnerReferences).To(HaveLen(1), "service %s", name)
			owner := svc.OwnerReferences[0]
			Expect(owner.Kind).To(Equal("StatefulSet"), "service %s", name)
			Expect(owner.Name).To(Equal(sts.Name), "service %s", name)
			Expect(owner.UID).To(Equal(sts.UID), "service %s", name)
			Expect(owner.Controller).To(Equal(ptr.To(true)), "service %s", name)
			Expect(owner.BlockOwnerDeletion).To(BeNil(), "service %s", name)
		}
	}

	It("lets the runner apply its workload without create, blockOwnerDeletion or a finalizers grant", func() {
		Expect(deployAsRunner()).To(Succeed())

		sts := &appsv1.StatefulSet{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: mcpServerName, Namespace: namespace}, sts)).To(Succeed())
		// The runner's apply, under the placeholder's field manager, drops the
		// placeholder's zero replicas and marker.
		Expect(sts.Spec.Replicas).To(Equal(ptr.To(int32(1))))
		Expect(sts.Annotations).NotTo(HaveKey("mcpserver.toolhive.stacklok.dev/workload-placeholder"))
		Expect(sts.Spec.Template.Spec.Containers).To(HaveLen(1))

		// The runner's apply leaves the MCPServer owner reference in place.
		Eventually(func() *metav1.OwnerReference {
			current := &appsv1.StatefulSet{}
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(sts), current); err != nil {
				return nil
			}
			return metav1.GetControllerOf(current)
		}, timeout, interval).Should(And(
			Not(BeNil()),
			WithTransform(func(ref *metav1.OwnerReference) string { return ref.Kind }, Equal("MCPServer")),
		))

		expectServicesOwnedBy(sts)
	})

	It("denies the runner creating a Service or patching or deleting another one", func() {
		impersonated, err := client.New(impersonate(runnerSA), client.Options{Scheme: scheme.Scheme})
		Expect(err).NotTo(HaveOccurred())

		err = impersonated.Create(ctx, &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: mcpName + "-extra", Namespace: namespace},
			Spec: corev1.ServiceSpec{
				Selector: map[string]string{"app": mcpServerName},
				Ports:    []corev1.ServicePort{{Name: "http", Port: 8080}},
			},
		})
		Expect(apierrors.IsForbidden(err)).To(BeTrue(), "expected Forbidden, got: %v", err)

		other := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "other-app", Namespace: namespace},
			Spec: corev1.ServiceSpec{
				Selector: map[string]string{"app": "other-app"},
				Ports:    []corev1.ServicePort{{Name: "http", Port: 80}},
			},
		}
		Expect(k8sClient.Create(ctx, other)).To(Succeed())
		err = impersonated.Patch(ctx, other, client.RawPatch(types.MergePatchType,
			[]byte(`{"spec":{"selector":{"app":"`+mcpServerName+`"}}}`)))
		Expect(apierrors.IsForbidden(err)).To(BeTrue(), "expected Forbidden, got: %v", err)
		err = impersonated.Delete(ctx, other)
		Expect(apierrors.IsForbidden(err)).To(BeTrue(), "expected Forbidden, got: %v", err)
	})

	It("rejects blockOwnerDeletion on the runner's Service for the same Role", func() {
		sts := &appsv1.StatefulSet{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: mcpServerName, Namespace: namespace}, sts)).To(Succeed())

		impersonated, err := client.New(impersonate(runnerSA), client.Options{Scheme: scheme.Scheme})
		Expect(err).NotTo(HaveOccurred())

		patch := fmt.Sprintf(`{"metadata":{"ownerReferences":[{"apiVersion":%q,"kind":"StatefulSet","name":%q,`+
			`"uid":%q,"controller":true,"blockOwnerDeletion":true}]}}`,
			appsv1.SchemeGroupVersion.String(), sts.Name, sts.UID)
		svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: mcpName, Namespace: namespace}}
		err = impersonated.Patch(ctx, svc, client.RawPatch(types.MergePatchType, []byte(patch)))
		Expect(apierrors.IsForbidden(err)).To(BeTrue(), "expected Forbidden, got: %v", err)
		// RBAC already allows patching and deleting this Service, so this
		// Forbidden comes from the admission plugin.
		Expect(err.Error()).To(ContainSubstring("cannot set blockOwnerDeletion"))

		admin, err := kubernetes.NewForConfig(cfg)
		Expect(err).NotTo(HaveOccurred())
		for _, tc := range []struct {
			attrs   authorizationv1.ResourceAttributes
			allowed bool
		}{
			{authorizationv1.ResourceAttributes{Namespace: namespace, Verb: "delete", Resource: "services",
				Name: mcpName}, true},
			{authorizationv1.ResourceAttributes{Namespace: namespace, Verb: "delete", Resource: "services",
				Name: "other-app"}, false},
			{authorizationv1.ResourceAttributes{Namespace: namespace, Verb: "delete", Group: "apps",
				Resource: "statefulsets", Name: mcpServerName}, false},
			{authorizationv1.ResourceAttributes{Namespace: namespace, Verb: "update", Group: "apps",
				Resource: "statefulsets", Subresource: "finalizers", Name: mcpServerName}, false},
		} {
			review, err := admin.AuthorizationV1().SubjectAccessReviews().Create(ctx,
				&authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{
					User:               fmt.Sprintf("system:serviceaccount:%s:%s", namespace, runnerSA),
					ResourceAttributes: &tc.attrs,
				}}, metav1.CreateOptions{})
			Expect(err).NotTo(HaveOccurred())
			Expect(review.Status.Allowed).To(Equal(tc.allowed), "%s %s %s/%s %s: allowed",
				runnerSA, tc.attrs.Verb, tc.attrs.Resource, tc.attrs.Subresource, tc.attrs.Name)
		}
	})

	It("lets the runner re-own Services whose owner reference is stale or missing", func() {
		old := &appsv1.StatefulSet{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: mcpServerName, Namespace: namespace}, old)).To(Succeed())

		// Delete the StatefulSet. envtest runs no garbage collector, so the
		// Services keep their owner reference to the deleted StatefulSet, as
		// they do while the collector lags behind. The operator recreates the
		// placeholder under a new UID.
		Expect(k8sClient.Delete(ctx, old)).To(Succeed())
		current := &appsv1.StatefulSet{}
		Eventually(func() bool {
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(old), current); err != nil {
				return false
			}
			return current.UID != old.UID
		}, timeout, interval).Should(BeTrue(), "operator should recreate the StatefulSet")

		// Drop the headless Service's owner reference, as the garbage collector
		// does for dependents of a StatefulSet deleted with --cascade=orphan.
		headless := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: headlessName, Namespace: namespace}}
		Expect(k8sClient.Patch(ctx, headless, client.RawPatch(types.MergePatchType,
			[]byte(`{"metadata":{"ownerReferences":null}}`)))).To(Succeed())
		Expect(headless.OwnerReferences).To(BeEmpty())

		svc := &corev1.Service{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: mcpName, Namespace: namespace}, svc)).To(Succeed())
		Expect(svc.OwnerReferences).To(HaveLen(1))
		Expect(svc.OwnerReferences[0].UID).To(Equal(old.UID))

		Expect(deployAsRunner()).To(Succeed())
		expectServicesOwnedBy(current)
	})
})
