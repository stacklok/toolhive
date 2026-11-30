// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"context"
	_ "embed"
	"fmt"
	"time"

	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// DeployParameterizedOIDCServer deploys an in-cluster mock OIDC server that
// issues RSA-signed JWTs with a caller-controlled subject claim (via
// POST /token?subject=<name>). The server is exposed via a NodePort so
// the test process (running outside the cluster) can reach it.
//
// Returns the in-cluster issuer URL (http://<name>.<namespace>.svc.cluster.local)
// and a cleanup function that removes all created resources.
func DeployParameterizedOIDCServer(
	ctx context.Context,
	c client.Client,
	name, namespace string,
	timeout, pollingInterval time.Duration,
) (issuerURL string, allocatedNodePort int32, cleanup func()) {
	configMapName := name + "-code"

	issuerURL = fmt.Sprintf("http://%s.%s.svc.cluster.local", name, namespace)

	ginkgo.By("Creating ConfigMap with parameterized OIDC server code")
	gomega.Expect(c.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: configMapName, Namespace: namespace},
		Data:       map[string]string{"server.py": parameterizedOIDCServerScript},
	})).To(gomega.Succeed())

	ginkgo.By("Creating parameterized OIDC server pod")
	gomega.Expect(c.Create(ctx, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels:    map[string]string{"app": name},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:    "oidc",
				Image:   "python:3.11-slim",
				Command: []string{"sh", "-c", "pip install --no-cache-dir cryptography && python3 /app/server.py"},
				Ports:   []corev1.ContainerPort{{ContainerPort: 8080}},
				Env:     []corev1.EnvVar{{Name: "OIDC_ISSUER", Value: issuerURL}},
				ReadinessProbe: &corev1.Probe{
					ProbeHandler: corev1.ProbeHandler{
						HTTPGet: &corev1.HTTPGetAction{
							Path: "/.well-known/openid-configuration",
							Port: intstr.FromInt(8080),
						},
					},
					InitialDelaySeconds: 5,
					PeriodSeconds:       2,
					FailureThreshold:    30,
				},
				VolumeMounts: []corev1.VolumeMount{{Name: "code", MountPath: "/app"}},
			}},
			Volumes: []corev1.Volume{{
				Name: "code",
				VolumeSource: corev1.VolumeSource{
					ConfigMap: &corev1.ConfigMapVolumeSource{
						LocalObjectReference: corev1.LocalObjectReference{Name: configMapName},
						DefaultMode:          ptr.To(int32(0755)),
					},
				},
			}},
		},
	})).To(gomega.Succeed())

	ginkgo.By("Creating parameterized OIDC server service with auto-assigned NodePort")
	oidcSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeNodePort,
			Selector: map[string]string{"app": name},
			Ports: []corev1.ServicePort{{
				Port:       80,
				TargetPort: intstr.FromInt(8080),
				Protocol:   corev1.ProtocolTCP,
			}},
		},
	}
	gomega.Expect(c.Create(ctx, oidcSvc)).To(gomega.Succeed())

	// Read back the auto-assigned NodePort
	gomega.Expect(c.Get(ctx, types.NamespacedName{Name: name, Namespace: namespace}, oidcSvc)).To(gomega.Succeed())
	allocatedNodePort = oidcSvc.Spec.Ports[0].NodePort
	gomega.Expect(allocatedNodePort).NotTo(gomega.BeZero(), "Kubernetes should auto-assign a NodePort")

	ginkgo.By("Waiting for parameterized OIDC server to be ready")
	gomega.Eventually(func() bool {
		pod := &corev1.Pod{}
		if err := c.Get(ctx, types.NamespacedName{Name: name, Namespace: namespace}, pod); err != nil {
			return false
		}
		if pod.Status.Phase != corev1.PodRunning {
			return false
		}
		for _, cond := range pod.Status.Conditions {
			if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
				return true
			}
		}
		return false
	}, timeout, pollingInterval).Should(gomega.BeTrue(), "parameterized OIDC server should be ready")

	cleanup = func() {
		_ = c.Delete(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}})
		_ = c.Delete(ctx, &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}})
		_ = c.Delete(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: configMapName, Namespace: namespace}})
		// Wait for the Pod and Service to be fully removed so their NodePort
		// and name can be reused immediately in a subsequent test run.
		gomega.Eventually(func() bool {
			pod := &corev1.Pod{}
			svc := &corev1.Service{}
			podGone := apierrors.IsNotFound(c.Get(ctx, types.NamespacedName{Name: name, Namespace: namespace}, pod))
			svcGone := apierrors.IsNotFound(c.Get(ctx, types.NamespacedName{Name: name, Namespace: namespace}, svc))
			return podGone && svcGone
		}, timeout, pollingInterval).Should(gomega.BeTrue(), "OIDC server pod and service should be fully deleted")
	}
	return issuerURL, allocatedNodePort, cleanup
}

// parameterizedOIDCServerScript is the mock issuer served by
// DeployParameterizedOIDCServer. The parameters it accepts are documented in
// the header comment of parameterized_oidc_server.py, the same file the demo
// kit deploys.
//
//go:embed parameterized_oidc_server.py
var parameterizedOIDCServerScript string
