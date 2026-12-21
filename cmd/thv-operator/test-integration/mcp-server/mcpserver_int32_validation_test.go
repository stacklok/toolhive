// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"math"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/test-integration/testutil"
)

// The apiserver does not enforce format: int32, and a value the operator
// cannot decode makes its list of the whole kind fail, so int32 fields must
// refuse out-of-range values at admission. replicas stands for the fields
// bounded by schema markers; the affinity weights, which come from
// corev1.Affinity, are bounded by CEL rules on the affinity field.
var _ = Describe("int32 field admission for MCPServer", Label("k8s", "cel", "validation"), func() {
	gvk := mcpv1beta1.GroupVersion.WithKind("MCPServer")
	replicasPath := []any{"spec", "replicas"}
	weightPath := func(kind string) []any {
		return []any{"spec", "resourceOverrides", "proxyDeployment", "affinity", kind,
			"preferredDuringSchedulingIgnoredDuringExecution", 0, "weight"}
	}

	withReplicas := func(name string) client.Object {
		server := newMinimalMCPServer(name, nil)
		server.Spec.Replicas = new(int32)
		return server
	}
	withAffinity := func(name string) client.Object {
		server := newMinimalMCPServer(name, nil)
		term := corev1.PodAffinityTerm{TopologyKey: "kubernetes.io/hostname"}
		server.Spec.ResourceOverrides = &mcpv1beta1.ResourceOverrides{
			ProxyDeployment: &mcpv1beta1.ProxyDeploymentOverrides{
				Affinity: &corev1.Affinity{
					NodeAffinity: &corev1.NodeAffinity{
						PreferredDuringSchedulingIgnoredDuringExecution: []corev1.PreferredSchedulingTerm{{Weight: 1}},
					},
					PodAffinity: &corev1.PodAffinity{
						PreferredDuringSchedulingIgnoredDuringExecution: []corev1.WeightedPodAffinityTerm{
							{Weight: 1, PodAffinityTerm: term},
						},
					},
					PodAntiAffinity: &corev1.PodAntiAffinity{
						PreferredDuringSchedulingIgnoredDuringExecution: []corev1.WeightedPodAffinityTerm{
							{Weight: 1, PodAffinityTerm: term},
						},
					},
				},
			},
		}
		return server
	}

	DescribeTable("bounds int32 values",
		func(name string, base func(string) client.Object, path []any, value int64, admitted bool) {
			obj := testutil.ObjectWithValueAt(gvk, base("int32-"+name), path, value)
			err := k8sClient.Create(ctx, obj)
			if admitted {
				Expect(err).NotTo(HaveOccurred())
				DeferCleanup(func() {
					Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed())
				})
				return
			}
			Expect(err).To(HaveOccurred())
			Expect(apierrors.IsInvalid(err)).To(BeTrue(), "unexpected error: %v", err)
		},
		Entry("replicas at the int32 maximum", "replicas-max", withReplicas, replicasPath, int64(math.MaxInt32), true),
		Entry("replicas past the int32 maximum", "replicas-over", withReplicas, replicasPath, int64(math.MaxInt32)+1, false),
		Entry("affinity weights in range", "weight-ok", withAffinity, weightPath("podAffinity"), int64(100), true),
		Entry("nodeAffinity weight past int32", "node-weight", withAffinity, weightPath("nodeAffinity"),
			int64(math.MaxInt32)+1, false),
		Entry("podAffinity weight past int32", "pod-weight", withAffinity, weightPath("podAffinity"),
			int64(math.MaxInt32)+1, false),
		Entry("podAntiAffinity weight below int32", "anti-weight", withAffinity, weightPath("podAntiAffinity"),
			int64(math.MinInt32)-1, false),
	)
})
