// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// These tests exercise the generated CEL rule and default for
// UpstreamProviderConfig.Required through the real apiserver (envtest). The
// other required=false checks (type, dcrConfig, primaryUpstreamProvider) are Go
// only, see EmbeddedAuthServerConfig.ValidateUpstreamRequired.
var _ = Describe("MCPExternalAuthConfig upstream required CEL validation", Label("k8s", "validation"), func() {
	const namespace = "default"

	oidcUpstream := func(name string, extra map[string]interface{}) map[string]interface{} {
		upstream := map[string]interface{}{
			"name": name,
			"type": "oidc",
			"oidcConfig": map[string]interface{}{
				"issuerUrl": "https://" + name + ".example.com",
				"clientId":  "client-id",
			},
		}
		for k, v := range extra {
			upstream[k] = v
		}
		return upstream
	}
	optional := map[string]interface{}{"required": false}

	makeConfig := func(name string, upstreams ...interface{}) *unstructured.Unstructured {
		embedded := map[string]interface{}{
			"issuer":            "https://auth.example.com",
			"upstreamProviders": upstreams,
		}
		return &unstructured.Unstructured{Object: map[string]interface{}{
			"apiVersion": "toolhive.stacklok.dev/v1beta1",
			"kind":       "MCPExternalAuthConfig",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"spec": map[string]interface{}{
				"type":               "embeddedAuthServer",
				"embeddedAuthServer": embedded,
			},
		}}
	}

	type validationCase struct {
		name      string
		upstreams []interface{}
		errMsg    string
	}

	cases := []validationCase{
		{
			name:      "optional second OIDC upstream",
			upstreams: []interface{}{oidcUpstream("first", nil), oidcUpstream("second", optional)},
		},
		{
			name:      "optional first upstream",
			upstreams: []interface{}{oidcUpstream("first", optional), oidcUpstream("second", nil)},
			errMsg:    "the first upstream provider leads every authorization chain and must not set required=false",
		},
	}

	for i, tc := range cases {
		name := fmt.Sprintf("upstream-required-validation-%d", i)
		It(tc.name, func() {
			config := makeConfig(name, tc.upstreams...)
			err := k8sClient.Create(ctx, config)
			if tc.errMsg == "" {
				Expect(err).NotTo(HaveOccurred(), "expected apiserver to admit config: %s", tc.name)
				DeferCleanup(func() {
					Expect(k8sClient.Delete(ctx, config)).To(Succeed())
				})
				return
			}
			Expect(err).To(HaveOccurred(), "expected apiserver to reject config: %s", tc.name)
			Expect(err.Error()).To(ContainSubstring(tc.errMsg))
		})
	}

	It("defaults required to true", func() {
		config := makeConfig("upstream-required-default", oidcUpstream("first", nil))
		Expect(k8sClient.Create(ctx, config)).To(Succeed())
		DeferCleanup(func() {
			Expect(k8sClient.Delete(ctx, config)).To(Succeed())
		})

		upstreams, found, err := unstructured.NestedSlice(config.Object, "spec", "embeddedAuthServer", "upstreamProviders")
		Expect(err).NotTo(HaveOccurred())
		Expect(found).To(BeTrue())
		Expect(upstreams).To(HaveLen(1))
		Expect(upstreams[0]).To(HaveKeyWithValue("required", true))
	})
})
