// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
)

var _ = Describe("MCPExternalAuthConfig WAG CEL validation", Label("k8s", "validation"), func() {
	const namespace = "default"

	wagTypes := []mcpv1beta1.JWTBearerAssertionType{mcpv1beta1.JWTBearerAssertionTypeWAG}

	baseConfig := func(name string) *mcpv1beta1.MCPExternalAuthConfig {
		return &mcpv1beta1.MCPExternalAuthConfig{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
				Type: mcpv1beta1.ExternalAuthTypeEmbeddedAuthServer,
				EmbeddedAuthServer: &mcpv1beta1.EmbeddedAuthServerConfig{
					Issuer: "https://auth.example.com",
					UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{{
						Name:       "upstream",
						Type:       mcpv1beta1.UpstreamProviderTypeOIDC,
						OIDCConfig: &mcpv1beta1.OIDCUpstreamConfig{IssuerURL: "https://upstream.example.com", ClientID: "client-id"},
					}},
				},
			},
		}
	}
	resources := []string{"https://mcp.example.com"}
	subjectBinding := func(subject string) mcpv1beta1.JWTBearerSubjectBinding {
		return mcpv1beta1.JWTBearerSubjectBinding{Subject: subject, AllowedResources: resources}
	}
	claimBinding := func(name, value string) mcpv1beta1.JWTBearerSubjectBinding {
		return mcpv1beta1.JWTBearerSubjectBinding{
			Claim: &mcpv1beta1.JWTBearerClaimMatch{Name: name, Value: value}, AllowedResources: resources,
		}
	}
	grant := func(assertionTypes []mcpv1beta1.JWTBearerAssertionType, bindings ...mcpv1beta1.JWTBearerSubjectBinding) mcpv1beta1.JWTBearerGrantConfig {
		return mcpv1beta1.JWTBearerGrantConfig{
			MaxAssertionAge:        &metav1.Duration{Duration: time.Minute},
			AcceptedAssertionTypes: assertionTypes,
			SubjectBindings:        bindings,
		}
	}
	canonical := func(g mcpv1beta1.JWTBearerGrantConfig) func(*mcpv1beta1.EmbeddedAuthServerConfig) {
		return func(c *mcpv1beta1.EmbeddedAuthServerConfig) {
			c.TrustedIssuers = []mcpv1beta1.TrustedIssuerConfig{{Name: "issuer", IssuerURL: "https://issuer.example.com"}}
			c.InboundGrants = &mcpv1beta1.InboundGrantsConfig{JWTBearer: &mcpv1beta1.JWTBearerInboundGrantConfig{
				IssuerPolicies: []mcpv1beta1.JWTBearerIssuerPolicyConfig{{IssuerRef: "issuer", JWTBearerGrantConfig: g}},
			}}
		}
	}
	legacy := func(g mcpv1beta1.JWTBearerGrantConfig) func(*mcpv1beta1.EmbeddedAuthServerConfig) {
		return func(c *mcpv1beta1.EmbeddedAuthServerConfig) {
			c.TrustedIssuers = []mcpv1beta1.TrustedIssuerConfig{{IssuerURL: "https://issuer.example.com", JWTBearerGrant: &g}}
		}
	}

	both := claimBinding("roles", "databases-team")
	both.Subject = "workload"

	type validationCase struct {
		name        string
		mutate      func(*mcpv1beta1.EmbeddedAuthServerConfig)
		shouldAdmit bool
		errMatch    string
	}
	cases := []validationCase{
		{name: "subject binding with types omitted remains admitted", shouldAdmit: true,
			mutate: canonical(grant(nil, subjectBinding("workload")))},
		{name: "claim binding with [wag] is admitted", shouldAdmit: true,
			mutate: canonical(grant(wagTypes, claimBinding("roles", "databases-team")))},
		{name: "claim binding with [wag] on legacy jwtBearerGrant is admitted", shouldAdmit: true,
			mutate: legacy(grant(wagTypes, claimBinding("roles", "databases-team")))},
		{name: "subject binding with [wag] is admitted", shouldAdmit: true,
			mutate: canonical(grant(wagTypes, subjectBinding("workload")))},
		{name: "two claim bindings with the same claim are admitted", shouldAdmit: true,
			mutate: canonical(grant(wagTypes, claimBinding("roles", "databases-team"), claimBinding("roles", "databases-team")))},
		{name: "binding with neither subject nor claim is refused", errMatch: "exactly one of subject or claim",
			mutate: canonical(grant(wagTypes, mcpv1beta1.JWTBearerSubjectBinding{AllowedResources: resources}))},
		{name: "binding with both subject and claim is refused", errMatch: "exactly one of subject or claim",
			mutate: canonical(grant(wagTypes, both))},
		{name: "claim binding with types omitted is refused", errMatch: "claim bindings require acceptedAssertionTypes",
			mutate: canonical(grant(nil, claimBinding("roles", "databases-team")))},
		{name: "claim binding with [jwt_bearer] is refused", errMatch: "claim bindings require acceptedAssertionTypes",
			mutate: canonical(grant([]mcpv1beta1.JWTBearerAssertionType{mcpv1beta1.JWTBearerAssertionTypeJWTBearer},
				claimBinding("roles", "databases-team")))},
		{name: "claim binding with [wag, jwt_bearer] is refused", errMatch: "claim bindings require acceptedAssertionTypes",
			mutate: canonical(grant([]mcpv1beta1.JWTBearerAssertionType{
				mcpv1beta1.JWTBearerAssertionTypeWAG, mcpv1beta1.JWTBearerAssertionTypeJWTBearer,
			}, claimBinding("roles", "databases-team")))},
		{name: "reserved claim name sub is refused", errMatch: "claim name is reserved",
			mutate: canonical(grant(wagTypes, claimBinding("sub", "workload")))},
		{name: "reserved claim name nickname is refused", errMatch: "claim name is reserved",
			mutate: canonical(grant(wagTypes, claimBinding("nickname", "workload")))},
		{name: "unknown assertion type is refused", errMatch: `Unsupported value: "wag2"`,
			mutate: canonical(grant([]mcpv1beta1.JWTBearerAssertionType{"wag2"}, subjectBinding("workload")))},
		{name: "duplicate subjects are refused", errMatch: "must not contain duplicate subjects",
			mutate: canonical(grant(nil, subjectBinding("workload"), subjectBinding("workload")))},
		{name: "empty claim name is refused", errMatch: "should be at least 1 chars long",
			mutate: canonical(grant(wagTypes, claimBinding("", "databases-team")))},
	}

	for i, test := range cases {
		test := test
		It(test.name, func() {
			config := baseConfig(fmt.Sprintf("wag-cel-%d", i))
			test.mutate(config.Spec.EmbeddedAuthServer)
			err := k8sClient.Create(ctx, config)
			if test.shouldAdmit {
				Expect(err).NotTo(HaveOccurred())
				DeferCleanup(func() { Expect(k8sClient.Delete(ctx, config)).To(Succeed()) })
				return
			}
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring(test.errMatch))
		})
	}

	It("reconciles a WAG claim-binding config to Valid=True", func() {
		name := "wag-cel-reconciles-valid"
		config := baseConfig(name)
		canonical(grant(wagTypes, claimBinding("roles", "databases-team")))(config.Spec.EmbeddedAuthServer)
		Expect(k8sClient.Create(ctx, config)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, config)).To(Succeed()) })

		Eventually(func() bool {
			updated := &mcpv1beta1.MCPExternalAuthConfig{}
			if err := k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: namespace}, updated); err != nil {
				return false
			}
			return meta.IsStatusConditionTrue(updated.Status.Conditions, mcpv1beta1.ConditionTypeValid)
		}, time.Second*30, time.Millisecond*250).Should(BeTrue())
	})

	It("still admits an update of a subject-only object", func() {
		name := "wag-cel-update-subject-only"
		config := baseConfig(name)
		canonical(grant(nil, subjectBinding("workload")))(config.Spec.EmbeddedAuthServer)
		Expect(k8sClient.Create(ctx, config)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, config)).To(Succeed()) })

		Eventually(func() error {
			current := &mcpv1beta1.MCPExternalAuthConfig{}
			if err := k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: namespace}, current); err != nil {
				return err
			}
			current.Spec.EmbeddedAuthServer.InboundGrants.JWTBearer.IssuerPolicies[0].MaxAssertionAge =
				&metav1.Duration{Duration: 2 * time.Minute}
			return k8sClient.Update(ctx, current)
		}, time.Second*10, time.Millisecond*250).Should(Succeed())
	})
})
