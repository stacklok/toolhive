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
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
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
	// withTenant sets the tenant claim a wag policy must declare.
	withTenant := func(g mcpv1beta1.JWTBearerGrantConfig) mcpv1beta1.JWTBearerGrantConfig {
		g.TenantClaim = &mcpv1beta1.JWTBearerClaimMatch{Name: "tenant", Value: "acme"}
		return g
	}
	// withSingleTenant marks the issuer as signing for this server's tenant only.
	withSingleTenant := func(g mcpv1beta1.JWTBearerGrantConfig) mcpv1beta1.JWTBearerGrantConfig {
		g.SingleTenantIssuer = true
		return g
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

	scopedBinding := func(scopes ...string) mcpv1beta1.JWTBearerSubjectBinding {
		b := subjectBinding("workload")
		b.Scopes = scopes
		return b
	}

	both := claimBinding("roles", "databases-team")
	both.Subject = "workload"

	type validationCase struct {
		name        string
		mutate      func(*mcpv1beta1.EmbeddedAuthServerConfig)
		shouldAdmit bool
		errMatch    string
	}
	wagJWTBearer := []mcpv1beta1.JWTBearerAssertionType{
		mcpv1beta1.JWTBearerAssertionTypeJWTBearer, mcpv1beta1.JWTBearerAssertionTypeWAG,
	}
	roles := claimBinding("roles", "databases-team")
	// bothPaths runs one grant through the canonical and the legacy field, which
	// share the same CEL rules through the inlined JWTBearerGrantConfig.
	bothPaths := func(name string, g mcpv1beta1.JWTBearerGrantConfig, shouldAdmit bool, errMatch string) []validationCase {
		return []validationCase{
			{name: name + " (canonical)", mutate: canonical(g), shouldAdmit: shouldAdmit, errMatch: errMatch},
			{name: name + " (legacy)", mutate: legacy(g), shouldAdmit: shouldAdmit, errMatch: errMatch},
		}
	}
	cases := []validationCase{
		{name: "subject binding with types omitted remains admitted", shouldAdmit: true,
			mutate: canonical(grant(nil, subjectBinding("workload")))},
		{name: "claim binding with [wag] is admitted", shouldAdmit: true,
			mutate: canonical(withTenant(grant(wagTypes, roles)))},
		{name: "claim binding with [wag] on legacy jwtBearerGrant is admitted", shouldAdmit: true,
			mutate: legacy(withTenant(grant(wagTypes, roles)))},
		{name: "subject binding with [wag] is admitted", shouldAdmit: true,
			mutate: canonical(withTenant(grant(wagTypes, subjectBinding("workload"))))},
		{name: "two claim bindings with the same claim are admitted", shouldAdmit: true,
			mutate: canonical(withTenant(grant(wagTypes, roles, roles)))},
		{name: "binding with neither subject nor claim is refused", errMatch: "exactly one of subject or claim",
			mutate: canonical(withTenant(grant(wagTypes, mcpv1beta1.JWTBearerSubjectBinding{AllowedResources: resources})))},
		{name: "binding with both subject and claim is refused", errMatch: "exactly one of subject or claim",
			mutate: canonical(withTenant(grant(wagTypes, both)))},
		{name: "claim binding with types omitted is refused", errMatch: "claim bindings require acceptedAssertionTypes",
			mutate: canonical(grant(nil, roles))},
		{name: "claim binding with [jwt_bearer] is refused", errMatch: "claim bindings require acceptedAssertionTypes",
			mutate: canonical(grant([]mcpv1beta1.JWTBearerAssertionType{mcpv1beta1.JWTBearerAssertionTypeJWTBearer}, roles))},
		{name: "claim binding with [jwt_bearer, wag] is refused", errMatch: "claim bindings require acceptedAssertionTypes",
			mutate: canonical(withSingleTenant(grant(wagJWTBearer, roles)))},
		{name: "reserved claim name sub is refused", errMatch: "claim name is reserved",
			mutate: canonical(withTenant(grant(wagTypes, claimBinding("sub", "workload"))))},
		{name: "reserved claim name nickname is refused", errMatch: "claim name is reserved",
			mutate: canonical(withTenant(grant(wagTypes, claimBinding("nickname", "workload"))))},
		{name: "claim name with trailing white space is refused", errMatch: "claim name must not have leading or trailing white space",
			mutate: canonical(withTenant(grant(wagTypes, claimBinding("roles ", "workload"))))},
		{name: "unknown assertion type is refused", errMatch: `Unsupported value: "wag2"`,
			mutate: canonical(grant([]mcpv1beta1.JWTBearerAssertionType{"wag2"}, subjectBinding("workload")))},
		{name: "duplicate subjects are refused", errMatch: "must not contain duplicate subjects",
			mutate: canonical(grant(nil, subjectBinding("workload"), subjectBinding("workload")))},
		{name: "binding with scopes and [wag] is admitted", shouldAdmit: true,
			mutate: canonical(withTenant(grant(wagTypes, scopedBinding("tickets:read", "comments:write"))))},
		{name: "empty claim name is refused", errMatch: "should be at least 1 chars long",
			mutate: canonical(withTenant(grant(wagTypes, claimBinding("", "databases-team"))))},
	}

	// Tenancy rules: one accepted and one refused row per rule, on both paths.
	reservedTenant := withTenant(grant(wagTypes, subjectBinding("workload")))
	reservedTenant.TenantClaim.Name = "sub"
	paddedTenant := withTenant(grant(wagTypes, subjectBinding("workload")))
	paddedTenant.TenantClaim.Name = " tenant"
	emptyTenantValue := withTenant(grant(wagTypes, subjectBinding("workload")))
	emptyTenantValue.TenantClaim.Value = ""
	bothTenancy := withSingleTenant(withTenant(grant(wagTypes, subjectBinding("workload"))))
	tenantClaimJWTBearerWAG := withTenant(grant(wagJWTBearer, subjectBinding("workload")))
	tenantClaimNoTypes := withTenant(grant(nil, subjectBinding("workload")))
	singleNoWAG := withSingleTenant(grant([]mcpv1beta1.JWTBearerAssertionType{
		mcpv1beta1.JWTBearerAssertionTypeJWTBearer}, subjectBinding("workload")))
	singleNoTypes := withSingleTenant(grant(nil, subjectBinding("workload")))
	mixedWithAudiences := withSingleTenant(grant(wagJWTBearer, subjectBinding("workload")))
	mixedWithAudiences.AcceptedAudiences = []string{"https://auth.example.com"}
	wagOnlyWithAudiences := withTenant(grant(wagTypes, subjectBinding("workload")))
	wagOnlyWithAudiences.AcceptedAudiences = []string{"https://auth.example.com"}
	for _, group := range [][]validationCase{
		bothPaths("wag with tenantClaim is admitted", withTenant(grant(wagTypes, subjectBinding("workload"))), true, ""),
		bothPaths("wag with singleTenantIssuer is admitted", withSingleTenant(grant(wagTypes, subjectBinding("workload"))), true, ""),
		bothPaths("[jwt_bearer, wag] with singleTenantIssuer is admitted",
			withSingleTenant(grant(wagJWTBearer, subjectBinding("workload"))), true, ""),
		bothPaths("a claim binding on a different claim than tenantClaim is admitted", withTenant(grant(wagTypes, roles)), true, ""),
		bothPaths("a tenantClaim value may repeat as a binding value of another claim",
			withTenant(grant(wagTypes, claimBinding("roles", "acme"))), true, ""),
		bothPaths("wag without tenantClaim or singleTenantIssuer is refused", grant(wagTypes, subjectBinding("workload")), false,
			"acceptedAssertionTypes lists wag, so set tenantClaim"),
		bothPaths("[jwt_bearer, wag] without tenancy is refused", grant(wagJWTBearer, subjectBinding("workload")), false,
			"acceptedAssertionTypes lists wag, so set tenantClaim"),
		bothPaths("tenantClaim with singleTenantIssuer is refused", bothTenancy, false,
			"tenantClaim and singleTenantIssuer are mutually exclusive"),
		bothPaths("tenantClaim with [jwt_bearer, wag] is refused", tenantClaimJWTBearerWAG, false,
			`tenantClaim requires acceptedAssertionTypes to be exactly ["wag"]`),
		bothPaths("tenantClaim with types omitted is refused", tenantClaimNoTypes, false,
			`tenantClaim requires acceptedAssertionTypes to be exactly ["wag"]`),
		bothPaths("singleTenantIssuer without wag is refused", singleNoWAG, false,
			"singleTenantIssuer requires wag in acceptedAssertionTypes"),
		bothPaths("singleTenantIssuer with types omitted is refused", singleNoTypes, false,
			"singleTenantIssuer requires wag in acceptedAssertionTypes"),
		bothPaths("[jwt_bearer, wag] with acceptedAudiences is refused", mixedWithAudiences, false,
			"acceptedAudiences must be omitted or empty when acceptedAssertionTypes lists both jwt_bearer and wag"),
		bothPaths("[wag] alone with acceptedAudiences is admitted", wagOnlyWithAudiences, true, ""),
		bothPaths("a reserved tenantClaim name is refused", reservedTenant, false, "claim name is reserved"),
		bothPaths("a tenantClaim name with leading white space is refused", paddedTenant, false,
			"claim name must not have leading or trailing white space"),
		bothPaths("an empty tenantClaim value is refused", emptyTenantValue, false, "should be at least 1 chars long"),
	} {
		cases = append(cases, group...)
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

	It("refuses an empty scopes list on a binding", func() {
		config := baseConfig("wag-cel-empty-scopes")
		canonical(withTenant(grant(wagTypes, claimBinding("roles", "databases-team"))))(config.Spec.EmbeddedAuthServer)
		raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(config)
		Expect(err).NotTo(HaveOccurred())
		policies, found, err := unstructured.NestedSlice(raw, "spec", "embeddedAuthServer", "inboundGrants", "jwtBearer", "issuerPolicies")
		Expect(err).NotTo(HaveOccurred())
		Expect(found).To(BeTrue())
		bindings := policies[0].(map[string]any)["subjectBindings"].([]any)
		bindings[0].(map[string]any)["scopes"] = []any{}
		Expect(unstructured.SetNestedSlice(raw, policies, "spec", "embeddedAuthServer", "inboundGrants", "jwtBearer", "issuerPolicies")).To(Succeed())

		u := &unstructured.Unstructured{Object: raw}
		u.SetGroupVersionKind(mcpv1beta1.GroupVersion.WithKind("MCPExternalAuthConfig"))
		err = k8sClient.Create(ctx, u)
		Expect(err).To(HaveOccurred())
		Expect(err.Error()).To(ContainSubstring("should have at least 1 items"))
		Expect(err.Error()).To(ContainSubstring("subjectBindings[0].scopes"))
	})

	It("reconciles a WAG claim-binding config to Valid=True", func() {
		name := "wag-cel-reconciles-valid"
		config := baseConfig(name)
		canonical(withTenant(grant(wagTypes, claimBinding("roles", "databases-team"))))(config.Spec.EmbeddedAuthServer)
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
