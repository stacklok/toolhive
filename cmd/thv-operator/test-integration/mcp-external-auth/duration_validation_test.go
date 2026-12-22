// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"time"

	. "github.com/onsi/ginkgo/v2"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/test-integration/testutil"
)

// A metav1.Duration the operator cannot decode makes its list of every
// MCPExternalAuthConfig fail; the string-typed durations are parsed at
// reconcile. Both must refuse values Go cannot parse at admission.
// maxAssertionAge stands for the fields whose CEL rule sits on the parent
// object, and accessTokenLifespan for the string-typed fields.
var _ = Describe("Duration field admission for MCPExternalAuthConfig", Label("k8s", "cel", "validation"), func() {
	env := func() (context.Context, client.Client) { return ctx, k8sClient }
	gvk := mcpv1beta1.GroupVersion.WithKind("MCPExternalAuthConfig")

	embedded := func(name string) client.Object {
		return &mcpv1beta1.MCPExternalAuthConfig{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
				Type: mcpv1beta1.ExternalAuthTypeEmbeddedAuthServer,
				EmbeddedAuthServer: &mcpv1beta1.EmbeddedAuthServerConfig{
					Issuer: "https://auth.example.com",
					UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{{
						Name:       "upstream",
						Type:       mcpv1beta1.UpstreamProviderTypeOIDC,
						OIDCConfig: &mcpv1beta1.OIDCUpstreamConfig{IssuerURL: "https://upstream.example.com", ClientID: "client-id"},
					}},
					TrustedIssuers: []mcpv1beta1.TrustedIssuerConfig{{
						IssuerURL: "https://issuer.example.com",
						JWTBearerGrant: &mcpv1beta1.JWTBearerGrantConfig{
							MaxAssertionAge: &metav1.Duration{Duration: time.Minute},
							SubjectBindings: []mcpv1beta1.JWTBearerSubjectBinding{{
								Subject:          "external-subject",
								AllowedResources: []string{"https://mcp.example.com"},
							}},
						},
					}},
					TokenLifespans: &mcpv1beta1.TokenLifespanConfig{AccessTokenLifespan: "1h"},
				},
			},
		}
	}

	embeddedAt := func(path ...any) []any { return append([]any{"spec", "embeddedAuthServer"}, path...) }

	for _, f := range []testutil.DurationField{
		{
			Name: "max-assertion-age", GVK: gvk, Base: embedded,
			Path:    embeddedAt("trustedIssuers", 0, "jwtBearerGrant", "maxAssertionAge"),
			Invalid: []string{"0s"},
		},
		{
			Name: "access-token-lifespan", GVK: gvk, Base: embedded,
			Path: embeddedAt("tokenLifespans", "accessTokenLifespan"),
		},
	} {
		testutil.DescribeDurationField(f, env)
	}
})
