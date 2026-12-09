// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package virtualmcp

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1/v1beta1test"
	"github.com/stacklok/toolhive/test/e2e/images"
)

var _ = ginkgo.Describe("MCPExternalAuthConfig WAG binding scopes", ginkgo.Label("wag"), ginkgo.Ordered, func() {
	const (
		timeout      = 5 * time.Minute
		pollInterval = 2 * time.Second
	)

	var (
		suffix, serverName, authConfigName, oidcName, oidcConfigName   string
		hmacSecretName, signingKeySecretName                           string
		serverIssuer, oidcIssuer, resource                             string
		endpoint                                                       string
		oidcLocalPort                                                  int
		oidcCleanupFn, oidcPortForwardCleanup, proxyPortForwardCleanup func()
	)

	redeem := func(assertion, scope string) (int, []byte) {
		return requestJWTBearerGrantWithScope(endpoint, assertion, resource, scope)
	}

	ginkgo.BeforeAll(func() {
		suffix = fmt.Sprintf("%d-%d", ginkgo.GinkgoParallelProcess(), time.Now().UnixNano())
		serverName = "e2e-wagsc-server-" + suffix
		authConfigName = "e2e-wagsc-auth-" + suffix
		oidcName = "e2e-wagsc-oidc-" + suffix
		oidcConfigName = "e2e-wagsc-oidccfg-" + suffix
		hmacSecretName = "e2e-wagsc-hmac-" + suffix
		signingKeySecretName = "e2e-wagsc-key-" + suffix
		serverIssuer = fmt.Sprintf("https://mcp-%s-proxy.%s.svc.cluster.local:8080", serverName, defaultNamespace)
		// A WAG's aud is the AS issuer, and the AS refuses a WAG policy whose
		// issuer is also an allowed resource, so the resource is a separate URL.
		resource = serverIssuer + "/mcp"

		privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: signingKeySecretName, Namespace: defaultNamespace},
			Data: map[string][]byte{"private-key": pem.EncodeToMemory(&pem.Block{
				Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
			})},
		})).To(gomega.Succeed())
		hmac := make([]byte, 32)
		_, err = rand.Read(hmac)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: hmacSecretName, Namespace: defaultNamespace},
			Data:       map[string][]byte{"hmac": hmac},
		})).To(gomega.Succeed())

		oidcIssuer, _, oidcCleanupFn = DeployParameterizedOIDCServer(ctx, k8sClient, oidcName, defaultNamespace, timeout, pollInterval)
		oidcLocalPort, oidcPortForwardCleanup, err = startRateLimitServicePortForward(oidcName, 80)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		ginkgo.By("creating an MCPOIDCConfig trusting the embedded auth server's own issuer")
		gomega.Expect(k8sClient.Create(ctx, &mcpv1beta1.MCPOIDCConfig{
			ObjectMeta: metav1.ObjectMeta{Name: oidcConfigName, Namespace: defaultNamespace},
			Spec: mcpv1beta1.MCPOIDCConfigSpec{
				Type: mcpv1beta1.MCPOIDCConfigTypeInline,
				Inline: &mcpv1beta1.InlineOIDCSharedConfig{
					Issuer:             serverIssuer,
					JWKSURL:            serverIssuer + "/.well-known/jwks.json",
					InsecureAllowHTTP:  true,
					JWKSAllowPrivateIP: true,
				},
			},
		})).To(gomega.Succeed())

		ginkgo.By("creating a grant-only MCPExternalAuthConfig that accepts WAGs from the agent platform")
		gomega.Expect(k8sClient.Create(ctx, &mcpv1beta1.MCPExternalAuthConfig{
			ObjectMeta: metav1.ObjectMeta{Name: authConfigName, Namespace: defaultNamespace},
			Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
				Type: mcpv1beta1.ExternalAuthTypeEmbeddedAuthServer,
				EmbeddedAuthServer: &mcpv1beta1.EmbeddedAuthServerConfig{
					Issuer:                        serverIssuer,
					SigningKeySecretRefs:          []mcpv1beta1.SecretKeyRef{{Name: signingKeySecretName, Key: "private-key"}},
					HMACSecretRefs:                []mcpv1beta1.SecretKeyRef{{Name: hmacSecretName, Key: "hmac"}},
					DisableUpstreamTokenInjection: true,
					TrustedIssuers: []mcpv1beta1.TrustedIssuerConfig{{
						Name:              "agent-platform",
						IssuerURL:         oidcIssuer,
						JWKSURL:           oidcIssuer + "/jwks",
						InsecureAllowHTTP: true,
						AllowPrivateIPs:   true,
					}},
					InboundGrants: &mcpv1beta1.InboundGrantsConfig{JWTBearer: &mcpv1beta1.JWTBearerInboundGrantConfig{
						IssuerPolicies: []mcpv1beta1.JWTBearerIssuerPolicyConfig{{
							IssuerRef: "agent-platform",
							JWTBearerGrantConfig: mcpv1beta1.JWTBearerGrantConfig{
								MaxAssertionAge:        &metav1.Duration{Duration: time.Minute},
								AcceptedAssertionTypes: []mcpv1beta1.JWTBearerAssertionType{mcpv1beta1.JWTBearerAssertionTypeWAG},
								TenantClaim:            &mcpv1beta1.JWTBearerClaimMatch{Name: "tenant", Value: wagTestTenant},
								SubjectBindings: []mcpv1beta1.JWTBearerSubjectBinding{
									{
										Claim:            &mcpv1beta1.JWTBearerClaimMatch{Name: "roles", Value: "databases-team"},
										AllowedResources: []string{resource},
										Scopes:           []string{"tickets:read", "comments:write"},
									},
									{
										Claim:            &mcpv1beta1.JWTBearerClaimMatch{Name: "roles", Value: "closers"},
										AllowedResources: []string{resource},
										Scopes:           []string{"tickets:close"},
									},
								},
							},
						}},
					}},
				},
			},
		})).To(gomega.Succeed())

		ginkgo.By("deploying an MCPServer proxy using the external auth configuration")
		server := v1beta1test.NewMCPServer(serverName, defaultNamespace,
			v1beta1test.WithImage(images.YardstickServerImage),
			v1beta1test.WithTransport("streamable-http"),
			v1beta1test.WithProxyPort(8080),
			v1beta1test.WithMCPPort(8080),
			v1beta1test.WithAuthServerRef("MCPExternalAuthConfig", authConfigName),
		)
		server.Spec.OIDCConfigRef = &mcpv1beta1.MCPOIDCConfigReference{
			Name:        oidcConfigName,
			Audience:    resource,
			ResourceURL: resource,
			Scopes:      []string{"openid", "offline_access", "tickets:read", "comments:write", "tickets:close"},
		}
		gomega.Expect(k8sClient.Create(ctx, server)).To(gomega.Succeed())
		gomega.Eventually(func() mcpv1beta1.MCPServerPhase {
			server := &mcpv1beta1.MCPServer{}
			gomega.Expect(k8sClient.Get(ctx, types.NamespacedName{Name: serverName, Namespace: defaultNamespace}, server)).To(gomega.Succeed())
			return server.Status.Phase
		}, timeout, pollInterval).Should(gomega.Equal(mcpv1beta1.MCPServerPhaseReady))

		// One port-forward serves every spec. Waiting on /mcp here keeps the
		// 30 s assertions from being spent on backend warm-up.
		var port int
		port, proxyPortForwardCleanup, err = startRateLimitServicePortForward("mcp-"+serverName+"-proxy", 8080)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		endpoint = fmt.Sprintf("http://localhost:%d", port)
		requireMCPRouteReachable(endpoint,
			"the proxy's /mcp route must be reachable before minting an assertion")
	})

	ginkgo.AfterAll(func() {
		if proxyPortForwardCleanup != nil {
			proxyPortForwardCleanup()
		}
		_ = k8sClient.Delete(ctx, v1beta1test.NewMCPServer(serverName, defaultNamespace))
		_ = k8sClient.Delete(ctx, &mcpv1beta1.MCPExternalAuthConfig{ObjectMeta: metav1.ObjectMeta{Name: authConfigName, Namespace: defaultNamespace}})
		_ = k8sClient.Delete(ctx, &mcpv1beta1.MCPOIDCConfig{ObjectMeta: metav1.ObjectMeta{Name: oidcConfigName, Namespace: defaultNamespace}})
		for _, name := range []string{hmacSecretName, signingKeySecretName} {
			_ = k8sClient.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: defaultNamespace}})
		}
		if oidcPortForwardCleanup != nil {
			oidcPortForwardCleanup()
		}
		if oidcCleanupFn != nil {
			oidcCleanupFn()
		}
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(k8sClient.Get(ctx, types.NamespacedName{Name: serverName, Namespace: defaultNamespace}, &mcpv1beta1.MCPServer{}))
		}, timeout, pollInterval).Should(gomega.BeTrue())
	})

	// decodeGrant checks a successful redemption and returns the response scope
	// member and the access token's scp claim.
	decodeGrant := func(agent string, status int, body []byte) (string, []string) {
		ginkgo.GinkgoHelper()
		gomega.Expect(status).To(gomega.Equal(http.StatusOK), string(body))
		var resp struct {
			AccessToken string `json:"access_token"`
			Scope       string `json:"scope"`
		}
		gomega.Expect(json.Unmarshal(body, &resp)).To(gomega.Succeed())
		tokenClaims := requireWAGSuccessToken(resp.AccessToken, agent, oidcIssuer, resource)
		return resp.Scope, scpClaim(tokenClaims)
	}

	// redeemOK mints a WAG with the given claims and redeems it, returning the
	// response scope member and the access token's scp claim.
	redeemOK := func(agent string, claims map[string]any, scope string) (string, []string) {
		ginkgo.GinkgoHelper()
		assertion := mintAssertion(oidcLocalPort, wagParams(agent, serverIssuer, "jti-"+agent, claims))
		status, body := redeem(assertion, scope)
		return decodeGrant(agent, status, body)
	}

	ginkgo.It("grants the scopes of the matching binding when no scope is requested", func() {
		scope, scp := redeemOK("wagsc-"+suffix+"-a", map[string]any{"roles": []string{"databases-team"}}, "")
		gomega.Expect(strings.Fields(scope)).To(gomega.ConsistOf("tickets:read", "comments:write"))
		gomega.Expect(scp).To(gomega.ConsistOf("tickets:read", "comments:write"))
	})

	ginkgo.It("refuses a requested scope outside the ceiling with invalid_scope", func() {
		assertion := mintAssertion(oidcLocalPort, wagParams("wagsc-"+suffix+"-b", serverIssuer,
			"jti-"+suffix+"-b", map[string]any{"roles": []string{"databases-team"}}))
		status, body := redeem(assertion, "tickets:close")
		gomega.Expect(status).To(gomega.Equal(http.StatusBadRequest), string(body))
		gomega.Expect(decodeOAuthError(body)).To(gomega.Equal("invalid_scope"))
		gomega.Expect(decodeOAuthErrorDescription(body)).To(gomega.ContainSubstring("tickets:close"))
	})

	ginkgo.It("does not consume an assertion whose redemption was refused for its scope", func() {
		agent := "wagsc-" + suffix + "-f"
		assertion := mintAssertion(oidcLocalPort, wagParams(agent, serverIssuer,
			"jti-"+suffix+"-f", map[string]any{"roles": []string{"databases-team"}}))

		status, body := redeem(assertion, "tickets:close")
		gomega.Expect(status).To(gomega.Equal(http.StatusBadRequest), string(body))
		gomega.Expect(decodeOAuthError(body)).To(gomega.Equal("invalid_scope"))

		status, body = redeem(assertion, "")
		scope, scp := decodeGrant(agent, status, body)
		gomega.Expect(strings.Fields(scope)).To(gomega.ConsistOf("tickets:read", "comments:write"))
		gomega.Expect(scp).To(gomega.ConsistOf("tickets:read", "comments:write"))
	})

	ginkgo.It("narrows the grant to the scope claim asserted by the platform", func() {
		scope, scp := redeemOK("wagsc-"+suffix+"-c",
			map[string]any{"roles": []string{"databases-team"}, "scope": "tickets:read"}, "")
		gomega.Expect(strings.Fields(scope)).To(gomega.ConsistOf("tickets:read"))
		gomega.Expect(scp).To(gomega.ConsistOf("tickets:read"))
	})

	ginkgo.It("refuses a scope claim that is not a string with invalid_grant", func() {
		assertion := mintAssertion(oidcLocalPort, wagParams("wagsc-"+suffix+"-d", serverIssuer,
			"jti-"+suffix+"-d", map[string]any{"roles": []string{"databases-team"}, "scope": []string{"tickets:read"}}))
		status, body := redeem(assertion, "")
		gomega.Expect(status).To(gomega.Equal(http.StatusBadRequest), string(body))
		gomega.Expect(decodeOAuthError(body)).To(gomega.Equal("invalid_grant"))
		gomega.Expect(decodeOAuthErrorDescription(body)).To(gomega.HavePrefix("invalid_assertion"))
		gomega.Expect(decodeOAuthErrorDescription(body)).To(gomega.ContainSubstring("scope claim must be a string"))
	})

	ginkgo.It("grants the union of the scopes of every matching binding", func() {
		scope, scp := redeemOK("wagsc-"+suffix+"-e",
			map[string]any{"roles": []string{"databases-team", "closers"}}, "")
		gomega.Expect(strings.Fields(scope)).To(gomega.ConsistOf("tickets:read", "comments:write", "tickets:close"))
		gomega.Expect(scp).To(gomega.ConsistOf("tickets:read", "comments:write", "tickets:close"))
	})
})

// scpClaim returns the scp claim of an access token, which the auth server
// emits as a JSON array of strings.
func scpClaim(claims map[string]any) []string {
	ginkgo.GinkgoHelper()
	v, ok := claims["scp"].([]any)
	gomega.Expect(ok).To(gomega.BeTrue(), "scp claim missing or not an array: %#v", claims["scp"])
	out := make([]string, 0, len(v))
	for _, item := range v {
		str, ok := item.(string)
		gomega.Expect(ok).To(gomega.BeTrue(), "scp entries must be strings: %#v", v)
		out = append(out, str)
	}
	return out
}
