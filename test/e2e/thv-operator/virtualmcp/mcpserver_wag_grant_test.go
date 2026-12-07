// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package virtualmcp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1/v1beta1test"
	"github.com/stacklok/toolhive/test/e2e"
	"github.com/stacklok/toolhive/test/e2e/images"
)

var _ = ginkgo.Describe("MCPExternalAuthConfig WAG grant", ginkgo.Label("wag"), ginkgo.Ordered, func() {
	const (
		timeout      = 5 * time.Minute
		pollInterval = 2 * time.Second
	)

	var (
		suffix, serverName, authConfigName, oidcName, oidcConfigName string
		hmacSecretName, signingKeySecretName                         string
		serverIssuer, oidcIssuer, resource                           string
		oidcLocalPort                                                int
		oidcCleanupFn, oidcPortForwardCleanup                        func()
	)

	redeem := func(endpoint, assertion string) (int, []byte) {
		return requestJWTBearerGrant(endpoint, assertion, resource)
	}

	ginkgo.BeforeAll(func() {
		suffix = fmt.Sprintf("%d-%d", ginkgo.GinkgoParallelProcess(), time.Now().UnixNano())
		serverName = "e2e-wag-server-" + suffix
		authConfigName = "e2e-wag-auth-" + suffix
		oidcName = "e2e-wag-oidc-" + suffix
		oidcConfigName = "e2e-wag-oidccfg-" + suffix
		hmacSecretName = "e2e-wag-hmac-" + suffix
		signingKeySecretName = "e2e-wag-key-" + suffix
		serverIssuer = fmt.Sprintf("https://mcp-%s-proxy.%s.svc.cluster.local:8080", serverName, defaultNamespace)
		// A WAG's aud is the AS issuer, and the AS refuses a WAG policy whose
		// issuer is also an allowed resource, so the resource is a separate URL.
		resource = serverIssuer + "/mcp"

		createAuthServerKeySecrets(signingKeySecretName, hmacSecretName)

		oidcIssuer, _, oidcCleanupFn = DeployParameterizedOIDCServer(ctx, k8sClient, oidcName, defaultNamespace, timeout, pollInterval)
		var err error
		oidcLocalPort, oidcPortForwardCleanup, err = startRateLimitServicePortForward(oidcName, 80)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		ginkgo.By("creating an MCPOIDCConfig trusting the embedded auth server's own issuer")
		gomega.Expect(k8sClient.Create(ctx, &mcpv1beta1.MCPOIDCConfig{
			ObjectMeta: metav1.ObjectMeta{Name: oidcConfigName, Namespace: defaultNamespace},
			Spec: mcpv1beta1.MCPOIDCConfigSpec{
				Type: mcpv1beta1.MCPOIDCConfigTypeInline,
				Inline: &mcpv1beta1.InlineOIDCSharedConfig{
					Issuer:             serverIssuer,
					JWKSAllowPrivateIP: true,
				},
			},
		})).To(gomega.Succeed())

		ginkgo.By("creating a grant-only MCPExternalAuthConfig that accepts WAGs from the agent platform")
		gomega.Expect(k8sClient.Create(ctx, &mcpv1beta1.MCPExternalAuthConfig{
			ObjectMeta: metav1.ObjectMeta{Name: authConfigName, Namespace: defaultNamespace},
			Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
				Type: mcpv1beta1.ExternalAuthTypeEmbeddedAuthServer,
				EmbeddedAuthServer: wagEmbeddedAuthServer(serverIssuer, oidcIssuer,
					signingKeySecretName, hmacSecretName, resource),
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
		}
		gomega.Expect(k8sClient.Create(ctx, server)).To(gomega.Succeed())
		gomega.Eventually(func() mcpv1beta1.MCPServerPhase {
			server := &mcpv1beta1.MCPServer{}
			gomega.Expect(k8sClient.Get(ctx, types.NamespacedName{Name: serverName, Namespace: defaultNamespace}, server)).To(gomega.Succeed())
			return server.Status.Phase
		}, timeout, pollInterval).Should(gomega.Equal(mcpv1beta1.MCPServerPhaseReady))
	})

	ginkgo.AfterAll(func() {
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

	// startProxy port-forwards to the proxy and waits for /mcp so that the
	// 30 s assertions are not spent on backend warm-up.
	startProxy := func() string {
		ginkgo.GinkgoHelper()
		port, cleanup, err := startRateLimitServicePortForward("mcp-"+serverName+"-proxy", 8080)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		ginkgo.DeferCleanup(cleanup)
		endpoint := fmt.Sprintf("http://localhost:%d", port)
		requireMCPRouteReachable(endpoint, timeout, pollInterval, "the proxy's /mcp route must be reachable before minting an assertion")
		return endpoint
	}

	ginkgo.It("issues tokens to two previously unseen agents", func() {
		endpoint := startProxy()

		agentA := "wag-agent-" + suffix + "-a"
		agentB := "wag-agent-" + suffix + "-b"

		ginkgo.By("redeeming a WAG for agent a, whose roles claim is an array")
		assertionA := mintAssertion(oidcLocalPort, wagParams(agentA, serverIssuer, "jti-"+suffix+"-a",
			map[string]any{"roles": []string{"databases-team"}, "nickname": "agent-a"}))
		claimsA := requireWAGSuccessToken(requireRedeemedToken(endpoint, assertionA, resource), agentA, oidcIssuer, resource)
		gomega.Expect(claimsA).NotTo(gomega.HaveKey("nickname"))

		ginkgo.By("redeeming a WAG for agent b, whose roles claim is a string")
		assertionB := mintAssertion(oidcLocalPort, wagParams(agentB, serverIssuer, "jti-"+suffix+"-b",
			map[string]any{"roles": "databases-team"}))
		requireWAGSuccessToken(requireRedeemedToken(endpoint, assertionB, resource), agentB, oidcIssuer, resource)

		ginkgo.By("using fresh agent b WAGs for a real MCP call through the proxy")
		mcpURL := endpoint + "/mcp"
		rawClient, err := e2e.NewRawMCPClient(30 * time.Second)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		// Each attempt mints and redeems a fresh WAG, because the issued token
		// expires with its 30 s assertion. A failed mint or redemption returns an
		// error so the attempt retries instead of failing the spec.
		var sessionID string
		attempt := 0
		gomega.Eventually(func() error {
			attempt++
			attemptToken, redeemErr := tryRedeemWAG(oidcLocalPort, endpoint, resource, agentB, serverIssuer,
				fmt.Sprintf("jti-%s-b-call-%d", suffix, attempt), map[string]any{"roles": "databases-team"})
			if redeemErr != nil {
				return redeemErr
			}
			id, initErr := legacySessionInit(rawClient, mcpURL, "wag-e2e", bearerHeader(attemptToken))
			if initErr == nil {
				sessionID = id
			}
			return initErr
		}, timeout, pollInterval).Should(gomega.Succeed())

		// Tokens live only as long as their assertion; the session binds issuer and subject, not the token.
		token := redeemWAGForToken(oidcLocalPort, endpoint, resource, agentB, serverIssuer,
			"jti-"+suffix+"-b-call-fresh", map[string]any{"roles": "databases-team"})
		toolResp, err := legacySessionCallTool(rawClient, mcpURL, sessionID, "echo",
			map[string]any{"input": "wage2e"}, bearerHeader(token))
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(dualEraEchoErr(toolResp, "wage2e", "")).To(gomega.Succeed())

		ginkgo.By("refusing the same MCP request without a token")
		_, err = legacySessionInit(rawClient, mcpURL, "wag-e2e-anon", map[string]string{"Accept": "application/json, text/event-stream"})
		gomega.Expect(err).To(gomega.MatchError(gomega.ContainSubstring("status 401")))
	})

	ginkgo.It("refuses an agent whose claims match no binding with invalid_target and resource_denied", func() {
		endpoint := startProxy()

		assertion := mintAssertion(oidcLocalPort, wagParams("wag-agent-"+suffix+"-other", serverIssuer,
			"jti-"+suffix+"-other", map[string]any{"roles": []string{"other-team"}}))
		status, body := redeem(endpoint, assertion)
		gomega.Expect(status).To(gomega.Equal(http.StatusBadRequest), string(body))
		gomega.Expect(decodeOAuthError(body)).To(gomega.Equal("invalid_target"))
		gomega.Expect(decodeOAuthErrorDescription(body)).To(gomega.HavePrefix("resource_denied"))
	})

	ginkgo.It("refuses replay of a WAG with invalid_grant", func() {
		endpoint := startProxy()

		assertion := mintAssertion(oidcLocalPort, wagParams("wag-agent-"+suffix+"-replay", serverIssuer,
			"jti-"+suffix+"-replay", map[string]any{"roles": []string{"databases-team"}}))
		status, body := redeem(endpoint, assertion)
		gomega.Expect(status).To(gomega.Equal(http.StatusOK), string(body))
		status, body = redeem(endpoint, assertion)
		gomega.Expect(status).To(gomega.Equal(http.StatusBadRequest), string(body))
		gomega.Expect(decodeOAuthError(body)).To(gomega.Equal("invalid_grant"))
		gomega.Expect(decodeOAuthErrorDescription(body)).To(
			gomega.Equal("invalid_assertion: The JWT bearer assertion has already been used."))
	})

	ginkgo.It("refuses a WAG for another tenant with invalid_grant and does not consume it", func() {
		endpoint := startProxy()

		jti := "jti-" + suffix + "-tenant"
		agent := "wag-agent-" + suffix + "-tenant"
		roles := []string{"databases-team"}

		ginkgo.By("redeeming a WAG whose tenant claim names another tenant")
		wrong := mintAssertion(oidcLocalPort, wagParams(agent, serverIssuer, jti,
			map[string]any{"roles": roles, "tenant": "other-tenant"}))
		status, body := redeem(endpoint, wrong)
		gomega.Expect(status).To(gomega.Equal(http.StatusBadRequest), string(body))
		gomega.Expect(decodeOAuthError(body)).To(gomega.Equal("invalid_grant"))
		// The wrong-tenant refusal deliberately matches an issuer that is not
		// enabled, so it does not reveal which tenants exist.
		gomega.Expect(decodeOAuthErrorDescription(body)).To(
			gomega.Equal("invalid_assertion: The WAG assertion issuer is not enabled for this grant."))

		ginkgo.By("redeeming a WAG with the same jti and the right tenant")
		right := mintAssertion(oidcLocalPort, wagParams(agent, serverIssuer, jti,
			map[string]any{"roles": roles}))
		status, body = redeem(endpoint, right)
		gomega.Expect(status).To(gomega.Equal(http.StatusOK), string(body))
	})

	ginkgo.It("refuses a WAG with a multi-valued aud", func() {
		endpoint := startProxy()

		assertion := mintAssertion(oidcLocalPort, wagParams("wag-agent-"+suffix+"-multiaud", serverIssuer,
			"jti-"+suffix+"-multiaud", map[string]any{
				"roles": []string{"databases-team"},
				"aud":   []string{serverIssuer, "https://other-as.e2e.example"},
			}))
		status, body := redeem(endpoint, assertion)
		gomega.Expect(status).To(gomega.Equal(http.StatusBadRequest), string(body))
		gomega.Expect(decodeOAuthError(body)).To(gomega.Equal("invalid_grant"))
		gomega.Expect(decodeOAuthErrorDescription(body)).To(
			gomega.Equal("invalid_assertion: The WAG assertion aud must name exactly one audience."))
	})

	ginkgo.It("refuses a plain JWT-bearer assertion from an issuer that accepts only WAGs", func() {
		endpoint := startProxy()

		params := wagParams("wag-agent-"+suffix+"-plain", tokenEndpointAudience(serverIssuer), "jti-"+suffix+"-plain",
			map[string]any{"roles": []string{"databases-team"}})
		params.Del("typ")
		status, body := redeem(endpoint, mintAssertion(oidcLocalPort, params))
		gomega.Expect(status).To(gomega.Equal(http.StatusBadRequest), string(body))
		gomega.Expect(decodeOAuthError(body)).To(gomega.Equal("invalid_grant"))
		gomega.Expect(decodeOAuthErrorDescription(body)).To(
			gomega.Equal("invalid_assertion: The JWT bearer assertion issuer is not enabled for this grant."))
	})
})

// wagTestTenant is the tenant value every WAG policy in these specs requires.
const wagTestTenant = "e2e-tenant"

// tryWAGParams returns mock-issuer params for a WAG: typ oauth-wag+jwt, the
// given claims object, sub, aud, jti, iat=now and exp=now+30s. The claims gain
// "tenant": wagTestTenant unless the caller sets "tenant". It returns an
// error, so it is safe inside Eventually loops.
func tryWAGParams(subject, audience, jti string, claims map[string]any) (url.Values, error) {
	if _, ok := claims["tenant"]; !ok {
		withTenant := make(map[string]any, len(claims)+1)
		for k, v := range claims {
			withTenant[k] = v
		}
		withTenant["tenant"] = wagTestTenant
		claims = withTenant
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	return url.Values{
		"typ":     {"oauth-wag+jwt"},
		"subject": {subject},
		"aud":     {audience},
		"jti":     {jti},
		"iat":     {fmt.Sprintf("%d", now.Unix())},
		"exp":     {fmt.Sprintf("%d", now.Add(30*time.Second).Unix())},
		"claims":  {string(claimsJSON)},
	}, nil
}

// wagParams is tryWAGParams that fails the spec on error.
func wagParams(subject, audience, jti string, claims map[string]any) url.Values {
	ginkgo.GinkgoHelper()
	params, err := tryWAGParams(subject, audience, jti, claims)
	gomega.Expect(err).NotTo(gomega.HaveOccurred())
	return params
}

// wagEmbeddedAuthServer returns the embedded auth server config shared by the
// MCPServer and vMCP WAG specs: it trusts the mock agent platform and accepts
// only WAGs of tenant wagTestTenant whose roles claim is databases-team, for
// resource.
func wagEmbeddedAuthServer(
	issuer, oidcIssuer, signingKeySecretName, hmacSecretName, resource string,
) *mcpv1beta1.EmbeddedAuthServerConfig {
	return &mcpv1beta1.EmbeddedAuthServerConfig{
		Issuer:                        issuer,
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
					SubjectBindings: []mcpv1beta1.JWTBearerSubjectBinding{{
						Claim:            &mcpv1beta1.JWTBearerClaimMatch{Name: "roles", Value: "databases-team"},
						AllowedResources: []string{resource},
					}},
				},
			}},
		}},
	}
}

// requireWAGSuccessToken checks the claims every successful WAG redemption
// must carry and returns the decoded claims.
func requireWAGSuccessToken(token, agentSub, oidcIssuer, resource string) map[string]any {
	ginkgo.GinkgoHelper()
	claims := decodeUnverifiedJWTClaims(token)
	gomega.Expect(claims["aud"]).To(gomega.ConsistOf(resource))
	gomega.Expect(claims["sub"]).To(gomega.Equal(oidcIssuer + "#" + agentSub))
	clientID, ok := claims["client_id"].(string)
	gomega.Expect(ok).To(gomega.BeTrue(), "client_id claim must be a string: %#v", claims["client_id"])
	gomega.Expect(clientID).To(gomega.HavePrefix("synthetic:"))
	gomega.Expect(claims["https://toolhive.dev/no_upstream_session"]).To(gomega.BeTrue())
	gomega.Expect(claims).NotTo(gomega.HaveKey("roles"),
		"platform claims must not be copied into the issued token")
	return claims
}

// tryRedeemWAG mints a WAG for subject and redeems it at endpoint for
// resource, returning the issued access token or the first error. The issued
// token expires with the 30 s assertion, so callers that retry over minutes
// call this once per attempt with a fresh jti.
func tryRedeemWAG(
	oidcLocalPort int, endpoint, resource, subject, audience, jti string, claims map[string]any,
) (string, error) {
	params, err := tryWAGParams(subject, audience, jti, claims)
	if err != nil {
		return "", err
	}
	assertion, err := tryMintAssertion(oidcLocalPort, params)
	if err != nil {
		return "", err
	}
	return redeemForToken(endpoint, assertion, resource)
}

// redeemWAGForToken is tryRedeemWAG that fails the spec on error; use it only
// outside retry loops.
func redeemWAGForToken(
	oidcLocalPort int, endpoint, resource, subject, audience, jti string, claims map[string]any,
) string {
	ginkgo.GinkgoHelper()
	token, err := tryRedeemWAG(oidcLocalPort, endpoint, resource, subject, audience, jti, claims)
	gomega.Expect(err).NotTo(gomega.HaveOccurred())
	return token
}

// decodeOAuthErrorDescription extracts the RFC 6749 "error_description" field
// from an OAuth token endpoint error response.
func decodeOAuthErrorDescription(body []byte) string {
	ginkgo.GinkgoHelper()
	var oauthErr struct {
		Description string `json:"error_description"`
	}
	gomega.Expect(json.Unmarshal(body, &oauthErr)).To(gomega.Succeed(), "error body: %s", body)
	return oauthErr.Description
}
