// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package virtualmcp

import (
	"fmt"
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
	"github.com/stacklok/toolhive/test/e2e"
	"github.com/stacklok/toolhive/test/e2e/images"
)

var _ = ginkgo.Describe("VirtualMCPServer WAG grant", ginkgo.Label("wag"), ginkgo.Ordered, func() {
	const (
		timeout      = 5 * time.Minute
		pollInterval = 2 * time.Second
	)

	var (
		suffix, backendName, groupName, vmcpName, oidcConfigName, oidcName string
		hmacSecretName, signingKeySecretName                               string
		vmcpIssuer, oidcIssuer, resource                                   string
		oidcLocalPort                                                      int
		oidcCleanupFn, oidcPortForwardCleanup                              func()
	)

	ginkgo.BeforeAll(func() {
		suffix = fmt.Sprintf("%d-%d", ginkgo.GinkgoParallelProcess(), time.Now().UnixNano())
		backendName = "e2e-wag-vmcp-backend-" + suffix
		groupName = "e2e-wag-vmcp-group-" + suffix
		vmcpName = "e2e-wag-vmcp-" + suffix
		oidcConfigName = "e2e-wag-vmcp-oidccfg-" + suffix
		oidcName = "e2e-wag-vmcp-oidc-" + suffix
		hmacSecretName = "e2e-wag-vmcp-hmac-" + suffix
		signingKeySecretName = "e2e-wag-vmcp-key-" + suffix
		vmcpIssuer = fmt.Sprintf("https://vmcp-%s.%s.svc.cluster.local:4483", vmcpName, defaultNamespace)
		// A WAG's aud is the AS issuer, so the resource must be a separate URL.
		resource = vmcpIssuer + "/mcp"

		createAuthServerKeySecrets(signingKeySecretName, hmacSecretName)

		oidcIssuer, _, oidcCleanupFn = DeployParameterizedOIDCServer(ctx, k8sClient, oidcName, defaultNamespace, timeout, pollInterval)
		var err error
		oidcLocalPort, oidcPortForwardCleanup, err = startRateLimitServicePortForward(oidcName, 80)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		CreateMCPGroupAndWait(ctx, k8sClient, groupName, defaultNamespace, "WAG grant e2e group", timeout, pollInterval)
		gomega.Expect(k8sClient.Create(ctx, v1beta1test.NewMCPServer(backendName, defaultNamespace,
			v1beta1test.WithImage(images.YardstickServerImage),
			v1beta1test.WithTransport("streamable-http"),
			v1beta1test.WithProxyPort(8080),
			v1beta1test.WithMCPPort(8080),
			v1beta1test.WithMCPGroupRef(groupName),
		))).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) mcpv1beta1.MCPServerPhase {
			server := &mcpv1beta1.MCPServer{}
			g.Expect(k8sClient.Get(ctx, types.NamespacedName{Name: backendName, Namespace: defaultNamespace}, server)).To(gomega.Succeed())
			return server.Status.Phase
		}, timeout, pollInterval).Should(gomega.Equal(mcpv1beta1.MCPServerPhaseReady))

		gomega.Expect(k8sClient.Create(ctx, &mcpv1beta1.MCPOIDCConfig{
			ObjectMeta: metav1.ObjectMeta{Name: oidcConfigName, Namespace: defaultNamespace},
			Spec: mcpv1beta1.MCPOIDCConfigSpec{Type: mcpv1beta1.MCPOIDCConfigTypeInline,
				Inline: &mcpv1beta1.InlineOIDCSharedConfig{Issuer: vmcpIssuer, JWKSAllowPrivateIP: true}},
		})).To(gomega.Succeed())

		ginkgo.By("creating a VirtualMCPServer whose embedded auth server accepts WAGs from the agent platform")
		gomega.Expect(k8sClient.Create(ctx, v1beta1test.NewVirtualMCPServer(vmcpName, defaultNamespace,
			v1beta1test.WithVMCPGroupRef(groupName),
			v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{Type: "oidc", OIDCConfigRef: &mcpv1beta1.MCPOIDCConfigReference{
				Name: oidcConfigName, Audience: resource, ResourceURL: resource,
			}}),
			v1beta1test.WithVMCPAuthServerConfig(wagEmbeddedAuthServer(vmcpIssuer, oidcIssuer,
				signingKeySecretName, hmacSecretName, resource)),
		))).To(gomega.Succeed())

		WaitForVirtualMCPServerReady(ctx, k8sClient, vmcpName, defaultNamespace, timeout, pollInterval)
		WaitForCondition(ctx, k8sClient, vmcpName, defaultNamespace, mcpv1beta1.ConditionTypeAuthServerConfigValidated, "True", timeout, pollInterval)
	})

	ginkgo.AfterAll(func() {
		_ = k8sClient.Delete(ctx, v1beta1test.NewVirtualMCPServer(vmcpName, defaultNamespace))
		_ = k8sClient.Delete(ctx, v1beta1test.NewMCPServer(backendName, defaultNamespace))
		_ = k8sClient.Delete(ctx, &mcpv1beta1.MCPGroup{ObjectMeta: metav1.ObjectMeta{Name: groupName, Namespace: defaultNamespace}})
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
			return apierrors.IsNotFound(k8sClient.Get(ctx, types.NamespacedName{Name: vmcpName, Namespace: defaultNamespace}, &mcpv1beta1.VirtualMCPServer{}))
		}, timeout, pollInterval).Should(gomega.BeTrue())
	})

	ginkgo.It("issues a token to an unseen agent from the vMCP embedded auth server and serves MCP with it", func() {
		port, cleanup, err := startRateLimitServicePortForward("vmcp-"+vmcpName, 4483)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		ginkgo.DeferCleanup(cleanup)
		endpoint := fmt.Sprintf("http://localhost:%d", port)
		requireMCPRouteReachable(endpoint, timeout, pollInterval,
			"the vMCP's /mcp route must be reachable before minting an assertion")

		agent := "wag-agent-" + suffix + "-vmcp"
		initial := redeemWAGForToken(oidcLocalPort, endpoint, resource, agent, vmcpIssuer, "jti-"+suffix+"-vmcp",
			map[string]any{"roles": []string{"databases-team"}})
		requireWAGSuccessToken(initial, agent, oidcIssuer, resource)

		ginkgo.By("using fresh WAGs for a real MCP session through the vMCP")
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
			attemptToken, redeemErr := tryRedeemWAG(oidcLocalPort, endpoint, resource, agent, vmcpIssuer,
				fmt.Sprintf("jti-%s-vmcp-session-%d", suffix, attempt), map[string]any{"roles": []string{"databases-team"}})
			if redeemErr != nil {
				return redeemErr
			}
			id, initErr := legacySessionInit(rawClient, mcpURL, "wag-vmcp-e2e", bearerHeader(attemptToken))
			if initErr == nil {
				sessionID = id
			}
			return initErr
		}, timeout, pollInterval).Should(gomega.Succeed())

		// Tokens live only as long as their assertion; the session binds issuer and subject, not the token.
		token := redeemWAGForToken(oidcLocalPort, endpoint, resource, agent, vmcpIssuer,
			"jti-"+suffix+"-vmcp-fresh", map[string]any{"roles": []string{"databases-team"}})
		headers := bearerHeader(token)
		tools, err := legacySessionListTools(rawClient, mcpURL, sessionID, headers)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		var echoToolName string
		for _, name := range tools {
			if strings.Contains(name, "echo") {
				echoToolName = name
				break
			}
		}
		gomega.Expect(echoToolName).NotTo(gomega.BeEmpty(), "the backend's echo tool must be aggregated; got %v", tools)
		toolResp, err := legacySessionCallTool(rawClient, mcpURL, sessionID, echoToolName,
			map[string]any{"input": "wagvmcpe2e"}, headers)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(dualEraEchoErr(toolResp, "wagvmcpe2e", "")).To(gomega.Succeed())

		ginkgo.By("refusing the same MCP request without a token")
		_, err = legacySessionInit(rawClient, mcpURL, "wag-vmcp-e2e-anon", map[string]string{"Accept": "application/json, text/event-stream"})
		gomega.Expect(err).To(gomega.MatchError(gomega.ContainSubstring("status 401")))
	})
})
