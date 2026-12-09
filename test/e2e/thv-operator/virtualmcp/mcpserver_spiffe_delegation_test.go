// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package virtualmcp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/test/e2e/images"
	"github.com/stacklok/toolhive/test/e2e/thv-operator/testutil"
)

// Serial: each SPIFFE e2e suite deploys its own SPIRE instance with its own
// Workload API socket directory, but the suites stay serial until a parallel
// run has been verified on kind.
var _ = ginkgo.Describe("MCPServer SPIFFE token exchange delegation", ginkgo.Ordered, ginkgo.Serial, func() {
	const (
		timeout        = 5 * time.Minute
		pollInterval   = 2 * time.Second
		proxyPort      = 8080
		tlsPort        = 8443
		readScope      = "mcp.read"
		writeScope     = "mcp.write"
		otherDelegate  = "some-other-delegate-client"
		endUserSubject = "alice"
		externalActor  = "ext-agent"
	)

	var (
		suffix, asName, asServiceName, authConfigName, clientName string
		clientServiceAccountName, clientID, clientSPIFFEID        string
		peerName, peerServiceAccountName, peerClientID            string
		peerSPIFFEID                                              string
		// Two workloads, A and B, with different SPIFFE IDs that share one
		// client ID through a wildcard association.
		sharedClientID, sharedAName, sharedBName                 string
		sharedAServiceAccountName, sharedBServiceAccountName     string
		sharedASPIFFEID, sharedBSPIFFEID                         string
		sharedAPodName, sharedBPodName                           string
		dexName, dexSecretName, hmacSecretName, listenerSecret   string
		publicCAConfigMapName, oidcConfigName, signingSecretName string
		mainIssuerName, otherIssuerName, spireName               string
		issuer, resource, mainIssuer, otherIssuer                string
		signingKey                                               *rsa.PrivateKey
		spireInfo                                                *SPIREInfo
		cleanups                                                 []func()
		mainPort, otherPort                                      int
		clientPodName, peerPodName                               string
		// secretsSeen holds every token the suite handles, so the log spec
		// can prove none of them reached the authorization server log.
		secretsSeen []string
	)

	mint := func(port int, o subjectTokenOptions) string {
		gomega.Expect(o.scope != "" && o.actor != "").To(gomega.BeFalse(), "the mock issuer adds only one extra claim")
		query := url.Values{"subject": {o.subject}, "aud": {resource}}
		if o.mayActSub != "" {
			query.Set("may_act_sub", o.mayActSub)
			query.Set("may_act_iss", issuer)
		}
		switch {
		case o.scope != "":
			query.Set("extra_claim_name", "scope")
			query.Set("extra_claim_value", o.scope)
		case o.actor != "":
			query.Set("extra_claim_name", "azp")
			query.Set("extra_claim_value", o.actor)
		}
		if o.expiresIn > 0 {
			query.Set("exp", fmt.Sprint(time.Now().Add(o.expiresIn).Unix()))
		}
		reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost,
			fmt.Sprintf("http://localhost:%d/token?%s", port, query.Encode()), nil)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		resp, err := http.DefaultClient.Do(req)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		defer func() { _ = resp.Body.Close() }()
		gomega.Expect(resp.StatusCode).To(gomega.Equal(http.StatusOK))
		var body struct {
			AccessToken string `json:"access_token"`
		}
		gomega.Expect(json.NewDecoder(resp.Body).Decode(&body)).To(gomega.Succeed())
		gomega.Expect(body.AccessToken).NotTo(gomega.BeEmpty())
		secretsSeen = append(secretsSeen, body.AccessToken)
		return body.AccessToken
	}

	// delegable mints a subject token whose may_act names the workload's
	// SPIFFE ID, the shape the authorization server accepts as consent.
	delegable := func(o subjectTokenOptions) string {
		o.subject = endUserSubject
		o.mayActSub = clientSPIFFEID
		return mint(mainPort, o)
	}

	exchange := func(p exchangeParams) exchangeResult {
		podName, oauthClientID := clientPodName, clientID
		if p.podName != "" {
			podName = p.podName
		}
		if p.clientID != "" {
			oauthClientID = p.clientID
		}
		args := []string{
			"/ko-app/spiffe-client", "exchange",
			"--method", p.method,
			"--socket", "unix://" + spireInfo.AgentSocketPath,
			"--issuer", issuer,
			"--client-id", oauthClientID,
			"--subject-token", p.subjectToken,
			"--subject-token-type", p.subjectTokenType,
			"--server-ca-file", "/var/run/spiffe-ca/ca.crt",
		}
		for _, r := range p.resources {
			args = append(args, "--resource", r)
		}
		for _, a := range p.audiences {
			args = append(args, "--audience", a)
		}
		if p.scope != "" {
			args = append(args, "--scope", p.scope)
		}
		if p.actorToken != "" {
			args = append(args, "--actor-token", p.actorToken)
		}
		out, err := testutil.ExecutePodCommand(ctx, defaultNamespace, podName, "spiffe-client", args)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		var result exchangeResult
		gomega.Expect(json.Unmarshal([]byte(out), &result)).To(gomega.Succeed(),
			"spiffe-client output is not JSON: %s", jwtShaped.ReplaceAllString(out, "[redacted-jwt]"))
		if token := result.field("access_token"); token != "" {
			secretsSeen = append(secretsSeen, token)
		}
		return result
	}

	// exchangeOK runs an exchange that must succeed and returns the issued
	// token with its verified claims.
	exchangeOK := func(p exchangeParams) (string, map[string]any) {
		result := exchange(p)
		gomega.Expect(result.Status).To(gomega.Equal(http.StatusOK), result.summary())
		gomega.Expect(result.field("issued_token_type")).To(gomega.Equal(delegationTokenTypeAccessToken))
		token := result.field("access_token")
		return token, verifySPIFFEAccessToken(token, &signingKey.PublicKey)
	}

	// ownToken fetches a client_credentials token for a workload.
	ownToken := func(podName, oauthClientID, scope string) string {
		token, err := requestSPIFFETokenWithScopeE(podName, "x509", spireInfo.AgentSocketPath, issuer, oauthClientID, resource, scope)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		secretsSeen = append(secretsSeen, token)
		return token
	}

	expectOAuthError := func(result exchangeResult, status int, code, description string) {
		gomega.Expect(result.Status).To(gomega.Equal(status), result.summary())
		gomega.Expect(result.field("error")).To(gomega.Equal(code), result.summary())
		gomega.Expect(result.field("error_description")).To(gomega.ContainSubstring(description), result.summary())
		gomega.Expect(result.field("access_token")).To(gomega.Equal(""), "an error response must not carry an access_token")
	}

	ginkgo.BeforeAll(func() {
		suffix = fmt.Sprintf("%d-%d", ginkgo.GinkgoParallelProcess(), time.Now().UnixNano())
		asName = "spdel-as-" + suffix
		asServiceName = "mcp-" + asName + "-proxy"
		authConfigName = "spdel-auth-" + suffix
		clientName = "spdel-client-" + suffix
		clientServiceAccountName = "spdel-client-sa-" + suffix
		clientID = "spdel-client-" + suffix
		peerName = "spdel-peer-" + suffix
		peerServiceAccountName = "spdel-peer-sa-" + suffix
		peerClientID = "spdel-peer-" + suffix
		sharedClientID = "spdel-shared-" + suffix
		sharedAName = "spdel-shared-a-" + suffix
		sharedBName = "spdel-shared-b-" + suffix
		sharedAServiceAccountName = "spdel-shared-sa-a-" + suffix
		sharedBServiceAccountName = "spdel-shared-sa-b-" + suffix
		dexName = "spdel-dex-" + suffix
		dexSecretName = "spdel-dex-secret-" + suffix
		hmacSecretName = "spdel-hmac-" + suffix
		listenerSecret = "spdel-listener-" + suffix
		publicCAConfigMapName = "spdel-ca-" + suffix
		oidcConfigName = "spdel-oidc-" + suffix
		signingSecretName = "spdel-signing-" + suffix
		spireName = "spdel-" + suffix
		mainIssuerName = "external-main"
		otherIssuerName = "external-other"
		issuer = fmt.Sprintf("https://%s.%s.svc.cluster.local:%d", asServiceName, defaultNamespace, tlsPort)
		resource = fmt.Sprintf("http://%s.%s.svc.cluster.local:%d/mcp", asServiceName, defaultNamespace, proxyPort)
		spiffeIDFor := func(serviceAccount string) string {
			return fmt.Sprintf("spiffe://%s/workload/%s/%s", spireTrustDomain, defaultNamespace, serviceAccount)
		}
		clientSPIFFEID = spiffeIDFor(clientServiceAccountName)
		peerSPIFFEID = spiffeIDFor(peerServiceAccountName)
		// The shared wildcard matches descendants of this base path only, so it
		// cannot match the client or peer IDs above.
		sharedBase := fmt.Sprintf("spiffe://%s/workload/%s/spdel-shared-%s", spireTrustDomain, defaultNamespace, suffix)
		sharedASPIFFEID = sharedBase + "/a"
		sharedBSPIFFEID = sharedBase + "/b"
		allServiceAccounts := []string{
			clientServiceAccountName, peerServiceAccountName, sharedAServiceAccountName, sharedBServiceAccountName,
		}

		for _, name := range allServiceAccounts {
			gomega.Expect(k8sClient.Create(ctx, &corev1.ServiceAccount{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: defaultNamespace},
			})).To(gomega.Succeed())
		}

		ginkgo.By("deploying SPIRE once for the whole suite and registering the workloads")
		spireInfo = deploySPIRE(ctx, k8sClient, spireName, defaultNamespace, timeout, pollInterval)
		waitForSPIFFEBundle(spireInfo, timeout, pollInterval)
		serverPodName := ""
		gomega.Eventually(func() error {
			var err error
			serverPodName, err = findPodName(ctx, k8sClient, defaultNamespace, map[string]string{"app": spireInfo.ServerDeploymentName})
			return err
		}, timeout, pollInterval).Should(gomega.Succeed())
		for _, serviceAccount := range []string{clientServiceAccountName, peerServiceAccountName} {
			gomega.Expect(CreateSPIREWorkloadEntries(ctx, k8sClient, defaultNamespace, serverPodName,
				spireName+"-agent", defaultNamespace, serviceAccount)).To(gomega.Succeed())
		}
		for serviceAccount, spiffeID := range map[string]string{
			sharedAServiceAccountName: sharedASPIFFEID, sharedBServiceAccountName: sharedBSPIFFEID,
		} {
			gomega.Expect(CreateSPIREWorkloadEntriesWithID(ctx, k8sClient, defaultNamespace, serverPodName,
				spireName+"-agent", defaultNamespace, serviceAccount, spiffeID)).To(gomega.Succeed())
		}

		ginkgo.By("creating listener TLS material, signing key and secrets")
		caPEM, certPEM, keyPEM, _, _ := createSPIFFEListenerCertificate(asServiceName, defaultNamespace)
		gomega.Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: listenerSecret, Namespace: defaultNamespace},
			Data:       map[string][]byte{"tls.crt": certPEM, "tls.key": keyPEM},
		})).To(gomega.Succeed())
		gomega.Expect(k8sClient.Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: publicCAConfigMapName, Namespace: defaultNamespace},
			Data:       map[string]string{"ca.crt": string(caPEM)},
		})).To(gomega.Succeed())
		signingKey = generateSPIFFERSAKey()
		hmac := make([]byte, 32)
		_, err := rand.Read(hmac)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		for _, secret := range []*corev1.Secret{
			{
				ObjectMeta: metav1.ObjectMeta{Name: signingSecretName, Namespace: defaultNamespace},
				Data: map[string][]byte{"private-key": pem.EncodeToMemory(&pem.Block{
					Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(signingKey),
				})},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Name: hmacSecretName, Namespace: defaultNamespace},
				Data:       map[string][]byte{"hmac": hmac},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Name: dexSecretName, Namespace: defaultNamespace},
				StringData: map[string]string{"client-secret": "authserver-secret"},
			},
		} {
			gomega.Expect(k8sClient.Create(ctx, secret)).To(gomega.Succeed())
		}

		ginkgo.By("deploying Dex as the embedded authorization server upstream")
		_, cleanupDex := deployDex(ctx, k8sClient, dexName, resource+"/oauth/callback")
		cleanups = append(cleanups, cleanupDex)

		ginkgo.By("deploying two mock external issuers and port-forwarding to them")
		var cleanupMain, cleanupOther, stopMain, stopOther func()
		mainIssuer, _, cleanupMain = DeployParameterizedOIDCServer(ctx, k8sClient, "spdel-ext-main-"+suffix, defaultNamespace, timeout, pollInterval)
		cleanups = append(cleanups, cleanupMain)
		otherIssuer, _, cleanupOther = DeployParameterizedOIDCServer(ctx, k8sClient, "spdel-ext-other-"+suffix, defaultNamespace, timeout, pollInterval)
		cleanups = append(cleanups, cleanupOther)
		mainPort, stopMain, err = startRateLimitServicePortForward("spdel-ext-main-"+suffix, 80)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		cleanups = append(cleanups, stopMain)
		otherPort, stopOther, err = startRateLimitServicePortForward("spdel-ext-other-"+suffix, 80)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		cleanups = append(cleanups, stopOther)

		ginkgo.By("creating the embedded authorization server configuration")
		trusted := func(name, issuerURL string) mcpv1beta1.TrustedIssuerConfig {
			return mcpv1beta1.TrustedIssuerConfig{
				Name: name, IssuerURL: issuerURL, JWKSURL: issuerURL + "/jwks",
				InsecureAllowHTTP: true, AllowPrivateIPs: true,
			}
		}
		bothMethods := []mcpv1beta1.SPIFFEAuthenticationMethod{
			mcpv1beta1.SPIFFEAuthenticationMethodX509, mcpv1beta1.SPIFFEAuthenticationMethodJWT,
		}
		gomega.Expect(k8sClient.Create(ctx, &mcpv1beta1.MCPExternalAuthConfig{
			ObjectMeta: metav1.ObjectMeta{Name: authConfigName, Namespace: defaultNamespace},
			Spec: mcpv1beta1.MCPExternalAuthConfigSpec{
				Type: mcpv1beta1.ExternalAuthTypeEmbeddedAuthServer,
				EmbeddedAuthServer: &mcpv1beta1.EmbeddedAuthServerConfig{
					Issuer: issuer,
					// With upstream swap enabled the proxy answers 401 to delegated
					// tokens (they carry no upstream session), so the proxy spec
					// runs with injection disabled. The other specs only call the
					// token endpoint, which this setting does not affect.
					DisableUpstreamTokenInjection: true,
					SigningKeySecretRefs:          []mcpv1beta1.SecretKeyRef{{Name: signingSecretName, Key: "private-key"}},
					HMACSecretRefs:                []mcpv1beta1.SecretKeyRef{{Name: hmacSecretName, Key: "hmac"}},
					SPIFFETrustDomains: []mcpv1beta1.SPIFFETrustDomainConfig{{
						Name:        "spire",
						TrustDomain: spireInfo.TrustDomain,
						Methods:     bothMethods,
						BundleSource: mcpv1beta1.SPIFFEBundleSourceConfig{
							Type: mcpv1beta1.SPIFFEBundleSourceTypeFile,
							File: &mcpv1beta1.SPIFFEFileBundleSourceConfig{
								ConfigMapName: spireInfo.BundleConfigMapName,
								ConfigMapKey:  spireInfo.BundleConfigMapKey,
							},
						},
					}},
					TrustedIssuers: []mcpv1beta1.TrustedIssuerConfig{
						trusted(mainIssuerName, mainIssuer), trusted(otherIssuerName, otherIssuer),
					},
					InboundGrants: &mcpv1beta1.InboundGrantsConfig{
						SPIFFEClientAuth: []mcpv1beta1.SPIFFEClientConfig{
							{
								TrustDomainRef:   "spire",
								PrincipalPattern: clientSPIFFEID,
								ClientID:         clientID,
								Methods:          bothMethods,
								Resources:        []string{resource},
								Scopes:           []string{readScope, writeScope},
								GrantTypes:       []string{"client_credentials", delegationGrantTokenExchange},
							},
							{
								// A second workload that only gets its own tokens.
								TrustDomainRef:   "spire",
								PrincipalPattern: peerSPIFFEID,
								ClientID:         peerClientID,
								Methods:          bothMethods,
								Resources:        []string{resource},
								Scopes:           []string{readScope},
								GrantTypes:       []string{"client_credentials"},
							},
							{
								// Workloads A and B share this client ID.
								TrustDomainRef:   "spire",
								PrincipalPattern: sharedBase + "/*",
								ClientID:         sharedClientID,
								Methods:          bothMethods,
								Resources:        []string{resource},
								Scopes:           []string{readScope, writeScope},
								GrantTypes:       []string{"client_credentials", delegationGrantTokenExchange},
							},
						},
						TokenExchange: &mcpv1beta1.TokenExchangeInboundGrantConfig{
							IssuerPolicies: []mcpv1beta1.TokenExchangeIssuerPolicyConfig{
								{
									// Consent from may_act, or from the allowed actor claim (azp).
									IssuerRef: mainIssuerName, ExpectedAudience: resource,
									AllowedDelegateClients: []string{clientID, sharedClientID}, AllowMayAct: true,
									AllowedActors: []string{externalActor},
								},
								{
									// The SPIFFE client is not in this issuer's delegate list.
									IssuerRef: otherIssuerName, ExpectedAudience: resource,
									AllowedDelegateClients: []string{otherDelegate}, AllowMayAct: true,
									AllowedActors: []string{externalActor},
								},
							},
						},
					},
					TLSListener: &mcpv1beta1.TLSListenerConfig{
						CertificateSecretRef: &mcpv1beta1.SecretKeyRef{Name: listenerSecret, Key: "tls.crt"},
						PrivateKeySecretRef:  &mcpv1beta1.SecretKeyRef{Name: listenerSecret, Key: "tls.key"},
					},
					UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{{
						Name: "dex",
						Type: mcpv1beta1.UpstreamProviderTypeOAuth2,
						OAuth2Config: &mcpv1beta1.OAuth2UpstreamConfig{
							AuthorizationEndpoint: fmt.Sprintf("http://%s.%s.svc.cluster.local:5556/auth", dexName, defaultNamespace),
							TokenEndpoint:         fmt.Sprintf("http://%s.%s.svc.cluster.local:5556/token", dexName, defaultNamespace),
							ClientID:              "vmcp-authserver",
							ClientSecretRef:       &mcpv1beta1.SecretKeyRef{Name: dexSecretName, Key: "client-secret"},
							Scopes:                []string{"openid"},
							InsecureAllowHTTP:     true,
							AllowPrivateIPs:       true,
						},
					}},
				},
			},
		})).To(gomega.Succeed())
		gomega.Expect(k8sClient.Create(ctx, &mcpv1beta1.MCPOIDCConfig{
			ObjectMeta: metav1.ObjectMeta{Name: oidcConfigName, Namespace: defaultNamespace},
			Spec: mcpv1beta1.MCPOIDCConfigSpec{
				Type: mcpv1beta1.MCPOIDCConfigTypeInline,
				Inline: &mcpv1beta1.InlineOIDCSharedConfig{
					Issuer:  issuer,
					JWKSURL: issuer + "/.well-known/jwks.json",
					CABundleRef: &mcpv1beta1.CABundleSource{ConfigMapRef: &corev1.ConfigMapKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: publicCAConfigMapName},
					}},
					JWKSAllowPrivateIP: true,
				},
			},
		})).To(gomega.Succeed())

		ginkgo.By("creating the authorization server and the attested workloads")
		asServer := newSPIFFEMCPServer(asName, nil,
			&mcpv1beta1.AuthServerRef{Kind: "MCPExternalAuthConfig", Name: authConfigName}, nil)
		asServer.Spec.OIDCConfigRef = &mcpv1beta1.MCPOIDCConfigReference{
			Name: oidcConfigName, Audience: resource, ResourceURL: resource,
			Scopes: []string{"openid", readScope, writeScope},
		}
		gomega.Expect(k8sClient.Create(ctx, asServer)).To(gomega.Succeed())
		socketVolume, socketMount, socketEnv, err := SPIREWorkloadAPIVolume("spire-socket", spireInfo.AgentSocketPath)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		template, err := json.Marshal(corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "mcp"}, {
				Name:            "spiffe-client",
				Image:           images.SPIFFEClientImage,
				ImagePullPolicy: corev1.PullNever,
				Args:            []string{"hold"},
				Env:             []corev1.EnvVar{socketEnv},
				VolumeMounts: []corev1.VolumeMount{
					socketMount, {Name: "as-ca", MountPath: "/var/run/spiffe-ca", ReadOnly: true},
				},
			}},
			Volumes: []corev1.Volume{socketVolume, {
				Name: "as-ca",
				VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: publicCAConfigMapName},
				}},
			}},
		}})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		for _, workload := range [][2]string{
			{clientName, clientServiceAccountName}, {peerName, peerServiceAccountName},
			{sharedAName, sharedAServiceAccountName}, {sharedBName, sharedBServiceAccountName},
		} {
			serviceAccount := workload[1]
			gomega.Expect(k8sClient.Create(ctx, newSPIFFEMCPServer(workload[0], &serviceAccount, nil,
				&runtime.RawExtension{Raw: template}))).To(gomega.Succeed())
		}
		testutil.WaitForMCPServerRunning(ctx, k8sClient, asName, defaultNamespace, timeout, pollInterval)
		// The MCPServer can report Ready before the TLS listener accepts connections.
		listenerHost := fmt.Sprintf("%s.%s.svc.cluster.local", asServiceName, defaultNamespace)
		gomega.Eventually(func() error {
			_, err := GetTLSCertificateSerial(ctx, k8sClient, defaultNamespace, listenerHost, tlsPort, publicCAConfigMapName)
			return err
		}, timeout, pollInterval).Should(gomega.Succeed())
		for _, name := range []string{clientName, peerName, sharedAName, sharedBName} {
			testutil.WaitForMCPServerRunning(ctx, k8sClient, name, defaultNamespace, timeout, pollInterval)
		}
		clientPodName = findSPIFFEClientBackendPod(clientServiceAccountName).Name
		peerPodName = findSPIFFEClientBackendPod(peerServiceAccountName).Name
		sharedAPodName = findSPIFFEClientBackendPod(sharedAServiceAccountName).Name
		sharedBPodName = findSPIFFEClientBackendPod(sharedBServiceAccountName).Name
		// A pod can run before SPIRE has issued it an SVID.
		for _, workload := range []struct{ podName, spiffeID string }{
			{clientPodName, clientSPIFFEID}, {peerPodName, peerSPIFFEID},
			{sharedAPodName, sharedASPIFFEID}, {sharedBPodName, sharedBSPIFFEID},
		} {
			gomega.Eventually(func() (string, error) {
				identity, err := fetchSPIFFEIdentity(workload.podName, spireInfo.AgentSocketPath, issuer)
				return identity.SPIFFEID, err
			}, timeout, pollInterval).Should(gomega.Equal(workload.spiffeID))
		}
	})

	ginkgo.AfterEach(func() {
		if !ginkgo.CurrentSpecReport().Failed() {
			return
		}
		podName, err := proxyPodNameOnce(asName)
		if err != nil {
			return
		}
		logs, err := readFullPodLogs(podName, "toolhive")
		if err != nil {
			return
		}
		ginkgo.GinkgoWriter.Printf("authorization server log tail (JWT-shaped strings redacted):\n%s\n", lastLinesRedacted(logs, 60))
	})

	ginkgo.AfterAll(func() {
		for _, name := range []string{sharedBName, sharedAName, peerName, clientName, asName} {
			_ = k8sClient.Delete(ctx, &mcpv1beta1.MCPServer{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: defaultNamespace}})
		}
		_ = k8sClient.Delete(ctx, &mcpv1beta1.MCPExternalAuthConfig{ObjectMeta: metav1.ObjectMeta{Name: authConfigName, Namespace: defaultNamespace}})
		_ = k8sClient.Delete(ctx, &mcpv1beta1.MCPOIDCConfig{ObjectMeta: metav1.ObjectMeta{Name: oidcConfigName, Namespace: defaultNamespace}})
		for _, name := range []string{sharedBServiceAccountName, sharedAServiceAccountName, peerServiceAccountName, clientServiceAccountName} {
			_ = k8sClient.Delete(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: defaultNamespace}})
		}
		for _, name := range []string{dexSecretName, hmacSecretName, listenerSecret, signingSecretName} {
			_ = k8sClient.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: defaultNamespace}})
		}
		_ = k8sClient.Delete(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: publicCAConfigMapName, Namespace: defaultNamespace}})
		for i := len(cleanups) - 1; i >= 0; i-- {
			if cleanups[i] != nil {
				cleanups[i]()
			}
		}
	})

	ginkgo.DescribeTable("delegates an external user to the workload with the same claims for either credential",
		func(method string) {
			_, claims := exchangeOK(exchangeParams{
				method: method, subjectToken: delegable(subjectTokenOptions{scope: readScope + " " + writeScope}),
				subjectTokenType: delegationTokenTypeJWT, resources: []string{resource}, scope: readScope,
			})
			gomega.Expect(claims["iss"]).To(gomega.Equal(issuer))
			// An external subject is qualified with its issuer so it cannot collide with a native user.
			gomega.Expect(claims["sub"]).To(gomega.Equal(mainIssuer + "#" + endUserSubject))
			gomega.Expect(claims["client_id"]).To(gomega.Equal(clientID))
			gomega.Expect(claims["external_issuer"]).To(gomega.Equal(mainIssuer))
			gomega.Expect(claims["act"]).To(gomega.Equal(map[string]any{"iss": issuer, "sub": clientSPIFFEID}))
			gomega.Expect(claims["aud"]).To(gomega.ConsistOf(resource))
			gomega.Expect(claims["scp"]).To(gomega.ConsistOf(readScope))
		},
		ginkgo.Entry("with an X.509-SVID", "x509"),
		ginkgo.Entry("with a JWT-SVID", "jwt"),
	)

	ginkgo.It("takes act.sub from the verified principal and nests the external actor when consent comes from allowedActors", func() {
		// No may_act here: the only consent is the azp claim in the issuer's
		// allowedActors list, so act.sub cannot have come from may_act.sub.
		subject := mint(mainPort, subjectTokenOptions{subject: endUserSubject, actor: externalActor})
		_, claims := exchangeOK(exchangeParams{
			method: "x509", subjectToken: subject,
			subjectTokenType: delegationTokenTypeJWT, resources: []string{resource},
		})
		gomega.Expect(claims["sub"]).To(gomega.Equal(mainIssuer + "#" + endUserSubject))
		gomega.Expect(claims["act"]).To(gomega.Equal(map[string]any{
			"iss": issuer, "sub": clientSPIFFEID,
			"act": map[string]any{"iss": mainIssuer, "sub": externalActor},
		}))
		gomega.Expect(claims["external_issuer"]).To(gomega.Equal(mainIssuer))
	})

	ginkgo.DescribeTable("handles requested scopes against the association and the subject token",
		func(subjectScope, requested string, wantStatus int, wantScopes []string, wantDescription string) {
			result := exchange(exchangeParams{
				method: "x509", subjectToken: delegable(subjectTokenOptions{scope: subjectScope}),
				subjectTokenType: delegationTokenTypeJWT, resources: []string{resource}, scope: requested,
			})
			if wantStatus != http.StatusOK {
				expectOAuthError(result, wantStatus, "invalid_scope", wantDescription)
				return
			}
			gomega.Expect(result.Status).To(gomega.Equal(http.StatusOK), result.summary())
			claims := verifySPIFFEAccessToken(result.field("access_token"), &signingKey.PublicKey)
			if len(wantScopes) == 0 {
				gomega.Expect(claims["scp"]).To(gomega.Or(gomega.BeNil(), gomega.BeEmpty()))
				return
			}
			gomega.Expect(claims["scp"]).To(gomega.ConsistOf(wantScopes))
		},
		ginkgo.Entry("grants a scope present in the association and the subject token",
			readScope+" "+writeScope, readScope, http.StatusOK, []string{readScope}, ""),
		ginkgo.Entry("grants no scopes when scope is omitted",
			readScope, "", http.StatusOK, nil, ""),
		ginkgo.Entry("rejects a scope the association does not allow",
			readScope+" openid", "openid", http.StatusBadRequest, nil, "not allowed to request scope"),
		ginkgo.Entry("rejects a scope the subject token did not grant",
			readScope, writeScope, http.StatusBadRequest, nil, "was not granted by the subject token"),
	)

	// Each entry changes one thing relative to a passing request: a delegable
	// subject token from the main issuer, one resource, no actor_token, x509.
	ginkgo.DescribeTable("rejects exchanges that lack valid consent, target or actor",
		func(subject func() string, mutate func(*exchangeParams), wantCode, wantDescription string) {
			params := exchangeParams{
				method: "x509", subjectToken: subject(),
				subjectTokenType: delegationTokenTypeJWT, resources: []string{resource},
			}
			if mutate != nil {
				mutate(&params)
			}
			expectOAuthError(exchange(params), http.StatusBadRequest, wantCode, wantDescription)
		},
		// Changes: the subject token has no may_act and no actor claim. The
		// issuer validator refuses the token itself, so this is invalid_request.
		ginkgo.Entry("returns invalid_request for an external token without may_act",
			func() string { return mint(mainPort, subjectTokenOptions{subject: endUserSubject}) },
			nil, "invalid_request", "invalid or could not be verified"),
		// Changes: may_act.sub names another SPIFFE ID.
		ginkgo.Entry("returns invalid_grant when may_act names a different SPIFFE ID",
			func() string {
				return mint(mainPort, subjectTokenOptions{
					subject: endUserSubject, mayActSub: "spiffe://" + spireTrustDomain + "/workload/someone/else",
				})
			},
			nil, "invalid_grant", "does not authorize this client to act"),
		// Changes: the token comes from an issuer that does not list this client
		// (valid may_act).
		ginkgo.Entry("returns invalid_grant when the client is not in allowedDelegateClients (may_act path)",
			func() string {
				return mint(otherPort, subjectTokenOptions{subject: endUserSubject, mayActSub: clientSPIFFEID})
			},
			nil, "invalid_grant", "not authorized to exchange subject tokens from the external actor's issuer"),
		// Changes: the same unlisted issuer, consent from allowedActors, no may_act.
		ginkgo.Entry("returns invalid_grant when the client is not in allowedDelegateClients (allowedActors path)",
			func() string {
				return mint(otherPort, subjectTokenOptions{subject: endUserSubject, actor: externalActor})
			},
			nil, "invalid_grant", "not authorized to exchange subject tokens from the external actor's issuer"),
		// Changes: the resource is not in the association's permitted resources.
		// GrantSingleResource checks the association's resources before the server
		// allowlist, and the operator derives the allowlist as exactly the resource
		// URL, so the server-allowlist-only branch cannot be reached end to end.
		ginkgo.Entry("returns invalid_target for a resource the association does not permit",
			func() string { return delegable(subjectTokenOptions{}) },
			func(p *exchangeParams) { p.resources = []string{"http://elsewhere.example.com/mcp"} },
			"invalid_target", "not permitted for this client"),
		// Changes: the same valid resource is sent twice, so only the count check rejects.
		ginkgo.Entry("returns invalid_target when the same resource is sent twice",
			func() string { return delegable(subjectTokenOptions{}) },
			func(p *exchangeParams) { p.resources = []string{resource, resource} },
			"invalid_target", ""),
		// Changes: an audience parameter is added next to the valid resource.
		ginkgo.Entry("returns invalid_target when an audience parameter is added",
			func() string { return delegable(subjectTokenOptions{}) },
			func(p *exchangeParams) { p.audiences = []string{resource} },
			"invalid_target", ""),
		// Changes: an actor_token is added that was issued to another client, so
		// its client_id does not match the authenticated client.
		ginkgo.Entry("returns invalid_request for an actor_token issued to another client",
			func() string { return delegable(subjectTokenOptions{}) },
			func(p *exchangeParams) { p.actorToken = ownToken(peerPodName, peerClientID, readScope) },
			"invalid_request", "does not match the authenticated client identity"),
		// Changes: the subject token is a self-issued token of another client, with no may_act.
		ginkgo.Entry("returns invalid_grant for a self-issued subject token issued to another client",
			func() string { return ownToken(peerPodName, peerClientID, readScope) },
			nil, "invalid_grant", "issued to a different client"),
	)

	ginkgo.It("accepts a may_act that names the OAuth client id and still records the SPIFFE ID as act.sub", func() {
		subject := mint(mainPort, subjectTokenOptions{subject: endUserSubject, mayActSub: clientID})
		_, claims := exchangeOK(exchangeParams{
			method: "x509", subjectToken: subject,
			subjectTokenType: delegationTokenTypeJWT, resources: []string{resource},
		})
		gomega.Expect(claims["client_id"]).To(gomega.Equal(clientID))
		gomega.Expect(claims["act"]).To(gomega.Equal(map[string]any{"iss": issuer, "sub": clientSPIFFEID}))
	})

	ginkgo.It("accepts an actor_token whose subject is the workload's own SPIFFE ID", func() {
		_, claims := exchangeOK(exchangeParams{
			method: "x509", subjectToken: delegable(subjectTokenOptions{}),
			subjectTokenType: delegationTokenTypeJWT, resources: []string{resource},
			actorToken: ownToken(clientPodName, clientID, readScope),
		})
		gomega.Expect(claims["client_id"]).To(gomega.Equal(clientID))
		gomega.Expect(claims["act"]).To(gomega.Equal(map[string]any{"iss": issuer, "sub": clientSPIFFEID}))
	})

	ginkgo.It("nests act one level per exchange and bounds the lifetime of delegated tokens", func() {
		lifetime := func(claims map[string]any) time.Duration {
			return time.Duration(numericClaim(claims, "exp")-numericClaim(claims, "iat")) * time.Second
		}

		_, longClaims := exchangeOK(exchangeParams{
			method: "x509", subjectToken: delegable(subjectTokenOptions{}),
			subjectTokenType: delegationTokenTypeJWT, resources: []string{resource},
		})
		// The subject token lives for an hour, so the delegation lifespan is the bound.
		gomega.Expect(lifetime(longClaims)).To(gomega.BeNumerically("<=", defaultDelegationLifespan))
		gomega.Expect(lifetime(longClaims)).To(gomega.BeNumerically(">", defaultDelegationLifespan-time.Minute))

		shortSubject := delegable(subjectTokenOptions{expiresIn: 2 * time.Minute})
		parsed, err := jwt.ParseSigned(shortSubject, []jose.SignatureAlgorithm{jose.RS256})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		var subjectClaims jwt.Claims
		gomega.Expect(parsed.UnsafeClaimsWithoutVerification(&subjectClaims)).To(gomega.Succeed())
		gomega.Expect(subjectClaims.Expiry).NotTo(gomega.BeNil())
		shortToken, shortClaims := exchangeOK(exchangeParams{
			method: "x509", subjectToken: shortSubject,
			subjectTokenType: delegationTokenTypeJWT, resources: []string{resource},
		})
		// The subject token has two minutes left, so it is the bound.
		shortExp := numericClaim(shortClaims, "exp")
		gomega.Expect(int64(shortExp)).To(gomega.BeNumerically("<=", subjectClaims.Expiry.Time().Unix()))
		gomega.Expect(lifetime(shortClaims)).To(gomega.BeNumerically("<", defaultDelegationLifespan-time.Minute))

		// Re-exchange as the same actor. RFC 8693 section 4.1 nests the prior
		// actor inside the current one, so act grows by one level and the
		// outer act names the current actor. Both hops are the same workload
		// here, so the pair repeats.
		_, reClaims := exchangeOK(exchangeParams{
			method: "jwt", subjectToken: shortToken,
			subjectTokenType: delegationTokenTypeAccessToken, resources: []string{resource},
		})
		hop := map[string]any{"iss": issuer, "sub": clientSPIFFEID}
		gomega.Expect(reClaims["sub"]).To(gomega.Equal(mainIssuer + "#" + endUserSubject))
		gomega.Expect(reClaims["act"]).To(gomega.Equal(map[string]any{
			"iss": issuer, "sub": clientSPIFFEID, "act": hop,
		}))
		gomega.Expect(reClaims["external_issuer"]).To(gomega.Equal(mainIssuer))
		gomega.Expect(numericClaim(reClaims, "exp")).To(gomega.BeNumerically("<=", shortExp))
	})

	ginkgo.It("narrows a workload's own two-scope token on self-exchange without adding an act hop", func() {
		own := ownToken(clientPodName, clientID, readScope+" "+writeScope)
		gomega.Expect(verifySPIFFEAccessToken(own, &signingKey.PublicKey)["scp"]).To(
			gomega.ConsistOf(readScope, writeScope), "the subject token must carry both scopes for the narrowing to mean anything")
		_, claims := exchangeOK(exchangeParams{
			method: "x509", subjectToken: own,
			subjectTokenType: delegationTokenTypeAccessToken, resources: []string{resource}, scope: readScope,
		})
		gomega.Expect(claims["iss"]).To(gomega.Equal(issuer))
		gomega.Expect(claims["sub"]).To(gomega.Equal(clientSPIFFEID))
		gomega.Expect(claims["client_id"]).To(gomega.Equal(clientID))
		gomega.Expect(claims["aud"]).To(gomega.ConsistOf(resource))
		gomega.Expect(claims["scp"]).To(gomega.ConsistOf(readScope))
		// Nobody acts for anyone else, and the token is still marked as having no
		// upstream session so it cannot pass as a user login token.
		gomega.Expect(claims).NotTo(gomega.HaveKey("act"))
		gomega.Expect(claims).To(gomega.HaveKeyWithValue("https://toolhive.dev/no_upstream_session", true))
	})

	ginkgo.It("rejects an exchange from a caller that presents no client credential as invalid_client", func() {
		result := exchange(exchangeParams{
			method: "none", subjectToken: delegable(subjectTokenOptions{}),
			subjectTokenType: delegationTokenTypeJWT, resources: []string{resource},
		})
		expectOAuthError(result, http.StatusUnauthorized, "invalid_client", "")
	})

	ginkgo.Context("with two workloads that share one client ID", func() {
		// may_act names the shared client ID, so consent alone cannot tell
		// workload A from workload B.
		sharedDelegable := func() string {
			return mint(mainPort, subjectTokenOptions{subject: endUserSubject, mayActSub: sharedClientID})
		}
		asWorkload := func(podName string, p exchangeParams) exchangeParams {
			p.podName, p.clientID = podName, sharedClientID
			return p
		}
		delegateToA := func(method string) (string, map[string]any) {
			return exchangeOK(asWorkload(sharedAPodName, exchangeParams{
				method: method, subjectToken: sharedDelegable(),
				subjectTokenType: delegationTokenTypeJWT, resources: []string{resource},
			}))
		}

		ginkgo.DescribeTable("names the exchanging workload in act.sub, not its sibling or the client ID",
			func(method string) {
				_, claims := delegateToA(method)
				gomega.Expect(claims["sub"]).To(gomega.Equal(mainIssuer + "#" + endUserSubject))
				gomega.Expect(claims["client_id"]).To(gomega.Equal(sharedClientID))
				gomega.Expect(claims["act"]).To(gomega.Equal(map[string]any{"iss": issuer, "sub": sharedASPIFFEID}))
			},
			ginkgo.Entry("with an X.509-SVID", "x509"),
			ginkgo.Entry("with a JWT-SVID", "jwt"),
		)

		ginkgo.It("returns invalid_grant when workload B presents a token delegated to workload A", func() {
			delegated, _ := delegateToA("x509")
			result := exchange(asWorkload(sharedBPodName, exchangeParams{
				method: "x509", subjectToken: delegated,
				subjectTokenType: delegationTokenTypeAccessToken, resources: []string{resource},
			}))
			expectOAuthError(result, http.StatusBadRequest, "invalid_grant", "issued to a different workload of this client")
		})

		ginkgo.It("lets workload A re-exchange its own delegated token and nests act one level", func() {
			delegated, _ := delegateToA("x509")
			_, claims := exchangeOK(asWorkload(sharedAPodName, exchangeParams{
				method: "x509", subjectToken: delegated,
				subjectTokenType: delegationTokenTypeAccessToken, resources: []string{resource},
			}))
			gomega.Expect(claims["client_id"]).To(gomega.Equal(sharedClientID))
			gomega.Expect(claims["act"]).To(gomega.Equal(map[string]any{
				"iss": issuer, "sub": sharedASPIFFEID,
				"act": map[string]any{"iss": issuer, "sub": sharedASPIFFEID},
			}))
		})

		ginkgo.It("returns invalid_request when workload B presents workload A's client_credentials token as actor_token", func() {
			result := exchange(asWorkload(sharedBPodName, exchangeParams{
				method: "x509", subjectToken: sharedDelegable(),
				subjectTokenType: delegationTokenTypeJWT, resources: []string{resource},
				actorToken: ownToken(sharedAPodName, sharedClientID, readScope),
			}))
			expectOAuthError(result, http.StatusBadRequest, "invalid_request", "does not match the authenticated workload")
		})

		ginkgo.It("accepts workload B's own client_credentials token as actor_token", func() {
			_, claims := exchangeOK(asWorkload(sharedBPodName, exchangeParams{
				method: "x509", subjectToken: sharedDelegable(),
				subjectTokenType: delegationTokenTypeJWT, resources: []string{resource},
				actorToken: ownToken(sharedBPodName, sharedClientID, readScope),
			}))
			gomega.Expect(claims["client_id"]).To(gomega.Equal(sharedClientID))
			gomega.Expect(claims["act"]).To(gomega.Equal(map[string]any{"iss": issuer, "sub": sharedBSPIFFEID}))
		})
	})

	ginkgo.It("accepts a delegated token at the proxy and rejects it with a tampered signature", func() {
		token, claims := exchangeOK(exchangeParams{
			method: "x509", subjectToken: delegable(subjectTokenOptions{scope: readScope}),
			subjectTokenType: delegationTokenTypeJWT, resources: []string{resource}, scope: readScope,
		})
		gomega.Expect(claims["act"]).To(gomega.Equal(map[string]any{"iss": issuer, "sub": clientSPIFFEID}))

		gomega.Eventually(func() error {
			status, body, err := postMCPInitialize(resource, token)
			if err != nil {
				return err
			}
			if status != http.StatusOK || !strings.Contains(body, `"protocolVersion"`) {
				return fmt.Errorf("initialize returned HTTP %d: %s", status, body)
			}
			return nil
		}, timeout, pollInterval).Should(gomega.Succeed())

		// The proxy now serves the genuine token, so a single call decides:
		// retrying could let a forged token that was once accepted pass.
		tampered := tamperJWTSignature(token)
		secretsSeen = append(secretsSeen, tampered)
		status, body, err := postMCPInitialize(resource, tampered)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(status).To(gomega.Equal(http.StatusUnauthorized), body)
	})

	ginkgo.It("logs each authentication method and never logs credentials", func() {
		// Issue one exchange per credential so the log lines exist whatever ran before.
		for _, method := range []string{"x509", "jwt"} {
			exchangeOK(exchangeParams{
				method: method, subjectToken: delegable(subjectTokenOptions{}),
				subjectTokenType: delegationTokenTypeJWT, resources: []string{resource},
			})
		}
		asPod := findMCPServerProxyPod(asName)

		var logs string
		gomega.Eventually(func() error {
			var err error
			logs, err = readFullPodLogs(asPod.Name, "toolhive")
			if err != nil {
				return err
			}
			for _, method := range []string{"spiffe_x509", "spiffe_jwt"} {
				found := false
				for _, line := range strings.Split(logs, "\n") {
					if strings.Contains(line, "Token exchange request validated") &&
						strings.Contains(line, `"actor":"`+clientSPIFFEID+`"`) &&
						strings.Contains(line, `"authentication_method":"`+method+`"`) {
						found = true
						break
					}
				}
				if !found {
					return fmt.Errorf("no validated-exchange log line for actor %s with method %s", clientSPIFFEID, method)
				}
			}
			return nil
		}, time.Minute, time.Second).Should(gomega.Succeed())

		gomega.Expect(logs).NotTo(gomega.BeEmpty())
		// Assert booleans so a failure prints neither the log nor the credential.
		gomega.Expect(jwtShaped.MatchString(logs)).To(gomega.BeFalse(), "a JWT-shaped string reached the authorization server log")
		for _, forbidden := range []string{"BEGIN ", "client_assertion="} {
			gomega.Expect(strings.Contains(logs, forbidden)).To(gomega.BeFalse(),
				"%q reached the authorization server log", forbidden)
		}
		gomega.Expect(secretsSeen).NotTo(gomega.BeEmpty())
		for _, secret := range secretsSeen {
			gomega.Expect(strings.Contains(logs, secret)).To(gomega.BeFalse(), "a token seen by the test reached the log")
		}
	})
})
