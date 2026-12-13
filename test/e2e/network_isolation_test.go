// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package e2e_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/test/e2e"
	"github.com/stacklok/toolhive/test/e2e/images"
)

var _ = Describe("NetworkIsolation", Label("proxy", "network", "isolation", "e2e"), func() {
	var (
		config               *e2e.TestConfig
		permissionProfileDir string
	)

	BeforeEach(func() {
		config = e2e.NewTestConfig()

		// Create temporary directory for permission profiles
		var err error
		permissionProfileDir, err = os.MkdirTemp("", "network-isolation-profiles-*")
		Expect(err).ToNot(HaveOccurred(), "Should be able to create temp directory")

		// Check if thv binary is available
		err = e2e.CheckTHVBinaryAvailable(config)
		Expect(err).ToNot(HaveOccurred(), "thv binary should be available")
	})

	AfterEach(func() {
		// Clean up temporary permission profile directory
		if permissionProfileDir != "" {
			os.RemoveAll(permissionProfileDir)
		}
	})

	// verifyNetworkRestrictions starts the fetch MCP server with a restrictive
	// permission profile plus any extra run args, then asserts that both the
	// outbound and inbound network rules are enforced. The restrictions only take
	// effect when the egress proxy is running, so a passing assertion proves
	// network isolation is active. Pass "--isolate-network" to exercise the
	// explicit opt-in; pass no extra args to exercise the default (network
	// isolation is on by default).
	verifyNetworkRestrictions := func(nameSuffix string, extraRunArgs ...string) {
		serverName := fmt.Sprintf("network-isolation-%s-%d", nameSuffix, GinkgoRandomSeed())
		DeferCleanup(func() {
			if config.CleanupAfter {
				err := e2e.StopAndRemoveMCPServer(config, serverName)
				Expect(err).ToNot(HaveOccurred(), "Should be able to stop and remove server")
			}
		})

		By("Creating a permission profile with restricted inbound and outbound rules")
		permissionProfile := `{
			"name": "test-network-isolation",
			"network": {
				"inbound": {
					"allow_host": ["localhost", "127.0.0.1"]
				},
				"outbound": {
					"insecure_allow_all": false,
					"allow_host": ["example.com"],
					"allow_port": [80, 443]
				}
			}
		}`
		profilePath := filepath.Join(permissionProfileDir, nameSuffix+".json")
		err := os.WriteFile(profilePath, []byte(permissionProfile), 0644)
		Expect(err).ToNot(HaveOccurred(), "Should be able to create permission profile")

		By("Starting the fetch MCP server")
		runArgs := append([]string{"run", "--name", serverName}, extraRunArgs...)
		runArgs = append(runArgs, "--permission-profile", profilePath, "fetch")
		e2e.NewTHVCommand(config, runArgs...).ExpectSuccess()

		By("Waiting for the server to be running")
		err = e2e.WaitForMCPServer(config, serverName, 60*time.Second)
		Expect(err).ToNot(HaveOccurred(), "Server should be running within 60 seconds")

		By("Getting server URL for testing")
		serverURL, err := e2e.GetMCPServerURL(config, serverName)
		Expect(err).ToNot(HaveOccurred(), "Should be able to get server URL")

		err = e2e.WaitForMCPServerReady(config, serverURL, "streamable-http", 60*time.Second)
		Expect(err).ToNot(HaveOccurred(), "Server should be ready")

		By("Creating MCP client to test network isolation")
		mcpClient, err := e2e.NewMCPClientForStreamableHTTP(config, serverURL)
		Expect(err).ToNot(HaveOccurred(), "Should be able to create MCP client")
		defer mcpClient.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		err = mcpClient.Initialize(ctx)
		Expect(err).ToNot(HaveOccurred(), "Should be able to initialize MCP client")

		By("Testing outbound network isolation - blocked URL should fail")
		blockedArgs := map[string]interface{}{
			"url": "https://google.com",
		}
		result, err := mcpClient.CallTool(ctx, "fetch", blockedArgs)
		Expect(err).ToNot(HaveOccurred(), "CallTool should complete without error")

		// The fetch tool returns an error result when the URL is blocked
		Expect(result.IsError).To(BeTrue(), "Should return error result for blocked URL")

		By("Testing inbound network isolation - the ingress admits only the proxy runner")
		expectIngressAdmitsOnlyTheRunner(serverURL, serverName+"-ingress")
	}

	Describe("Running MCP server with network isolation", func() {
		It("should enforce both inbound and outbound network restrictions when --isolate-network is set", func() {
			verifyNetworkRestrictions("explicit", "--isolate-network")
		})

		// Network isolation is on by default, so omitting the flag must still
		// enforce the permission profile's network rules.
		It("should enforce both inbound and outbound network restrictions by default", func() {
			verifyNetworkRestrictions("default")
		})
	})

	Describe("Reaching the host with --allow-docker-gateway", func() {
		// startFetchServer runs the fetch MCP server under network isolation with
		// the given extra run args (e.g. --allow-docker-gateway), waits for it to
		// be running, and returns its workload name. An empty profileJSON uses the
		// default (allow-all) network profile.
		startFetchServer := func(nameSuffix, profileJSON string, extraRunArgs ...string) string {
			serverName := fmt.Sprintf("ni-gw-%s-%d", nameSuffix, GinkgoRandomSeed())
			DeferCleanup(func() {
				if config.CleanupAfter {
					// Best-effort: a test may have already removed this server to
					// avoid running two isolation stacks at once.
					_ = e2e.StopAndRemoveMCPServer(config, serverName)
				}
			})

			runArgs := append([]string{"run", "--name", serverName}, extraRunArgs...)
			if profileJSON != "" {
				profilePath := filepath.Join(permissionProfileDir, nameSuffix+".json")
				err := os.WriteFile(profilePath, []byte(profileJSON), 0644)
				Expect(err).ToNot(HaveOccurred(), "Should be able to write permission profile")
				runArgs = append(runArgs, "--permission-profile", profilePath)
			}
			runArgs = append(runArgs, "fetch")

			e2e.NewTHVCommand(config, runArgs...).ExpectSuccess()
			// The fetch server can take ~70s to become healthy; allow generous
			// headroom so the test does not flake.
			err := e2e.WaitForMCPServer(config, serverName, 120*time.Second)
			Expect(err).ToNot(HaveOccurred(), "Server should be running within 120 seconds")
			return serverName
		}

		// retireServer tears a server down mid-test so only one network-isolation
		// stack (MCP + dns + egress + ingress containers) runs at a time, avoiding
		// resource contention that slows the next server's startup.
		retireServer := func(serverName string) {
			if config.CleanupAfter {
				Expect(e2e.StopAndRemoveMCPServer(config, serverName)).To(Succeed())
			}
		}

		// fetchThrough drives the fetch tool against the given server and returns
		// the tool result. A denied request comes back as an error result
		// (result.IsError); a successful one carries the fetched body.
		fetchThrough := func(serverName, targetURL string) *mcp.CallToolResult {
			serverURL, err := e2e.GetMCPServerURL(config, serverName)
			Expect(err).ToNot(HaveOccurred(), "Should be able to get server URL")
			err = e2e.WaitForMCPServerReady(config, serverURL, "streamable-http", 60*time.Second)
			Expect(err).ToNot(HaveOccurred(), "Server should be ready")

			mcpClient, err := e2e.NewMCPClientForStreamableHTTP(config, serverURL)
			Expect(err).ToNot(HaveOccurred(), "Should be able to create MCP client")
			defer mcpClient.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			Expect(mcpClient.Initialize(ctx)).To(Succeed(), "Should be able to initialize MCP client")

			result, err := mcpClient.CallTool(ctx, "fetch", map[string]interface{}{"url": targetURL})
			Expect(err).ToNot(HaveOccurred(), "CallTool should complete without transport error")
			return result
		}

		It("denies the default bridge gateway by default and reaches it with the flag", func() {
			port := startPublishedHTTPService(fmt.Sprintf("ni-default-gateway-%d", GinkgoRandomSeed()))
			gatewayIP := dockerNetworkGateway("bridge")
			target := fmt.Sprintf("http://%s:%d/", gatewayIP, port)

			By("Confirming the default bridge gateway is blocked by the egress proxy")
			denyServer := startFetchServer("deny", gatewayNamedProfile(gatewayIP, port))
			Expect(fetchThrough(denyServer, target).IsError).To(BeTrue(),
				"the egress proxy must deny the default bridge gateway without --allow-docker-gateway")
			retireServer(denyServer)

			By("Confirming --allow-docker-gateway grants access to the same reachable target")
			allowServer := startFetchServer("allow", "", "--allow-docker-gateway")
			Expect(fetchThrough(allowServer, target).IsError).To(BeFalse(),
				"the explicit gateway opt-in must reach the host-published service")

			By("Confirming --allow-docker-gateway lets an allow-all profile reach another container")
			sibling := startExternalHTTPService(fmt.Sprintf("ni-sibling-allow-%d", GinkgoRandomSeed()))
			Expect(fetchThrough(allowServer, sibling).IsError).To(BeFalse(),
				"the gateway opt-in must lift the refusal of the container networks")
		})

		It("refuses other containers, loopback and metadata under an allow-all profile", func() {
			server := startFetchServer("containers", "")
			sibling := startExternalHTTPService(fmt.Sprintf("ni-sibling-deny-%d", GinkgoRandomSeed()))
			Expect(fetchThrough(server, sibling).IsError).To(BeTrue(),
				"an allow-all profile must not reach another container on toolhive-external")

			// The fetch tool reports only the status, so the refusal page is
			// checked with a client on the workload's internal network, the
			// only network the egress proxy admits clients from.
			for _, target := range []string{sibling, "http://127.0.0.1:8080/", "http://169.254.169.254/latest/meta-data/"} {
				status, squidError := squidRequestFromInternalNetwork(server, target)
				Expect(status).To(Equal("403"), "%s must be refused", target)
				Expect(squidError).To(HavePrefix("ERR_TOOLHIVE_PRIVATE_ADDRESS"),
					"%s must get the page that says why", target)
			}

			By("A public host stays reachable")
			Eventually(func() bool {
				return !fetchThrough(server, "https://example.com").IsError
			}, 60*time.Second, 2*time.Second).Should(BeTrue(), "the refused ranges must not cover a public host")
		})

		It("blocks the gateway of every external network attached to the proxy", func() {
			port := startPublishedHTTPService(fmt.Sprintf("ni-host-squid-%d", GinkgoRandomSeed()))
			gatewayIP := externalNetworkGateway()
			server := startFetchServer("attached-gateway", gatewayNamedProfile(gatewayIP, 0))

			target := fmt.Sprintf("http://%s:%d/", gatewayIP, port)
			directOutput, directErr := directHTTPRequestFromNetwork("toolhive-external", target)
			Expect(directErr).ToNot(HaveOccurred(), "gateway target must be reachable without the proxy: %s", directOutput)
			result := fetchThrough(server, target)
			Expect(result.IsError).To(BeTrue(),
				"network isolation must block host access through every proxy network gateway")
		})

		It("blocks gateways owned by Docker bridges the proxy is not attached to", func() {
			port := startPublishedHTTPService(fmt.Sprintf("ni-host-unattached-%d", GinkgoRandomSeed()))
			networkName := fmt.Sprintf("ni-unattached-%d", GinkgoRandomSeed())
			created, output := createDockerBridgeNetwork(networkName, false)
			Expect(created).To(BeTrue(), "should create an unattached bridge: %s", output)
			gatewayIP := dockerNetworkGateway(networkName)
			server := startFetchServer("unattached-gateway", gatewayNamedProfile(gatewayIP, port))

			target := fmt.Sprintf("http://%s:%d/", gatewayIP, port)
			directOutput, directErr := directHTTPRequestFromNetwork("toolhive-external", target)
			if directErr != nil {
				Skip("unattached bridge gateway is not reachable from the proxy network: " + directOutput)
			}
			result := fetchThrough(server, target)
			Expect(result.IsError).To(BeTrue(),
				"network isolation must block host access through reachable Docker bridge gateways")
		})

		It("blocks an attached gateway that the allowlist names with its port", func() {
			port := startPublishedHTTPService(fmt.Sprintf("ni-host-port-only-%d", GinkgoRandomSeed()))
			gatewayIP := externalNetworkGateway()
			server := startFetchServer("port-only", gatewayNamedProfile(gatewayIP, port))

			target := fmt.Sprintf("http://%s:%d/", gatewayIP, port)
			directOutput, directErr := directHTTPRequestFromNetwork("toolhive-external", target)
			Expect(directErr).ToNot(HaveOccurred(), "named target must be reachable without the proxy: %s", directOutput)
			result := fetchThrough(server, target)
			Expect(result.IsError).To(BeTrue(),
				"naming the gateway and its port must not grant access to a host gateway")
		})

		It("keeps the host off the workload internal bridge", func() {
			port := startPublishedHTTPService(fmt.Sprintf("ni-host-internal-%d", GinkgoRandomSeed()))
			server := startFetchServer("internal-isolated", internalGatewayDenyProfile)
			output, err := requestHostFromInternalNetwork(server, port)
			Expect(err).To(HaveOccurred(),
				"a request that bypasses the proxy must not reach the host from the internal network: %s", output)
		})

		It("mitigates direct gateway access under an unrelated hostname allowlist", func() {
			port := startPublishedHTTPService(fmt.Sprintf("ni-host-allowlist-%d", GinkgoRandomSeed()))
			profile := fmt.Sprintf(`{
				"name": "hostname-allowlist",
				"network": {"outbound": {
					"insecure_allow_all": false,
					"allow_host": ["example.com"],
					"allow_port": [443, %d]
				}}
			}`, port)
			server := startFetchServer("hostname-allowlist", profile)
			gatewayIP := dockerNetworkGateway("toolhive-external")

			Expect(fetchThrough(server, "https://example.com").IsError).To(BeFalse(),
				"the explicit hostname allowlist must preserve its permitted destination")
			result := fetchThrough(server, fmt.Sprintf("http://%s:%d/", gatewayIP, port))
			Expect(result.IsError).To(BeTrue(),
				"a bare gateway IP must not match an unrelated hostname allowlist")
		})

		It("allows each reachable startup-snapshot gateway under the explicit opt-in", func() {
			port := startPublishedHTTPService(fmt.Sprintf("ni-host-opt-in-%d", GinkgoRandomSeed()))
			unattached := fmt.Sprintf("ni-opt-in-unattached-%d", GinkgoRandomSeed())
			created, output := createDockerBridgeNetwork(unattached, false)
			Expect(created).To(BeTrue(), "should create an unattached bridge: %s", output)
			profile := `{"name":"gateway-opt-in","network":{"outbound":{"allow_host":["example.com"],"allow_port":[443]}}}`
			server := startFetchServer("gateway-opt-in", profile, "--allow-docker-gateway")

			for _, target := range dockerGatewayTargets(port, unattached) {
				output, err := directHTTPRequestFromNetwork("toolhive-external", target.url)
				if err != nil && target.optional {
					GinkgoWriter.Printf("optional %s is not reachable in this environment: %s\n", target.name, output)
					continue
				}
				Expect(err).ToNot(HaveOccurred(), "%s must be reachable without the proxy: %s", target.name, output)
				Expect(fetchThrough(server, target.url).IsError).To(BeFalse(), "%s must be allowed", target.name)
			}
		})

		It("blocks a reachable IPv6 Docker bridge gateway when IPv6 is available", func() {
			port := startPublishedHTTPService(fmt.Sprintf("ni-host-ipv6-%d", GinkgoRandomSeed()))
			networkName := fmt.Sprintf("ni-ipv6-%d", GinkgoRandomSeed())
			created, output := createDockerBridgeNetwork(networkName, true)
			if !created {
				Skip("Docker cannot create an IPv6 bridge in this environment: " + output)
			}
			gatewayIP, ok := dockerNetworkGatewayForFamily(networkName, true)
			if !ok {
				Skip("Docker did not assign an IPv6 gateway")
			}
			server := startFetchServer("ipv6-gateway", "")
			target := fmt.Sprintf("http://[%s]:%d/", gatewayIP, port)
			if directOutput, directErr := directHTTPRequestFromNetwork("toolhive-external", target); directErr != nil {
				Skip("IPv6 gateway is not reachable from the proxy network in this environment: " + directOutput)
			}

			Expect(fetchThrough(server, target).IsError).To(BeTrue(),
				"network isolation must block reachable IPv6 Docker bridge gateways")
		})

		// This test pins the egress ACL rules deterministically on a real, deployed
		// container — the default hostname and direct-IP deny rules (which the
		// traffic test above cannot exercise without the host.docker.internal DNS
		// confounder of #5640), and the allow rules the flag emits in their place.
		// It complements, rather than duplicates, the unit test for
		// createTempEgressSquidConf: it proves thv actually generates and mounts the
		// config into the running egress proxy, alongside the real-traffic assertion above.
		It("carries both gateway deny rules by default and replaces them with allow rules under the flag", func() {
			squidConf := func(serverName string) string {
				//nolint:gosec // container name is test-controlled
				out, err := exec.Command("docker", "exec", serverName+"-egress",
					"cat", "/etc/squid/squid.conf").CombinedOutput()
				Expect(err).ToNot(HaveOccurred(), "Should be able to read egress squid.conf: %s", string(out))
				return string(out)
			}

			By("Default profile: both the hostname and direct-IP deny rules are present")
			denyServer := startFetchServer("cfg-deny", "")
			denyConf := squidConf(denyServer)
			Expect(denyConf).To(ContainSubstring("http_access deny docker_gateway_hosts"),
				"default config must deny the docker gateway hostnames")
			Expect(denyConf).To(ContainSubstring("dstdomain host.docker.internal gateway.docker.internal"))
			Expect(denyConf).To(ContainSubstring("http_access deny docker_gateway_ip"),
				"default config must deny the docker gateway IP (the DNS-bypass path)")
			// The registry profile allows any host, so the refused list carries
			// the container networks, read from the runtime's actual config.
			Expect(denyConf).To(ContainSubstring("http_access deny toolhive_blocked_dst\n"))
			blockedLine := squidACLLine(denyConf, "acl toolhive_blocked_dst dst ")
			Expect(blockedLine).To(ContainSubstring(" 169.254.0.0/16 "))
			for _, subnet := range dockerNetworkSubnets("toolhive-external") {
				Expect(blockedLine).To(ContainSubstring(" "+subnet), "the toolhive-external subnet must be refused")
			}
			retireServer(denyServer)

			By("With --allow-docker-gateway: the deny rules are replaced by explicit allow rules")
			allowConf := squidConf(startFetchServer("cfg-allow", "", "--allow-docker-gateway"))
			Expect(allowConf).ToNot(ContainSubstring("http_access deny docker_gateway_hosts"),
				"--allow-docker-gateway must remove the gateway hostname deny rule")
			Expect(allowConf).ToNot(ContainSubstring("http_access deny docker_gateway_ip"),
				"--allow-docker-gateway must remove the gateway IP deny rule")
			Expect(allowConf).To(ContainSubstring("http_access allow docker_gateway_hosts"),
				"--allow-docker-gateway must grant access to the gateway hostnames")
			Expect(allowConf).To(ContainSubstring("dstdomain -n host.docker.internal gateway.docker.internal"))
			Expect(allowConf).To(ContainSubstring("http_access allow docker_gateway_ip"),
				"--allow-docker-gateway must grant access to the gateway IP")
			allowBlocked := squidACLLine(allowConf, "acl toolhive_blocked_dst dst ")
			Expect(allowBlocked).To(ContainSubstring(" 169.254.0.0/16 "), "link-local stays refused under the flag")
			for _, subnet := range dockerNetworkSubnets("toolhive-external") {
				Expect(allowBlocked).ToNot(ContainSubstring(" "+subnet), "--allow-docker-gateway must lift the container networks")
			}
		})
	})
})

// squidACLLine returns the entries of every line of a Squid config that starts
// with prefix (a long ACL is split across lines), joined after prefix, with a
// trailing space so every entry can be matched as " entry ".
func squidACLLine(conf, prefix string) string {
	var entries []string
	for _, line := range strings.Split(conf, "\n") {
		if rest, ok := strings.CutPrefix(line, prefix); ok {
			entries = append(entries, rest)
		}
	}
	if len(entries) == 0 {
		Fail("no line starting with " + prefix)
	}
	return prefix + strings.Join(entries, " ") + " "
}

// squidRequestFromInternalNetwork sends a GET for target through a workload's
// Squid egress proxy from a client on the workload's internal network, the
// only network the proxy admits clients from, and returns the status and
// Squid's X-Squid-Error header.
func squidRequestFromInternalNetwork(workload, target string) (string, string) {
	const script = `import sys, urllib.error, urllib.request
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": sys.argv[1]}))
try:
    response = opener.open(sys.argv[2], timeout=10)
except urllib.error.HTTPError as error:
    response = error
print(response.status)
print(response.headers.get("X-Squid-Error", ""))`
	//nolint:gosec // fixed command and test-controlled arguments
	out, err := exec.Command("docker", "run", "--rm", "--network", fmt.Sprintf("toolhive-%s-internal", workload),
		images.NetworkFixtureImage, "python", "-c", script, "http://"+workload+"-egress:3128", target).CombinedOutput()
	ExpectWithOffset(1, err).ToNot(HaveOccurred(), "request %s through the egress proxy: %s", target, out)
	status, squidError, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return status, squidError
}

// mcpInitializeRequest is an MCP initialize request, which the MCP server
// answers with 200 OK.
const mcpInitializeRequest = `{"jsonrpc":"2.0","id":1,"method":"initialize",` +
	`"params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"e2e","version":"1.0.0"}}}`

// ingressRefusedHeader marks the ingress's own refusals (see
// runtime.IngressRefusedHeader).
const ingressRefusedHeader = "X-ToolHive-Ingress-Refused"

// expectIngressAdmitsOnlyTheRunner sends the same MCP initialize request to a
// network-isolated workload's ingress directly, without the ingress token, and
// through its proxy runner, which adds the token. The direct request must get
// 403 from the ingress itself, marked with ingressRefusedHeader, so it never
// reached the MCP server; the runner's request must reach the MCP server.
// ingressContainer is the container that publishes the ingress port.
func expectIngressAdmitsOnlyTheRunner(serverURL, ingressContainer string) {
	output, err := dockerE2EOutput(20*time.Second, "port", ingressContainer)
	ExpectWithOffset(1, err).ToNot(HaveOccurred(), "find the ingress port of %s: %s", ingressContainer, output)
	// The first line reads like "8080/tcp -> 127.0.0.1:54321".
	firstLine, _, _ := strings.Cut(strings.TrimSpace(string(output)), "\n")
	_, ingressAddress, found := strings.Cut(firstLine, " -> ")
	ExpectWithOffset(1, found).To(BeTrue(), "parse the ingress port from %q", output)
	directURL, err := url.Parse(serverURL)
	ExpectWithOffset(1, err).ToNot(HaveOccurred())
	directURL.Host = ingressAddress

	post := func(target string) *http.Response {
		req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(mcpInitializeRequest))
		ExpectWithOffset(2, err).ToNot(HaveOccurred())
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		ExpectWithOffset(2, err).ToNot(HaveOccurred(), "POST %s", target)
		return resp
	}

	By("A request to the ingress without the token gets 403 from the ingress")
	resp := post(directURL.String())
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	ExpectWithOffset(1, err).ToNot(HaveOccurred())
	ExpectWithOffset(1, resp.StatusCode).To(Equal(http.StatusForbidden), "direct request answered: %s", body)
	ExpectWithOffset(1, resp.Header.Get(ingressRefusedHeader)).To(Equal("true"),
		"the ingress itself must refuse the request; headers %v, body %q", resp.Header, body)

	By("The same request through the proxy runner reaches the MCP server")
	resp = post(serverURL)
	_ = resp.Body.Close()
	ExpectWithOffset(1, resp.StatusCode).To(Equal(http.StatusOK), "request through the proxy runner")
	ExpectWithOffset(1, resp.Header.Get(ingressRefusedHeader)).To(BeEmpty(), "the MCP server's reply is not a refusal")
}
