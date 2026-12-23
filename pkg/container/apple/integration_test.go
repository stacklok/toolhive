// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build darwin && apple_container_integration

package apple

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/container/internal/netproxy"
	"github.com/stacklok/toolhive/pkg/container/runtime"
	lb "github.com/stacklok/toolhive/pkg/labels"
)

const (
	defaultIntegrationImage = "docker.io/library/alpine:3.20"
	integrationTimeout      = 2 * time.Minute
)

func TestAppleContainerIntegration(t *testing.T) { //nolint:paralleltest // Ginkgo manages integration spec execution
	RegisterFailHandler(Fail)
	RunSpecs(t, "Apple Container Runtime Integration Suite")
}

func integrationTestImage() string {
	if image := strings.TrimSpace(os.Getenv("APPLE_CONTAINER_TEST_IMAGE")); image != "" {
		return image
	}
	return defaultIntegrationImage
}

func uniqueWorkloadName(suffix string) string {
	return fmt.Sprintf("thv-apple-int-%d-%d-%s", os.Getpid(), time.Now().UnixNano(), suffix)
}

// stopAndRemoveIntegrationWorkload stops and removes a test workload using
// independent bounded contexts so a slow or timed-out StopWorkload cannot
// exhaust the budget and skip RemoveWorkload.
func stopAndRemoveIntegrationWorkload(client *Client, workloadName string, perStepTimeout time.Duration) {
	stopCtx, stopCancel := context.WithTimeout(context.Background(), perStepTimeout)
	defer stopCancel()
	_ = client.StopWorkload(stopCtx, workloadName)

	removeCtx, removeCancel := context.WithTimeout(context.Background(), perStepTimeout)
	defer removeCancel()
	_ = client.RemoveWorkload(removeCtx, workloadName)
}

func findFreeLocalPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()

	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		return 0, fmt.Errorf("unexpected listener address type %T", listener.Addr())
	}
	return addr.Port, nil
}

func startTestHTTPListener(ctx context.Context, addr string) (int, func(), error) {
	var listenCfg net.ListenConfig
	listener, err := listenCfg.Listen(ctx, "tcp", addr)
	if err != nil {
		return 0, nil, err
	}

	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		_ = listener.Close()
		return 0, nil, fmt.Errorf("unexpected listener address type %T", listener.Addr())
	}

	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			_ = conn.Close()
		}
	}()

	return tcpAddr.Port, func() { _ = listener.Close() }, nil
}

// startTestHTTPServer starts a proper net/http server on listenAddr that reads
// requests before returning 200 "ok", avoiding premature TCP resets on proxies.
func startTestHTTPServer(ctx context.Context, listenAddr string) (int, func(), error) {
	var listenCfg net.ListenConfig
	listener, err := listenCfg.Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return 0, nil, err
	}
	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		_ = listener.Close()
		return 0, nil, fmt.Errorf("unexpected listener address type %T", listener.Addr())
	}

	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}),
	}
	go func() {
		_ = srv.Serve(listener)
	}()

	return tcpAddr.Port, func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}, nil
}

// buildMatchingDNSAResponse parses query and, if it is a single IN/A question
// matching expectedFQDN (with trailing dot), returns an RFC 1035 A-record
// response pointing at answerIPv4. Non-matching or malformed datagrams return
// matched=false.
func buildMatchingDNSAResponse(query []byte, expectedFQDN string, answerIPv4 [4]byte) ([]byte, bool) {
	var p dnsmessage.Parser
	header, err := p.Start(query)
	if err != nil || header.Response {
		return nil, false
	}
	q, err := p.Question()
	if err != nil {
		return nil, false
	}
	// Reject queries with extra questions.
	if _, extraErr := p.Question(); !errors.Is(extraErr, dnsmessage.ErrSectionDone) {
		return nil, false
	}
	if !strings.EqualFold(q.Name.String(), expectedFQDN) ||
		q.Type != dnsmessage.TypeA ||
		q.Class != dnsmessage.ClassINET {
		return nil, false
	}

	respHeader := dnsmessage.Header{
		ID:                 header.ID,
		Response:           true,
		RecursionDesired:   header.RecursionDesired,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	}
	b := dnsmessage.NewBuilder(nil, respHeader)
	if err := b.StartQuestions(); err != nil {
		return nil, false
	}
	if err := b.Question(q); err != nil {
		return nil, false
	}
	if err := b.StartAnswers(); err != nil {
		return nil, false
	}
	if err := b.AResource(
		dnsmessage.ResourceHeader{
			Name:  q.Name,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
			TTL:   60,
		},
		dnsmessage.AResource{A: answerIPv4},
	); err != nil {
		return nil, false
	}
	resp, err := b.Finish()
	if err != nil {
		return nil, false
	}
	return resp, true
}

// startDropFirstDNSResponder starts a UDP DNS server on listenAddr that drops
// the first matching IN/A query for expectedFQDN (simulating cold Apple VM UDP
// packet loss) and answers subsequent matching queries with answerIPv4.
func startDropFirstDNSResponder(
	ctx context.Context,
	listenAddr string,
	expectedFQDN string,
	answerIPv4 [4]byte,
) (int, *atomic.Int32, func(), error) {
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp4", listenAddr)
	if err != nil {
		return 0, nil, nil, err
	}
	udpAddr, ok := pc.LocalAddr().(*net.UDPAddr)
	if !ok {
		_ = pc.Close()
		return 0, nil, nil, fmt.Errorf("unexpected packet listener address type %T", pc.LocalAddr())
	}

	var queryCount atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			n, remoteAddr, readErr := pc.ReadFrom(buf)
			if readErr != nil {
				return
			}
			resp, matched := buildMatchingDNSAResponse(buf[:n], expectedFQDN, answerIPv4)
			if !matched {
				continue
			}
			if queryCount.Add(1) == 1 {
				// Drop the first matching UDP DNS packet to exercise c-ares retry within Envoy's DFP timeout.
				continue
			}
			_, _ = pc.WriteTo(resp, remoteAddr)
		}
	}()

	return udpAddr.Port, &queryCount, func() { _ = pc.Close() }, nil
}

func integrationLabels(workloadName string) map[string]string {
	return map[string]string{
		lb.LabelToolHive:      lb.LabelToolHiveValue,
		lb.LabelName:          workloadName,
		lb.LabelBaseName:      workloadName,
		lb.LabelTransport:     "stdio",
		"toolhive-int-marker": "apple-integration",
	}
}

var _ = Describe("Apple Native Container Runtime", Ordered, func() {
	var (
		client *Client
		image  string
	)

	BeforeAll(func() {
		if !IsAvailable() {
			Skip("Apple container runtime is not available on this host; start it with `container system start`")
		}

		ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
		defer cancel()

		var err error
		client, err = NewClient(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(client.RuntimeType()).To(Equal(runtime.TypeApple))

		image = integrationTestImage()
		imgMgr := NewImageManager()
		Expect(imgMgr.PullImage(ctx, image)).To(Succeed())
	})

	It("reports running status and resolves host gateway", func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		Expect(client.IsRunning(ctx)).To(Succeed())

		gateway, err := client.HostGateway(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(gateway).NotTo(BeEmpty())
	})

	It("verifies image presence via ImageManager", func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		imgMgr := NewImageManager()
		exists, err := imgMgr.ImageExists(ctx, image)
		Expect(err).NotTo(HaveOccurred())
		Expect(exists).To(BeTrue())
	})

	It("returns ErrWorkloadNotFound for missing workloads and resolves by toolhive-basename", func() {
		ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
		defer cancel()

		missingName := uniqueWorkloadName("missing")
		_, err := client.GetWorkloadInfo(ctx, missingName)
		Expect(errors.Is(err, runtime.ErrWorkloadNotFound)).To(BeTrue(), "GetWorkloadInfo error: %v", err)

		_, err = client.IsWorkloadRunning(ctx, missingName)
		Expect(errors.Is(err, runtime.ErrWorkloadNotFound)).To(BeTrue(), "IsWorkloadRunning error: %v", err)

		_, err = client.GetWorkloadLogs(ctx, missingName, false, 10)
		Expect(errors.Is(err, runtime.ErrWorkloadNotFound)).To(BeTrue(), "GetWorkloadLogs error: %v", err)

		_, _, err = client.AttachToWorkload(ctx, missingName)
		Expect(errors.Is(err, runtime.ErrWorkloadNotFound)).To(BeTrue(), "AttachToWorkload error: %v", err)

		baseName := uniqueWorkloadName("base")
		containerName := baseName + "-actual"
		DeferCleanup(func() {
			stopAndRemoveIntegrationWorkload(client, containerName, 30*time.Second)
		})

		labels := integrationLabels(containerName)
		labels[lb.LabelBaseName] = baseName

		opts := runtime.NewDeployWorkloadOptions()
		opts.AttachStdio = false

		_, err = client.DeployWorkload(
			ctx,
			image,
			containerName,
			[]string{"sh", "-c", "trap 'exit 0' TERM INT; echo basename-ok; sleep 60 & wait"},
			nil,
			labels,
			permissions.BuiltinNoneProfile(),
			"stdio",
			opts,
			false,
		)
		Expect(err).NotTo(HaveOccurred())

		info, err := client.GetWorkloadInfo(ctx, baseName)
		Expect(err).NotTo(HaveOccurred())
		Expect(info.Name).To(Equal(containerName))
		Expect(info.State).To(Equal(runtime.WorkloadStatusRunning))

		running, err := client.IsWorkloadRunning(ctx, baseName)
		Expect(err).NotTo(HaveOccurred())
		Expect(running).To(BeTrue())

		Eventually(func() (string, error) {
			return client.GetWorkloadLogs(ctx, baseName, false, 20)
		}, 10*time.Second, 250*time.Millisecond).Should(ContainSubstring("basename-ok"))

		Expect(client.StopWorkload(ctx, baseName)).To(Succeed())
		Expect(client.RemoveWorkload(ctx, baseName)).To(Succeed())

		_, err = client.GetWorkloadInfo(ctx, baseName)
		Expect(errors.Is(err, runtime.ErrWorkloadNotFound)).To(BeTrue())
	})

	It("manages a stdio workload lifecycle and rejects second attachment", func() {
		ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
		defer cancel()

		workloadName := uniqueWorkloadName("stdio")
		DeferCleanup(func() {
			stopAndRemoveIntegrationWorkload(client, workloadName, 30*time.Second)
		})

		profile := permissions.BuiltinNoneProfile()
		opts := runtime.NewDeployWorkloadOptions()
		opts.AttachStdio = true

		exposedPort, err := client.DeployWorkload(
			ctx,
			image,
			workloadName,
			[]string{"sh", "-c", `echo "ready-log TEST_MODE=$TEST_MODE" >&2; cat`},
			map[string]string{"TEST_MODE": "stdio"},
			integrationLabels(workloadName),
			profile,
			"stdio",
			opts,
			false,
		)
		Expect(err).NotTo(HaveOccurred())
		Expect(exposedPort).To(Equal(0))

		stdin, stdout, err := client.AttachToWorkload(ctx, workloadName)
		Expect(err).NotTo(HaveOccurred())
		defer func() {
			_ = stdin.Close()
			_ = stdout.Close()
		}()

		const payload = "hello-apple-stdio\n"
		_, err = io.WriteString(stdin, payload)
		Expect(err).NotTo(HaveOccurred())

		lineCh := make(chan string, 1)
		errCh := make(chan error, 1)
		go func() {
			reader := bufio.NewReader(stdout)
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				errCh <- readErr
				return
			}
			lineCh <- line
		}()

		Eventually(func() (string, error) {
			select {
			case readErr := <-errCh:
				return "", readErr
			case line := <-lineCh:
				return line, nil
			default:
				return "", errors.New("waiting for echoed stdio output")
			}
		}, 15*time.Second, 100*time.Millisecond).Should(Equal(payload))

		_, _, reattachErr := client.AttachToWorkload(ctx, workloadName)
		Expect(reattachErr).To(MatchError(runtime.ErrReattachNotSupported))

		running, err := client.IsWorkloadRunning(ctx, workloadName)
		Expect(err).NotTo(HaveOccurred())
		Expect(running).To(BeTrue())

		info, err := client.GetWorkloadInfo(ctx, workloadName)
		Expect(err).NotTo(HaveOccurred())
		Expect(info.Name).To(Equal(workloadName))

		workloads, err := client.ListWorkloads(ctx)
		Expect(err).NotTo(HaveOccurred())
		found := false
		for _, item := range workloads {
			if item.Name == workloadName {
				found = true
				break
			}
		}
		Expect(found).To(BeTrue())

		logs, err := client.GetWorkloadLogs(ctx, workloadName, false, 50)
		Expect(err).NotTo(HaveOccurred())
		Expect(logs).To(ContainSubstring("ready-log TEST_MODE=stdio"))

		Expect(client.StopWorkload(ctx, workloadName)).To(Succeed())
		Expect(client.RemoveWorkload(ctx, workloadName)).To(Succeed())
	})

	It("deploys an HTTP workload with port mapping and serves traffic", func() {
		ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
		defer cancel()

		workloadName := uniqueWorkloadName("http")
		DeferCleanup(func() {
			stopAndRemoveIntegrationWorkload(client, workloadName, 30*time.Second)
		})

		hostPort, err := findFreeLocalPort()
		Expect(err).NotTo(HaveOccurred())

		profile := permissions.BuiltinNoneProfile()
		opts := runtime.NewDeployWorkloadOptions()
		opts.AttachStdio = false
		opts.ExposedPorts = map[string]struct{}{"8080/tcp": {}}
		opts.PortBindings = map[string][]runtime.PortBinding{
			"8080/tcp": {{HostIP: "127.0.0.1", HostPort: strconv.Itoa(hostPort)}},
		}

		labels := integrationLabels(workloadName)
		labels[lb.LabelTransport] = "streamable-http"

		port, err := client.DeployWorkload(
			ctx,
			image,
			workloadName,
			[]string{
				"sh", "-c",
				`while true; do printf 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok' | nc -l -p 8080; done`,
			},
			nil,
			labels,
			profile,
			"streamable-http",
			opts,
			false,
		)
		Expect(err).NotTo(HaveOccurred())
		Expect(port).To(Equal(hostPort))

		httpClient := &http.Client{Timeout: 2 * time.Second}
		targetURL := fmt.Sprintf("http://127.0.0.1:%d/", hostPort)

		Eventually(func() (string, error) {
			req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
			if reqErr != nil {
				return "", reqErr
			}
			resp, respErr := httpClient.Do(req)
			if respErr != nil {
				return "", respErr
			}
			defer resp.Body.Close()

			body, readErr := io.ReadAll(resp.Body)
			if readErr != nil {
				return "", readErr
			}
			if resp.StatusCode != http.StatusOK {
				return "", fmt.Errorf("unexpected status %d", resp.StatusCode)
			}
			return strings.TrimSpace(string(body)), nil
		}, 30*time.Second, 250*time.Millisecond).Should(Equal("ok"))

		Expect(client.StopWorkload(ctx, workloadName)).To(Succeed())
		Expect(client.RemoveWorkload(ctx, workloadName)).To(Succeed())
	})

	It("enforces read-only root filesystem with writable tmpfs scratch mounts", func() {
		ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
		defer cancel()

		workloadName := uniqueWorkloadName("rorootfs")
		DeferCleanup(func() {
			stopAndRemoveIntegrationWorkload(client, workloadName, 30*time.Second)
		})

		opts := runtime.NewDeployWorkloadOptions()
		opts.AttachStdio = false
		opts.ReadOnlyRootfs = true

		script := strings.Join([]string{
			`if touch /ro-root-check 2>/dev/null; then echo ROOTFS=writable; else echo ROOTFS=readonly; fi`,
			`touch /tmp/ok && echo TMP=ok`,
			`touch /var/tmp/ok && echo VARTMP=ok`,
			`touch /run/ok && echo RUN=ok`,
			`grep -E ' /(tmp|var/tmp|run) tmpfs ' /proc/mounts`,
			`trap 'exit 0' TERM INT`,
			`echo RO_CHECKS_DONE`,
			`sleep 60 & wait`,
		}, "; ")

		_, err := client.DeployWorkload(
			ctx,
			image,
			workloadName,
			[]string{"sh", "-c", script},
			nil,
			integrationLabels(workloadName),
			permissions.BuiltinNoneProfile(),
			"stdio",
			opts,
			false,
		)
		Expect(err).NotTo(HaveOccurred())

		var logs string
		Eventually(func() (string, error) {
			var logErr error
			logs, logErr = client.GetWorkloadLogs(ctx, workloadName, false, 100)
			return logs, logErr
		}, 30*time.Second, 250*time.Millisecond).Should(ContainSubstring("RO_CHECKS_DONE"))

		Expect(logs).To(ContainSubstring("ROOTFS=readonly"))
		Expect(logs).To(ContainSubstring("TMP=ok"))
		Expect(logs).To(ContainSubstring("VARTMP=ok"))
		Expect(logs).To(ContainSubstring("RUN=ok"))
		if client.cliVersion.supportsTmpfsOptions() {
			for _, mountPath := range []string{"/tmp", "/var/tmp", "/run"} {
				Expect(logs).To(MatchRegexp(`tmpfs ` + mountPath + ` tmpfs [^\n]*rw`))
				Expect(logs).To(MatchRegexp(`tmpfs ` + mountPath + ` tmpfs [^\n]*nosuid`))
				Expect(logs).To(MatchRegexp(`tmpfs ` + mountPath + ` tmpfs [^\n]*nodev`))
				Expect(logs).To(MatchRegexp(`tmpfs ` + mountPath + ` tmpfs [^\n]*noexec`))
				Expect(logs).To(MatchRegexp(`tmpfs ` + mountPath + ` tmpfs [^\n]*size=65536k`))
			}
		} else {
			Expect(logs).To(MatchRegexp(`tmpfs /tmp tmpfs [^\n]*rw`))
			Expect(logs).To(MatchRegexp(`tmpfs /var/tmp tmpfs [^\n]*rw`))
			Expect(logs).To(MatchRegexp(`tmpfs /run tmpfs [^\n]*rw`))
		}

		Expect(client.StopWorkload(ctx, workloadName)).To(Succeed())
		Expect(client.RemoveWorkload(ctx, workloadName)).To(Succeed())
	})

	It("supports network.mode none with loopback-only networking", func() {
		ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
		defer cancel()

		workloadName := uniqueWorkloadName("netnone")
		DeferCleanup(func() {
			stopAndRemoveIntegrationWorkload(client, workloadName, 30*time.Second)
		})

		profile := &permissions.Profile{
			Network: &permissions.NetworkPermissions{
				Mode: "none",
			},
		}
		opts := runtime.NewDeployWorkloadOptions()
		opts.AttachStdio = false

		script := strings.Join([]string{
			`echo "IFACES=$(ip -o link show | awk -F': ' '{print $2}' | tr '\n' ',')"`,
			`if nc -z -w 2 1.1.1.1 80 2>/dev/null; then echo DIRECT=open; else echo DIRECT=blocked; fi`,
			`trap 'exit 0' TERM INT`,
			`echo NONE_CHECKS_DONE`,
			`sleep 60 & wait`,
		}, "; ")

		_, err := client.DeployWorkload(
			ctx,
			image,
			workloadName,
			[]string{"sh", "-c", script},
			nil,
			integrationLabels(workloadName),
			profile,
			"stdio",
			opts,
			false,
		)
		Expect(err).NotTo(HaveOccurred())

		var logs string
		Eventually(func() (string, error) {
			var logErr error
			logs, logErr = client.GetWorkloadLogs(ctx, workloadName, false, 100)
			return logs, logErr
		}, 30*time.Second, 250*time.Millisecond).Should(ContainSubstring("NONE_CHECKS_DONE"))

		Expect(logs).To(ContainSubstring("IFACES=lo,"))
		Expect(logs).NotTo(ContainSubstring("eth0"))
		Expect(logs).To(ContainSubstring("DIRECT=blocked"))

		Expect(client.StopWorkload(ctx, workloadName)).To(Succeed())
		Expect(client.RemoveWorkload(ctx, workloadName)).To(Succeed())
	})

	verifyEgressIsolation := func(workloadSuffix string) {
		ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
		defer cancel()

		if err := checkMacOSVersionForIsolation(ctx, execCommandRunner{}); err != nil {
			Skip(err.Error())
		}

		defaultGW, err := client.HostGateway(ctx)
		Expect(err).NotTo(HaveOccurred())

		loopbackPort, closeLoopback, err := startTestHTTPListener(ctx, "127.0.0.1:0")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(closeLoopback)

		// Bind an ephemeral wildcard listener so the test can confirm that the
		// default vmnet gateway is unreachable directly from the internal network.
		// Note: vmnet hostOnly mode still exposes wildcard (0.0.0.0) host services
		// on the internal network's own gateway IP; loopback (127.0.0.1) services
		// remain unreachable on both gateways.
		anyPort, closeAny, err := startTestHTTPListener(ctx, "0.0.0.0:0")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(closeAny)

		workloadName := uniqueWorkloadName(workloadSuffix)
		DeferCleanup(func() {
			if CurrentSpecReport().Failed() {
				logCtx, logCancel := context.WithTimeout(context.Background(), 15*time.Second)
				if out, logErr := (execCommandRunner{}).Run(logCtx, containerBinary, "logs", "--", egressContainerName(workloadName)); logErr == nil {
					_, _ = fmt.Fprintf(GinkgoWriter, "\n--- egress proxy logs (%s) ---\n%s\n", egressContainerName(workloadName), string(out))
				}
				logCancel()
			}
			stopAndRemoveIntegrationWorkload(client, workloadName, 45*time.Second)
		})

		profile := &permissions.Profile{
			Network: &permissions.NetworkPermissions{
				Outbound: &permissions.OutboundNetworkPermissions{
					AllowHost: []string{"example.com"},
					AllowPort: []int{80},
				},
			},
		}
		opts := runtime.NewDeployWorkloadOptions()
		opts.AttachStdio = false

		probeScript := `
set -u
trap 'exit 0' TERM INT
proxy_addr="${HTTP_PROXY#http://}"
proxy_host="${proxy_addr%:*}"
proxy_port="${proxy_addr##*:}"

i=0
while [ "$i" -lt 30 ]; do
  if nc -z -w 1 "$proxy_host" "$proxy_port" 2>/dev/null; then
    break
  fi
  i=$((i + 1))
  sleep 1
done

internal_gw="$(ip route | awk '/^default / {print $3; exit}')"
echo "INTERNAL_GW=$internal_gw"
echo "HTTP_PROXY_VAL=$HTTP_PROXY"

http_via_proxy() {
  wget -S -T 10 -O /dev/null "$1" 2>&1 | awk '/HTTP\/1\.[01]/ {sub(/^ +/, ""); print; exit}'
}

echo "PROXY_ALLOWED=$(http_via_proxy http://example.com/)"
echo "PROXY_DENIED_HOST=$(http_via_proxy http://example.org/)"

denied_port_status="$({ printf 'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n'; sleep 2; } | nc -w 5 "$proxy_host" "$proxy_port" | head -n 1 | tr -d '\r')"
echo "PROXY_DENIED_PORT=$denied_port_status"

echo "PROXY_DEFAULT_GW=$(http_via_proxy "http://${DEFAULT_GW}:${HOST_LOOPBACK_PORT}/")"
echo "PROXY_INTERNAL_GW=$(http_via_proxy "http://${internal_gw}:${HOST_LOOPBACK_PORT}/")"

if nc -z -w 3 1.1.1.1 80 2>/dev/null; then echo "DIRECT_EXTERNAL=open"; else echo "DIRECT_EXTERNAL=blocked"; fi
if nc -z -w 2 "$DEFAULT_GW" "$HOST_LOOPBACK_PORT" 2>/dev/null; then echo "DIRECT_DEFAULT_GW_LOOPBACK=open"; else echo "DIRECT_DEFAULT_GW_LOOPBACK=blocked"; fi
if nc -z -w 2 "$DEFAULT_GW" "$HOST_ANY_PORT" 2>/dev/null; then echo "DIRECT_DEFAULT_GW_ANY=open"; else echo "DIRECT_DEFAULT_GW_ANY=blocked"; fi
if nc -z -w 2 "$internal_gw" "$HOST_LOOPBACK_PORT" 2>/dev/null; then echo "DIRECT_INTERNAL_GW_LOOPBACK=open"; else echo "DIRECT_INTERNAL_GW_LOOPBACK=blocked"; fi
if nc -z -w 2 "$internal_gw" "$HOST_ANY_PORT" 2>/dev/null; then echo "DIRECT_INTERNAL_GW_ANY=open"; else echo "DIRECT_INTERNAL_GW_ANY=blocked"; fi

echo "ISOLATION_CHECKS_DONE"
sleep 60 &
wait
`

		_, err = client.DeployWorkload(
			ctx,
			image,
			workloadName,
			[]string{"sh", "-c", probeScript},
			map[string]string{
				"DEFAULT_GW":         defaultGW,
				"HOST_LOOPBACK_PORT": strconv.Itoa(loopbackPort),
				"HOST_ANY_PORT":      strconv.Itoa(anyPort),
			},
			integrationLabels(workloadName),
			profile,
			"stdio",
			opts,
			true,
		)
		Expect(err).NotTo(HaveOccurred())

		running, err := client.IsWorkloadRunning(ctx, workloadName)
		Expect(err).NotTo(HaveOccurred())
		Expect(running).To(BeTrue())

		var logs string
		Eventually(func() (string, error) {
			var logErr error
			logs, logErr = client.GetWorkloadLogs(ctx, workloadName, false, 200)
			return logs, logErr
		}, 60*time.Second, 500*time.Millisecond).Should(ContainSubstring("ISOLATION_CHECKS_DONE"))

		Expect(logs).To(MatchRegexp(`PROXY_ALLOWED=HTTP/1\.[01] [23][0-9][0-9]`))
		Expect(logs).To(MatchRegexp(`PROXY_DENIED_HOST=HTTP/1\.[01] 403`))
		Expect(logs).To(MatchRegexp(`PROXY_DENIED_PORT=HTTP/1\.[01] 403`))
		Expect(logs).To(MatchRegexp(`PROXY_DEFAULT_GW=HTTP/1\.[01] 403`))
		Expect(logs).To(MatchRegexp(`PROXY_INTERNAL_GW=HTTP/1\.[01] 403`))
		Expect(logs).To(ContainSubstring("DIRECT_EXTERNAL=blocked"))
		Expect(logs).To(ContainSubstring("DIRECT_DEFAULT_GW_LOOPBACK=blocked"))
		Expect(logs).To(ContainSubstring("DIRECT_DEFAULT_GW_ANY=blocked"))
		Expect(logs).To(ContainSubstring("DIRECT_INTERNAL_GW_LOOPBACK=blocked"))
		// Pin the known macOS vmnet hostOnly boundary: wildcard (0.0.0.0) host
		// services remain directly reachable on the internal network gateway IP.
		// If a future macOS / apple/container release blocks this path, this
		// assertion will flag the change so docs and warnings can be updated.
		Expect(logs).To(ContainSubstring("DIRECT_INTERNAL_GW_ANY=open"))

		Expect(client.StopWorkload(ctx, workloadName)).To(Succeed())
		Expect(client.RemoveWorkload(ctx, workloadName)).To(Succeed())
	}

	It("enforces network isolation allowlist, blocks direct egress, and blocks host loopback on macOS 26+", func() {
		verifyEgressIsolation("isolated")
	})

	It("enforces network isolation via Envoy sidecar when TOOLHIVE_NETWORK_PROXY=envoy", func() {
		GinkgoT().Setenv("TOOLHIVE_NETWORK_PROXY", "envoy")
		verifyEgressIsolation("envoy")
	})

	It("recovers from a dropped first UDP DNS query through Envoy egress proxy on macOS 26+", func() {
		ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
		defer cancel()

		if err := checkMacOSVersionForIsolation(ctx, execCommandRunner{}); err != nil {
			Skip(err.Error())
		}

		defaultGW, err := client.HostGateway(ctx)
		Expect(err).NotTo(HaveOccurred())
		gwAddr, err := netip.ParseAddr(defaultGW)
		Expect(err).NotTo(HaveOccurred())
		Expect(gwAddr.Is4()).To(BeTrue())

		targetPort, closeTarget, err := startTestHTTPServer(ctx, net.JoinHostPort(defaultGW, "0"))
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(closeTarget)

		dnsPort, queryCount, closeDNS, err := startDropFirstDNSResponder(
			ctx,
			net.JoinHostPort(defaultGW, "0"),
			"cold-dns.test.",
			gwAddr.As4(),
		)
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(closeDNS)

		workloadName := uniqueWorkloadName("envoy-dns-retry")
		internalNet := internalNetworkName(workloadName)
		proxyName := egressContainerName(workloadName)
		clientName := boundedResourceName("", workloadName, "-probe")

		DeferCleanup(func() {
			if CurrentSpecReport().Failed() {
				logCtx, logCancel := context.WithTimeout(context.Background(), 15*time.Second)
				if out, logErr := (execCommandRunner{}).Run(logCtx, containerBinary, "logs", "--", proxyName); logErr == nil {
					_, _ = fmt.Fprintf(GinkgoWriter, "\n--- envoy dns retry logs (%s) ---\n%s\n", proxyName, string(out))
				}
				logCancel()
			}

			probeCtx, probeCancel := context.WithTimeout(context.Background(), 15*time.Second)
			_, _ = (execCommandRunner{}).Run(probeCtx, containerBinary, "delete", "--force", "--", clientName)
			probeCancel()

			proxyCtx, proxyCancel := context.WithTimeout(context.Background(), 30*time.Second)
			_ = client.removeManagedProxySidecar(proxyCtx, proxyName, workloadName, proxyRoleEgress)
			proxyCancel()

			netCtx, netCancel := context.WithTimeout(context.Background(), 30*time.Second)
			_ = client.deleteInternalNetwork(netCtx, workloadName, internalNet)
			netCancel()
		})

		Expect(client.createInternalNetwork(ctx, workloadName, internalNet, "", false, "", nil)).To(Succeed())

		gateways, bridgeSubnets, internalSubnets, err := client.discoverIsolationNetworkInfo(ctx, internalNet)
		Expect(err).NotTo(HaveOccurred())

		spec := netproxy.Spec{
			WorkloadName:       workloadName,
			AllowDockerGateway: true,
			GatewayIPs:         gateways,
			BridgeSubnets:      bridgeSubnets,
			InternalSubnets:    internalSubnets,
			Permissions: &permissions.NetworkPermissions{
				Outbound: &permissions.OutboundNetworkPermissions{
					AllowHost: []string{"cold-dns.test"},
					AllowPort: []int{targetPort},
				},
			},
		}

		// Use the production Envoy egress bootstrap and inject only the local
		// drop-first UDP resolver address into c-ares so the production
		// dns_query_timeout, query_timeout_seconds, and query_tries are exercised.
		bootstrap := netproxy.BuildEgressBootstrap(spec)
		resolvers := []netproxy.EnvoyAddress{{
			SocketAddress: netproxy.EnvoySocketAddress{Address: defaultGW, PortValue: dnsPort},
		}}
		hcm, ok := bootstrap.StaticResources.Listeners[0].FilterChains[0].Filters[0].TypedConfig.(*netproxy.EnvoyHCM)
		Expect(ok).To(BeTrue())
		dfpFilter, ok := hcm.HTTPFilters[len(hcm.HTTPFilters)-2].TypedConfig.(*netproxy.EnvoyDFPFilter)
		Expect(ok).To(BeTrue())
		filterCares, ok := dfpFilter.DNSCacheConfig.TypedDNSResolverConfig.TypedConfig.(*netproxy.EnvoyCaresDNSResolverConfig)
		Expect(ok).To(BeTrue())
		filterCares.Resolvers = resolvers

		dfpCluster, ok := bootstrap.StaticResources.Clusters[0].ClusterType.TypedConfig.(*netproxy.EnvoyDFPClusterConfig)
		Expect(ok).To(BeTrue())
		clusterCares, ok := dfpCluster.DNSCacheConfig.TypedDNSResolverConfig.TypedConfig.(*netproxy.EnvoyCaresDNSResolverConfig)
		Expect(ok).To(BeTrue())
		clusterCares.Resolvers = resolvers

		data, err := json.MarshalIndent(bootstrap, "", "  ")
		Expect(err).NotTo(HaveOccurred())

		configDir, err := writeProxyConfigDir(envoyDirPrefix, envoyConfigFileName, data)
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { cleanupProxyConfigDir(configDir) })

		envoyImage := netproxy.GetEnvoyImage()
		Expect(client.ensureProxyImage(ctx, envoyImage)).To(Succeed())

		proxyArgs := buildProxyRunArgs(
			proxyName, workloadName, proxyRoleEgress, "", netproxy.BackendEnvoy, envoyImage, internalNet, true,
			configDir, envoyConfigMountDir, "", 0,
			[]string{"-c", path.Join(envoyConfigMountDir, envoyConfigFileName)},
			client.cliVersion.supportsTmpfsOptions(),
		)
		_, err = (execCommandRunner{}).Run(ctx, containerBinary, proxyArgs...)
		Expect(err).NotTo(HaveOccurred())

		egressIP, err := client.getContainerNetworkIP(ctx, proxyName, internalNet)
		Expect(err).NotTo(HaveOccurred())

		proxyURL := fmt.Sprintf("http://%s:3128", egressIP)
		targetURL := fmt.Sprintf("http://cold-dns.test:%d/", targetPort)
		probeScript := fmt.Sprintf(`
set -u
export HTTP_PROXY=%q http_proxy=%q
i=0
while [ "$i" -lt 30 ]; do
  if nc -z -w 1 %q 3128 2>/dev/null; then
    break
  fi
  i=$((i + 1))
  sleep 0.2
done
wget -S -T 10 -O - %q 2>&1
`, proxyURL, proxyURL, egressIP, targetURL)

		out, err := (execCommandRunner{}).Run(
			ctx, containerBinary,
			"run", "--rm", "--name", clientName,
			"--network", internalNet,
			"--", image, "sh", "-c", probeScript,
		)
		Expect(err).NotTo(HaveOccurred(), "first proxied request after dropped UDP DNS query failed: %s", string(out))
		Expect(string(out)).To(MatchRegexp(`HTTP/1\.[01] 200`))
		Expect(string(out)).To(ContainSubstring("ok"))
		Expect(queryCount.Load()).To(BeNumerically(">=", 2),
			"expected c-ares to retry after the first UDP DNS packet was dropped")
	})

	It("serves HTTP traffic through isolated ingress proxy on macOS 26+", func() {
		ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
		defer cancel()

		if err := checkMacOSVersionForIsolation(ctx, execCommandRunner{}); err != nil {
			Skip(err.Error())
		}

		workloadName := uniqueWorkloadName("http-iso")
		DeferCleanup(func() {
			stopAndRemoveIntegrationWorkload(client, workloadName, 45*time.Second)
		})

		// Use InsecureAllowAll so Squid egress also mounts ERR_TOOLHIVE_PRIVATE_ADDRESS
		// from the sibling extra/ directory alongside /etc/toolhive-squid.
		profile := &permissions.Profile{
			Network: &permissions.NetworkPermissions{
				Outbound: &permissions.OutboundNetworkPermissions{
					InsecureAllowAll: true,
				},
			},
		}
		opts := runtime.NewDeployWorkloadOptions()
		opts.AttachStdio = false
		opts.ExposedPorts = map[string]struct{}{"8080/tcp": {}}

		labels := integrationLabels(workloadName)
		labels[lb.LabelTransport] = "streamable-http"

		port, err := client.DeployWorkload(
			ctx,
			image,
			workloadName,
			[]string{
				"sh", "-c",
				`while true; do printf 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok' | nc -l -p 8080; done`,
			},
			nil,
			labels,
			profile,
			"streamable-http",
			opts,
			true,
		)
		Expect(err).NotTo(HaveOccurred())
		Expect(port).To(BeNumerically(">", 0))
		Expect(opts.IngressToken).To(HaveLen(64))

		httpClient := &http.Client{Timeout: 3 * time.Second}
		targetURL := fmt.Sprintf("http://127.0.0.1:%d/", port)

		Eventually(func() (string, error) {
			req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
			if reqErr != nil {
				return "", reqErr
			}
			req.Header.Set(runtime.IngressTokenHeader, opts.IngressToken)
			resp, respErr := httpClient.Do(req)
			if respErr != nil {
				return "", respErr
			}
			defer resp.Body.Close()

			body, readErr := io.ReadAll(resp.Body)
			if readErr != nil {
				return "", readErr
			}
			if resp.StatusCode != http.StatusOK {
				return "", fmt.Errorf("unexpected status %d", resp.StatusCode)
			}
			return strings.TrimSpace(string(body)), nil
		}, 45*time.Second, 500*time.Millisecond).Should(Equal("ok"))

		// Requests without the ingress token must be rejected with a marked 403 Forbidden.
		unauthReq, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		Expect(reqErr).NotTo(HaveOccurred())
		unauthResp, respErr := httpClient.Do(unauthReq)
		Expect(respErr).NotTo(HaveOccurred())
		_ = unauthResp.Body.Close()
		Expect(unauthResp.StatusCode).To(Equal(http.StatusForbidden))
		Expect(unauthResp.Header.Get(runtime.IngressRefusedHeader)).To(Equal("true"))

		// Trigger a Squid-generated error page while sending the ingress token
		// and verify the empty tmpfs over Squid's error templates suppresses
		// packaged templates so the token is never echoed back.
		traceReq, traceReqErr := http.NewRequestWithContext(ctx, http.MethodTrace, targetURL, nil)
		Expect(traceReqErr).NotTo(HaveOccurred())
		traceReq.Header.Set(runtime.IngressTokenHeader, opts.IngressToken)
		traceResp, traceRespErr := httpClient.Do(traceReq)
		Expect(traceRespErr).NotTo(HaveOccurred())
		traceBody, traceReadErr := io.ReadAll(traceResp.Body)
		_ = traceResp.Body.Close()
		Expect(traceReadErr).NotTo(HaveOccurred())
		Expect(traceResp.StatusCode).To(Equal(http.StatusForbidden))
		Expect(string(traceBody)).To(ContainSubstring("Missing Template"))
		Expect(string(traceBody)).NotTo(ContainSubstring(opts.IngressToken))

		// Verify the Squid egress sidecar remained running with both squid.conf
		// and ERR_TOOLHIVE_PRIVATE_ADDRESS mounted cleanly.
		egressCont, inspectErr := client.inspectContainer(ctx, egressContainerName(workloadName))
		Expect(inspectErr).NotTo(HaveOccurred())
		Expect(appleToDomainStatus(egressCont.Status)).To(Equal(runtime.WorkloadStatusRunning))

		Expect(client.StopWorkload(ctx, workloadName)).To(Succeed())
		Expect(client.RemoveWorkload(ctx, workloadName)).To(Succeed())
	})

	It("builds and tags an image via ImageManager.BuildImage", func() {
		ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
		defer cancel()

		buildDir := GinkgoT().TempDir()
		dockerfile := fmt.Sprintf("FROM %s\nLABEL toolhive.test=built\n", image)
		Expect(os.WriteFile(filepath.Join(buildDir, "Dockerfile"), []byte(dockerfile), 0o600)).To(Succeed())

		tag := fmt.Sprintf("toolhive-apple-int-build:%d-%d", os.Getpid(), time.Now().UnixNano())
		DeferCleanup(func() {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cleanupCancel()
			_, _ = (execCommandRunner{}).Run(cleanupCtx, containerBinary, "image", "rm", "--", tag)
		})

		imgMgr := NewImageManager()
		Expect(imgMgr.BuildImage(ctx, buildDir, tag)).To(Succeed())

		exists, err := imgMgr.ImageExists(ctx, tag)
		Expect(err).NotTo(HaveOccurred())
		Expect(exists).To(BeTrue())
	})
})
