// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	mobyclient "github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/container/runtime"
	lb "github.com/stacklok/toolhive/pkg/labels"
)

// fakeDeployOps implements deployOps for testing DeployWorkload without a live daemon.
type fakeDeployOps struct {
	// tracking flags and captured params
	externalNetworksCalled bool

	createNetworkCalls []struct {
		name     string
		internal bool
		labels   map[string]string
	}

	dnsCalled bool
	dnsID     string
	dnsIP     string

	// mcpIP is returned by getContainerNetworkIP as the MCP container's IP that
	// the ingress proxy targets. errMcpIP injects a lookup failure.
	mcpIP    string
	errMcpIP error

	gatewayIPs  []netip.Addr
	errGateways error

	// hostAddrs is returned by hostInterfaceAddrs; errHostAddrs fails it.
	hostAddrs    []netip.Addr
	errHostAddrs error

	mcpCalled        bool
	mcpName          string
	mcpNetworkName   string
	mcpImage         string
	mcpCommand       []string
	mcpEnvVars       map[string]string
	mcpLabels        map[string]string
	mcpAttachStdio   bool
	mcpPermissionCfg *runtime.PermissionConfig
	mcpAdditionalDNS string
	mcpExposedPorts  map[string]struct{}
	mcpPortBindings  map[string][]runtime.PortBinding
	mcpIsolate       bool

	// callOrder tracks the sequence of operation calls for ordering assertions.
	callOrder *[]string

	// cleanupCalls records cleanupFailedIsolation invocations as "workload/network".
	cleanupCalls []string
	// cleanupSidecars records which sidecars cleanup was asked to remove.
	cleanupSidecars []string
	// cleanupCtxErr and cleanupHasDeadline describe the context cleanup ran with.
	cleanupCtxErr      error
	cleanupHasDeadline bool

	// error injection
	errExternalNetworks error
	errCreateNetwork    error
	errDNS              error
	errMcp              error
	// errSubnets, keyed by network name, fails networkSubnets.
	errSubnets map[string]error

	// onCreateDNS, when set, runs inside createDnsContainer before it returns.
	onCreateDNS func()
}

func (f *fakeDeployOps) createExternalNetworks(_ context.Context) error {
	if f.callOrder != nil {
		*f.callOrder = append(*f.callOrder, "createExternalNetworks")
	}
	f.externalNetworksCalled = true
	return f.errExternalNetworks
}

func (f *fakeDeployOps) createNetwork(_ context.Context, name string, labels map[string]string, internal bool) error {
	if f.callOrder != nil {
		*f.callOrder = append(*f.callOrder, "createNetwork")
	}
	f.createNetworkCalls = append(f.createNetworkCalls, struct {
		name     string
		internal bool
		labels   map[string]string
	}{name: name, internal: internal, labels: labels})
	return f.errCreateNetwork
}

func (f *fakeDeployOps) discoverBridgeGateways(_ context.Context) ([]netip.Addr, []netip.Prefix, error) {
	if f.callOrder != nil {
		*f.callOrder = append(*f.callOrder, "discoverBridgeGateways")
	}
	if f.errGateways != nil {
		return nil, nil, f.errGateways
	}
	if f.gatewayIPs == nil {
		return []netip.Addr{netip.MustParseAddr("172.17.0.1")}, testBridgeSubnets, nil
	}
	return f.gatewayIPs, testBridgeSubnets, nil
}

func (f *fakeDeployOps) hostInterfaceAddrs() ([]netip.Addr, error) {
	return f.hostAddrs, f.errHostAddrs
}

func (f *fakeDeployOps) networkSubnets(_ context.Context, name string) ([]netip.Prefix, error) {
	if f.callOrder != nil {
		*f.callOrder = append(*f.callOrder, "networkSubnets "+name)
	}
	if err := f.errSubnets[name]; err != nil {
		return nil, err
	}
	return testInternalSubnets, nil
}

func (f *fakeDeployOps) createDnsContainer(_ context.Context, _ string, _ bool, _ string, _ map[string]*network.EndpointSettings) (string, string, error) {
	if f.callOrder != nil {
		*f.callOrder = append(*f.callOrder, "createDnsContainer")
	}
	f.dnsCalled = true
	if f.onCreateDNS != nil {
		f.onCreateDNS()
	}
	return f.dnsID, f.dnsIP, f.errDNS
}

func (f *fakeDeployOps) cleanupFailedIsolation(ctx context.Context, name, networkName string, sidecars []string) {
	f.cleanupSidecars = sidecars
	f.cleanupCalls = append(f.cleanupCalls, name+"/"+networkName)
	f.cleanupCtxErr = ctx.Err()
	_, f.cleanupHasDeadline = ctx.Deadline()
}

func (f *fakeDeployOps) getContainerNetworkIP(_ context.Context, _, _ string) (string, error) {
	return f.mcpIP, f.errMcpIP
}

func (f *fakeDeployOps) createMcpContainer(
	_ context.Context,
	name string,
	networkName string,
	image string,
	command []string,
	envVars map[string]string,
	labels map[string]string,
	attachStdio bool,
	permissionConfig *runtime.PermissionConfig,
	additionalDNS string,
	exposedPorts map[string]struct{},
	portBindings map[string][]runtime.PortBinding,
	isolateNetwork bool,
) error {
	if f.callOrder != nil {
		*f.callOrder = append(*f.callOrder, "createMcpContainer")
	}
	f.mcpCalled = true
	f.mcpName = name
	f.mcpNetworkName = networkName
	f.mcpImage = image
	f.mcpCommand = command
	f.mcpEnvVars = envVars
	f.mcpLabels = labels
	f.mcpAttachStdio = attachStdio
	f.mcpPermissionCfg = permissionConfig
	f.mcpAdditionalDNS = additionalDNS
	f.mcpExposedPorts = exposedPorts
	f.mcpPortBindings = portBindings
	f.mcpIsolate = isolateNetwork
	return f.errMcp
}

// fakeNetworkProxy implements networkProxy for testing DeployWorkload without real proxy containers.
type fakeNetworkProxy struct {
	setupCalled   bool // SetupEgress was called
	ingressCalled bool // SetupIngress was called
	capturedSpec  proxySpec
	ingressPort   int   // returned by SetupIngress
	err           error // returned by SetupEgress (and SetupIngress when errIngress is nil)
	errIngress    error // returned by SetupIngress only, when set
	// callOrder tracks cross-component ordering when shared with fakeDeployOps.
	callOrder *[]string
}

func (f *fakeNetworkProxy) SetupEgress(_ context.Context, spec proxySpec) (egressResult, error) {
	if f.callOrder != nil {
		*f.callOrder = append(*f.callOrder, "SetupEgress")
	}
	f.setupCalled = true
	f.capturedSpec = spec
	if f.err != nil {
		return egressResult{}, f.err
	}
	// Return realistic env vars based on spec so MCP container env var assertions remain meaningful.
	egressContainerName := fmt.Sprintf("%s-egress", spec.WorkloadName)
	return egressResult{EnvVars: addEgressEnvVars(nil, egressContainerName)}, nil
}

func (f *fakeNetworkProxy) SetupIngress(_ context.Context, spec proxySpec, _ egressResult) (int, error) {
	if f.callOrder != nil {
		*f.callOrder = append(*f.callOrder, "SetupIngress")
	}
	f.ingressCalled = true
	f.capturedSpec = spec
	if f.errIngress != nil {
		return 0, f.errIngress
	}
	if f.err != nil {
		return 0, f.err
	}
	return f.ingressPort, nil
}

// testDockerHostAlias is the host-gateway address the default fake DNS sidecar
// reports, standing in for Docker Desktop's VM host address.
var testDockerHostAlias = netip.MustParseAddr("198.51.100.254")

// fakeHostAPI serves a fixed hosts file as the DNS sidecar's /etc/hosts archive.
type fakeHostAPI struct{ hosts string }

func (f fakeHostAPI) CopyFromContainer(
	context.Context, string, mobyclient.CopyFromContainerOptions,
) (mobyclient.CopyFromContainerResult, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "hosts", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(f.hosts))}); err != nil {
		return mobyclient.CopyFromContainerResult{}, err
	}
	if _, err := tw.Write([]byte(f.hosts)); err != nil {
		return mobyclient.CopyFromContainerResult{}, err
	}
	if err := tw.Close(); err != nil {
		return mobyclient.CopyFromContainerResult{}, err
	}
	return mobyclient.CopyFromContainerResult{Content: io.NopCloser(&buf)}, nil
}

// newClientWithOpsAndProxy creates a minimal Docker-runtime client with the
// provided ops, proxy, a fake dockerAPI, and a DNS sidecar whose hosts file maps
// host.docker.internal to testDockerHostAlias.
func newClientWithOpsAndProxy(ops deployOps, proxy networkProxy) *Client {
	return &Client{
		runtimeType: runtime.TypeDocker,
		api:         opsToFakeDockerAPI(),
		ops:         ops,
		proxy:       proxy,
		hostAPI:     fakeHostAPI{hosts: testDockerHostAlias.String() + " host.docker.internal\n"},
	}
}

// newClientWithOps creates a minimal client with the provided ops and a zero fakeNetworkProxy.
// Use this for tests that do not exercise isolated-network paths.
func newClientWithOps(ops deployOps) *Client {
	return newClientWithOpsAndProxy(ops, &fakeNetworkProxy{})
}

// opsToFakeDockerAPI returns a fake dockerAPI that won't be used by DeployWorkload tests directly.
func opsToFakeDockerAPI() dockerAPI {
	return &fakeDockerAPI{}
}

func TestDeployWorkload_Stdio_IsolatedNetwork_SkipsIngressAndSetsEgressEnv(t *testing.T) {
	t.Parallel()

	fops := &fakeDeployOps{
		dnsIP: "172.18.0.10",
	}
	fproxy := &fakeNetworkProxy{}
	c := newClientWithOpsAndProxy(fops, fproxy)

	opts := runtime.NewDeployWorkloadOptions()
	opts.AttachStdio = true
	opts.ExposedPorts = map[string]struct{}{"8080/tcp": {}}
	opts.PortBindings = map[string][]runtime.PortBinding{
		"8080/tcp": {
			{HostIP: "127.0.0.1", HostPort: "12345"},
		},
	}

	labels := map[string]string{}
	env := map[string]string{"EXISTING": "1"}

	hostPort, err := c.DeployWorkload(
		t.Context(),
		"ghcr.io/example/mcp:latest",
		"app",
		[]string{"serve"},
		env,
		labels,
		&permissions.Profile{}, // empty profile
		"stdio",
		opts,
		true, // isolateNetwork
	)
	require.NoError(t, err)

	// stdio path returns 0 and skips ingress
	assert.Equal(t, 0, hostPort)
	assert.True(t, fops.externalNetworksCalled)
	require.Len(t, fops.createNetworkCalls, 1)
	assert.True(t, fops.createNetworkCalls[0].internal)
	assert.True(t, fops.dnsCalled)

	// Proxy must be invoked for isolated-network deployment
	assert.True(t, fproxy.setupCalled)
	// stdio transport: no ingress needed
	assert.Equal(t, "stdio", fproxy.capturedSpec.TransportType)
	// AllowDockerGateway was not set
	assert.False(t, fproxy.capturedSpec.AllowDockerGateway)

	// MCP container created with egress env vars present
	require.True(t, fops.mcpCalled)
	require.NotNil(t, fops.mcpEnvVars)
	assert.Equal(t, "http://app-egress:3128", fops.mcpEnvVars["HTTP_PROXY"])
	assert.Equal(t, "http://app-egress:3128", fops.mcpEnvVars["HTTPS_PROXY"])
	assert.Equal(t, "localhost,127.0.0.1,::1", fops.mcpEnvVars["NO_PROXY"])

	// Network isolation label should be set on labels map
	assert.True(t, lb.HasNetworkIsolation(labels), "expected network isolation label to be set")

	// SELinux labeling should be disabled
	assert.Contains(t, fops.mcpPermissionCfg.SecurityOpt, "label:disable", "expected SELinux labeling to be disabled")
}

func TestDeployWorkload_SSE_IsolatedNetwork_ReturnsIngressPortAndPassesDNS(t *testing.T) {
	t.Parallel()

	fops := &fakeDeployOps{
		dnsIP: "172.18.0.20",
		mcpIP: "172.18.0.21",
	}
	fproxy := &fakeNetworkProxy{
		ingressPort: 18081,
	}
	c := newClientWithOpsAndProxy(fops, fproxy)

	opts := runtime.NewDeployWorkloadOptions()
	opts.ExposedPorts = map[string]struct{}{"8080/tcp": {}}
	opts.PortBindings = map[string][]runtime.PortBinding{
		"8080/tcp": {
			{HostIP: "127.0.0.1", HostPort: ""},
		},
	}

	labels := map[string]string{}

	hostPort, err := c.DeployWorkload(
		t.Context(),
		"ghcr.io/example/mcp:latest",
		"svc",
		[]string{"serve"},
		nil,
		labels,
		&permissions.Profile{},
		"sse",
		opts,
		true, // isolateNetwork
	)
	require.NoError(t, err)

	// For non-stdio with network isolation, returned port comes from ingress proxy.
	assert.Equal(t, 18081, hostPort)
	assert.True(t, fproxy.setupCalled)
	// The upstream port should be the first exposed port (8080).
	assert.Equal(t, 8080, fproxy.capturedSpec.UpstreamPort)
	// The ingress proxy must target the MCP container's IP (not its name) so it
	// has no DNS dependency to latch on under concurrent startup (see #6063).
	assert.Equal(t, "172.18.0.21", fproxy.capturedSpec.UpstreamHost)
	assert.Regexp(t, "^[0-9a-f]{64}$", opts.IngressToken, "DeployWorkload returns the ingress token in options")
	assert.Equal(t, opts.IngressToken, fproxy.capturedSpec.IngressToken, "the ingress must require the runner's token")
	require.True(t, fops.mcpCalled)
	assert.Equal(t, "172.18.0.20", fops.mcpAdditionalDNS, "additionalDNS passed to MCP container should come from DNS container IP")
}

// TestDeployWorkload_IngressTokenOnlyWithIngress verifies that DeployWorkload
// hands back an ingress token only when it creates an ingress proxy, so the
// proxy runner never sends one to an MCP server reached without an ingress.
func TestDeployWorkload_IngressTokenOnlyWithIngress(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		transport string
		isolate   bool
		mode      string
		wantToken bool
	}{
		{name: "isolated sse", transport: "sse", isolate: true, wantToken: true},
		{name: "isolated streamable-http", transport: "streamable-http", isolate: true, wantToken: true},
		{name: "isolated stdio", transport: "stdio", isolate: true},
		{name: "no isolation", transport: "sse"},
		{name: "host mode drops isolation", transport: "sse", isolate: true, mode: "host"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fproxy := &fakeNetworkProxy{}
			c := newClientWithOpsAndProxy(&fakeDeployOps{}, fproxy)
			opts := runtime.NewDeployWorkloadOptions()
			opts.ExposedPorts = map[string]struct{}{"8080/tcp": {}}
			opts.PortBindings = map[string][]runtime.PortBinding{"8080/tcp": {{HostIP: "127.0.0.1", HostPort: ""}}}
			// A token left from an earlier deployment with options reused must
			// not survive a deployment without an ingress.
			opts.IngressToken = "stale"

			_, err := c.DeployWorkload(t.Context(), "ghcr.io/example/mcp:latest", "svc", nil, nil, map[string]string{},
				&permissions.Profile{Network: &permissions.NetworkPermissions{Mode: tt.mode}}, tt.transport, opts, tt.isolate)
			require.NoError(t, err)
			if !tt.wantToken {
				assert.Empty(t, opts.IngressToken)
				return
			}
			assert.Regexp(t, "^[0-9a-f]{64}$", opts.IngressToken)
			assert.Equal(t, opts.IngressToken, fproxy.capturedSpec.IngressToken)
		})
	}
}

func TestDeployWorkload_NoIsolation_ReturnsPortFromBindingsAndSkipsAuxContainers(t *testing.T) {
	t.Parallel()

	fops := &fakeDeployOps{}
	c := newClientWithOps(fops)

	opts := runtime.NewDeployWorkloadOptions()
	opts.ExposedPorts = map[string]struct{}{"8080/tcp": {}}
	opts.PortBindings = map[string][]runtime.PortBinding{
		"8080/tcp": {
			{HostIP: "", HostPort: "56789"},
		},
	}

	labels := map[string]string{
		"toolhive-auxiliary": "true", // force deterministic host port passthrough
	}

	hostPort, err := c.DeployWorkload(
		t.Context(),
		"ghcr.io/example/mcp:latest",
		"noiso",
		[]string{"serve"},
		nil,
		labels,
		&permissions.Profile{},
		"sse",
		opts,
		false, // no isolation
	)
	require.NoError(t, err)

	// Should not create internal network, DNS, or invoke the proxy
	assert.False(t, fops.dnsCalled)
	assert.Empty(t, fops.createNetworkCalls, "internal network should not be created when isolation is disabled")

	// MCP should be created on default network (empty name)
	require.True(t, fops.mcpCalled)
	assert.Equal(t, "", fops.mcpNetworkName)

	// Returned host port should be the one from the binding (since auxiliary retains host port)
	assert.Equal(t, 56789, hostPort)
}

func TestDeployWorkload_AllowDockerGateway_ForwardedToEgress(t *testing.T) {
	t.Parallel()

	fops := &fakeDeployOps{dnsIP: "172.18.0.10"}
	fproxy := &fakeNetworkProxy{}
	c := newClientWithOpsAndProxy(fops, fproxy)

	opts := runtime.NewDeployWorkloadOptions()
	opts.AttachStdio = true
	opts.AllowDockerGateway = true

	_, err := c.DeployWorkload(
		t.Context(),
		"ghcr.io/example/mcp:latest",
		"app",
		[]string{"serve"},
		map[string]string{},
		map[string]string{},
		&permissions.Profile{},
		"stdio",
		opts,
		true, // isolateNetwork required for proxy to be invoked
	)
	require.NoError(t, err)

	require.True(t, fproxy.setupCalled, "proxy must be set up when isolateNetwork=true")
	assert.True(t, fproxy.capturedSpec.AllowDockerGateway, "AllowDockerGateway must be forwarded to SetupProxies")
}

// TestDeployWorkload_AllowDockerGateway_DefaultsToNotForwarded guards against a
// default flip: when the caller does not opt in, the egress proxy must keep its
// Docker-gateway deny rules. It also confirms the DNS container is spawned on the
// isolation path (the MCP server's resolver).
func TestDeployWorkload_AllowDockerGateway_DefaultsToNotForwarded(t *testing.T) {
	t.Parallel()

	fops := &fakeDeployOps{dnsIP: "172.18.0.10"}
	fproxy := &fakeNetworkProxy{}
	c := newClientWithOpsAndProxy(fops, fproxy)

	opts := runtime.NewDeployWorkloadOptions()
	opts.AttachStdio = true
	// AllowDockerGateway intentionally left at its zero value (false).

	_, err := c.DeployWorkload(
		t.Context(),
		"ghcr.io/example/mcp:latest",
		"app",
		[]string{"serve"},
		map[string]string{},
		map[string]string{},
		&permissions.Profile{},
		"stdio",
		opts,
		true, // isolateNetwork required for the proxy to be set up
	)
	require.NoError(t, err)

	require.True(t, fproxy.setupCalled, "network proxy must be set up when isolateNetwork=true")
	assert.False(t, fproxy.capturedSpec.AllowDockerGateway,
		"AllowDockerGateway must default to false so the gateway deny rules stay in place")
	assert.True(t, fops.dnsCalled, "DNS container must be created on the isolation path")
}

// TestDeployWorkload_ReadOnlyRootfs_ForwardedToPermissionConfig verifies that the
// ReadOnlyRootfs deploy option reaches the MCP container's permission config and
// stays off by default.
func TestDeployWorkload_ReadOnlyRootfs_ForwardedToPermissionConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		opts func() *runtime.DeployWorkloadOptions
		want bool
	}{
		{name: "unset", opts: runtime.NewDeployWorkloadOptions, want: false},
		{name: "enabled", opts: func() *runtime.DeployWorkloadOptions {
			o := runtime.NewDeployWorkloadOptions()
			o.ReadOnlyRootfs = true
			return o
		}, want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fops := &fakeDeployOps{}
			c := newClientWithOps(fops)

			_, err := c.DeployWorkload(
				t.Context(),
				"img",
				"name",
				nil,
				map[string]string{},
				map[string]string{},
				&permissions.Profile{},
				"stdio",
				tt.opts(),
				false,
			)
			require.NoError(t, err)

			require.NotNil(t, fops.mcpPermissionCfg)
			assert.Equal(t, tt.want, fops.mcpPermissionCfg.ReadOnlyRootfs)
		})
	}
}

// TestDeployWorkload_NonBridgeNetwork_DropsIsolation verifies that when
// isolateNetwork=true but the network mode is non-bridge (host/none), the
// isolation sidecars are never created, no proxy env vars are injected, and the
// network-isolation label records the effective (false) value. Building the
// sidecars on the internal network for a host/none workload would silently break
// all outbound traffic. See issue #5775.
func TestDeployWorkload_NonBridgeNetwork_DropsIsolation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		networkMode string
	}{
		{"host mode", "host"},
		{"none mode", "none"},
		{"custom mode", "container:foo"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fops := &fakeDeployOps{dnsIP: "172.18.0.10"}
			fproxy := &fakeNetworkProxy{ingressPort: 18081}
			c := newClientWithOpsAndProxy(fops, fproxy)

			opts := runtime.NewDeployWorkloadOptions()
			opts.ExposedPorts = map[string]struct{}{"8080/tcp": {}}
			opts.PortBindings = map[string][]runtime.PortBinding{
				"8080/tcp": {{HostIP: "127.0.0.1", HostPort: "12345"}},
			}

			labels := map[string]string{}
			env := map[string]string{"EXISTING": "1"}

			_, err := c.DeployWorkload(
				t.Context(),
				"ghcr.io/example/mcp:latest",
				"app",
				[]string{"serve"},
				env,
				labels,
				&permissions.Profile{
					Network: &permissions.NetworkPermissions{Mode: tt.networkMode},
				},
				"sse",
				opts,
				true, // isolateNetwork requested, but must be dropped for non-bridge modes
			)
			require.NoError(t, err)

			// No isolation sidecars should be created.
			assert.False(t, fops.dnsCalled, "DNS container must not be created for non-bridge modes")
			assert.False(t, fproxy.setupCalled, "network proxy must not be set up for non-bridge modes")
			assert.Empty(t, fops.createNetworkCalls, "internal network must not be created for non-bridge modes")

			// The external network is a bridge-only construct.
			assert.False(t, fops.externalNetworksCalled, "external network must not be created for non-bridge modes")

			// No proxy env vars should be injected.
			require.True(t, fops.mcpCalled)
			assert.NotContains(t, fops.mcpEnvVars, "HTTP_PROXY", "HTTP_PROXY must not be injected without isolation")
			assert.NotContains(t, fops.mcpEnvVars, "HTTPS_PROXY", "HTTPS_PROXY must not be injected without isolation")

			// createMcpContainer must receive the effective (false) isolation value.
			assert.False(t, fops.mcpIsolate, "createMcpContainer must receive effective isolation=false")

			// The network-isolation label must record the effective value.
			assert.False(t, lb.HasNetworkIsolation(labels),
				"network isolation label must record effective (false) value for non-bridge modes")
		})
	}
}

// TestDeployWorkload_RefusesToolHiveNetworkMode verifies that a workload whose
// network mode shares a ToolHive container's namespace is refused before any
// network or container is created.
func TestDeployWorkload_RefusesToolHiveNetworkMode(t *testing.T) {
	t.Parallel()

	fops := &fakeDeployOps{}
	c := newClientWithOps(fops)
	c.api = &fakeDockerAPI{inspectFunc: func(_ context.Context, _ string) (container.InspectResponse, error) {
		return container.InspectResponse{Config: &container.Config{Labels: map[string]string{"toolhive": "true"}}}, nil
	}}

	_, err := c.DeployWorkload(t.Context(), "ghcr.io/example/mcp:latest", "app", nil, nil, map[string]string{},
		&permissions.Profile{Network: &permissions.NetworkPermissions{Mode: "container:victim-ingress"}},
		"stdio", runtime.NewDeployWorkloadOptions(), true)
	require.ErrorContains(t, err, "is not allowed")
	assert.False(t, fops.externalNetworksCalled)
	assert.Empty(t, fops.createNetworkCalls)
	assert.False(t, fops.mcpCalled)
}

func TestDeployWorkload_UnsupportedTransport_PropagatesError(t *testing.T) {
	t.Parallel()

	fops := &fakeDeployOps{}
	c := newClientWithOps(fops)

	opts := runtime.NewDeployWorkloadOptions()
	opts.ExposedPorts = map[string]struct{}{"8080/tcp": {}}
	opts.PortBindings = map[string][]runtime.PortBinding{
		"8080/tcp": {
			{HostIP: "", HostPort: "12345"},
		},
	}

	_, err := c.DeployWorkload(
		t.Context(),
		"ghcr.io/example/mcp:latest",
		"bad",
		[]string{"serve"},
		nil,
		map[string]string{},
		&permissions.Profile{},
		"invalid-transport",
		opts,
		false,
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported transport type")
}

// TestDeployWorkload_IsolatedGatewaySnapshotAndProxyOrdering locks in the ordering
// contract: gateway discovery runs once after DNS startup and before proxy setup;
// egress is provisioned BEFORE the MCP container (so proxy env vars are injected), and ingress is provisioned AFTER it. Creating the ingress before the
// MCP container caused the squid reverse proxy to cache a negative DNS lookup for
// the not-yet-existent upstream and never recover, leaving the workload stuck.
func TestDeployWorkload_IsolatedGatewaySnapshotAndProxyOrdering(t *testing.T) {
	t.Parallel()

	callOrder := make([]string, 0, 7)
	internalGateway := netip.MustParseAddr("172.18.0.1")
	fops := &fakeDeployOps{
		dnsIP:      "172.18.0.10",
		gatewayIPs: []netip.Addr{internalGateway},
		callOrder:  &callOrder,
	}
	fproxy := &fakeNetworkProxy{
		ingressPort: 18081,
		callOrder:   &callOrder,
	}
	c := newClientWithOpsAndProxy(fops, fproxy)

	opts := runtime.NewDeployWorkloadOptions()
	opts.ExposedPorts = map[string]struct{}{"8080/tcp": {}}
	opts.PortBindings = map[string][]runtime.PortBinding{
		"8080/tcp": {{HostIP: "127.0.0.1", HostPort: ""}},
	}

	_, err := c.DeployWorkload(
		t.Context(),
		"ghcr.io/example/mcp:latest",
		"app",
		[]string{"serve"},
		map[string]string{},
		map[string]string{},
		&permissions.Profile{},
		"sse",
		opts,
		true,
	)
	require.NoError(t, err)
	require.Len(t, fops.createNetworkCalls, 1)
	require.True(t, fops.createNetworkCalls[0].internal, "internal workload network must exist before gateway discovery")
	require.Equal(t, []netip.Addr{internalGateway, testDockerHostAlias}, fproxy.capturedSpec.GatewayIPs,
		"the post-create gateway snapshot and the Docker host-gateway address must reach generated proxy policy")
	require.Equal(t, testInternalSubnets, fproxy.capturedSpec.InternalSubnets)
	require.Equal(t, testBridgeSubnets, fproxy.capturedSpec.BridgeSubnets,
		"the bridge subnets snapshotted with the gateways must reach generated proxy policy")

	require.Equal(t, []string{"createExternalNetworks", "createNetwork", "createDnsContainer", "discoverBridgeGateways",
		"networkSubnets toolhive-app-internal", "SetupEgress", "createMcpContainer", "SetupIngress"}, callOrder,
		"gateway discovery must snapshot after DNS startup and before proxy setup")
}

func TestDeployWorkload_GatewayDiscoveryFailsClosed(t *testing.T) {
	t.Parallel()

	fops := &fakeDeployOps{errGateways: errors.New("unavailable")}
	fproxy := &fakeNetworkProxy{}
	client := newClientWithOpsAndProxy(fops, fproxy)

	_, err := client.DeployWorkload(
		t.Context(), "image", "app", nil, nil, map[string]string{},
		&permissions.Profile{}, "stdio", runtime.NewDeployWorkloadOptions(), true,
	)
	require.ErrorContains(t, err, "failed to discover Docker bridge gateways")
	assert.True(t, fops.dnsCalled)
	assert.False(t, fproxy.setupCalled)
	assert.False(t, fops.mcpCalled)
}

// The host's own interface addresses join the gateways and host aliases in
// the refused set, merged and deduplicated. With --allow-docker-gateway the
// backends allow that set on any port, so the host addresses are left out and
// the profile decides about them.
func TestDeployWorkload_HostInterfaceAddrsProtected(t *testing.T) {
	t.Parallel()
	for _, allow := range []bool{false, true} {
		t.Run(fmt.Sprintf("allow=%t", allow), func(t *testing.T) {
			t.Parallel()
			gateway := netip.MustParseAddr("172.17.0.1")
			lan := netip.MustParseAddr("192.168.1.20")
			global := netip.MustParseAddr("2001:db8::20")
			fops := &fakeDeployOps{
				dnsIP:      "172.18.0.10",
				gatewayIPs: []netip.Addr{gateway},
				// The bridge gateway is also a host interface address.
				hostAddrs: []netip.Addr{lan, gateway, global},
			}
			fproxy := &fakeNetworkProxy{}
			c := newClientWithOpsAndProxy(fops, fproxy)
			opts := runtime.NewDeployWorkloadOptions()
			opts.AllowDockerGateway = allow

			_, err := c.DeployWorkload(t.Context(), "image", "app", nil, nil, map[string]string{},
				&permissions.Profile{}, "stdio", opts, true)
			require.NoError(t, err)
			want := []netip.Addr{gateway, lan, testDockerHostAlias, global}
			if allow {
				want = []netip.Addr{gateway, testDockerHostAlias}
			}
			require.Equal(t, want, fproxy.capturedSpec.GatewayIPs)
			require.Equal(t, allow, fproxy.capturedSpec.AllowDockerGateway)
		})
	}
}

// With --allow-docker-gateway and a restrictive profile, both backends keep
// refusing a host interface address that is not a gateway, on any port, while
// the gateway itself is allowed on any port.
func TestHostInterfaceAddrsNotAllowedWithGatewayOptIn(t *testing.T) {
	t.Parallel()
	gateway := netip.MustParseAddr("172.17.0.1")
	lan := netip.MustParseAddr("192.168.1.20")
	fops := &fakeDeployOps{
		dnsIP:      "172.18.0.10",
		gatewayIPs: []netip.Addr{gateway},
		hostAddrs:  []netip.Addr{lan},
	}
	fproxy := &fakeNetworkProxy{}
	c := newClientWithOpsAndProxy(fops, fproxy)
	opts := runtime.NewDeployWorkloadOptions()
	opts.AllowDockerGateway = true
	profile := &permissions.Profile{Network: &permissions.NetworkPermissions{
		Outbound: &permissions.OutboundNetworkPermissions{AllowHost: []string{"api.example.com"}, AllowPort: []int{443}},
	}}
	_, err := c.DeployWorkload(t.Context(), "image", "app", nil, nil, map[string]string{},
		profile, "stdio", opts, true)
	require.NoError(t, err)
	spec := fproxy.capturedSpec
	require.True(t, spec.AllowDockerGateway)

	t.Run("envoy", func(t *testing.T) {
		t.Parallel()
		listener := buildEgressListener(spec)
		for _, authority := range []string{"192.168.1.20", "192.168.1.20:443", "192.168.1.20:11434", "[::ffff:192.168.1.20]:5432"} {
			assert.False(t, listenerAllowsAuthority(listener, authority), "%s stays refused", authority)
		}
		for _, authority := range []string{"172.17.0.1", "172.17.0.1:11434", "api.example.com:443"} {
			assert.True(t, listenerAllowsAuthority(listener, authority), "%s is allowed", authority)
		}
	})

	t.Run("squid", func(t *testing.T) {
		t.Parallel()
		path, err := createTempEgressSquidConf(spec.Permissions, "server", true, spec.GatewayIPs,
			testInternalSubnets, spec.blockedDestinations(squidNilProfileAllowsAll))
		require.NoError(t, err)
		t.Cleanup(func() { _ = os.Remove(path) })
		contents, err := os.ReadFile(path)
		require.NoError(t, err)
		config := string(contents)

		// The gateway acl, allowed on any port, holds the gateway and not the
		// host address; the profile names neither, and the config ends in a
		// deny of everything else.
		var gatewayEntries []string
		for _, line := range strings.Split(config, "\n") {
			if rest, ok := strings.CutPrefix(line, "acl docker_gateway_ip dst "); ok {
				gatewayEntries = append(gatewayEntries, strings.Fields(rest)...)
			}
		}
		assert.Contains(t, gatewayEntries, gateway.String())
		assert.NotContains(t, gatewayEntries, lan.String())
		assert.Contains(t, config, "http_access allow docker_gateway_ip\n")
		assert.NotContains(t, config, lan.String())
		assert.True(t, strings.HasSuffix(config, "http_access deny all\n"))
	})
}

func TestDeployWorkload_HostInterfaceDiscoveryFailsClosed(t *testing.T) {
	t.Parallel()

	fops := &fakeDeployOps{errHostAddrs: errors.New("unavailable")}
	fproxy := &fakeNetworkProxy{}
	client := newClientWithOpsAndProxy(fops, fproxy)

	_, err := client.DeployWorkload(
		t.Context(), "image", "app", nil, nil, map[string]string{},
		&permissions.Profile{}, "stdio", runtime.NewDeployWorkloadOptions(), true,
	)
	require.ErrorContains(t, err, "failed to discover host interface addresses")
	assert.False(t, fproxy.setupCalled)
	assert.False(t, fops.mcpCalled)
}

var errBoom = errors.New("boom")

// TestDeployWorkload_SetupFailureCleanup pins when a failed deploy removes the
// isolation resources (internal network, DNS, proxies): only for a new
// workload that failed before its MCP container exists. Once the MCP container
// exists, `thv rm` cleans up through RemoveWorkload; a restart keeps the
// resources that belong to the existing workload; without isolation there is
// nothing to clean up.
func TestDeployWorkload_SetupFailureCleanup(t *testing.T) {
	t.Parallel()

	badPortBinding := func() *runtime.DeployWorkloadOptions {
		opts := runtime.NewDeployWorkloadOptions()
		opts.ExposedPorts = map[string]struct{}{"8080/tcp": {}}
		opts.PortBindings = map[string][]runtime.PortBinding{"8080/tcp": {{HostIP: "127.0.0.1", HostPort: "not-a-port"}}}
		return opts
	}
	ingressOpts := func() *runtime.DeployWorkloadOptions {
		opts := runtime.NewDeployWorkloadOptions()
		opts.ExposedPorts = map[string]struct{}{"8080/tcp": {}}
		opts.PortBindings = map[string][]runtime.PortBinding{"8080/tcp": {{HostIP: "127.0.0.1", HostPort: ""}}}
		return opts
	}
	existingMcp := &existingLookup{items: []container.Summary{{ID: "mcp-id", Names: []string{"/app"}}}}
	failedLookup := &existingLookup{err: errors.New("daemon unavailable")}

	tests := []struct {
		name        string
		fops        *fakeDeployOps
		fproxy      *fakeNetworkProxy
		transport   string
		isolate     bool
		opts        func() *runtime.DeployWorkloadOptions // nil means defaults
		existing    *existingLookup                       // nil means no existing MCP container
		wantErr     error
		wantCleanup []string // sidecars cleanup removes; nil means no cleanup
		wantMcp     bool
	}{
		{name: "dns container creation fails", fops: &fakeDeployOps{errDNS: errBoom}, fproxy: &fakeNetworkProxy{}, transport: "stdio", isolate: true, wantErr: errBoom, wantCleanup: []string{"dns"}},
		{name: "gateway discovery fails", fops: &fakeDeployOps{errGateways: errBoom}, fproxy: &fakeNetworkProxy{}, transport: "stdio", isolate: true, wantErr: errBoom, wantCleanup: []string{"dns"}},
		{name: "internal network inspection fails", fops: &fakeDeployOps{errSubnets: map[string]error{"toolhive-app-internal": errBoom}}, fproxy: &fakeNetworkProxy{}, transport: "stdio", isolate: true, wantErr: errBoom, wantCleanup: []string{"dns"}},
		{name: "egress setup fails", fops: &fakeDeployOps{}, fproxy: &fakeNetworkProxy{err: errBoom}, transport: "stdio", isolate: true, wantErr: errBoom, wantCleanup: []string{"dns", "egress"}},
		{name: "port binding is invalid", fops: &fakeDeployOps{}, fproxy: &fakeNetworkProxy{}, transport: "stdio", isolate: true, opts: badPortBinding, wantErr: strconv.ErrSyntax, wantCleanup: []string{"dns", "egress"}},
		{name: "mcp container creation fails", fops: &fakeDeployOps{errMcp: errBoom}, fproxy: &fakeNetworkProxy{}, transport: "stdio", isolate: true, wantErr: errBoom, wantCleanup: []string{"dns", "egress"}, wantMcp: true},
		{name: "internal network creation fails", fops: &fakeDeployOps{errCreateNetwork: errBoom}, fproxy: &fakeNetworkProxy{}, transport: "stdio", isolate: true, wantErr: errBoom},
		{name: "success keeps resources", fops: &fakeDeployOps{}, fproxy: &fakeNetworkProxy{}, transport: "stdio", isolate: true, wantMcp: true},
		{name: "mcp ip lookup fails after mcp container exists", fops: &fakeDeployOps{errMcpIP: errBoom}, fproxy: &fakeNetworkProxy{}, transport: "sse", isolate: true, opts: ingressOpts, wantErr: errBoom, wantMcp: true},
		{name: "ingress setup fails after mcp container exists", fops: &fakeDeployOps{}, fproxy: &fakeNetworkProxy{errIngress: errBoom}, transport: "sse", isolate: true, opts: ingressOpts, wantErr: errBoom, wantMcp: true},
		{name: "no isolation, mcp container creation fails", fops: &fakeDeployOps{errMcp: errBoom}, fproxy: &fakeNetworkProxy{}, transport: "stdio", isolate: false, opts: ingressOpts, wantErr: errBoom, wantMcp: true},
		{name: "restart with stopped mcp container keeps resources", fops: &fakeDeployOps{errDNS: errBoom}, fproxy: &fakeNetworkProxy{}, transport: "stdio", isolate: true, existing: existingMcp, wantErr: errBoom},
		{name: "restart with failed existence lookup keeps resources", fops: &fakeDeployOps{errDNS: errBoom}, fproxy: &fakeNetworkProxy{}, transport: "stdio", isolate: true, existing: failedLookup, wantErr: errBoom},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client := newClientWithOpsAndProxy(tt.fops, tt.fproxy)
			if tt.existing != nil {
				client.api = &fakeDockerAPI{listFunc: func(_ context.Context, _ mobyclient.ContainerListOptions) ([]container.Summary, error) {
					return tt.existing.items, tt.existing.err
				}}
			}
			opts := runtime.NewDeployWorkloadOptions()
			if tt.opts != nil {
				opts = tt.opts()
			}
			_, err := client.DeployWorkload(
				t.Context(), "image", "app", nil, nil, map[string]string{},
				&permissions.Profile{}, tt.transport, opts, tt.isolate,
			)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantMcp, tt.fops.mcpCalled)
			if tt.wantCleanup != nil {
				assert.Equal(t, []string{"app/toolhive-app-internal"}, tt.fops.cleanupCalls)
				assert.Equal(t, tt.wantCleanup, tt.fops.cleanupSidecars)
			} else {
				assert.Empty(t, tt.fops.cleanupCalls)
			}
		})
	}
}

// existingLookup is what the fake Docker API returns when DeployWorkload looks
// for an already existing MCP container by name.
type existingLookup struct {
	items []container.Summary
	err   error
}

// TestDeployWorkload_CleanupSurvivesCancelledContextWithDeadline pins that the
// cleanup is detached from the caller's cancellation (a cancelled request must
// still remove its leaked resources) and is bounded by its own timeout.
func TestDeployWorkload_CleanupSurvivesCancelledContextWithDeadline(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	// Cancel from inside the failing step (after the existing-container lookup
	// has run) so the deploy fails with a cancelled context, as when a request
	// is aborted mid-setup.
	fops := &fakeDeployOps{errDNS: context.Canceled, onCreateDNS: cancel}
	client := newClientWithOpsAndProxy(fops, &fakeNetworkProxy{})

	_, err := client.DeployWorkload(
		ctx, "image", "app", nil, nil, map[string]string{},
		&permissions.Profile{}, "stdio", runtime.NewDeployWorkloadOptions(), true,
	)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, []string{"app/toolhive-app-internal"}, fops.cleanupCalls)
	require.NoError(t, fops.cleanupCtxErr, "cleanup must not inherit the caller's cancellation")
	require.True(t, fops.cleanupHasDeadline, "cleanup must be bounded by its own timeout")
}

// Both runtimes read their host-access alias from the running DNS sidecar and
// fail closed when it is missing. On Docker this is the host-gateway address,
// which on Docker Desktop is not any bridge network's gateway.
func TestDeployWorkload_RuntimeHostDiscovery(t *testing.T) {
	t.Parallel()
	for _, rt := range []struct {
		runtime runtime.Type
		alias   string
	}{{runtime.TypePodman, "host.containers.internal"}, {runtime.TypeDocker, "host.docker.internal"}} {
		for _, allow := range []bool{false, true} {
			for _, tt := range []struct {
				name       string
				hosts      string
				dnsErr     error
				gatewayErr error
				status     int
				wantErr    string
			}{
				{name: "sorted union", hosts: "::ffff:192.0.2.9 " + rt.alias + "\n" +
					"10.0.0.1 gateway.docker.internal\n", status: http.StatusOK},
				{name: "DNS startup failure", dnsErr: errors.New("start failed"), wantErr: "failed to create dns container"},
				{name: "gateway failure", gatewayErr: errors.New("list failed"), wantErr: "failed to discover Docker bridge gateways"},
				{name: "missing aliases", hosts: "127.0.0.1 localhost\n", status: http.StatusOK, wantErr: "hosts missing " + rt.alias},
				{name: "archive failure", status: http.StatusInternalServerError, wantErr: "read running DNS hosts"},
			} {
				t.Run(fmt.Sprintf("%s/%s/allow=%t", rt.runtime, tt.name, allow), func(t *testing.T) {
					t.Parallel()
					var order []string
					gateways := []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("10.0.0.1")}
					ops := &fakeDeployOps{dnsID: "running-dns", dnsIP: "10.0.0.2", gatewayIPs: gateways,
						errDNS: tt.dnsErr, errGateways: tt.gatewayErr, callOrder: &order}
					proxy := &fakeNetworkProxy{callOrder: &order}
					client := newClientWithOpsAndProxy(ops, proxy)
					client.runtimeType = rt.runtime
					data := hostsArchive(t, "hosts", tt.hosts, tar.TypeReg)
					client.hostAPI = discoveryHTTPClient(t, func(w http.ResponseWriter, r *http.Request) {
						assert.Equal(t, "/v1.44/containers/running-dns/archive", r.URL.Path)
						assert.Equal(t, "/etc/hosts", r.URL.Query().Get("path"))
						assert.Equal(t, []string{"createExternalNetworks", "createNetwork", "createDnsContainer", "discoverBridgeGateways"}, order)
						order = append(order, "archive")
						w.Header().Set("X-Docker-Container-Path-Stat", base64.StdEncoding.EncodeToString([]byte(`{"name":"hosts"}`)))
						w.WriteHeader(tt.status)
						_, err := w.Write(data)
						assert.NoError(t, err)
					})
					options := runtime.NewDeployWorkloadOptions()
					options.AllowDockerGateway = allow
					options.ExposedPorts = map[string]struct{}{"8080/tcp": {}}
					options.PortBindings = map[string][]runtime.PortBinding{"8080/tcp": {{HostIP: "127.0.0.1", HostPort: ""}}}
					_, err := client.DeployWorkload(t.Context(), "image", "app", nil, nil, map[string]string{},
						&permissions.Profile{}, "sse", options, true)
					if tt.wantErr != "" {
						require.ErrorContains(t, err, tt.wantErr)
						assert.False(t, ops.mcpCalled)
						assert.False(t, proxy.setupCalled)
						assert.False(t, proxy.ingressCalled)
						return
					}
					require.NoError(t, err)
					require.Equal(t, []string{"createExternalNetworks", "createNetwork", "createDnsContainer", "discoverBridgeGateways",
						"archive", "networkSubnets toolhive-app-internal",
						"SetupEgress", "createMcpContainer", "SetupIngress"}, order)
					require.Equal(t, []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("192.0.2.9"),
						netip.MustParseAddr("2001:db8::1")}, proxy.capturedSpec.GatewayIPs)
					require.Equal(t, allow, proxy.capturedSpec.AllowDockerGateway)
					require.Equal(t, "10.0.0.2", ops.mcpAdditionalDNS)
					require.Equal(t, []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("10.0.0.1")}, gateways,
						"discovery must not mutate the caller's gateway slice")
				})
			}
		}
	}
}
