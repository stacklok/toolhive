// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	mobyclient "github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/container/docker/sdk"
	"github.com/stacklok/toolhive/pkg/container/runtime"
)

type fakeNetworkCreateAPI struct {
	existing []network.Summary
	// createErrs is consumed in order, one error per NetworkCreate call.
	createErrs []error
	created    []mobyclient.NetworkCreateOptions
}

func (f *fakeNetworkCreateAPI) NetworkList(
	_ context.Context, _ mobyclient.NetworkListOptions,
) (mobyclient.NetworkListResult, error) {
	return mobyclient.NetworkListResult{Items: f.existing}, nil
}

func (f *fakeNetworkCreateAPI) NetworkCreate(
	_ context.Context, _ string, options mobyclient.NetworkCreateOptions,
) (mobyclient.NetworkCreateResult, error) {
	f.created = append(f.created, options)
	if len(f.createErrs) > 0 {
		err := f.createErrs[0]
		f.createErrs = f.createErrs[1:]
		return mobyclient.NetworkCreateResult{}, err
	}
	return mobyclient.NetworkCreateResult{ID: "created"}, nil
}

var isolatedGatewayOptions = map[string]string{
	bridgeOptGatewayModeIPv4: bridgeGatewayModeIsolated,
	bridgeOptGatewayModeIPv6: bridgeGatewayModeIsolated,
	bridgeOptInhibitIPv4:     "true",
}

func TestCreateNetworkInternalOptions(t *testing.T) {
	t.Parallel()

	legacy := map[string]string{bridgeOptInhibitIPv4: "true"}
	tests := []struct {
		name       string
		runtime    runtime.Type
		internal   bool
		existing   []network.Summary
		createErrs []error
		wantErr    string
		// wantCreated holds the driver options of each NetworkCreate call.
		wantCreated []map[string]string
	}{
		// The zero value is what callers that build a Client without NewClient
		// get; it must not silently skip isolation.
		{name: "unset runtime, internal", internal: true, wantCreated: []map[string]string{isolatedGatewayOptions}},
		{name: "docker, internal", runtime: runtime.TypeDocker, internal: true,
			wantCreated: []map[string]string{isolatedGatewayOptions}},
		{name: "colima, internal", runtime: runtime.TypeColima, internal: true,
			wantCreated: []map[string]string{isolatedGatewayOptions}},
		{name: "docker, external", runtime: runtime.TypeDocker, wantCreated: []map[string]string{nil}},
		{name: "podman, internal", runtime: runtime.TypePodman, internal: true, wantCreated: []map[string]string{nil}},
		{
			// Docker Engine 27 answers an unknown gateway mode with 400 Bad Request.
			name: "docker 27 rejects isolated gateway mode", runtime: runtime.TypeDocker, internal: true,
			createErrs:  []error{errdefs.ErrInvalidArgument.WithMessage("unknown gateway mode isolated")},
			wantCreated: []map[string]string{isolatedGatewayOptions, legacy},
		},
		{
			name: "other create errors are not retried", runtime: runtime.TypeDocker, internal: true,
			createErrs:  []error{errors.New("daemon unavailable")},
			wantErr:     "daemon unavailable",
			wantCreated: []map[string]string{isolatedGatewayOptions},
		},
		{
			// Docker cannot change options on an existing network.
			name: "existing network is reused", runtime: runtime.TypeDocker, internal: true,
			existing: []network.Summary{{Network: network.Network{Name: "toolhive-demo-internal", Internal: true}}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			api := &fakeNetworkCreateAPI{existing: tc.existing, createErrs: tc.createErrs}
			c := &Client{runtimeType: tc.runtime, networkAPI: api}
			err := c.createNetwork(t.Context(), "toolhive-demo-internal", nil, tc.internal)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
			}

			require.Len(t, api.created, len(tc.wantCreated))
			for i, want := range tc.wantCreated {
				assert.Equal(t, "bridge", api.created[i].Driver)
				assert.Equal(t, tc.internal, api.created[i].Internal)
				assert.Equal(t, want, api.created[i].Options)
			}
		})
	}
}

func TestBridgeHostIsolated(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		options  map[string]string
		wantIPv4 bool
		wantIPv6 bool
	}{
		{name: "no options", options: nil},
		{name: "current options", options: isolatedGatewayOptions, wantIPv4: true, wantIPv6: true},
		{name: "Docker 27 fallback", options: legacyInternalNetworkOptions(), wantIPv4: true},
		{name: "IPv4 gateway mode only", options: map[string]string{bridgeOptGatewayModeIPv4: "isolated"}, wantIPv4: true},
		{name: "inhibit_ipv4 spelled 1", options: map[string]string{bridgeOptInhibitIPv4: "1"}, wantIPv4: true},
		{name: "inhibit_ipv4 false", options: map[string]string{bridgeOptInhibitIPv4: "false"}},
		{name: "nat gateway mode", options: map[string]string{
			bridgeOptGatewayModeIPv4: "nat", bridgeOptGatewayModeIPv6: "nat",
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.wantIPv4, bridgeHostIsolated(tc.options, false))
			assert.Equal(t, tc.wantIPv6, bridgeHostIsolated(tc.options, true))
		})
	}
}

func TestInternalNetworkHostWarning(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		runtime runtime.Type
		network network.Network
		want    string
	}{
		{name: "created before the fix", runtime: runtime.TypeDocker,
			network: network.Network{}, want: warnPreFixInternalNetwork},
		{name: "created before the fix, IPv6 enabled", runtime: runtime.TypeDocker,
			network: network.Network{EnableIPv6: true}, want: warnPreFixInternalNetwork},
		{name: "Docker 27 fallback, IPv6 enabled", runtime: runtime.TypeDocker,
			network: network.Network{Options: legacyInternalNetworkOptions(), EnableIPv6: true},
			want:    warnIPv6InternalNetwork},
		{name: "Docker 27 fallback, IPv4 only", runtime: runtime.TypeDocker,
			network: network.Network{Options: legacyInternalNetworkOptions()}},
		{name: "fully isolated, IPv6 enabled", runtime: runtime.TypeDocker,
			network: network.Network{Options: isolatedGatewayOptions, EnableIPv6: true}},
		{name: "podman network without options", runtime: runtime.TypePodman, network: network.Network{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, internalNetworkHostWarning(tc.runtime, tc.network))
		})
	}
}

// An internal network created by createNetwork has no IPAM gateway on Docker
// Engine 28+. Gateway discovery for the egress proxy deny list must accept it,
// or every isolated workload started after the first one fails to deploy. A
// gateway that is missing for any other reason still fails closed.
func TestDiscoverBridgeGatewaysSkipsHostIsolatedNetworks(t *testing.T) {
	t.Parallel()

	routable := network.Network{ID: "routable", Driver: "bridge", IPAM: network.IPAM{Config: []network.IPAMConfig{{
		Subnet: netip.MustParsePrefix("172.18.0.0/16"), Gateway: netip.MustParseAddr("172.18.0.1"),
	}}}}
	v4Subnet := network.IPAMConfig{Subnet: netip.MustParsePrefix("172.30.0.0/16")}
	v6Subnet := network.IPAMConfig{Subnet: netip.MustParsePrefix("fd00:dead:beef::/64")}

	tests := []struct {
		name      string
		isolated  network.Network
		wantError string
	}{
		{
			name: "isolated in both families",
			isolated: network.Network{ID: "isolated", Driver: "bridge", Options: isolatedGatewayOptions,
				IPAM: network.IPAM{Config: []network.IPAMConfig{v4Subnet, v6Subnet}}},
		},
		{
			name: "IPv4 isolated by inhibit_ipv4",
			isolated: network.Network{ID: "isolated", Driver: "bridge", Options: legacyInternalNetworkOptions(),
				IPAM: network.IPAM{Config: []network.IPAMConfig{v4Subnet}}},
		},
		{
			name: "IPv6 gateway missing but only IPv4 isolated",
			isolated: network.Network{ID: "isolated", Driver: "bridge", Options: legacyInternalNetworkOptions(),
				IPAM: network.IPAM{Config: []network.IPAMConfig{v4Subnet, v6Subnet}}},
			wantError: "invalid IPAM gateway",
		},
		{
			name: "isolated options but no subnet",
			isolated: network.Network{ID: "isolated", Driver: "bridge", Options: isolatedGatewayOptions,
				IPAM: network.IPAM{Config: []network.IPAMConfig{{}}}},
			wantError: "invalid IPAM gateway",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			nets := map[string]network.Network{routable.ID: routable, tc.isolated.ID: tc.isolated}
			api := fakeBridgeNetworkAPI{
				list: func() (mobyclient.NetworkListResult, error) {
					return mobyclient.NetworkListResult{Items: []network.Summary{
						{Network: network.Network{ID: routable.ID, Driver: "bridge"}},
						{Network: network.Network{ID: tc.isolated.ID, Driver: "bridge"}},
					}}, nil
				},
				inspect: func(id string) (mobyclient.NetworkInspectResult, error) {
					return mobyclient.NetworkInspectResult{Network: network.Inspect{Network: nets[id]}}, nil
				},
			}

			gateways, _, err := (&Client{runtimeType: runtime.TypeDocker, bridgeAPI: api}).discoverBridgeGateways(t.Context())
			if tc.wantError != "" {
				require.ErrorContains(t, err, tc.wantError)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, []netip.Addr{netip.MustParseAddr("172.18.0.1")}, gateways)
		})
	}
}

// TestInternalNetworkDoesNotReachHost runs against a real Docker daemon. A
// listener in the host network namespace stands in for a host service bound to
// a wildcard address. A workload on a plain Internal network reaches it through
// the network's gateway, which is the pre-fix state and proves the test
// exercises the path. A workload on the network createNetwork builds must not,
// and the host must hold no address on that network's bridge in any family the
// network's options isolate.
//
// Skips when Docker is unavailable, the runtime is Podman, or the test image
// cannot be pulled or run.
func TestInternalNetworkDoesNotReachHost(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	mc, _, runtimeType, err := sdk.NewDockerClient(ctx)
	if err != nil {
		t.Skipf("docker not available; skipping internal network isolation test: %v", err)
	}
	if runtimeType == runtime.TypePodman {
		t.Skip("internal network gateway isolation is only applied on Docker")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker CLI not available; skipping internal network isolation test")
	}
	t.Cleanup(func() { _ = mc.Close() })

	// Pull once up front; every run below uses --pull never, so a registry
	// outage or rate limit skips the test instead of failing it midway.
	const image = "busybox:1.37"
	if out, err := dockerCLI(ctx, "pull", image); err != nil {
		t.Skipf("cannot pull %s; skipping internal network isolation test: %v: %s", image, err, out)
	}
	suffix := fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UnixNano()%100000)
	port := freeTCPPort(t)
	listener := "toolhive-test-hostlistener-" + suffix

	out, err := dockerCLI(ctx, "run", "-d", "--rm", "--pull", "never", "--name", listener, "--network", "host", image,
		"sh", "-c", fmt.Sprintf(`while true; do printf 'HTTP/1.0 200 OK\r\n\r\nreached-host' | nc -l -p %d; done`, port))
	t.Cleanup(func() { _, _ = dockerCLI(context.Background(), "rm", "-f", listener) })
	if err != nil {
		t.Skipf("cannot run %s on the host network; skipping internal network isolation test: %v: %s", image, err, out)
	}

	// Positive control: a plain Internal network, which is what ToolHive created
	// before the fix.
	plainName := "toolhive-test-plaininternal-" + suffix
	plain, err := mc.NetworkCreate(ctx, plainName, mobyclient.NetworkCreateOptions{Driver: "bridge", Internal: true})
	require.NoError(t, err)
	t.Cleanup(func() { removeNetworksByName(context.Background(), mc, plainName) })
	plainInspect, err := mc.NetworkInspect(ctx, plain.ID, mobyclient.NetworkInspectOptions{})
	require.NoError(t, err)
	require.NotEmpty(t, plainInspect.Network.IPAM.Config)
	plainGateway := plainInspect.Network.IPAM.Config[0].Gateway
	require.True(t, plainGateway.IsValid())
	require.Eventually(t, func() bool {
		out, _ := fetchFromNetwork(ctx, image, plainName, plainGateway, port)
		return strings.Contains(out, "reached-host")
	}, 30*time.Second, time.Second, "control: a plain internal network should reach the host through its gateway")

	// The network ToolHive creates for an isolated workload.
	isolatedName := "toolhive-test-isolatedinternal-" + suffix
	c := &Client{client: mc, runtimeType: runtimeType}
	require.NoError(t, c.createNetwork(ctx, isolatedName, map[string]string{"toolhive": "true"}, true))
	t.Cleanup(func() { removeNetworksByName(context.Background(), mc, isolatedName) })
	isolated, err := mc.NetworkInspect(ctx, isolatedName, mobyclient.NetworkInspectOptions{})
	require.NoError(t, err)

	// Check only the families the options isolate: on Docker Engine 27 the
	// fallback leaves an IPv6 address on an IPv6-enabled network by design.
	bridge := "br-" + isolated.Network.ID[:12]
	addrs, err := dockerCLI(ctx, "run", "--rm", "--pull", "never", "--network", "host", image,
		"ip", "addr", "show", bridge)
	require.NoError(t, err, addrs)
	for _, family := range []struct {
		prefix string
		ipv6   bool
	}{{"inet ", false}, {"inet6 ", true}} {
		if !bridgeHostIsolated(isolated.Network.Options, family.ipv6) {
			continue
		}
		for _, line := range strings.Split(addrs, "\n") {
			assert.False(t, strings.HasPrefix(strings.TrimSpace(line), family.prefix),
				"the host must hold no %saddress on the internal bridge: %s", family.prefix, line)
		}
	}

	targets := []netip.Addr{plainGateway}
	for _, config := range isolated.Network.IPAM.Config {
		if config.Gateway.IsValid() {
			targets = append(targets, config.Gateway)
		}
		if config.Subnet.Addr().Is4() {
			// The address a gateway would have had.
			targets = append(targets, config.Subnet.Masked().Addr().Next())
		}
	}
	for _, target := range targets {
		out, _ := fetchFromNetwork(ctx, image, isolatedName, target, port)
		assert.NotContains(t, out, "reached-host", "workload on the isolated network reached the host via %s", target)
	}
}

// freeTCPPort returns a port the OS considers free. The listener runs in the
// daemon's host network namespace, which is this host on native Linux.
func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", ":0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())
	return port
}

func fetchFromNetwork(ctx context.Context, image, networkName string, target netip.Addr, port int) (string, error) {
	url := fmt.Sprintf("http://%s/", netip.AddrPortFrom(target, uint16(port))) //nolint:gosec // G115: port comes from a TCP listener
	return dockerCLI(ctx, "run", "--rm", "--pull", "never", "--cap-drop", "ALL", "--network", networkName, image,
		"wget", "-qO-", "-T", "3", url)
}

func dockerCLI(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() //nolint:gosec // G204: test-controlled args
	return string(out), err
}

func TestNetworkSubnets(t *testing.T) {
	t.Parallel()

	const name = "toolhive-app-internal"
	ipam := func(configs ...network.IPAMConfig) mobyclient.NetworkInspectResult {
		return mobyclient.NetworkInspectResult{Network: network.Inspect{Network: network.Network{
			Name: name, IPAM: network.IPAM{Config: configs},
		}}}
	}
	dualStack := []netip.Prefix{netip.MustParsePrefix("172.18.0.0/16"), netip.MustParsePrefix("fd00:18::/64")}
	tests := []struct {
		name    string
		result  mobyclient.NetworkInspectResult
		err     error
		want    []netip.Prefix
		wantErr string
	}{
		{
			name: "dual-stack network",
			result: ipam(network.IPAMConfig{Subnet: netip.MustParsePrefix("172.18.0.0/16")},
				network.IPAMConfig{Subnet: netip.MustParsePrefix("fd00:18::/64")}),
			want: dualStack,
		},
		{
			name:   "subnet is masked",
			result: ipam(network.IPAMConfig{Subnet: netip.MustParsePrefix("172.18.0.7/16")}),
			want:   dualStack[:1],
		},
		{name: "no subnet fails closed", result: ipam(), wantErr: "has no subnet"},
		{name: "invalid subnet fails closed", result: ipam(network.IPAMConfig{}), wantErr: "invalid subnet"},
		{name: "another network fails closed", result: mobyclient.NetworkInspectResult{Network: network.Inspect{
			Network: network.Network{Name: "other"}}}, wantErr: `returned network "other"`},
		{name: "inspect error fails closed", err: errors.New("daemon unavailable"), wantErr: "daemon unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			api := fakeBridgeNetworkAPI{inspect: func(inspected string) (mobyclient.NetworkInspectResult, error) {
				require.Equal(t, name, inspected)
				return tt.result, tt.err
			}}
			got, err := (&Client{bridgeAPI: api}).networkSubnets(t.Context(), name)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

// TestValidateNetworkMode covers the network modes that would put a workload
// inside a ToolHive container's network namespace or on a ToolHive network,
// from where it could reach another workload's MCP container directly.
func TestValidateNetworkMode(t *testing.T) {
	t.Parallel()

	containers := map[string]container.InspectResponse{
		"victim-ingress": {Config: &container.Config{Labels: map[string]string{"toolhive": "true"}}},
		"vpn":            {Config: &container.Config{Labels: map[string]string{"app": "vpn"}}},
	}
	networks := map[string]network.Network{
		"0123abcd":  {Name: "toolhive-victim-internal"},
		"mine":      {Name: "mine"},
		"relabeled": {Name: "relabeled", Labels: map[string]string{"toolhive": "true"}},
	}
	tests := []struct {
		mode    string
		wantErr string
	}{
		{mode: ""},
		{mode: "bridge"},
		{mode: "host"},
		{mode: "none"},
		{mode: "container:vpn"},
		{mode: "container:gone"},
		{mode: "mine"},
		{mode: "not-a-network"},
		{mode: "container:victim-ingress", wantErr: "shares the network namespace of a container managed by ToolHive"},
		{mode: "toolhive-external", wantErr: "names a network managed by ToolHive"},
		{mode: "toolhive-victim-internal", wantErr: "names a network managed by ToolHive"},
		{mode: "0123abcd", wantErr: "names a network managed by ToolHive"},
		{mode: "relabeled", wantErr: "names a network managed by ToolHive"},
	}
	for _, tt := range tests {
		t.Run(tt.mode, func(t *testing.T) {
			t.Parallel()

			c := &Client{
				api: &fakeDockerAPI{inspectFunc: func(_ context.Context, id string) (container.InspectResponse, error) {
					if found, ok := containers[id]; ok {
						return found, nil
					}
					return container.InspectResponse{}, errdefs.ErrNotFound
				}},
				bridgeAPI: fakeBridgeNetworkAPI{inspect: func(id string) (mobyclient.NetworkInspectResult, error) {
					if found, ok := networks[id]; ok {
						return mobyclient.NetworkInspectResult{Network: network.Inspect{Network: found}}, nil
					}
					return mobyclient.NetworkInspectResult{}, errdefs.ErrNotFound
				}},
			}
			err := c.validateNetworkMode(t.Context(), tt.mode)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}
