// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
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
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	mobyclient "github.com/moby/moby/client"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/container/runtime"
)

func hostsArchive(t *testing.T, name, content string, kind byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	header := &tar.Header{Name: name, Typeflag: kind, Mode: 0o644}
	if kind == tar.TypeReg {
		header.Size = int64(len(content))
	}
	require.NoError(t, tw.WriteHeader(header))
	if kind == tar.TypeReg {
		_, err := tw.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	return buf.Bytes()
}

func TestParseHostAliasArchive(t *testing.T) {
	t.Parallel()
	const podman, docker = podmanGatewayHostname, dockerGatewayHostname
	valid := "127.0.0.1 localhost\n192.0.2.9 host.containers.internal host.docker.internal\n"
	desktop := "127.0.0.1 localhost\n192.168.65.254 host.docker.internal\nfdc4:f303:9324::254 host.docker.internal\n"
	for _, tt := range []struct {
		name     string
		data     []byte
		required string
		want     []netip.Addr
	}{
		{"runtime aliases", hostsArchive(t, "hosts", valid, tar.TypeReg), podman, []netip.Addr{netip.MustParseAddr("192.0.2.9")}},
		{"multiple mappings and normalization", hostsArchive(t, "hosts", valid+
			"::ffff:192.0.2.9 HOST.DOCKER.INTERNAL. # duplicate\n"+
			"2001:db8::9 host.containers.internal\n198.51.100.7 gateway.docker.internal host.docker.internal\n", tar.TypeReg), podman,
			[]netip.Addr{netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8::9")}},
		{"missing Podman alias", hostsArchive(t, "hosts", "192.0.2.9 host.docker.internal\n", tar.TypeReg), podman, nil},
		{"Podman alias only", hostsArchive(t, "hosts", "192.0.2.9 host.containers.internal\n", tar.TypeReg), podman,
			[]netip.Addr{netip.MustParseAddr("192.0.2.9")}},
		{"Docker host-gateway mapping", hostsArchive(t, "hosts", desktop, tar.TypeReg), docker,
			[]netip.Addr{netip.MustParseAddr("192.168.65.254"), netip.MustParseAddr("fdc4:f303:9324::254")}},
		{"missing Docker alias", hostsArchive(t, "hosts", "192.0.2.9 host.containers.internal\n", tar.TypeReg), docker, nil},
		{"no host aliases", hostsArchive(t, "hosts", "127.0.0.1 localhost\n", tar.TypeReg), podman, nil},
		{"invalid IP", hostsArchive(t, "hosts", valid+"invalid host.containers.internal\n", tar.TypeReg), podman, nil},
		{"zoned IP", hostsArchive(t, "hosts", valid+"fe80::1%eth0 host.containers.internal\n", tar.TypeReg), podman, nil},
		{"missing hostname", hostsArchive(t, "hosts", valid+"192.0.2.3\n", tar.TypeReg), podman, nil},
		{"wrong member", hostsArchive(t, "etc/hosts", valid, tar.TypeReg), podman, nil},
		{"symlink", hostsArchive(t, "hosts", "", tar.TypeSymlink), podman, nil},
		{"oversized member", hostsArchive(t, "hosts", strings.Repeat("#", (1<<20)+1), tar.TypeReg), podman, nil},
		{"oversized archive", make([]byte, (2<<20)+1), podman, nil},
		{"malformed tar", []byte("not a tar archive"), podman, nil},
		{"multiple archive members", append(hostsArchive(t, "hosts", valid, tar.TypeReg)[:1024],
			hostsArchive(t, "extra", valid, tar.TypeReg)...), podman, nil},
		{"truncated member", hostsArchive(t, "hosts", valid, tar.TypeReg)[:520], podman, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseHostAliasArchive(bytes.NewReader(tt.data), tt.required)
			if tt.want == nil {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestDNSSidecarHostMappings(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		runtime  runtime.Type
		hosts    []string
		required string
	}{
		{runtime.TypeDocker, []string{"host.docker.internal:host-gateway"}, "host.docker.internal"},
		{runtime.TypePodman, nil, "host.containers.internal"},
	} {
		t.Run(string(tt.runtime), func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tt.hosts, dnsExtraHosts(tt.runtime))
			require.Equal(t, tt.required, requiredHostAlias(tt.runtime))
		})
	}
}

// Exercise the archive adapter against HTTP, including deployment ordering.
func discoveryHTTPClient(t *testing.T, handler http.HandlerFunc) *mobyclient.Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client, err := mobyclient.New(mobyclient.WithHost(server.URL), mobyclient.WithAPIVersion("1.44"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, client.Close()) })
	return client
}

func TestDiscoverHostAliasesBoundsAndClosesArchive(t *testing.T) {
	t.Parallel()
	for _, oversized := range []bool{false, true} {
		t.Run(fmt.Sprintf("oversized=%t", oversized), func(t *testing.T) {
			t.Parallel()
			closed := make(chan struct{})
			client := &Client{hostAPI: discoveryHTTPClient(t, func(w http.ResponseWriter, r *http.Request) {
				defer close(closed)
				w.Header().Set("X-Docker-Container-Path-Stat", base64.StdEncoding.EncodeToString([]byte(`{"name":"hosts"}`)))
				w.WriteHeader(http.StatusOK)
				if oversized {
					_, _ = w.Write(make([]byte, (2<<20)+1)) // The client may close once its limit is reached.
				}
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
				case <-time.After(5 * time.Second):
					t.Error("archive response was not closed")
				}
			})}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			t.Cleanup(cancel)
			_, err := client.discoverHostAliases(ctx, "dns")
			if oversized {
				require.ErrorContains(t, err, "hosts archive exceeds size limit")
			} else {
				require.ErrorIs(t, err, context.DeadlineExceeded)
			}
			select {
			case <-closed:
			case <-time.After(5 * time.Second):
				t.Fatal("archive handler did not finish")
			}
		})
	}
}

func TestPodmanProxyPreservesImageEntrypoints(t *testing.T) {
	for _, backend := range []string{"squid", "envoy"} {
		t.Run(backend, func(t *testing.T) {
			image := "example.com/custom-" + backend + ":wrapper"
			t.Setenv("TOOLHIVE_EGRESS_IMAGE", image)
			t.Setenv("TOOLHIVE_ENVOY_IMAGE", image)
			created := false
			c := &Client{runtimeType: runtime.TypePodman,
				imageManager: &fakeImageManager{pulledImages: map[string]struct{}{image: {}}},
				api: &fakeDockerAPI{createFunc: func(_ context.Context, config *container.Config, host *container.HostConfig,
					_ *network.NetworkingConfig, _ *v1.Platform, _ string,
				) (container.CreateResponse, error) {
					created = true
					require.Equal(t, image, config.Image)
					require.Empty(t, config.Entrypoint, "preserve the image's wrapper entrypoint")
					if backend == "squid" {
						require.Empty(t, config.Cmd)
					} else {
						require.Equal(t, []string{"-c", "/etc/envoy/envoy.json"}, config.Cmd)
					}
					for _, mount := range host.Mounts {
						t.Cleanup(func() { require.NoError(t, os.Remove(mount.Source)) })
					}
					return container.CreateResponse{ID: "proxy"}, nil
				}}}
			spec := proxySpec{WorkloadName: "app", TransportType: "stdio", GatewayIPs: testGatewayIPs,
				InternalSubnets: testInternalSubnets}
			if backend == "squid" {
				_, err := (&squidProxy{client: c}).SetupEgress(t.Context(), spec)
				require.NoError(t, err)
			} else {
				_, err := (&envoyProxy{client: c}).SetupIngress(t.Context(), spec, egressResult{})
				require.NoError(t, err)
			}
			require.True(t, created)
		})
	}
}

func TestPodmanHostPolicyRenderers(t *testing.T) {
	t.Parallel()
	addresses := []netip.Addr{netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("2001:db8::9")}
	for _, allow := range []bool{false, true} {
		t.Run(fmt.Sprintf("allow=%t", allow), func(t *testing.T) {
			t.Parallel()
			spec := proxySpec{GatewayIPs: addresses, AllowDockerGateway: allow,
				Permissions: &permissions.NetworkPermissions{Outbound: &permissions.OutboundNetworkPermissions{
					AllowHost: []string{podmanGatewayHostname}, AllowPort: []int{443},
				}}}
			file, err := createTempEgressSquidConf(spec.Permissions, "proxy", allow, addresses, testInternalSubnets,
				spec.blockedDestinations(squidNilProfileAllowsAll))
			require.NoError(t, err)
			t.Cleanup(func() { removeProxyFile(file) })
			data, err := os.ReadFile(file)
			require.NoError(t, err)
			text := string(data)
			require.Contains(t, text, "acl docker_gateway_ip dst 192.0.2.9 2001:db8::9")
			// Only the deny side lists the IPv6 forms that embed the IPv4 address.
			for _, form := range squidEmbeddedIPv4Forms([]netip.Prefix{netip.MustParsePrefix("192.0.2.9/32")}) {
				if allow {
					require.NotContains(t, text, " "+form.String(), "the allow side grants only plain addresses")
				} else {
					require.Regexp(t, `\s`+regexp.QuoteMeta(form.String())+`\s`, text, "the deny side refuses %s", form)
				}
			}
			require.Contains(t, text, "host.docker.internal gateway.docker.internal host.containers.internal\n")
			action := "deny"
			if allow {
				action = "allow"
			}
			for _, acl := range []string{"docker_gateway_hosts", "docker_gateway_ip"} {
				rule := "http_access " + action + " " + acl + "\n"
				require.Contains(t, text, rule, "gateway rule must not depend on the port ACL")
				require.Less(t, strings.Index(text, rule), strings.Index(text, "http_access allow allowed_"))
			}
			filters := buildEgressHTTPFilters(spec)
			// filters[0] admits only the workload's clients; the gateway rule follows.
			rbac, ok := filters[1].TypedConfig.(*envoyHTTPRBAC)
			require.True(t, ok)
			require.Equal(t, strings.ToUpper(action), rbac.Rules.Action)
			patterns := collectAuthorityRegexes(rbac)
			for _, authority := range []string{
				"host.containers.internal:5432", "HOST.CONTAINERS.INTERNAL.:5432", "192.0.2.9:5432", "[2001:db8::9]:5432",
			} {
				require.True(t, authorityMatched(patterns, authority), authority)
			}
			cache := buildDFPDNSCache(spec)
			if allow {
				require.Nil(t, cache.ResolvedAddressFilter)
			} else {
				require.Equal(t, &envoyAddressMatcher{Ranges: []envoyCIDRRange{
					{AddressPrefix: "192.0.2.9", PrefixLen: 32}, {AddressPrefix: "2001:db8::9", PrefixLen: 128},
					// The IPv6 forms that embed the IPv4 address.
					{AddressPrefix: "::ffff:192.0.2.9", PrefixLen: 128}, {AddressPrefix: "64:ff9b::c000:209", PrefixLen: 128},
					{AddressPrefix: "2002:c000:209::", PrefixLen: 48},
				}}, cache.ResolvedAddressFilter)
			}
		})
	}
}

// Opt-in native check: only uniquely named, test-owned bridge networks and
// discovery containers are created. No existing resources are removed or changed.
func TestPodmanHostDiscoveryNative(t *testing.T) {
	t.Parallel()
	if os.Getenv("TOOLHIVE_TEST_PODMAN_DISCOVERY") != "1" {
		t.Skip("set TOOLHIVE_TEST_PODMAN_DISCOVERY=1 to exercise native Podman discovery")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	t.Cleanup(cancel)
	c, err := NewClient(ctx)
	require.NoError(t, err)
	require.Equal(t, runtime.TypePodman, c.runtimeType)
	t.Cleanup(func() { require.NoError(t, c.client.Close()) })
	var internalNetwork string
	endpoints := make(map[string]*network.EndpointSettings)
	for _, internal := range []bool{false, true} {
		name := "toolhive-discovery-test-" + uuid.NewString()
		if internal {
			internalNetwork = name
		}
		created, err := c.client.NetworkCreate(ctx, name, mobyclient.NetworkCreateOptions{Driver: "bridge", Internal: internal})
		require.NoError(t, err)
		t.Cleanup(func() {
			cleanup, stop := context.WithTimeout(context.Background(), 30*time.Second)
			defer stop()
			_, err := c.client.NetworkRemove(cleanup, created.ID, mobyclient.NetworkRemoveOptions{})
			require.NoError(t, err)
		})
		endpoints[name] = &network.EndpointSettings{}
	}
	// Use the installed DNS image without pulling or moving an existing tag.
	_, err = c.client.ImageInspect(ctx, DnsImage)
	require.NoError(t, err)
	c.imageManager = &fakeImageManager{pulledImages: map[string]struct{}{DnsImage: {}}}
	dnsName := "toolhive-discovery-dns-" + uuid.NewString()
	id, _, err := c.createDnsContainer(ctx, dnsName, false, internalNetwork, endpoints)
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		_, err := c.client.ContainerRemove(cleanup, id, mobyclient.ContainerRemoveOptions{Force: true})
		require.NoError(t, err)
	})
	addresses, err := c.discoverHostAliases(ctx, id)
	require.NoError(t, err)
	require.NotEmpty(t, addresses)
	gateways, _, err := c.discoverBridgeGateways(ctx)
	require.NoError(t, err)
	t.Logf("running DNS sidecar: host aliases %v; all bridge gateways %v", addresses, gateways)
}

func TestHostArchiveReadError(t *testing.T) {
	t.Parallel()
	_, err := parseHostAliasArchive(io.MultiReader(bytes.NewReader(nil), failingHostsReader{}), podmanGatewayHostname)
	require.ErrorContains(t, err, "read hosts archive")
}

type failingHostsReader struct{}

func (failingHostsReader) Read([]byte) (int, error) { return 0, errors.New("archive read failed") }

func TestProtectedInterfaceAddrs(t *testing.T) {
	t.Parallel()
	ipNet := func(cidr string) net.Addr {
		ip, ipNetwork, err := net.ParseCIDR(cidr)
		require.NoError(t, err)
		ipNetwork.IP = ip
		return ipNetwork
	}
	tests := []struct {
		name  string
		addrs []net.Addr
		want  []netip.Addr
	}{
		{name: "none", addrs: nil, want: nil},
		{
			name: "LAN, VPN, ULA and global addresses are kept",
			addrs: []net.Addr{
				ipNet("192.168.1.20/24"), ipNet("100.101.102.103/32"), ipNet("10.8.0.2/24"),
				ipNet("fd12:3456::1/64"), ipNet("2001:db8::20/64"), &net.IPAddr{IP: net.ParseIP("203.0.113.7")},
			},
			want: []netip.Addr{
				netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("100.101.102.103"),
				netip.MustParseAddr("10.8.0.2"), netip.MustParseAddr("fd12:3456::1"),
				netip.MustParseAddr("2001:db8::20"), netip.MustParseAddr("203.0.113.7"),
			},
		},
		{
			name:  "IPv4 in 16-byte form is unmapped",
			addrs: []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.9"), Mask: net.CIDRMask(24, 32)}},
			want:  []netip.Addr{netip.MustParseAddr("192.0.2.9")},
		},
		{
			name: "loopback, unspecified, link-local and multicast are left out",
			addrs: []net.Addr{
				ipNet("127.0.0.1/8"), ipNet("::1/128"), ipNet("0.0.0.0/0"), ipNet("::/0"),
				ipNet("169.254.1.2/16"), &net.IPAddr{IP: net.ParseIP("fe80::1"), Zone: "en0"},
				&net.IPAddr{IP: net.ParseIP("224.0.0.1")}, &net.IPAddr{IP: net.ParseIP("ff02::1")},
			},
			want: nil,
		},
		{
			name:  "other address types and malformed IPs are skipped",
			addrs: []net.Addr{&net.UnixAddr{Name: "/tmp/sock", Net: "unix"}, &net.IPAddr{IP: net.IP{1, 2, 3}}},
			want:  nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tt.want, protectedInterfaceAddrs(tt.addrs))
		})
	}
}

// A host with many addresses must not put them all on one Squid acl line.
func TestGatewayAddrACLSplitsLines(t *testing.T) {
	t.Parallel()
	var addrs []netip.Addr
	for i := range squidACLEntriesPerLine + 2 {
		addrs = append(addrs, netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}))
	}
	lines := strings.Split(strings.TrimSuffix(gatewayAddrACL(gatewayAddrEntries(addrs)), "\n"), "\n")
	require.Len(t, lines, 2)
	require.Len(t, strings.Fields(lines[0]), 3+squidACLEntriesPerLine)
	require.Equal(t, "acl docker_gateway_ip dst 192.0.2.17 192.0.2.18", lines[1])
	require.Equal(t, "acl docker_gateway_ip dst 192.0.2.1\n", gatewayAddrACL(gatewayAddrEntries(addrs[:1])))
}
