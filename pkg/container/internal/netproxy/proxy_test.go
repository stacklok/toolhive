// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package netproxy

import (
	"encoding/json"
	"net/netip"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/permissions"
)

func TestSelectedBackend(t *testing.T) {
	tests := []struct {
		name      string
		envVal    string
		want      string
		wantError bool
	}{
		{name: "empty defaults to squid", envVal: "", want: BackendSquid},
		{name: "explicit squid", envVal: "squid", want: BackendSquid},
		{name: "explicit envoy", envVal: "envoy", want: BackendEnvoy},
		{name: "invalid backend", envVal: "haproxy", wantError: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TOOLHIVE_NETWORK_PROXY", tc.envVal)
			got, err := SelectedBackend()
			if tc.wantError {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestProxyImages(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		t.Setenv("TOOLHIVE_EGRESS_IMAGE", "")
		t.Setenv("TOOLHIVE_ENVOY_IMAGE", "")
		assert.Equal(t, DefaultSquidImage, GetSquidImage())
		assert.Equal(t, DefaultEnvoyImage, GetEnvoyImage())
	})

	t.Run("overrides", func(t *testing.T) {
		t.Setenv("TOOLHIVE_EGRESS_IMAGE", "custom/squid:1")
		t.Setenv("TOOLHIVE_ENVOY_IMAGE", "custom/envoy:1")
		assert.Equal(t, "custom/squid:1", GetSquidImage())
		assert.Equal(t, "custom/envoy:1", GetEnvoyImage())
	})
}

func TestAddEgressEnvVars(t *testing.T) {
	t.Parallel()

	original := map[string]string{"EXISTING": "value"}
	result := AddEgressEnvVars(original, "192.168.64.2")

	assert.Equal(t, map[string]string{"EXISTING": "value"}, original, "caller map must not be mutated")
	assert.Equal(t, "value", result["EXISTING"])
	assert.Equal(t, "http://192.168.64.2:3128", result["HTTP_PROXY"])
	assert.Equal(t, "http://192.168.64.2:3128", result["HTTPS_PROXY"])
	assert.Equal(t, "http://192.168.64.2:3128", result["http_proxy"])
	assert.Equal(t, "http://192.168.64.2:3128", result["https_proxy"])
	assert.Equal(t, "localhost,127.0.0.1,::1", result["NO_PROXY"])
	assert.Equal(t, "localhost,127.0.0.1,::1", result["no_proxy"])

	fromNil := AddEgressEnvVars(nil, "::1")
	assert.Equal(t, "http://[::1]:3128", fromNil["HTTP_PROXY"])
}

func TestMergeEnvVars(t *testing.T) {
	t.Parallel()

	base := map[string]string{"A": "1", "B": "2"}
	extra := map[string]string{"B": "override", "C": "3"}

	merged := MergeEnvVars(base, extra)
	assert.Equal(t, map[string]string{"A": "1", "B": "override", "C": "3"}, merged)
	assert.Equal(t, "2", base["B"], "base map must not be mutated")
	assert.NotContains(t, extra, "A", "extra map must not be mutated")
}

func TestBuildSquidConfigs(t *testing.T) {
	t.Parallel()

	gatewayIP := netip.MustParseAddr("192.168.64.1")
	workloadSubnets := []netip.Prefix{netip.MustParsePrefix("192.168.65.0/24")}
	ingressToken := NewIngressToken()
	netPerms := &permissions.NetworkPermissions{
		Outbound: &permissions.OutboundNetworkPermissions{
			AllowHost: []string{"api.example.com"},
			AllowPort: []int{443},
		},
	}

	egressDenied := BuildEgressSquidConf(netPerms, "my-mcp", false, []netip.Addr{gatewayIP}, workloadSubnets, nil)
	assert.Contains(t, egressDenied, "192.168.64.1")
	assert.Contains(t, egressDenied, "acl toolhive_workload src 192.168.65.0/24")
	assert.Contains(t, egressDenied, "http_access deny docker_gateway_hosts")
	assert.Contains(t, egressDenied, "http_access deny docker_gateway_ip")
	assert.Contains(t, egressDenied, "acl allowed_dsts dstdomain -n api.example.com")

	egressAllowed := BuildEgressSquidConf(netPerms, "my-mcp", true, []netip.Addr{gatewayIP}, workloadSubnets, nil)
	assert.Contains(t, egressAllowed, "http_access allow docker_gateway_hosts")
	assert.Contains(t, egressAllowed, "http_access allow docker_gateway_ip")

	egressDeniedNoIPs := BuildEgressSquidConf(netPerms, "my-mcp", false, nil, workloadSubnets, nil)
	assert.Contains(t, egressDeniedNoIPs, "http_access deny docker_gateway_hosts")
	assert.NotContains(t, egressDeniedNoIPs, "docker_gateway_ip")

	egressAllowedNoIPs := BuildEgressSquidConf(netPerms, "my-mcp", true, nil, workloadSubnets, nil)
	assert.Contains(t, egressAllowedNoIPs, "http_access allow docker_gateway_hosts")
	assert.NotContains(t, egressAllowedNoIPs, "docker_gateway_ip")

	ingress := BuildIngressSquidConf("my-mcp", "192.168.65.10", 8080, 18080, ingressToken)
	assert.Contains(t, ingress, "192.168.65.10")
	assert.Contains(t, ingress, "8080")
	assert.Contains(t, ingress, "18080")
	assert.Contains(t, ingress, ingressToken)
	assert.Contains(t, ingress, "error_directory "+SquidErrorTemplatesDir)
}

func TestBuildEnvoyBootstraps(t *testing.T) {
	t.Parallel()

	gatewayIP := netip.MustParseAddr("192.168.64.1")
	workloadSubnets := []netip.Prefix{netip.MustParsePrefix("192.168.65.0/24")}
	ingressToken := NewIngressToken()
	spec := Spec{
		WorkloadName:    "my-mcp",
		UpstreamHost:    "192.168.65.10",
		UpstreamPort:    8080,
		GatewayIPs:      []netip.Addr{gatewayIP},
		InternalSubnets: workloadSubnets,
		IngressToken:    ingressToken,
		Permissions: &permissions.NetworkPermissions{
			Outbound: &permissions.OutboundNetworkPermissions{
				AllowHost: []string{"api.example.com"},
				AllowPort: []int{443},
			},
		},
	}

	egress := BuildEgressBootstrap(spec)
	require.Len(t, egress.StaticResources.Listeners, 1)
	require.Len(t, egress.StaticResources.Clusters, 1)
	assert.Equal(t, 3128, egress.StaticResources.Listeners[0].Address.SocketAddress.PortValue)
	egressJSON, err := json.Marshal(egress)
	require.NoError(t, err)
	assert.Contains(t, string(egressJSON), `"address_prefix":"192.168.65.0"`)
	assert.Contains(t, string(egressJSON), `"prefix_len":24`)

	ingress := BuildIngressBootstrap(spec, 18080)
	require.Len(t, ingress.StaticResources.Listeners, 1)
	require.Len(t, ingress.StaticResources.Clusters, 1)
	assert.Equal(t, 18080, ingress.StaticResources.Listeners[0].Address.SocketAddress.PortValue)
	ingressJSON, err := json.Marshal(ingress)
	require.NoError(t, err)
	assert.Contains(t, string(ingressJSON), ingressToken)
	endpoints := ingress.StaticResources.Clusters[0].LoadAssignment.Endpoints
	require.Len(t, endpoints, 1)
	require.Len(t, endpoints[0].LBEndpoints, 1)
	addr := endpoints[0].LBEndpoints[0].Endpoint.Address.SocketAddress
	assert.Equal(t, "192.168.65.10", addr.Address)
	assert.Equal(t, 8080, addr.PortValue)
}

func TestBuildDFPDNSCache_DNSRetryConfig(t *testing.T) {
	t.Parallel()

	spec := Spec{
		WorkloadName:    "my-mcp",
		GatewayIPs:      []netip.Addr{netip.MustParseAddr("192.168.64.1")},
		InternalSubnets: []netip.Prefix{netip.MustParsePrefix("192.168.65.0/24")},
		Permissions: &permissions.NetworkPermissions{
			Outbound: &permissions.OutboundNetworkPermissions{
				AllowHost: []string{"example.com"},
			},
		},
	}

	cache := BuildDFPDNSCache(spec)
	assert.Equal(t, DFPCacheName, cache.Name)
	assert.Equal(t, "V4_ONLY", cache.DNSLookupFamily)
	assert.Equal(t, "10s", cache.DNSQueryTimeout)
	require.NotNil(t, cache.DNSFailureRefreshRate)
	assert.Equal(t, &EnvoyRefreshRate{
		BaseInterval: "5s",
		MaxInterval:  "30s",
	}, cache.DNSFailureRefreshRate)
	require.NotNil(t, cache.TypedDNSResolverConfig)
	assert.Equal(t, CaresDNSResolverName, cache.TypedDNSResolverConfig.Name)
	caresCfg, ok := cache.TypedDNSResolverConfig.TypedConfig.(*EnvoyCaresDNSResolverConfig)
	require.True(t, ok, "TypedDNSResolverConfig.TypedConfig must be *EnvoyCaresDNSResolverConfig")
	assert.Equal(t, &EnvoyCaresDNSResolverConfig{
		Type:                TypeCaresDNSResolver,
		QueryTimeoutSeconds: 2,
		QueryTries:          5,
	}, caresCfg)
	assert.Empty(t, caresCfg.Resolvers, "production config must not override /etc/resolv.conf")

	// Envoy requires the DFP HTTP filter and cluster to carry identical named DNS cache configs.
	egress := BuildEgressBootstrap(spec)
	require.Len(t, egress.StaticResources.Listeners, 1)
	require.Len(t, egress.StaticResources.Clusters, 1)
	hcm, ok := egress.StaticResources.Listeners[0].FilterChains[0].Filters[0].TypedConfig.(*EnvoyHCM)
	require.True(t, ok)
	dfpFilter, ok := hcm.HTTPFilters[len(hcm.HTTPFilters)-2].TypedConfig.(*EnvoyDFPFilter)
	require.True(t, ok)
	dfpCluster, ok := egress.StaticResources.Clusters[0].ClusterType.TypedConfig.(*EnvoyDFPClusterConfig)
	require.True(t, ok)
	assert.Equal(t, dfpFilter.DNSCacheConfig, dfpCluster.DNSCacheConfig)

	raw, err := json.Marshal(cache)
	require.NoError(t, err)
	s := string(raw)
	assert.Contains(t, s, `"dns_query_timeout":"10s"`)
	assert.Contains(t, s, `"dns_failure_refresh_rate":{"base_interval":"5s","max_interval":"30s"}`)
	assert.Contains(t, s, `"typed_dns_resolver_config":{"name":"envoy.network.dns_resolver.cares"`)
	assert.Contains(t, s, `"@type":"`+TypeCaresDNSResolver+`"`)
	assert.Contains(t, s, `"query_timeout_seconds":2`)
	assert.Contains(t, s, `"query_tries":5`)
	assert.NotContains(t, s, `"resolvers"`)
}

func TestProxyConfigTempFiles(t *testing.T) {
	t.Parallel()

	netPerms := &permissions.NetworkPermissions{
		Outbound: &permissions.OutboundNetworkPermissions{AllowHost: []string{"api.example.com"}},
	}
	gateways := []netip.Addr{netip.MustParseAddr("192.168.64.1")}
	workloadSubnets := []netip.Prefix{netip.MustParsePrefix("192.168.65.0/24")}
	ingressToken := NewIngressToken()
	bootstrap := BuildEgressBootstrap(Spec{
		WorkloadName:    "my-mcp",
		Permissions:     netPerms,
		InternalSubnets: workloadSubnets,
		IngressToken:    ingressToken,
	})

	tests := []struct {
		name    string
		write   func() (string, error)
		cleanup func(string)
		check   func(t *testing.T, content []byte)
	}{
		{
			name: "egress squid config",
			write: func() (string, error) {
				return CreateTempEgressSquidConf(netPerms, "my-mcp", false, gateways, workloadSubnets, nil)
			},
			cleanup: RemoveProxyFile,
			check: func(t *testing.T, content []byte) {
				t.Helper()
				assert.Equal(t, BuildEgressSquidConf(netPerms, "my-mcp", false, gateways, workloadSubnets, nil), string(content))
			},
		},
		{
			name: "ingress squid config",
			write: func() (string, error) {
				return WriteProxyFile("squid.conf", BuildIngressSquidConf("my-mcp", "192.168.65.10", 8080, 18080, ingressToken))
			},
			cleanup: RemoveProxyFile,
			check: func(t *testing.T, content []byte) {
				t.Helper()
				assert.Equal(t, BuildIngressSquidConf("my-mcp", "192.168.65.10", 8080, 18080, ingressToken), string(content))
			},
		},
		{
			name:    "envoy bootstrap",
			write:   func() (string, error) { return WriteEnvoyBootstrap(bootstrap) },
			cleanup: RemoveProxyFile,
			check: func(t *testing.T, content []byte) {
				t.Helper()
				want, err := json.Marshal(bootstrap)
				require.NoError(t, err)
				assert.JSONEq(t, string(want), string(content))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			path, err := tc.write()
			require.NoError(t, err)
			t.Cleanup(func() { tc.cleanup(path) })

			info, err := os.Stat(path)
			require.NoError(t, err)
			// The proxy containers run as a non-root user and read the file
			// through a bind mount, so it must be world-readable.
			assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())

			content, err := os.ReadFile(path)
			require.NoError(t, err)
			tc.check(t, content)
		})
	}
}
