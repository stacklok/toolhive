// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	mobyclient "github.com/moby/moby/client"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/permissions"
)

const testGatewayIP = "172.17.0.1"

var testGatewayIPs = []netip.Addr{netip.MustParseAddr(testGatewayIP)}

// testInternalSubnets stands in for the subnets of a workload's internal
// network.
var testInternalSubnets = []netip.Prefix{netip.MustParsePrefix("172.30.0.0/16")}

// testBridgeSubnets stands in for the subnets of the runtime's bridge networks.
var testBridgeSubnets = []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16"), netip.MustParsePrefix("172.30.0.0/16")}

// testIngressToken stands in for a deployment's ingress token.
const testIngressToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// Compile-time assertion: envoyProxy must satisfy networkProxy.
var _ networkProxy = (*envoyProxy)(nil)

// findRBACFilter walks the HTTP filters inside the first HCM in a listener's
// first filter chain and returns the first RBAC filter with action == "ALLOW",
// other than the egress client filter (buildWorkloadClientRBAC).
// It returns nil if no matching filter is found.
func findRBACFilter(listener envoyListener) *envoyHTTPRBAC {
	if len(listener.FilterChains) == 0 {
		return nil
	}
	fc := listener.FilterChains[0]
	if len(fc.Filters) == 0 {
		return nil
	}
	hcm, ok := fc.Filters[0].TypedConfig.(*envoyHCM)
	if !ok {
		return nil
	}
	for _, f := range hcm.HTTPFilters {
		rbac, ok := f.TypedConfig.(*envoyHTTPRBAC)
		if !ok || rbac.Rules.Action != "ALLOW" {
			continue
		}
		if _, client := rbac.Rules.Policies[workloadPolicy]; !client {
			return rbac
		}
	}
	return nil
}

// collectAuthorityRegexes walks every policy/permission in an RBAC filter
// (including or_rules) and returns all :authority safe_regex patterns.
func collectAuthorityRegexes(rbac *envoyHTTPRBAC) []string {
	var out []string
	var walk func(perms []envoyPermission)
	walk = func(perms []envoyPermission) {
		for _, p := range perms {
			if p.Header != nil && p.Header.Name == ":authority" &&
				p.Header.StringMatch != nil && p.Header.StringMatch.SafeRegex != nil {
				out = append(out, p.Header.StringMatch.SafeRegex.Regex)
			}
			if p.OrRules != nil {
				walk(p.OrRules.Rules)
			}
		}
	}
	for _, pol := range rbac.Rules.Policies {
		walk(pol.Permissions)
	}
	return out
}

// authorityMatched reports whether any of the given RE2 patterns matches the
// authority, replicating Envoy's full-string anchoring.
func authorityMatched(patterns []string, authority string) bool {
	for _, p := range patterns {
		if regexp.MustCompile("^(?:" + p + ")$").MatchString(authority) {
			return true
		}
	}
	return false
}

// listenerAllowsAuthority returns true when the ALLOW RBAC filter in the given
// listener would permit a request with the given :authority value.
func listenerAllowsAuthority(listener envoyListener, authority string) bool {
	rbac := findRBACFilter(listener)
	if rbac == nil {
		return false
	}
	for _, policy := range rbac.Rules.Policies {
		allMatch := true
		for _, perm := range policy.Permissions {
			if !permMatchesAuthority(perm, authority) {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	return false
}

// findDenyRBACFilter returns the first RBAC filter with action == "DENY" from
// the HCM inside the listener's first filter chain.
func findDenyRBACFilter(listener envoyListener) *envoyHTTPRBAC {
	if len(listener.FilterChains) == 0 {
		return nil
	}
	fc := listener.FilterChains[0]
	if len(fc.Filters) == 0 {
		return nil
	}
	hcm, ok := fc.Filters[0].TypedConfig.(*envoyHCM)
	if !ok {
		return nil
	}
	for _, f := range hcm.HTTPFilters {
		rbac, ok := f.TypedConfig.(*envoyHTTPRBAC)
		if ok && rbac.Rules.Action == "DENY" {
			return rbac
		}
	}
	return nil
}

// TestBuildEgressListener_AllowlistAndDefaultDeny exercises the RBAC policy
// generation logic of buildEgressListener across the main permission scenarios.
func TestBuildEgressListener_AllowlistAndDefaultDeny(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                  string
		spec                  proxySpec
		wantRBACPresent       bool
		wantRBACAction        string // "ALLOW" or "DENY"
		wantPolicies          []string
		wantGatewayDenyAbsent bool
		wantGatewayDenyL3     bool // authority deny on a gateway address
		wantGatewayDenyL7     bool // authority deny on host.docker.internal
	}{
		{
			name: "nil permissions, InsecureAllowAll=false produces deny-all RBAC",
			spec: proxySpec{
				WorkloadName:       "myserver",
				Permissions:        nil,
				AllowDockerGateway: false,
				GatewayIPs:         testGatewayIPs,
			},
			wantRBACPresent:   true,
			wantRBACAction:    "ALLOW",
			wantPolicies:      nil, // no policies → Envoy deny-all
			wantGatewayDenyL3: true,
			wantGatewayDenyL7: true,
		},
		{
			name: "InsecureAllowAll=true produces allow-all RBAC policy",
			spec: proxySpec{
				WorkloadName: "myserver",
				Permissions: &permissions.NetworkPermissions{
					Outbound: &permissions.OutboundNetworkPermissions{
						InsecureAllowAll: true,
					},
				},
				AllowDockerGateway: false,
				GatewayIPs:         testGatewayIPs,
			},
			wantRBACPresent:   true,
			wantRBACAction:    "ALLOW",
			wantPolicies:      []string{"allow-all"},
			wantGatewayDenyL3: true,
			wantGatewayDenyL7: true,
		},
		{
			name: "AllowHost list produces per-host RBAC policies",
			spec: proxySpec{
				WorkloadName: "myserver",
				Permissions: &permissions.NetworkPermissions{
					Outbound: &permissions.OutboundNetworkPermissions{
						AllowHost: []string{"example.com", "api.example.com"},
					},
				},
				AllowDockerGateway: false,
				GatewayIPs:         testGatewayIPs,
			},
			wantRBACPresent:   true,
			wantRBACAction:    "ALLOW",
			wantPolicies:      []string{"example.com", "api.example.com"},
			wantGatewayDenyL3: true,
			wantGatewayDenyL7: true,
		},
		{
			name: "AllowDockerGateway=true omits gateway deny rules",
			spec: proxySpec{
				WorkloadName: "myserver",
				Permissions: &permissions.NetworkPermissions{
					Outbound: &permissions.OutboundNetworkPermissions{
						InsecureAllowAll: true,
					},
				},
				AllowDockerGateway: true,
				GatewayIPs:         testGatewayIPs,
			},
			wantRBACPresent:       true,
			wantRBACAction:        "ALLOW",
			wantPolicies:          []string{"allow-all"},
			wantGatewayDenyAbsent: true,
		},
		{
			name: "wildcard AllowHost produces correct authority pattern",
			spec: proxySpec{
				WorkloadName: "myserver",
				Permissions: &permissions.NetworkPermissions{
					Outbound: &permissions.OutboundNetworkPermissions{
						AllowHost: []string{"*.example.com"},
					},
				},
				AllowDockerGateway: false,
				GatewayIPs:         testGatewayIPs,
			},
			wantRBACPresent:   true,
			wantRBACAction:    "ALLOW",
			wantPolicies:      []string{"*.example.com"},
			wantGatewayDenyL3: true,
			wantGatewayDenyL7: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			listener := buildEgressListener(tt.spec)

			// The listener must have at least one filter chain.
			require.NotEmpty(t, listener.FilterChains, "expected at least one filter chain")

			if tt.wantRBACPresent {
				rbac := findRBACFilter(listener)
				require.NotNil(t, rbac, "expected RBAC filter to be present in the listener")
				assert.Equal(t, tt.wantRBACAction, rbac.Rules.Action,
					"RBAC action mismatch")

				if tt.wantPolicies == nil {
					assert.Empty(t, rbac.Rules.Policies,
						"expected empty policy set for deny-all")
				} else {
					for _, policyName := range tt.wantPolicies {
						_, ok := rbac.Rules.Policies[policyName]
						assert.True(t, ok, "expected RBAC policy %q to be present", policyName)
					}
				}
			}

			if tt.wantGatewayDenyAbsent {
				// --allow-docker-gateway: no DENY filter, and the ALLOW filter must
				// explicitly permit the gateway (omitting the deny alone is not
				// enough under a default-deny allowlist — see #2).
				assert.Nil(t, findDenyRBACFilter(listener),
					"no DENY RBAC filter should be present when AllowDockerGateway=true")
				allow := findRBACFilter(listener)
				require.NotNil(t, allow)
				pats := collectAuthorityRegexes(allow)
				assert.True(t, authorityMatched(pats, testGatewayIP),
					"ALLOW filter must permit the gateway IP when AllowDockerGateway=true")
				assert.True(t, authorityMatched(pats, dockerGatewayHostname),
					"ALLOW filter must permit host.docker.internal when AllowDockerGateway=true")
			}

			// wantGatewayDenyL3/L7: the DENY filter must block the gateway by
			// :authority — the IP literal (with/without port) AND the hostnames,
			// case-insensitively — without a destination_ip rule (inert for a
			// forward proxy). See #1/#4.
			if tt.wantGatewayDenyL3 || tt.wantGatewayDenyL7 {
				deny := findDenyRBACFilter(listener)
				require.NotNil(t, deny, "expected a DENY RBAC filter for the gateway")
				pats := collectAuthorityRegexes(deny)

				assert.True(t, authorityMatched(pats, testGatewayIP),
					"deny must match the gateway IP")
				assert.True(t, authorityMatched(pats, testGatewayIP+":8080"),
					"deny must match the gateway IP with a port (raw-IP bypass)")
				assert.True(t, authorityMatched(pats, dockerGatewayHostname),
					"deny must match host.docker.internal")
				assert.True(t, authorityMatched(pats, dockerAltGatewayHostname),
					"deny must match gateway.docker.internal")
				assert.True(t, authorityMatched(pats, "HOST.DOCKER.INTERNAL"),
					"deny must be case-insensitive (uppercase must not bypass)")
				assert.True(t, authorityMatched(pats, dockerGatewayHostname+"."),
					"deny must match a trailing-dot FQDN (host.docker.internal.)")
				assert.True(t, authorityMatched(pats, testGatewayIP+"."),
					"deny must match a trailing-dot gateway IP (172.17.0.1.)")
				assert.False(t, authorityMatched(pats, dockerGatewayHostname+".attacker.com"),
					"deny must be anchored (lookalike suffix must not match)")

				// The dead destination_ip L3 rule must be gone.
				raw, err := json.Marshal(listener)
				require.NoError(t, err)
				assert.NotContains(t, string(raw), "destination_ip",
					"destination_ip is inert for a forward proxy and must not be used")
			}
		})
	}
}

// TestHostMatchRegex verifies that AllowHost entries translate to :authority
// patterns matching Squid's dstdomain semantics: a leading dot (or "*.") matches
// the apex and all subdomains, a bare host matches exactly, and every form
// tolerates an optional ":port" (HTTPS CONNECT authorities carry the port).
// Crucially, no form may match a lookalike parent domain like
// "example.com.attacker.com".
func TestHostMatchRegex(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		host      string
		matches   []string
		noMatches []string
	}{
		{
			name: "exact host, no subdomains",
			host: "example.com",
			// A trailing-dot FQDN resolves identically and must match, or it becomes
			// a bypass on the deny path.
			matches:   []string{"example.com", "example.com:443", "EXAMPLE.COM", "example.com.", "example.com.:443"},
			noMatches: []string{"www.example.com", "notexample.com", "example.com.attacker.com"},
		},
		{
			name:      "leading dot matches apex and subdomains",
			host:      ".example.com",
			matches:   []string{"example.com", "www.example.com", "a.b.example.com", "www.example.com:8080"},
			noMatches: []string{"notexample.com", "example.com.attacker.com", "evil.com"},
		},
		{
			name:      "asterisk-dot is an alias for leading dot",
			host:      "*.example.com",
			matches:   []string{"example.com", "api.example.com", "api.example.com:443"},
			noMatches: []string{"attacker-example.com", "example.com.attacker.com"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Envoy anchors safe_regex fully; replicate that with ^...$ here.
			re := regexp.MustCompile("^(?:" + hostMatchRegex(tt.host) + ")$")
			for _, m := range tt.matches {
				assert.True(t, re.MatchString(m), "expected %q to match AllowHost %q", m, tt.host)
			}
			for _, nm := range tt.noMatches {
				assert.False(t, re.MatchString(nm), "expected %q NOT to match AllowHost %q", nm, tt.host)
			}
		})
	}
}

// TestBuildEgressListener_EmptyAllowHostDenyAll is a mandatory regression guard:
// buildEgressListener with an empty AllowHost and InsecureAllowAll=false must
// produce a listener where the RBAC filter is present with action=ALLOW and
// zero policies. This is Envoy's deny-all behavior. The test guards against a
// bug that silently omits the RBAC filter and produces allow-all.
//
// Note: a JSON round-trip assertion is intentionally omitted here. The
// envoyNetworkFilter.TypedConfig field is typed as any, so concrete pointer
// types (*envoyHTTPRBAC, etc.) do not survive JSON round-trip — the unmarshaled
// value becomes map[string]any. Behavioral correctness is verified directly on
// the Go struct returned by buildEgressListener.
func TestBuildEgressListener_EmptyAllowHostDenyAll(t *testing.T) {
	t.Parallel()

	spec := proxySpec{
		WorkloadName: "guard-test",
		Permissions: &permissions.NetworkPermissions{
			Outbound: &permissions.OutboundNetworkPermissions{
				InsecureAllowAll: false,
				AllowHost:        []string{},
			},
		},
		AllowDockerGateway: false,
		GatewayIPs:         testGatewayIPs,
	}

	listener := buildEgressListener(spec)
	require.NotEmpty(t, listener.FilterChains)

	rbac := findRBACFilter(listener)
	require.NotNil(t, rbac,
		"RBAC filter must be present — its absence would silently allow all traffic")
	assert.Equal(t, "ALLOW", rbac.Rules.Action,
		"action must be ALLOW; an empty policy set under ALLOW is Envoy's deny-all")
	assert.Empty(t, rbac.Rules.Policies,
		"policy set must be empty to achieve deny-all semantics")

	// Verify the config serialises to valid JSON.
	raw, err := json.Marshal(listener)
	require.NoError(t, err)
	assert.NotEmpty(t, raw, "serialized listener must not be empty")
}

// TestBuildIngressListener_PortAndHostGating verifies that buildIngressListener
// wires the upstream port, host-port binding, and virtual-host domain gating
// correctly for several input scenarios.
func TestBuildIngressListener_PortAndHostGating(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		spec              proxySpec
		hostPort          int
		wantUpstreamRef   string // substring that must appear in the listener JSON
		wantHostPortBound int    // the listener's bind port
		wantDomains       []string
	}{
		{
			name: "sse transport binds hostPort and routes to upstream",
			spec: proxySpec{
				WorkloadName:  "myserver",
				UpstreamPort:  8080,
				TransportType: "sse",
				Permissions:   nil,
			},
			hostPort:          18080,
			wantUpstreamRef:   "myserver",
			wantHostPortBound: 18080,
		},
		{
			// Inbound.AllowHost is intentionally ignored for Envoy's ingress virtual
			// host domains. The transparent proxy rewrites Host to include the port
			// ("127.0.0.1:19090"), which would not match a bare hostname list. The
			// inbound access restriction is enforced by the 127.0.0.1 port binding.
			name: "inbound AllowHost is ignored — ingress always uses wildcard domain",
			spec: proxySpec{
				WorkloadName:  "svc",
				UpstreamPort:  9090,
				TransportType: "streamable-http",
				Permissions: &permissions.NetworkPermissions{
					Inbound: &permissions.InboundNetworkPermissions{
						AllowHost: []string{"app.example.com"},
					},
				},
			},
			hostPort:          19090,
			wantUpstreamRef:   "svc",
			wantHostPortBound: 19090,
			wantDomains:       []string{`"*"`},
		},
		{
			// No inbound AllowHost → wildcard virtual host. The 127.0.0.1 host
			// binding keeps other machines out; every other client without the
			// proxy runner's ingress token is refused by the token RBAC filter,
			// not by the vhost domain.
			name: "nil permissions defaults to wildcard virtual host",
			spec: proxySpec{
				WorkloadName:  "tool",
				UpstreamPort:  7070,
				TransportType: "sse",
				Permissions:   nil,
			},
			hostPort:          17070,
			wantUpstreamRef:   "tool",
			wantHostPortBound: 17070,
			wantDomains:       []string{`"*"`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			listener := buildIngressListener(tt.spec, tt.hostPort)

			// Serialize to JSON for substring assertions — this is simpler
			// than deeply navigating the typed structs and more resilient to
			// internal refactors that rename unexported fields.
			raw, err := json.Marshal(listener)
			require.NoError(t, err)
			s := string(raw)

			assert.Contains(t, s, tt.wantUpstreamRef,
				"listener config must reference upstream %s", tt.wantUpstreamRef)

			if tt.wantDomains != nil {
				for _, domain := range tt.wantDomains {
					assert.Contains(t, s, domain,
						"listener config must contain domain restriction %q", domain)
				}
			}

			// The listener must not be bound on port 0.
			assert.NotContains(t, s, `"port_value":0`,
				"listener must not bind on port 0")
		})
	}
}

// TestBuildIngressCluster_UpstreamAddress verifies that buildIngressCluster
// produces a STRICT_DNS cluster pointing at the correct workload address.
func TestBuildIngressCluster_UpstreamAddress(t *testing.T) {
	t.Parallel()

	spec := proxySpec{
		WorkloadName: "myserver",
		UpstreamPort: 8080,
	}

	cluster := buildIngressCluster(spec)

	assert.Equal(t, ingressClusterName, cluster.Name)
	assert.Equal(t, "STRICT_DNS", cluster.Type)
	// V4_ONLY prevents slow AAAA lookup timeouts when IPv6 is unavailable.
	// A regression dropping this would fail silently (extra latency only).
	assert.Equal(t, "V4_ONLY", cluster.DnsLookupFamily,
		"ingress STRICT_DNS cluster must use V4_ONLY to avoid IPv6 lookup timeouts")
	require.NotNil(t, cluster.LoadAssignment)
	require.NotEmpty(t, cluster.LoadAssignment.Endpoints)
	require.NotEmpty(t, cluster.LoadAssignment.Endpoints[0].LBEndpoints)

	ep := cluster.LoadAssignment.Endpoints[0].LBEndpoints[0]
	assert.Equal(t, "myserver", ep.Endpoint.Address.SocketAddress.Address)
	assert.Equal(t, 8080, ep.Endpoint.Address.SocketAddress.PortValue)
}

// TestBuildEgressCluster_DFPConfig verifies that buildEgressCluster produces a
// dynamic_forward_proxy cluster with the expected configuration.
func TestBuildEgressCluster_DFPConfig(t *testing.T) {
	t.Parallel()

	spec := proxySpec{
		GatewayIPs: []netip.Addr{
			netip.MustParseAddr("172.17.0.1"),
			netip.MustParseAddr("2001:db8::1"),
		},
		// A profile that lists its hosts, so only the gateways are filtered.
		Permissions: &permissions.NetworkPermissions{
			Outbound: &permissions.OutboundNetworkPermissions{AllowHost: []string{"example.com"}},
		},
	}
	cluster := buildEgressCluster(spec)

	assert.Equal(t, dfpClusterName, cluster.Name)
	assert.Equal(t, "CLUSTER_PROVIDED", cluster.LbPolicy)
	require.NotNil(t, cluster.ClusterType)
	assert.Equal(t, "envoy.clusters.dynamic_forward_proxy", cluster.ClusterType.Name)

	dfp, ok := cluster.ClusterType.TypedConfig.(*envoyDFPClusterConfig)
	require.True(t, ok, "ClusterType.TypedConfig must be *envoyDFPClusterConfig")
	assert.Equal(t, typeDFPCluster, dfp.Type)
	assert.Equal(t, dfpCacheName, dfp.DNSCacheConfig.Name)
	assert.Equal(t, "V4_ONLY", dfp.DNSCacheConfig.DNSLookupFamily)
	assert.Equal(t, "10s", dfp.DNSCacheConfig.DNSQueryTimeout)
	require.NotNil(t, dfp.DNSCacheConfig.DNSFailureRefreshRate)
	require.NotNil(t, dfp.DNSCacheConfig.TypedDNSResolverConfig)
	require.NotNil(t, dfp.DNSCacheConfig.ResolvedAddressFilter)
	assert.Equal(t, []envoyCIDRRange{
		{AddressPrefix: "172.17.0.1", PrefixLen: 32},
		{AddressPrefix: "2001:db8::1", PrefixLen: 128},
		// The IPv6 forms that embed the IPv4 gateway.
		{AddressPrefix: "::ffff:172.17.0.1", PrefixLen: 128},
		{AddressPrefix: "64:ff9b::ac11:1", PrefixLen: 128},
		{AddressPrefix: "2002:ac11:1::", PrefixLen: 48},
	}, dfp.DNSCacheConfig.ResolvedAddressFilter.Ranges)

	filters := buildEgressHTTPFilters(spec)
	dfpFilter, ok := filters[len(filters)-2].TypedConfig.(*envoyDFPFilter)
	require.True(t, ok)
	assert.Equal(t, dfp.DNSCacheConfig, dfpFilter.DNSCacheConfig,
		"DFP filter and cluster must share an identical named DNS cache config")

	allowSpec := spec
	allowSpec.AllowDockerGateway = true
	allowCluster := buildEgressCluster(allowSpec)
	allowDFP, ok := allowCluster.ClusterType.TypedConfig.(*envoyDFPClusterConfig)
	require.True(t, ok)
	assert.Nil(t, allowDFP.DNSCacheConfig.ResolvedAddressFilter)
}

// TestBuildEgressHTTPFilters_RefusesOtherClientsFirst verifies that the first
// egress filter admits only clients whose socket address is on the workload's
// internal network, so no other container can use the proxy.
func TestBuildEgressHTTPFilters_RefusesOtherClientsFirst(t *testing.T) {
	t.Parallel()

	filters := buildEgressHTTPFilters(proxySpec{GatewayIPs: testGatewayIPs, InternalSubnets: testInternalSubnets})
	rbac, ok := filters[0].TypedConfig.(*envoyHTTPRBAC)
	require.True(t, ok)
	require.Equal(t, "ALLOW", rbac.Rules.Action)
	require.Len(t, rbac.Rules.Policies, 1)
	raw, err := json.Marshal(rbac.Rules.Policies[workloadPolicy])
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"permissions": [{"any": true}],
		"principals": [{"direct_remote_ip": {"address_prefix": "172.30.0.0", "prefix_len": 16}}]
	}`, string(raw))
}

// TestBuildDFPDNSCache_BlockedDestinations verifies which addresses the DNS
// cache removes before Envoy can connect to them, for each kind of profile and
// --allow-docker-gateway.
func TestBuildDFPDNSCache_BlockedDestinations(t *testing.T) {
	t.Parallel()

	outbound := func(out permissions.OutboundNetworkPermissions) *permissions.NetworkPermissions {
		return &permissions.NetworkPermissions{Outbound: &out}
	}
	allowAll := outbound(permissions.OutboundNetworkPermissions{InsecureAllowAll: true})
	portsOnly := outbound(permissions.OutboundNetworkPermissions{AllowPort: []int{443}})
	namedHosts := outbound(permissions.OutboundNetworkPermissions{AllowHost: []string{"db.lan", "127.0.0.2"}})
	wildcard := outbound(permissions.OutboundNetworkPermissions{AllowHost: []string{".nip.io", "db.lan", "127.0.0.2"}})
	// A bridge gateway, inside its bridge subnet.
	gateway := netip.MustParseAddr("172.18.0.1")
	bridgeSubnets := []netip.Prefix{netip.MustParsePrefix("172.18.0.0/16"), netip.MustParsePrefix("fd99::/64")}
	// Loopback, link-local as a whole, the provider addresses outside it, and
	// the IPv6 forms that embed an IPv4 one.
	refused := []string{"169.254.169.254", "169.254.170.2", "169.254.170.23", "169.254.1.1",
		"100.100.100.200", "168.63.129.16", "192.0.0.192", "fd00:ec2::254",
		"127.0.0.1", "0.0.0.0", "::", "::1", "fe80::1",
		"::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1", "::ffff:127.0.0.1"}
	// Other containers, on the runtime's bridge networks.
	containers := []string{"172.18.0.2", "fd99::2", "::ffff:172.18.0.2"}
	// LAN, VPN and other private ranges stay reachable.
	private := []string{"10.9.9.9", "100.64.0.1", "172.16.0.1", "172.19.0.2", "192.168.1.1", "fd12::1",
		"::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::1"}
	public := []string{"93.184.216.34", "1.1.1.1", "168.63.129.17", "192.0.0.193", "198.18.0.1", "2606:4700::1111",
		"::ffff:93.184.216.34"}
	const literal = "127.0.0.2"

	tests := []struct {
		name           string
		perm           *permissions.NetworkPermissions
		allowGateway   bool
		wantRefused    bool
		wantContainers bool
		wantLiteral    bool
	}{
		{name: "allow-all refuses loopback, link-local, metadata and containers", perm: allowAll,
			wantRefused: true, wantContainers: true, wantLiteral: true},
		{name: "port-only allowlist refuses the same", perm: portsOnly,
			wantRefused: true, wantContainers: true, wantLiteral: true},
		{name: "a nil profile is deny-all on Envoy", perm: nil},
		{name: "an empty outbound section is deny-all", perm: outbound(permissions.OutboundNetworkPermissions{})},
		{name: "named hosts are not affected", perm: namedHosts},
		{name: "a wildcard entry refuses the same except IP-literal entries", perm: wildcard,
			wantRefused: true, wantContainers: true},
		{name: "allow-docker-gateway lifts the containers only", perm: allowAll, allowGateway: true,
			wantRefused: true, wantLiteral: true},
		{name: "allow-docker-gateway under a wildcard entry", perm: wildcard, allowGateway: true,
			wantRefused: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cache := buildDFPDNSCache(proxySpec{
				Permissions:        tt.perm,
				AllowDockerGateway: tt.allowGateway,
				GatewayIPs:         []netip.Addr{gateway},
				BridgeSubnets:      bridgeSubnets,
			})
			blocked := func(addr string) bool {
				if cache.ResolvedAddressFilter == nil {
					return false
				}
				for _, r := range cache.ResolvedAddressFilter.Ranges {
					if netip.PrefixFrom(netip.MustParseAddr(r.AddressPrefix), r.PrefixLen).Contains(netip.MustParseAddr(addr)) {
						return true
					}
				}
				return false
			}

			for _, addr := range refused {
				assert.Equal(t, tt.wantRefused, blocked(addr), "refused address %s", addr)
			}
			for _, addr := range containers {
				assert.Equal(t, tt.wantContainers, blocked(addr), "container address %s", addr)
			}
			for _, addr := range private {
				assert.False(t, blocked(addr), "private address %s must stay reachable", addr)
			}
			for _, addr := range public {
				assert.False(t, blocked(addr), "public address %s must stay reachable", addr)
			}
			assert.Equal(t, tt.wantLiteral, blocked(literal), "IP literal %s", literal)
			assert.Equal(t, tt.wantLiteral, blocked("::ffff:"+literal), "IPv4-mapped IP literal %s", literal)
			assert.Equal(t, !tt.allowGateway, blocked(gateway.String()),
				"the gateway is refused unless --allow-docker-gateway")
			assert.Equal(t, !tt.allowGateway, blocked("::ffff:"+gateway.String()),
				"the IPv4-mapped gateway is refused unless --allow-docker-gateway")
		})
	}
}

func TestExcludeAddrs(t *testing.T) {
	t.Parallel()

	got := excludeAddrs(
		[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/30"), netip.MustParsePrefix("192.168.0.0/16")},
		[]netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("::ffff:10.0.0.2")},
	)
	assert.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("10.0.0.3/32"),
		netip.MustParsePrefix("10.0.0.0/32"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}, got)
}

// TestWriteEnvoyBootstrap_FileMode verifies that writeEnvoyBootstrap writes a
// valid JSON bootstrap file at mode 0644.
func TestWriteEnvoyBootstrap_FileMode(t *testing.T) {
	t.Parallel()

	b := envoyBootstrap{
		StaticResources: envoyStaticResources{},
	}

	path, err := writeEnvoyBootstrap(b)
	require.NoError(t, err)
	require.NotEmpty(t, path, "returned path must be non-empty")

	t.Cleanup(func() { removeProxyFile(path) })

	// File must exist and be readable.
	info, err := os.Stat(path)
	require.NoError(t, err)

	// Mode must be 0644: world-readable so the Envoy distroless container
	// (UID 101) can read the bind-mounted file on Linux Docker Engine, where
	// strict POSIX permissions prevent a different UID from reading 0600 files.
	// The bootstrap holds the ingress token, so its directory is private.
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm(),
		"bootstrap file must be written at mode 0644")

	// File must contain valid JSON that deserializes back into envoyBootstrap.
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotEmpty(t, data, "bootstrap file must not be empty")

	var roundTripped envoyBootstrap
	require.NoError(t, json.Unmarshal(data, &roundTripped),
		"bootstrap file must contain valid JSON")
}

// TestEnvoyAdmin_Absent asserts that the admin interface is entirely absent from
// the generated bootstrap. Omitting the admin block causes Envoy to skip the
// admin server, removing the attack surface without affecting proxy behaviour.
func TestEnvoyAdmin_Absent(t *testing.T) {
	t.Parallel()

	b := envoyBootstrap{
		StaticResources: envoyStaticResources{},
	}

	path, err := writeEnvoyBootstrap(b)
	require.NoError(t, err)
	require.NotEmpty(t, path)
	t.Cleanup(func() { removeProxyFile(path) })

	data, err := os.ReadFile(path)
	require.NoError(t, err)

	var m map[string]any
	require.NoError(t, json.Unmarshal(data, &m), "bootstrap must be valid JSON")

	_, hasAdmin := m["admin"]
	assert.False(t, hasAdmin, "bootstrap must not contain an admin block")
}

// TestGetEnvoyImage verifies that getEnvoyImage returns the default image when
// the override env var is unset and the override when it is set.
// NOTE: t.Setenv is used so t.Parallel() is intentionally omitted here — env
// mutations are global state and are incompatible with parallel execution.
func TestGetEnvoyImage(t *testing.T) {
	const pinnedEnvoyImage = "envoyproxy/envoy:distroless-v1.39.1@sha256:eb2c01c13125d1629637cb4e4cce7207009fb7cc2c8027f9742758549d15b6f4"
	assert.Equal(t, pinnedEnvoyImage, defaultEnvoyImage)

	tests := []struct {
		name      string
		envValue  string
		wantImage string
		wantEnvoy bool // true: assert the result contains "envoy"
	}{
		{
			name:      "empty env returns pinned default",
			envValue:  "",
			wantImage: defaultEnvoyImage,
			wantEnvoy: true,
		},
		{
			name:      "custom image override is returned verbatim",
			envValue:  "my-custom-envoy:latest",
			wantImage: "my-custom-envoy:latest",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("TOOLHIVE_ENVOY_IMAGE", tt.envValue)

			got := getEnvoyImage()
			require.NotEmpty(t, got, "getEnvoyImage must never return an empty string")

			if tt.wantEnvoy {
				assert.Contains(t, got, "envoy",
					"default image must contain 'envoy' to be identifiable")
			}

			if tt.wantImage != "" {
				assert.Equal(t, tt.wantImage, got)
			}
		})
	}
}

// TestEgressListenerHCMTypeURLs verifies that the egress listener serializes
// with correct protobuf @type URLs so Envoy can parse it.
func TestEgressListenerHCMTypeURLs(t *testing.T) {
	t.Parallel()

	spec := proxySpec{
		WorkloadName: "myserver",
		Permissions: &permissions.NetworkPermissions{
			Outbound: &permissions.OutboundNetworkPermissions{
				AllowHost: []string{"example.com"},
			},
		},
		AllowDockerGateway: false,
		GatewayIPs:         testGatewayIPs,
	}

	listener := buildEgressListener(spec)
	raw, err := json.Marshal(listener)
	require.NoError(t, err)
	s := string(raw)

	assert.Contains(t, s, typeHCM, "@type for HCM must be present in serialized JSON")
	assert.Contains(t, s, typeHTTPRBAC, "@type for RBAC must be present in serialized JSON")
	assert.Contains(t, s, typeDFPFilter, "@type for DFP filter must be present in serialized JSON")
	assert.Contains(t, s, typeRouter, "@type for router must be present in serialized JSON")
}

// TestEgressClusterTypeURL verifies that the egress cluster serializes with the
// correct DFP cluster @type URL.
func TestEgressClusterTypeURL(t *testing.T) {
	t.Parallel()

	cluster := buildEgressCluster(proxySpec{GatewayIPs: testGatewayIPs})
	raw, err := json.Marshal(cluster)
	require.NoError(t, err)
	s := string(raw)

	assert.Contains(t, s, typeDFPCluster,
		"@type for DFP cluster config must be present in serialized JSON")
}

// TestEnvoyBootstrap_ValidatesAgainstRealEnvoy asserts that the generated
// bootstrap is accepted by a real Envoy (`--mode validate`), across the deny,
// allow-gateway, and allowlist permutations. Hand-rolled protobuf-JSON can pass
// Go-level unit tests yet be rejected by Envoy (wrong @type, bad matcher shape),
// so this closes that gap. Skips when docker is unavailable.
func TestEnvoyBootstrap_ValidatesAgainstRealEnvoy(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available; skipping real-Envoy validation")
	}

	gateways := []netip.Addr{
		netip.MustParseAddr(testGatewayIP),
		netip.MustParseAddr("2001:db8::1"),
	}
	cases := []struct {
		name string
		spec proxySpec
	}{
		{
			name: "allowlist + gateway deny + ingress",
			spec: proxySpec{
				WorkloadName: "demo", TransportType: "streamable-http", UpstreamPort: 8080,
				GatewayIPs: gateways, IngressToken: testIngressToken, InternalSubnets: testInternalSubnets,
				Permissions: &permissions.NetworkPermissions{
					Outbound: &permissions.OutboundNetworkPermissions{AllowHost: []string{"example.com", ".github.com"}},
					Inbound:  &permissions.InboundNetworkPermissions{AllowHost: []string{"app.internal"}},
				},
			},
		},
		{
			name: "allow-docker-gateway + insecure-allow-all + stdio (egress only)",
			spec: proxySpec{
				WorkloadName: "demo", TransportType: "stdio", AllowDockerGateway: true,
				GatewayIPs:      gateways,
				InternalSubnets: testInternalSubnets,
				Permissions:     &permissions.NetworkPermissions{Outbound: &permissions.OutboundNetworkPermissions{InsecureAllowAll: true}},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			listeners := []envoyListener{buildEgressListener(tc.spec)}
			clusters := []envoyCluster{buildEgressCluster(tc.spec)}
			if tc.spec.TransportType != "stdio" {
				listeners = append(listeners, buildIngressListener(tc.spec, 18080))
				clusters = append(clusters, buildIngressCluster(tc.spec))
			}
			b := envoyBootstrap{
				StaticResources: envoyStaticResources{Listeners: listeners, Clusters: clusters},
			}
			cfg, err := json.Marshal(b)
			require.NoError(t, err)

			// Pass the config inline via --config-yaml (JSON is valid YAML) so this
			// validation does not depend on bind-mount ownership or permissions.
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			//nolint:gosec // G204: fixed args; cfg is test-generated JSON
			out, err := exec.CommandContext(ctx, "docker", "run", "--rm",
				defaultEnvoyImage, "--mode", "validate", "--config-yaml", string(cfg)).CombinedOutput()
			require.NoError(t, err, "envoy rejected the generated config:\n%s", out)
			assert.Contains(t, string(out), "configuration '' OK")
		})
	}
}

// TestEnvoyProxy_SetupOrchestration covers the container-orchestration branch
// logic of SetupEgress/SetupIngress without a live daemon. SetupEgress must NOT
// create any container — it only returns env vars. SetupIngress creates the
// Envoy container (named <name>-egress) and returns the ingress port (0 for
// stdio).
func TestEnvoyProxy_SetupOrchestration(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		transport    string
		upstreamPort int
		wantIngress  bool
	}{
		{name: "non-stdio reserves an ingress port", transport: "streamable-http", upstreamPort: 8080, wantIngress: true},
		{name: "stdio reserves no ingress port", transport: "stdio", upstreamPort: 0, wantIngress: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var createdName string
			api := &fakeDockerAPI{
				createFunc: func(_ context.Context, _ *container.Config, _ *container.HostConfig, _ *network.NetworkingConfig, _ *v1.Platform, name string) (container.CreateResponse, error) {
					createdName = name
					return container.CreateResponse{ID: "cid-envoy"}, nil
				},
				startFunc: func(_ context.Context, _ string, _ mobyclient.ContainerStartOptions) error { return nil },
			}
			c := &Client{
				api:          api,
				imageManager: &fakeImageManager{availableImages: map[string]struct{}{defaultEnvoyImage: {}}},
			}
			e := &envoyProxy{client: c}

			spec := proxySpec{
				WorkloadName:    "app",
				TransportType:   tt.transport,
				UpstreamPort:    tt.upstreamPort,
				GatewayIPs:      testGatewayIPs,
				IngressToken:    testIngressToken,
				InternalSubnets: testInternalSubnets,
				Endpoints:       map[string]*network.EndpointSettings{},
			}

			// SetupEgress must NOT create the container — it only returns env vars.
			// Container creation is deferred to SetupIngress so the MCP hostname
			// resolves on first probe (see #5922).
			egress, err := e.SetupEgress(t.Context(), spec)
			require.NoError(t, err)
			assert.Empty(t, createdName, "SetupEgress must not create the container")
			assert.Equal(t, "http://app-egress:3128", egress.EnvVars["HTTP_PROXY"])

			// SetupIngress creates the container and returns the ingress port.
			ingressPort, err := e.SetupIngress(t.Context(), spec, egress)
			require.NoError(t, err)
			assert.Equal(t, "app-egress", createdName, "SetupIngress must create the -egress container")
			if tt.wantIngress {
				assert.Positive(t, ingressPort, "non-stdio must reserve an ingress port")
			} else {
				assert.Zero(t, ingressPort, "stdio must not reserve an ingress port")
			}
		})
	}
}

// TestEnvoyProxy_SetupIngress_ConcurrentSameUpstreamPort guards against a
// deterministic ingress port collision: two workloads built from the same
// image share the same fixed UpstreamPort, so deriving the ingress port from
// UpstreamPort+1 made every concurrently-starting instance request the
// identical host port. The fix picks a random port instead, so concurrent
// SetupIngress calls sharing UpstreamPort must land on different ports.
func TestEnvoyProxy_SetupIngress_ConcurrentSameUpstreamPort(t *testing.T) {
	t.Parallel()

	const upstreamPort = 8080
	const workloadCount = 4

	ports := make([]int, workloadCount)
	errs := make([]error, workloadCount)

	var wg sync.WaitGroup
	for i := range workloadCount {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			api := &fakeDockerAPI{
				createFunc: func(_ context.Context, _ *container.Config, _ *container.HostConfig,
					_ *network.NetworkingConfig, _ *v1.Platform, _ string) (container.CreateResponse, error) {
					return container.CreateResponse{ID: "cid-envoy"}, nil
				},
				startFunc: func(_ context.Context, _ string, _ mobyclient.ContainerStartOptions) error { return nil },
			}
			e := &envoyProxy{client: &Client{
				api:          api,
				imageManager: &fakeImageManager{availableImages: map[string]struct{}{defaultEnvoyImage: {}}},
			}}
			spec := proxySpec{
				WorkloadName:    fmt.Sprintf("app-%d", idx),
				TransportType:   "streamable-http",
				UpstreamPort:    upstreamPort,
				GatewayIPs:      testGatewayIPs,
				IngressToken:    testIngressToken,
				InternalSubnets: testInternalSubnets,
				Endpoints:       map[string]*network.EndpointSettings{},
			}
			port, err := e.SetupIngress(t.Context(), spec, egressResult{})
			ports[idx] = port
			errs[idx] = err
		}(i)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for concurrent SetupIngress calls")
	}

	seen := make(map[int]bool, workloadCount)
	for i, port := range ports {
		require.NoError(t, errs[i])
		assert.NotEqual(t, upstreamPort+1, port, "ingress port must not be derived from UpstreamPort+1")
		assert.False(t, seen[port], "port %d was reserved by more than one concurrent workload", port)
		seen[port] = true
	}
}

// TestListenerTimeoutsDisabledForStreaming guards against Envoy's 15s default
// RouteAction.timeout (a hard total-response cap) and 5m stream_idle_timeout
// truncating long-lived MCP streams (SSE / streamable-http). Both the ingress
// reverse-proxy route and the egress plain-HTTP route must disable the route
// timeout, and both HCMs must disable the idle timeout.
func TestListenerTimeoutsDisabledForStreaming(t *testing.T) {
	t.Parallel()

	spec := proxySpec{
		WorkloadName:  "app",
		TransportType: "streamable-http",
		UpstreamPort:  8080,
		GatewayIPs:    testGatewayIPs,
	}

	hcmOf := func(l envoyListener) *envoyHCM {
		hcm, ok := l.FilterChains[0].Filters[0].TypedConfig.(*envoyHCM)
		require.True(t, ok, "first network filter must be the HCM")
		return hcm
	}
	// routeTimeouts returns the Timeout of every route action in an HCM.
	routeTimeouts := func(hcm *envoyHCM) []string {
		var out []string
		for _, vh := range hcm.RouteConfig.VirtualHosts {
			for _, r := range vh.Routes {
				if r.Route != nil {
					out = append(out, r.Route.Timeout)
				}
			}
		}
		return out
	}

	ingress := hcmOf(buildIngressListener(spec, 18080))
	assert.Equal(t, "0s", ingress.StreamIdleTimeout, "ingress HCM must disable the idle timeout")
	for _, tmo := range routeTimeouts(ingress) {
		assert.Equal(t, "0s", tmo, "ingress route must disable the 15s total-response cap")
	}

	egress := hcmOf(buildEgressListener(spec))
	assert.Equal(t, "0s", egress.StreamIdleTimeout, "egress HCM must disable the idle timeout")
	// The plain-HTTP egress route must disable the cap; the CONNECT route is
	// unaffected by the default (no end-of-stream while tunneling) so it need not.
	var sawPlainHTTP bool
	for _, vh := range egress.RouteConfig.VirtualHosts {
		for _, r := range vh.Routes {
			if r.Match.Prefix == "/" && r.Route != nil {
				sawPlainHTTP = true
				assert.Equal(t, "0s", r.Route.Timeout, "egress plain-HTTP route must disable the 15s cap")
			}
		}
	}
	assert.True(t, sawPlainHTTP, "egress must have a plain-HTTP route")
}

// TestBuildIngressListener_MarksItsRefusals verifies that the ingress marks
// its own 403 (an RBAC refusal, a local reply) with runtime.IngressRefusedHeader
// and strips the header from the MCP server's responses, so the proxy runner's
// health check can tell the two apart.
func TestBuildIngressListener_MarksItsRefusals(t *testing.T) {
	t.Parallel()

	listener := buildIngressListener(proxySpec{WorkloadName: "myserver", IngressToken: testIngressToken}, 18080)
	hcm, ok := listener.FilterChains[0].Filters[0].TypedConfig.(*envoyHCM)
	require.True(t, ok)
	raw, err := json.Marshal(hcm.LocalReplyConfig)
	require.NoError(t, err)
	assert.JSONEq(t, `{"mappers": [{
		"filter": {"status_code_filter": {"comparison": {"op": "EQ",
			"value": {"default_value": 403, "runtime_key": "toolhive.ingress_refused_status"}}}},
		"headers_to_add": [{"header": {"key": "x-toolhive-ingress-refused", "value": "true"},
			"append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}]
	}]}`, string(raw))
	require.Len(t, hcm.RouteConfig.VirtualHosts, 1)
	assert.Equal(t, []string{"x-toolhive-ingress-refused"}, hcm.RouteConfig.VirtualHosts[0].ResponseHeadersToRemove)
}

// TestBuildAllowlistPolicies_AllowPort verifies that AllowPort entries are
// translated into combined host+port regex matchers, matching Squid's
// allowed_ports ACL behaviour including plain-HTTP bare-hostname support.
// Tests cover:
//   - AllowPort alone (any host on listed ports, bare hostname allowed when port 80 in list)
//   - AllowHost + AllowPort (both must match; bare hostname allowed when port 80 in list)
//   - AllowHost without AllowPort (any port, original behaviour)
//   - InsecureAllowAll ignores port constraints
func TestBuildAllowlistPolicies_AllowPort(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		out  *permissions.OutboundNetworkPermissions
		// authority strings that must be allowed / denied
		allowed []string
		denied  []string
	}{
		{
			name: "AllowPort only — any host on listed ports; bare hostname allowed when port 80 listed",
			out:  &permissions.OutboundNetworkPermissions{AllowPort: []int{80, 443}},
			// Bare "example.com" = plain HTTP = port 80 → allowed
			allowed: []string{"example.com:80", "anything.io:443", "example.com"},
			denied:  []string{"example.com:8080", "example.com:22"},
		},
		{
			name: "AllowHost + AllowPort — host AND port must match",
			out: &permissions.OutboundNetworkPermissions{
				AllowHost: []string{"example.com"},
				AllowPort: []int{443},
			},
			allowed: []string{"example.com:443"},
			denied: []string{
				"example.com:80", // right host, wrong port
				"other.com:443",  // right port, wrong host
				"other.com:80",   // neither
			},
		},
		{
			name: "AllowHost without AllowPort — any port allowed",
			out: &permissions.OutboundNetworkPermissions{
				AllowHost: []string{"example.com"},
			},
			allowed: []string{"example.com:443", "example.com:8080", "example.com:22"},
			denied:  []string{"other.com:443"},
		},
		{
			name:    "InsecureAllowAll ignores AllowPort",
			out:     &permissions.OutboundNetworkPermissions{InsecureAllowAll: true, AllowPort: []int{443}},
			allowed: []string{"example.com:80", "anything.io:9999"},
			denied:  nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			spec := proxySpec{
				WorkloadName: "app",
				GatewayIPs:   testGatewayIPs,
				Permissions:  &permissions.NetworkPermissions{Outbound: tt.out},
			}
			listener := buildEgressListener(spec)
			for _, a := range tt.allowed {
				assert.True(t, listenerAllowsAuthority(listener, a),
					"authority %q should be allowed", a)
			}
			for _, a := range tt.denied {
				assert.False(t, listenerAllowsAuthority(listener, a),
					"authority %q should be denied", a)
			}
		})
	}
}

// permMatchesAuthority tests a single envoyPermission against an authority
// string, replicating Envoy's full-string anchoring for safe_regex and
// exact/suffix/prefix string matches.
func permMatchesAuthority(perm envoyPermission, authority string) bool {
	if perm.Any != nil && *perm.Any {
		return true
	}
	if perm.Header != nil && perm.Header.Name == ":authority" && perm.Header.StringMatch != nil {
		sm := perm.Header.StringMatch
		switch {
		case sm.SafeRegex != nil:
			return regexp.MustCompile("^(?:" + sm.SafeRegex.Regex + ")$").MatchString(authority)
		case sm.Exact != "":
			return authority == sm.Exact
		case sm.Suffix != "":
			return strings.HasSuffix(authority, sm.Suffix)
		case sm.Prefix != "":
			return strings.HasPrefix(authority, sm.Prefix)
		}
	}
	if perm.OrRules != nil {
		for _, r := range perm.OrRules.Rules {
			if permMatchesAuthority(r, authority) {
				return true
			}
		}
	}
	return false
}

// TestBuildAllowlistPolicies_AllowPort_Structure guards against a wrong
// permMatchesAuthority re-implementation masking a config regression: it checks
// the actual RBAC policy shape (single SafeRegex combining host + port) rather
// than just whether the helper says the authority is allowed or denied (F6).
func TestBuildAllowlistPolicies_AllowPort_Structure(t *testing.T) {
	t.Parallel()
	spec := proxySpec{
		WorkloadName: "app",
		GatewayIPs:   testGatewayIPs,
		Permissions: &permissions.NetworkPermissions{
			Outbound: &permissions.OutboundNetworkPermissions{
				AllowHost: []string{"example.com"},
				AllowPort: []int{80, 443},
			},
		},
	}
	listener := buildEgressListener(spec)
	rbac := findRBACFilter(listener)
	require.NotNil(t, rbac)
	policy, ok := rbac.Rules.Policies["example.com"]
	require.True(t, ok, "expected policy keyed 'example.com'")
	// Must have exactly 1 permission: a single SafeRegex encoding both host and port.
	require.Len(t, policy.Permissions, 1,
		"AllowHost+AllowPort policy must have exactly 1 combined safe_regex permission")
	perm := policy.Permissions[0]
	require.NotNil(t, perm.Header, "permission must be a header matcher")
	require.NotNil(t, perm.Header.StringMatch, "permission must have a string match")
	require.NotNil(t, perm.Header.StringMatch.SafeRegex, "permission must use safe_regex")
	// The regex must actually match the expected authorities — including bare
	// hostname (plain HTTP) because port 80 is listed. Evaluating the full regex
	// here rather than inspecting its text guards against a reimplementation that
	// produces a different but equivalent string (N2: the previous assertion of
	// assert.Contains(re,"?") was vacuous because "?" appears in non-capturing groups).
	re := perm.Header.StringMatch.SafeRegex.Regex
	compile := func(r string) *regexp.Regexp { return regexp.MustCompile("^(?:" + r + ")$") }
	assert.True(t, compile(re).MatchString("example.com"), "bare hostname must match (plain HTTP, port 80 implied)")
	assert.True(t, compile(re).MatchString("example.com:80"), "explicit port 80 must match")
	assert.True(t, compile(re).MatchString("example.com:443"), "explicit port 443 must match")
	assert.False(t, compile(re).MatchString("example.com:8080"), "non-listed port must not match")
	assert.False(t, compile(re).MatchString("other.com:443"), "wrong host must not match")
}

// TestBuildAllowlistPolicies_AdditionalCases covers edge cases not in the main
// AllowPort table (F7): multi-port OR shape, port-less authority divergence from
// Squid, and gateway-deny ordering under AllowPort-only (F8).
func TestBuildAllowlistPolicies_AdditionalCases(t *testing.T) {
	t.Parallel()

	// F7a: AllowHost + multi-port — authority with a non-listed port is denied.
	t.Run("AllowHost+multi-port denies non-listed port", func(t *testing.T) {
		t.Parallel()
		spec := proxySpec{
			WorkloadName: "app",
			GatewayIPs:   testGatewayIPs,
			Permissions: &permissions.NetworkPermissions{
				Outbound: &permissions.OutboundNetworkPermissions{
					AllowHost: []string{"example.com"},
					AllowPort: []int{80, 443},
				},
			},
		}
		l := buildEgressListener(spec)
		assert.True(t, listenerAllowsAuthority(l, "example.com:443"), "port 443 must be allowed")
		assert.True(t, listenerAllowsAuthority(l, "example.com:80"), "port 80 must be allowed")
		assert.False(t, listenerAllowsAuthority(l, "example.com:8080"), "port 8080 must be denied")
		assert.False(t, listenerAllowsAuthority(l, "other.com:443"), "wrong host must be denied")
	})

	// F7b: Port-less authority (plain HTTP default port) — Squid parity.
	// Plain HTTP omits the port from :authority ("example.com" not "example.com:80").
	// When port 80 is in AllowPort the port suffix is made optional so both the
	// bare form and the explicit ":80" form are accepted, matching Squid behaviour.
	t.Run("port-less authority is allowed when port 80 is in AllowPort (Squid parity)", func(t *testing.T) {
		t.Parallel()
		spec := proxySpec{
			WorkloadName: "app",
			GatewayIPs:   testGatewayIPs,
			Permissions: &permissions.NetworkPermissions{
				Outbound: &permissions.OutboundNetworkPermissions{
					AllowHost: []string{"example.com"},
					AllowPort: []int{80},
				},
			},
		}
		l := buildEgressListener(spec)
		// Bare hostname (plain HTTP) must be allowed when port 80 is listed.
		assert.True(t, listenerAllowsAuthority(l, "example.com"),
			"port-less authority must be allowed when port 80 is in AllowPort (plain HTTP parity with Squid)")
		assert.True(t, listenerAllowsAuthority(l, "example.com:80"),
			"explicit port 80 must be allowed")
		assert.False(t, listenerAllowsAuthority(l, "example.com:443"),
			"port 443 must not be allowed when only port 80 is listed")
		// Bare hostname must be denied when port 80 is NOT in the list.
		spec443 := proxySpec{
			WorkloadName: "app",
			GatewayIPs:   testGatewayIPs,
			Permissions: &permissions.NetworkPermissions{
				Outbound: &permissions.OutboundNetworkPermissions{
					AllowHost: []string{"example.com"},
					AllowPort: []int{443},
				},
			},
		}
		l443 := buildEgressListener(spec443)
		assert.False(t, listenerAllowsAuthority(l443, "example.com"),
			"port-less authority must be denied when port 80 is NOT in AllowPort")
		assert.True(t, listenerAllowsAuthority(l443, "example.com:443"),
			"explicit port 443 must be allowed")
	})

	// F8: Gateway-deny DENY filter is evaluated before the ALLOW filter even
	// when AllowPort-only is configured (deny-before-allow ordering).
	t.Run("gateway-deny precedes AllowPort-only allow", func(t *testing.T) {
		t.Parallel()
		spec := proxySpec{
			WorkloadName: "app",
			GatewayIPs:   testGatewayIPs,
			Permissions: &permissions.NetworkPermissions{
				Outbound: &permissions.OutboundNetworkPermissions{
					AllowPort: []int{443},
				},
			},
		}
		l := buildEgressListener(spec)
		// The gateway deny filter must precede the allow filter.
		deny := findDenyRBACFilter(l)
		require.NotNil(t, deny, "DENY filter must be present")
		hcm := l.FilterChains[0].Filters[0].TypedConfig.(*envoyHCM)
		var denyIdx, allowIdx int
		for i, f := range hcm.HTTPFilters {
			if rbac, ok := f.TypedConfig.(*envoyHTTPRBAC); ok {
				if rbac.Rules.Action == "DENY" {
					denyIdx = i
				} else {
					allowIdx = i
				}
			}
		}
		assert.Less(t, denyIdx, allowIdx, "DENY filter must appear before ALLOW filter")
		// Gateway IP must be denied even though port 443 is in AllowPort.
		gatewayPats := collectAuthorityRegexes(deny)
		assert.True(t, authorityMatched(gatewayPats, testGatewayIP+":443"),
			"gateway IP on port 443 must be caught by the DENY filter")
	})

	// N3: AllowPort-only with port 443 (no port 80) — bare hostname denied,
	// explicit :443 allowed. Exercises the includes80=false branch of anyHostPortRegex.
	t.Run("AllowPort-only port-443 — bare hostname denied, explicit port allowed", func(t *testing.T) {
		t.Parallel()
		spec := proxySpec{
			WorkloadName: "app",
			GatewayIPs:   testGatewayIPs,
			Permissions: &permissions.NetworkPermissions{
				Outbound: &permissions.OutboundNetworkPermissions{
					AllowPort: []int{443},
				},
			},
		}
		l := buildEgressListener(spec)
		assert.True(t, listenerAllowsAuthority(l, "anything.io:443"), "port 443 must be allowed")
		assert.False(t, listenerAllowsAuthority(l, "anything.io"), "bare hostname must be denied (port 80 not listed)")
		assert.False(t, listenerAllowsAuthority(l, "anything.io:80"), "port 80 must be denied")
	})

	// N4: Wildcard host + AllowPort — the subdomain (.*\.)? path in hostPortMatchRegex.
	t.Run("wildcard AllowHost + AllowPort matches subdomains on listed ports only", func(t *testing.T) {
		t.Parallel()
		spec := proxySpec{
			WorkloadName: "app",
			GatewayIPs:   testGatewayIPs,
			Permissions: &permissions.NetworkPermissions{
				Outbound: &permissions.OutboundNetworkPermissions{
					AllowHost: []string{"*.example.com"},
					AllowPort: []int{443},
				},
			},
		}
		l := buildEgressListener(spec)
		assert.True(t, listenerAllowsAuthority(l, "api.example.com:443"), "subdomain on allowed port must match")
		assert.True(t, listenerAllowsAuthority(l, "example.com:443"), "apex on allowed port must match")
		assert.False(t, listenerAllowsAuthority(l, "api.example.com:80"), "subdomain on disallowed port must not match")
		assert.False(t, listenerAllowsAuthority(l, "api.example.com"), "bare subdomain must not match (port 80 not listed)")
		assert.False(t, listenerAllowsAuthority(l, "other.com:443"), "non-matching host must not match")
	})
}

func TestGatewayAuthorityPermissionsMatchAllGatewayAddresses(t *testing.T) {
	t.Parallel()

	gateways := []netip.Addr{
		netip.MustParseAddr("10.0.0.1"),
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("2001:db8::c000:201"),
	}
	gatewayPermissions := gatewayAuthorityPermissions(gateways)
	patterns := collectAuthorityRegexes(&envoyHTTPRBAC{Rules: envoyRBACRules{
		Policies: map[string]envoyRBACPolicy{"gateway": {Permissions: gatewayPermissions}},
	}})

	for _, authority := range []string{
		"10.0.0.1", "10.0.0.1:8443",
		"[::ffff:10.0.0.1]", "[::ffff:10.0.0.1]:443", "[0::0:0:0:ffff:a00:1]", "[0:0:0:0:0:ffff:a00:1]:8443",
		"[2001:db8::1]", "[2001:0DB8:0:0:0:0:0:0001]:443",
		"[2001:db8::c000:201]", "[2001:db8::192.0.2.1]:8080",
	} {
		assert.Truef(t, authorityMatched(patterns, authority), "gateway authority %q must match", authority)
	}
	for _, authority := range []string{"2001:db8::1", "[2001:db8::2]", "10.0.0.10", "[::ffff:10.0.0.2]"} {
		assert.Falsef(t, authorityMatched(patterns, authority), "non-gateway authority %q must not match", authority)
	}
}

func TestEnvoyGatewayAllowUsesSameAddressSetAsDeny(t *testing.T) {
	t.Parallel()

	gateways := []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("2001:db8::1")}
	deny := collectAuthorityRegexes(buildGatewayDenyRBAC(gateways))
	allowPolicy := buildAllowlistPolicies(proxySpec{AllowDockerGateway: true, GatewayIPs: gateways})["gateway"]
	allow := collectAuthorityRegexes(&envoyHTTPRBAC{Rules: envoyRBACRules{
		Policies: map[string]envoyRBACPolicy{"gateway": allowPolicy},
	}})
	require.Equal(t, deny, allow)
	for _, authority := range []string{"[::ffff:10.0.0.1]", "[::ffff:10.0.0.1]:443", "[0:0:0:0:0:ffff:a00:1]:8443"} {
		assert.Truef(t, authorityMatched(deny, authority), "deny must match %q", authority)
		assert.Truef(t, authorityMatched(allow, authority), "opt-in allow must match %q", authority)
	}
}

// TestEnvoyIngressRequiresRunnerToken verifies that the ingress listener
// refuses requests without the deployment's ingress token before routing
// them, and strips the header before the MCP server.
func TestEnvoyIngressRequiresRunnerToken(t *testing.T) {
	t.Parallel()

	spec := proxySpec{WorkloadName: "app", TransportType: "sse", UpstreamPort: 8080, IngressToken: testIngressToken}
	hcm := buildIngressListener(spec, 18080).FilterChains[0].Filters[0].TypedConfig.(*envoyHCM)

	require.Len(t, hcm.HTTPFilters, 2)
	tokenFilter, ok := hcm.HTTPFilters[0].TypedConfig.(*envoyHTTPRBAC)
	require.True(t, ok, "the token filter must run before the router")
	require.Equal(t, "ALLOW", tokenFilter.Rules.Action)
	require.Len(t, tokenFilter.Rules.Policies, 1)
	policy, ok := tokenFilter.Rules.Policies[runnerPolicy]
	require.True(t, ok)
	assert.Equal(t, []envoyPrincipal{{Any: true}}, policy.Principals)
	assert.Equal(t, []envoyPermission{{Header: &envoyHeaderMatcher{
		Name:        "x-toolhive-ingress-token",
		StringMatch: &envoyStringMatch{Exact: testIngressToken},
	}}}, policy.Permissions)
	assert.Equal(t, []string{"x-toolhive-ingress-token"}, hcm.RouteConfig.VirtualHosts[0].RequestHeadersToRemove)
}
