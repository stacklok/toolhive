// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package netproxy

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"k8s.io/utils/ptr"
)

const (
	// TypeHCM is the Envoy protobuf type URL for HttpConnectionManager.
	TypeHCM = "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager"
	// TypeHTTPRBAC is the Envoy protobuf type URL for HTTP RBAC filter.
	TypeHTTPRBAC = "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC"
	// TypeDFPFilter is the Envoy protobuf type URL for Dynamic Forward Proxy HTTP filter.
	TypeDFPFilter = "type.googleapis.com/envoy.extensions.filters.http.dynamic_forward_proxy.v3.FilterConfig"
	// TypeRouter is the Envoy protobuf type URL for HTTP Router filter.
	TypeRouter = "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"
	// TypeDFPCluster is the Envoy protobuf type URL for Dynamic Forward Proxy cluster extension.
	TypeDFPCluster = "type.googleapis.com/envoy.extensions.clusters.dynamic_forward_proxy.v3.ClusterConfig"
	// TypeStdoutAccessLog is the Envoy protobuf type URL for StdoutAccessLog.
	TypeStdoutAccessLog = "type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog"

	// DFPCacheName is the shared DNS cache config name used by both the DFP
	// HTTP filter and the DFP cluster extension.
	DFPCacheName = "dynamic_forward_proxy_cache_config"

	// DFPClusterName is the cluster referenced by the egress route config.
	DFPClusterName = "dynamic_forward_proxy_cluster"

	// IngressClusterName is the cluster referenced by the ingress route config.
	IngressClusterName = "ingress_upstream"
)

// EnvoyBootstrap is the top-level Envoy bootstrap configuration.
// The admin interface is intentionally omitted: Envoy does not start an admin
// server when the field is absent, eliminating the attack surface at runtime.
type EnvoyBootstrap struct {
	StaticResources EnvoyStaticResources `json:"static_resources"`
}

// EnvoyStaticResources holds the static listeners and clusters.
type EnvoyStaticResources struct {
	Listeners []EnvoyListener `json:"listeners,omitempty"`
	Clusters  []EnvoyCluster  `json:"clusters,omitempty"`
}

// EnvoyAddress wraps a socket address for Envoy config.
type EnvoyAddress struct {
	SocketAddress EnvoySocketAddress `json:"socket_address"`
}

// EnvoySocketAddress is an IP + port pair used throughout Envoy config.
type EnvoySocketAddress struct {
	Address   string `json:"address"`
	PortValue int    `json:"port_value"`
}

// EnvoyListener is an Envoy listener binding on a socket address.
type EnvoyListener struct {
	Name         string             `json:"name"`
	Address      EnvoyAddress       `json:"address"`
	FilterChains []EnvoyFilterChain `json:"filter_chains"`
}

// EnvoyFilterChain is a sequence of network-level filters applied to matching connections.
type EnvoyFilterChain struct {
	Filters []EnvoyNetworkFilter `json:"filters"`
}

// EnvoyNetworkFilter is a named network filter whose typed config is an
// arbitrary protobuf-JSON object (e.g. EnvoyHCM). The any type lets us embed
// concrete structs directly so that JSON serialisation includes @type.
type EnvoyNetworkFilter struct {
	Name        string `json:"name"`
	TypedConfig any    `json:"typed_config"`
}

// EnvoyHCM is the typed config for envoy.filters.network.http_connection_manager.
type EnvoyHCM struct {
	Type       string           `json:"@type"`
	StatPrefix string           `json:"stat_prefix"`
	AccessLog  []EnvoyAccessLog `json:"access_log,omitempty"`
	// StreamIdleTimeout caps how long a stream may be idle. Envoy defaults it to
	// 5m, which would reap a sparse-but-open SSE stream; "0s" disables it.
	StreamIdleTimeout string               `json:"stream_idle_timeout,omitempty"`
	UpgradeConfigs    []EnvoyUpgradeConfig `json:"upgrade_configs,omitempty"`
	HTTPFilters       []EnvoyHTTPFilter    `json:"http_filters"`
	RouteConfig       *EnvoyRouteConfig    `json:"route_config,omitempty"`
}

// EnvoyAccessLog configures request access logging for an HCM.
type EnvoyAccessLog struct {
	Name        string `json:"name"`
	TypedConfig any    `json:"typed_config"`
}

// EnvoyStdoutAccessLog is the typed config for envoy.access_loggers.stdout.
type EnvoyStdoutAccessLog struct {
	Type string `json:"@type"`
}

// EnvoyUpgradeConfig enables HTTP upgrade protocols (e.g. CONNECT) in HCM.
type EnvoyUpgradeConfig struct {
	UpgradeType   string              `json:"upgrade_type"`
	ConnectConfig *EnvoyConnectConfig `json:"connect_config,omitempty"`
}

// EnvoyHTTPFilter is a named HTTP-layer filter embedded inside HCM.
type EnvoyHTTPFilter struct {
	Name        string `json:"name"`
	TypedConfig any    `json:"typed_config"`
}

// EnvoyHTTPRBAC is the typed config for envoy.filters.http.rbac.
type EnvoyHTTPRBAC struct {
	Type  string         `json:"@type"`
	Rules EnvoyRBACRules `json:"rules"`
}

// EnvoyRBACRules holds the RBAC action and policy map.
// CRITICAL: Policies must NOT have omitempty. An empty map serializes as {} and
// is intentional — an absent field would silently turn deny-all into allow-all.
type EnvoyRBACRules struct {
	Action   string                     `json:"action"`
	Policies map[string]EnvoyRBACPolicy `json:"policies"`
}

// EnvoyRBACPolicy pairs permissions with principals for a single RBAC policy.
type EnvoyRBACPolicy struct {
	Permissions []EnvoyPermission `json:"permissions"`
	Principals  []EnvoyPrincipal  `json:"principals"`
}

// EnvoyPermission matches a request by various criteria. Exactly one field
// should be set per permission entry.
type EnvoyPermission struct {
	Any     *bool               `json:"any,omitempty"`
	Header  *EnvoyHeaderMatcher `json:"header,omitempty"`
	OrRules *EnvoyOrRules       `json:"or_rules,omitempty"`
}

// EnvoyOrRules composes multiple permissions with logical OR.
type EnvoyOrRules struct {
	Rules []EnvoyPermission `json:"rules"`
}

// EnvoyHeaderMatcher matches an HTTP header value.
type EnvoyHeaderMatcher struct {
	Name        string            `json:"name"`
	StringMatch *EnvoyStringMatch `json:"string_match,omitempty"`
}

// EnvoyStringMatch matches a string by exact value, prefix, suffix, or regex.
type EnvoyStringMatch struct {
	Exact     string          `json:"exact,omitempty"`
	Prefix    string          `json:"prefix,omitempty"`
	Suffix    string          `json:"suffix,omitempty"`
	SafeRegex *EnvoySafeRegex `json:"safe_regex,omitempty"`
}

// EnvoySafeRegex is an RE2 regex matcher. Envoy anchors the pattern fully
// (implicit ^ and $), so the pattern must match the entire input.
type EnvoySafeRegex struct {
	Regex string `json:"regex"`
}

// EnvoyPrincipal matches a downstream principal. Any:true is a wildcard.
type EnvoyPrincipal struct {
	Any bool `json:"any"`
}

// EnvoyDFPFilter is the typed config for envoy.filters.http.dynamic_forward_proxy.
type EnvoyDFPFilter struct {
	Type           string        `json:"@type"`
	DNSCacheConfig EnvoyDNSCache `json:"dns_cache_config"`
}

// EnvoyDNSCache is the shared DNS cache config referenced by both the DFP
// HTTP filter and the DFP cluster extension.
type EnvoyDNSCache struct {
	Name                  string               `json:"name"`
	DNSLookupFamily       string               `json:"dns_lookup_family"`
	ResolvedAddressFilter *EnvoyAddressMatcher `json:"resolved_address_filter,omitempty"`
}

// EnvoyAddressMatcher filters resolved DNS addresses against exact gateway CIDRs.
type EnvoyAddressMatcher struct {
	Ranges []EnvoyCIDRRange `json:"ranges"`
}

// EnvoyCIDRRange represents a single CIDR prefix entry.
type EnvoyCIDRRange struct {
	AddressPrefix string `json:"address_prefix"`
	PrefixLen     int    `json:"prefix_len"`
}

// EnvoyRouter is the typed config for envoy.filters.http.router.
type EnvoyRouter struct {
	Type string `json:"@type"`
}

// EnvoyRouteConfig holds the list of virtual hosts for a listener.
type EnvoyRouteConfig struct {
	VirtualHosts []EnvoyVirtualHost `json:"virtual_hosts"`
}

// EnvoyVirtualHost matches requests by domain and dispatches to a cluster.
type EnvoyVirtualHost struct {
	Name    string       `json:"name"`
	Domains []string     `json:"domains"`
	Routes  []EnvoyRoute `json:"routes"`
}

// EnvoyRoute matches a request prefix and forwards it to a cluster.
type EnvoyRoute struct {
	Match EnvoyRouteMatch   `json:"match"`
	Route *EnvoyRouteAction `json:"route,omitempty"`
}

// EnvoyRouteMatch matches incoming requests by URI prefix or CONNECT method.
// Exactly one of Prefix or ConnectMatcher must be set.
type EnvoyRouteMatch struct {
	Prefix         string               `json:"prefix,omitempty"`
	ConnectMatcher *EnvoyConnectMatcher `json:"connect_matcher,omitempty"`
}

// EnvoyConnectMatcher matches HTTP CONNECT requests (used for HTTPS tunneling).
type EnvoyConnectMatcher struct{}

// EnvoyRouteAction forwards matched requests to an upstream cluster.
type EnvoyRouteAction struct {
	Cluster string `json:"cluster"`
	// Timeout is the route's total request→response cap. Envoy defaults it to
	// 15s, which truncates long-lived MCP streams (SSE, streamable-http); set
	// "0s" to disable it for proxied traffic.
	Timeout        string               `json:"timeout,omitempty"`
	UpgradeConfigs []EnvoyUpgradeConfig `json:"upgrade_configs,omitempty"`
}

// EnvoyConnectConfig is the per-route CONNECT tunnel configuration.
type EnvoyConnectConfig struct{}

// EnvoyCluster is an Envoy upstream cluster definition.
type EnvoyCluster struct {
	Name           string `json:"name"`
	ConnectTimeout string `json:"connect_timeout"`
	LbPolicy       string `json:"lb_policy,omitempty"`
	Type           string `json:"type,omitempty"`
	// DnsLookupFamily restricts DNS resolution to IPv4 only. Without this,
	// STRICT_DNS clusters attempt AAAA lookups first, which adds latency in
	// environments where IPv6 is unavailable or times out.
	DnsLookupFamily string               `json:"dns_lookup_family,omitempty"`
	ClusterType     *EnvoyClusterType    `json:"cluster_type,omitempty"`
	LoadAssignment  *EnvoyLoadAssignment `json:"load_assignment,omitempty"`
}

// EnvoyClusterType is the custom cluster discovery extension (e.g. DFP).
type EnvoyClusterType struct {
	Name        string `json:"name"`
	TypedConfig any    `json:"typed_config"`
}

// EnvoyDFPClusterConfig is the typed config for envoy.clusters.dynamic_forward_proxy.
type EnvoyDFPClusterConfig struct {
	Type           string        `json:"@type"`
	DNSCacheConfig EnvoyDNSCache `json:"dns_cache_config"`
}

// EnvoyLoadAssignment is an EDS-style static load assignment.
type EnvoyLoadAssignment struct {
	ClusterName string          `json:"cluster_name"`
	Endpoints   []EnvoyEndpoint `json:"endpoints"`
}

// EnvoyEndpoint is a group of LB endpoints.
type EnvoyEndpoint struct {
	LBEndpoints []EnvoyLBEndpoint `json:"lb_endpoints"`
}

// EnvoyLBEndpoint is a single upstream endpoint.
type EnvoyLBEndpoint struct {
	Endpoint EnvoyEndpointAddress `json:"endpoint"`
}

// EnvoyEndpointAddress wraps an address for an LB endpoint.
type EnvoyEndpointAddress struct {
	Address EnvoyAddress `json:"address"`
}

// BuildEgressBootstrap returns an Envoy bootstrap with only the egress forward
// proxy listener and dynamic forward proxy cluster.
func BuildEgressBootstrap(spec Spec) EnvoyBootstrap {
	return EnvoyBootstrap{
		StaticResources: EnvoyStaticResources{
			Listeners: []EnvoyListener{BuildEgressListener(spec)},
			Clusters:  []EnvoyCluster{BuildEgressCluster(spec)},
		},
	}
}

// BuildIngressBootstrap returns an Envoy bootstrap with only the ingress
// reverse proxy listener and upstream cluster.
func BuildIngressBootstrap(spec Spec, hostPort int) EnvoyBootstrap {
	return EnvoyBootstrap{
		StaticResources: EnvoyStaticResources{
			Listeners: []EnvoyListener{BuildIngressListener(spec, hostPort)},
			Clusters:  []EnvoyCluster{BuildIngressCluster(spec)},
		},
	}
}

// BuildDFPDNSCache returns the shared DFP DNS cache config with optional
// resolved-address gateway filtering.
func BuildDFPDNSCache(spec Spec) EnvoyDNSCache {
	cache := EnvoyDNSCache{Name: DFPCacheName, DNSLookupFamily: "V4_ONLY"}
	if spec.AllowDockerGateway {
		return cache
	}
	ranges := make([]EnvoyCIDRRange, len(spec.GatewayIPs))
	for i, gateway := range spec.GatewayIPs {
		gateway = gateway.Unmap()
		ranges[i] = EnvoyCIDRRange{AddressPrefix: gateway.String(), PrefixLen: gateway.BitLen()}
	}
	cache.ResolvedAddressFilter = &EnvoyAddressMatcher{Ranges: ranges}
	return cache
}

// BuildEgressListener builds the Envoy listener config for outbound traffic.
//
// The resulting HCM HTTP filter chain is:
//  1. (when !spec.AllowDockerGateway) RBAC DENY on gateway IP and hostnames
//  2. RBAC ALLOW allowlist — empty policies map is Envoy's deny-all
//  3. dynamic_forward_proxy HTTP filter — removes resolved gateway addresses
//  4. router
//
// CONNECT upgrades are enabled so that HTTPS CONNECT tunnels pass through.
func BuildEgressListener(spec Spec) EnvoyListener {
	httpFilters := BuildEgressHTTPFilters(spec)

	hcm := &EnvoyHCM{
		Type:              TypeHCM,
		StatPrefix:        "egress_http",
		AccessLog:         stdoutAccessLog(),
		StreamIdleTimeout: "0s",
		UpgradeConfigs:    []EnvoyUpgradeConfig{{UpgradeType: "CONNECT"}},
		HTTPFilters:       httpFilters,
		RouteConfig: &EnvoyRouteConfig{
			VirtualHosts: []EnvoyVirtualHost{
				{
					Name:    "local_service",
					Domains: []string{"*"},
					Routes: []EnvoyRoute{
						// CONNECT match must come first: handles HTTPS tunneling.
						// Without this, CONNECT requests don't match prefix "/" and get 404.
						{
							Match: EnvoyRouteMatch{ConnectMatcher: &EnvoyConnectMatcher{}},
							Route: &EnvoyRouteAction{
								Cluster: DFPClusterName,
								UpgradeConfigs: []EnvoyUpgradeConfig{
									{UpgradeType: "CONNECT", ConnectConfig: &EnvoyConnectConfig{}},
								},
							},
						},
						// Prefix match handles plain HTTP requests. Timeout "0s"
						// disables Envoy's 15s default so long-lived plain-HTTP
						// outbound streams aren't truncated (CONNECT tunnels are
						// unaffected by the default, but disabling is harmless there).
						{
							Match: EnvoyRouteMatch{Prefix: "/"},
							Route: &EnvoyRouteAction{Cluster: DFPClusterName, Timeout: "0s"},
						},
					},
				},
			},
		},
	}

	return EnvoyListener{
		Name: fmt.Sprintf("%s-egress", spec.WorkloadName),
		Address: EnvoyAddress{
			SocketAddress: EnvoySocketAddress{
				Address:   "0.0.0.0",
				PortValue: 3128,
			},
		},
		FilterChains: []EnvoyFilterChain{
			{
				Filters: []EnvoyNetworkFilter{
					{
						Name:        "envoy.filters.network.http_connection_manager",
						TypedConfig: hcm,
					},
				},
			},
		},
	}
}

// BuildEgressHTTPFilters constructs the ordered list of HTTP filters for the
// egress HCM. Gateway deny rules (when !spec.AllowDockerGateway) are placed
// first so they are evaluated before the allowlist.
func BuildEgressHTTPFilters(spec Spec) []EnvoyHTTPFilter {
	var filters []EnvoyHTTPFilter

	if !spec.AllowDockerGateway {
		filters = append(filters, EnvoyHTTPFilter{
			Name:        "envoy.filters.http.rbac",
			TypedConfig: BuildGatewayDenyRBAC(spec.GatewayIPs),
		})
	}

	filters = append(filters,
		EnvoyHTTPFilter{
			Name:        "envoy.filters.http.rbac",
			TypedConfig: BuildAllowlistRBAC(spec),
		},
		EnvoyHTTPFilter{
			Name: "envoy.filters.http.dynamic_forward_proxy",
			TypedConfig: &EnvoyDFPFilter{
				Type:           TypeDFPFilter,
				DNSCacheConfig: BuildDFPDNSCache(spec),
			},
		},
		EnvoyHTTPFilter{
			Name:        "envoy.filters.http.router",
			TypedConfig: &EnvoyRouter{Type: TypeRouter},
		},
	)

	return filters
}

// BuildGatewayDenyRBAC builds an RBAC DENY filter that blocks the container
// host gateways — every protected gateway IP and the shared host-alias
// hostnames — matched on the :authority header. This filter must precede the allowlist.
//
// Matching is on :authority (not destination_ip): for a forward proxy the RBAC
// destination_ip resolves to Envoy's own listener socket, not the proxied
// target, so an L3 CIDR rule never matches the upstream. The forward-proxy
// target is carried in :authority for both plain HTTP and HTTPS CONNECT, so
// authority matching — including the gateway IP literal — is what actually
// blocks it (mirroring Squid's `dst`/`dstdomain` denies).
func BuildGatewayDenyRBAC(gatewayIPs []netip.Addr) *EnvoyHTTPRBAC {
	return &EnvoyHTTPRBAC{
		Type: TypeHTTPRBAC,
		Rules: EnvoyRBACRules{
			Action: "DENY",
			Policies: map[string]EnvoyRBACPolicy{
				"gateway": {
					Permissions: GatewayAuthorityPermissions(gatewayIPs),
					Principals:  []EnvoyPrincipal{{Any: true}},
				},
			},
		},
	}
}

// GatewayAuthorityPermissions matches the protected container host gateway
// IPs and shared host aliases on the :authority header.
// Matches are anchored, case-insensitive, and tolerate an optional port; IPv6
// includes every legal compressed, expanded, and dotted-suffix representation.
// Shared by the deny path (gateway blocked)
// and the allow path (--allow-docker-gateway).
func GatewayAuthorityPermissions(gatewayIPs []netip.Addr) []EnvoyPermission {
	patterns := make([]string, 0, len(gatewayIPs)+len(HostGatewayNames))
	for _, gateway := range gatewayIPs {
		patterns = append(patterns, gatewayAuthorityRegexes(gateway)...)
	}
	for _, hostname := range HostGatewayNames {
		patterns = append(patterns, HostMatchRegex(hostname))
	}
	rules := make([]EnvoyPermission, 0, len(patterns))
	for _, re := range patterns {
		rules = append(rules, EnvoyPermission{
			Header: &EnvoyHeaderMatcher{
				Name:        ":authority",
				StringMatch: &EnvoyStringMatch{SafeRegex: &EnvoySafeRegex{Regex: re}},
			},
		})
	}
	return []EnvoyPermission{{OrRules: &EnvoyOrRules{Rules: rules}}}
}

// BuildAllowlistRBAC builds an RBAC ALLOW filter encoding the outbound
// allowlist. An empty Policies map is Envoy's deny-all under ALLOW action.
func BuildAllowlistRBAC(spec Spec) *EnvoyHTTPRBAC {
	return &EnvoyHTTPRBAC{
		Type: TypeHTTPRBAC,
		Rules: EnvoyRBACRules{
			Action:   "ALLOW",
			Policies: BuildAllowlistPolicies(spec),
		},
	}
}

// BuildAllowlistPolicies returns the policy map for the egress RBAC ALLOW
// filter. An empty map (deny-all) is returned when:
//   - spec.Permissions is nil
//   - spec.Permissions.Outbound is nil
//
// InsecureAllowAll produces a single wildcard policy. Each AllowHost entry
// becomes a policy matching the :authority header via HostMatchRegex (Squid
// dstdomain semantics). When AllowPort is also set, each host policy AND-s a
// port-suffix permission so that host AND port must both match — mirroring
// Squid's "allowed_ports AND allowed_dsts" combination.
//
// Known divergence from Squid: plain-HTTP requests omit the port from
// :authority (e.g. "example.com" not "example.com:80"). A port-suffix matcher
// for ":80" will not match the portless authority, so AllowPort:[80] with plain
// HTTP is more restrictive than Squid's allowed_ports ACL. This is fail-closed
// (over-blocks) rather than a bypass.
//
// When spec.AllowDockerGateway is set, an explicit ALLOW policy for the gateway
// is added: omitting the deny filter alone is not enough, because the allowlist
// is default-deny, so the gateway would still be blocked under a non-permissive
// profile. This mirrors Squid, which emits explicit allow rules for the flag.
func BuildAllowlistPolicies(spec Spec) map[string]EnvoyRBACPolicy {
	policies := make(map[string]EnvoyRBACPolicy)

	// --allow-docker-gateway: grant the gateway explicitly (see doc comment).
	// Harmless under InsecureAllowAll (allow-all already covers it).
	if spec.AllowDockerGateway {
		policies["gateway"] = EnvoyRBACPolicy{
			Permissions: GatewayAuthorityPermissions(spec.GatewayIPs),
			Principals:  []EnvoyPrincipal{{Any: true}},
		}
	}

	if spec.Permissions == nil || spec.Permissions.Outbound == nil {
		return policies
	}
	out := spec.Permissions.Outbound
	if out.InsecureAllowAll {
		policies["allow-all"] = EnvoyRBACPolicy{
			Permissions: []EnvoyPermission{{Any: ptr.To(true)}},
			Principals:  []EnvoyPrincipal{{Any: true}},
		}
		return policies
	}
	if len(out.AllowHost) == 0 && len(out.AllowPort) > 0 {
		// AllowPort only — any host, but only on the listed ports.
		// Use a single regex so both the explicit-port ("host:80") and the
		// bare-hostname ("host", implying port 80) forms are handled correctly.
		policies["any-host-allowed-ports"] = EnvoyRBACPolicy{
			Permissions: []EnvoyPermission{{
				Header: &EnvoyHeaderMatcher{
					Name:        ":authority",
					StringMatch: &EnvoyStringMatch{SafeRegex: &EnvoySafeRegex{Regex: AnyHostPortRegex(out.AllowPort)}},
				},
			}},
			Principals: []EnvoyPrincipal{{Any: true}},
		}
		return policies
	}

	for _, host := range out.AllowHost {
		var regex string
		if len(out.AllowPort) > 0 {
			// AllowHost + AllowPort: build a single regex that encodes both the
			// host pattern and the allowed ports. Using a combined regex rather
			// than separate AND-d permissions means plain-HTTP requests (where
			// :authority omits the default port 80) are handled correctly — a
			// bare "example.com" is permitted when port 80 is in the list.
			regex = HostPortMatchRegex(host, out.AllowPort)
		} else {
			// AllowHost only — any port permitted.
			regex = HostMatchRegex(host)
		}
		policies[host] = EnvoyRBACPolicy{
			Permissions: []EnvoyPermission{{
				Header: &EnvoyHeaderMatcher{
					Name:        ":authority",
					StringMatch: &EnvoyStringMatch{SafeRegex: &EnvoySafeRegex{Regex: regex}},
				},
			}},
			Principals: []EnvoyPrincipal{{Any: true}},
		}
	}
	return policies
}

// HostPortMatchRegex builds a single anchored RE2 pattern that encodes both a
// host allowlist entry and a port allowlist, so that AllowHost+AllowPort can be
// expressed as one safe_regex permission rather than AND-ing two separate matchers.
//
// Port 80 is treated as the HTTP default: when 80 is in the ports list the port
// suffix is optional, so a bare "example.com" authority (plain HTTP) is permitted
// alongside "example.com:80". For all other ports the port suffix is required.
//
// The host portion mirrors HostMatchRegex semantics (leading dot / *. = subdomain
// wildcard, case-insensitive, optional trailing dot, no port in the base pattern).
func HostPortMatchRegex(host string, ports []int) string {
	portGroup, includes80 := portGroupRegex(ports)
	hostPattern := hostBasePattern(host)
	if includes80 {
		// Port is optional: bare "example.com" counts as port 80.
		return `(?i)` + hostPattern + `\.?(` + portGroup + `)?`
	}
	// Port is required: bare hostname is not accepted.
	return `(?i)` + hostPattern + `\.?` + portGroup
}

// AnyHostPortRegex builds a regex matching any hostname on the given ports.
// When port 80 is in the list the port suffix is optional (bare hostname implies
// port 80 for plain HTTP). For other ports the port suffix is required.
//
// [^:]+ matches any hostname without an explicit port; IPv6 bracket addresses
// (which contain colons) are outside the supported scope for this proxy backend.
func AnyHostPortRegex(ports []int) string {
	portGroup, includes80 := portGroupRegex(ports)
	if includes80 {
		return `(?i)[^:]+(` + portGroup + `)?`
	}
	return `(?i)[^:]+` + portGroup
}

// HostMatchRegex builds an anchored, case-insensitive RE2 pattern that matches
// an AllowHost entry against the HTTP :authority header. It tolerates an
// optional ":port" suffix because HTTPS CONNECT authorities include the port
// (e.g. "example.com:443"), and it mirrors Squid's dstdomain semantics:
//
//   - ".example.com" or "*.example.com" — matches the apex "example.com" AND
//     any subdomain ("www.example.com", "a.b.example.com").
//   - "example.com" — matches that host exactly (no subdomains).
//
// The domain is regex-escaped so dots are literal, and the pattern is anchored
// by Envoy so it cannot match "example.com.attacker.com".
func HostMatchRegex(host string) string {
	pattern := hostBasePattern(host)
	// (?i) case-insensitive (hostnames are); \.? tolerates a trailing-dot FQDN
	// ("host.docker.internal." resolves identically and would otherwise bypass a
	// deny); (:[0-9]+)? optional port.
	return `(?i)` + pattern + `\.?(:[0-9]+)?`
}

// BuildEgressCluster returns the dynamic_forward_proxy cluster required by the
// egress listener's route config.
func BuildEgressCluster(spec Spec) EnvoyCluster {
	return EnvoyCluster{
		Name:           DFPClusterName,
		ConnectTimeout: "10s",
		LbPolicy:       "CLUSTER_PROVIDED",
		ClusterType: &EnvoyClusterType{
			Name: "envoy.clusters.dynamic_forward_proxy",
			TypedConfig: &EnvoyDFPClusterConfig{
				Type:           TypeDFPCluster,
				DNSCacheConfig: BuildDFPDNSCache(spec),
			},
		},
	}
}

// BuildIngressListener builds the Envoy listener config for inbound (ingress)
// traffic. It binds on 0.0.0.0:hostPort inside the container so that Docker's
// port forwarding (host:127.0.0.1:<hostPort> → container:<hostPort>) can reach
// it. The host-side HostIP:"127.0.0.1" in the port binding provides the
// localhost-only restriction; the container-side address must be 0.0.0.0 or
// Docker's bridge forwarding cannot deliver traffic to the listener.
//
// The virtual host domain is always "*". Inbound host filtering is enforced
// by the egress RBAC `:authority` matcher (HostMatchRegex), not the ingress
// virtual host list — the transparent proxy sends "127.0.0.1:<port>" as the
// Host header (port included), which would not match bare hostnames in a
// domain list.
func BuildIngressListener(spec Spec, hostPort int) EnvoyListener {
	domains := ingressDomains(spec)

	hcm := &EnvoyHCM{
		Type:       TypeHCM,
		StatPrefix: "ingress_http",
		AccessLog:  stdoutAccessLog(),
		// Disable the idle timer so a sparse-but-open SSE stream isn't reaped.
		StreamIdleTimeout: "0s",
		HTTPFilters: []EnvoyHTTPFilter{
			{
				Name:        "envoy.filters.http.router",
				TypedConfig: &EnvoyRouter{Type: TypeRouter},
			},
		},
		RouteConfig: &EnvoyRouteConfig{
			VirtualHosts: []EnvoyVirtualHost{
				{
					Name:    "ingress_service",
					Domains: domains,
					Routes: []EnvoyRoute{
						{
							Match: EnvoyRouteMatch{Prefix: "/"},
							// Timeout "0s" disables Envoy's 15s default total-response
							// cap, which would otherwise truncate SSE / streamable-http
							// MCP streams. This is the primary transport path.
							Route: &EnvoyRouteAction{Cluster: IngressClusterName, Timeout: "0s"},
						},
					},
				},
			},
		},
	}

	return EnvoyListener{
		Name: fmt.Sprintf("%s-ingress", spec.WorkloadName),
		Address: EnvoyAddress{
			SocketAddress: EnvoySocketAddress{
				Address:   "0.0.0.0",
				PortValue: hostPort,
			},
		},
		FilterChains: []EnvoyFilterChain{
			{
				Filters: []EnvoyNetworkFilter{
					{
						Name:        "envoy.filters.network.http_connection_manager",
						TypedConfig: hcm,
					},
				},
			},
		},
	}
}

// BuildIngressCluster returns the STRICT_DNS upstream cluster for the ingress
// listener, pointing at spec.WorkloadName:spec.UpstreamPort.
func BuildIngressCluster(spec Spec) EnvoyCluster {
	// Prefer the resolved upstream IP (no DNS dependency); fall back to the
	// workload name. See Spec.UpstreamHost.
	upstreamHost := spec.UpstreamHost
	if upstreamHost == "" {
		upstreamHost = spec.WorkloadName
	}
	return EnvoyCluster{
		Name:            IngressClusterName,
		ConnectTimeout:  "10s",
		Type:            "STRICT_DNS",
		DnsLookupFamily: "V4_ONLY",
		LoadAssignment: &EnvoyLoadAssignment{
			ClusterName: IngressClusterName,
			Endpoints: []EnvoyEndpoint{
				{
					LBEndpoints: []EnvoyLBEndpoint{
						{
							Endpoint: EnvoyEndpointAddress{
								Address: EnvoyAddress{
									SocketAddress: EnvoySocketAddress{
										Address:   upstreamHost,
										PortValue: spec.UpstreamPort,
									},
								},
							},
						},
					},
				},
			},
		},
	}
}

// WriteEnvoyBootstrap marshals b to JSON and writes it to a temporary file at
// mode 0644, returning the path. The bootstrap contains no secrets and must be
// readable by the nonroot Envoy container. On success the file must outlive this call —
// the Envoy container bind-mounts it read-only — so it is not removed here; the
// caller removes it if setup fails afterward. On any error during writing, the
// partially-created file is removed before returning.
func WriteEnvoyBootstrap(b EnvoyBootstrap) (string, error) {
	data, err := json.Marshal(b)
	if err != nil {
		return "", fmt.Errorf("failed to marshal envoy bootstrap: %w", err)
	}
	tmpFile, err := os.CreateTemp("", "envoy-bootstrap-*.json")
	if err != nil {
		return "", fmt.Errorf("failed to create envoy bootstrap temp file: %w", err)
	}
	created := tmpFile.Name()
	defer func() {
		if cerr := tmpFile.Close(); cerr != nil {
			slog.Warn("failed to close envoy bootstrap temp file", "error", cerr)
		}
	}()
	if _, err := tmpFile.Write(data); err != nil {
		_ = os.Remove(created)
		return "", fmt.Errorf("failed to write envoy bootstrap: %w", err)
	}
	// 0o644: world-readable so the Envoy distroless container (UID 101) can
	// read the bind-mounted file. On Linux Docker Engine, strict POSIX
	// permissions apply — 0o600 prevents the container user from reading the
	// file, causing Envoy to crash-loop. The bootstrap contains no secrets
	// (only network topology: hostnames, ports, RBAC rules).
	if err := tmpFile.Chmod(0o644); err != nil {
		_ = os.Remove(created)
		return "", fmt.Errorf("failed to set envoy bootstrap file permissions: %w", err)
	}
	return created, nil
}

func stdoutAccessLog() []EnvoyAccessLog {
	return []EnvoyAccessLog{{
		Name:        "envoy.access_loggers.stdout",
		TypedConfig: &EnvoyStdoutAccessLog{Type: TypeStdoutAccessLog},
	}}
}

// ingressDomains returns the virtual host domain list for the ingress listener.
// Always returns a wildcard: the Inbound.AllowHost list contains bare hostnames
// (e.g. "localhost", "127.0.0.1") but the transparent proxy sends a Host header
// with a port suffix ("127.0.0.1:22354"), which Envoy would not match against
// a bare hostname. The inbound access restriction is instead enforced by the
// host-side port binding to 127.0.0.1, which already limits the ingress to
// local connections only.
func ingressDomains(_ Spec) []string {
	return []string{"*"}
}

func gatewayAuthorityRegexes(addr netip.Addr) []string {
	addr = addr.Unmap()
	if addr.Is4() {
		return append([]string{HostMatchRegex(addr.String())}, ipv4MappedAuthorityRegexes(addr.As4())...)
	}
	return ipv6AuthorityRegexes(addr)
}

func ipv4MappedAuthorityRegexes(v4 [4]byte) []string {
	hexTail := `0*` + strconv.FormatUint(uint64(uint16(v4[0])<<8|uint16(v4[1])), 16) +
		`:0*` + strconv.FormatUint(uint64(uint16(v4[2])<<8|uint16(v4[3])), 16)
	dottedTail := strings.Join([]string{
		strconv.Itoa(int(v4[0])), strconv.Itoa(int(v4[1])),
		strconv.Itoa(int(v4[2])), strconv.Itoa(int(v4[3])),
	}, `\.`)
	prefixes := []string{
		`(?:0+:){5}0*ffff:`,
		`(?:0+(?::0+){0,3})?::(?:0+:){0,4}0*ffff:`,
	}
	patterns := make([]string, 0, 4)
	for _, prefix := range prefixes {
		patterns = append(patterns,
			`(?i)\[`+prefix+hexTail+`\](:[0-9]+)?`,
			`(?i)\[`+prefix+dottedTail+`\](:[0-9]+)?`,
		)
	}
	return patterns
}

func ipv6AuthorityRegexes(addr netip.Addr) []string {
	raw := addr.As16()
	words := make([]uint16, 8)
	for i := range words {
		words[i] = uint16(raw[2*i])<<8 | uint16(raw[2*i+1])
	}
	patterns := ipv6TextPatterns(words, "")
	dotted := strings.Join([]string{
		strconv.Itoa(int(raw[12])), strconv.Itoa(int(raw[13])),
		strconv.Itoa(int(raw[14])), strconv.Itoa(int(raw[15])),
	}, `\.`)
	patterns = append(patterns, ipv6TextPatterns(words[:6], dotted)...)
	for i, pattern := range patterns {
		patterns[i] = `(?i)\[` + pattern + `\](:[0-9]+)?`
	}
	return patterns
}

func ipv6TextPatterns(words []uint16, suffix string) []string {
	tokens := make([]string, len(words))
	for i, word := range words {
		if word == 0 {
			tokens[i] = `0{1,4}`
		} else {
			tokens[i] = `0{0,3}` + strconv.FormatUint(uint64(word), 16)
		}
	}
	patterns := []string{strings.Join(append(slices.Clone(tokens), suffixIfSet(suffix)...), ":")}
	for start := range words {
		for end := start + 1; end <= len(words); end++ {
			allZero := true
			for _, word := range words[start:end] {
				allZero = allZero && word == 0
			}
			if !allZero {
				break
			}
			left := strings.Join(tokens[:start], ":")
			rightTokens := slices.Clone(tokens[end:])
			rightTokens = append(rightTokens, suffixIfSet(suffix)...)
			right := strings.Join(rightTokens, ":")
			patterns = append(patterns, left+"::"+right)
		}
	}
	return patterns
}

func suffixIfSet(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

// portGroupRegex builds the ":(?:port1|port2|…)" alternation for a list of
// allowed ports. Returns (group, includes80) where includes80 indicates whether
// port 80 is present (caller uses this to decide whether the port suffix is
// optional). Shared by HostPortMatchRegex and AnyHostPortRegex.
func portGroupRegex(ports []int) (group string, includes80 bool) {
	alts := make([]string, 0, len(ports))
	for _, p := range ports {
		alts = append(alts, strconv.Itoa(p))
		if p == 80 {
			includes80 = true
		}
	}
	return ":(?:" + strings.Join(alts, "|") + ")", includes80
}

// hostBasePattern returns the escaped, case-insensitive host portion of an
// :authority regex — without any trailing port group. It mirrors HostMatchRegex
// semantics: leading dot / *. = subdomain wildcard, optional trailing dot.
// Shared by HostPortMatchRegex and HostMatchRegex.
func hostBasePattern(host string) string {
	subdomains := false
	switch {
	case strings.HasPrefix(host, "*."):
		host = host[2:]
		subdomains = true
	case strings.HasPrefix(host, "."):
		host = host[1:]
		subdomains = true
	}
	p := regexp.QuoteMeta(host)
	if subdomains {
		p = `(.*\.)?` + p
	}
	return p
}
